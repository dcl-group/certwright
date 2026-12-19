//! Observe the real in-memory journal at its public boundary (design §§3.2 and 4.1).

use std::{
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    AttemptId, CancelSignal, Certainty, CloseRequest, Dispatch, DispatchRequest, Evidence,
    ExclusionWitness, FailureKind, JournalId, Method, Observation, ObservationKind, Observer,
    Purpose, Settlement, Stage, UnsentProof, VolatileObserver,
};

pub(super) struct Journal {
    pub(super) inner: VolatileObserver,
    pub(super) log: Arc<Mutex<Log>>,
}

// Each operation is polled by a single test task. Stop at a deterministic commit boundary.
#[derive(Default)]
pub(super) struct Stop(Mutex<(bool, Option<Waker>)>);

impl Stop {
    pub(super) fn request(&self) {
        let mut state = self.0.lock().unwrap();
        state.0 = true;
        let waiter = state.1.take();
        drop(state);
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

impl CancelSignal for Stop {
    fn is_cancelled(&self) -> bool {
        self.0.lock().unwrap().0
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.0.lock().unwrap();
        if state.0 {
            return Poll::Ready(());
        }
        state.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

type PostCheck = Box<dyn FnOnce(Stage, Option<FailureKind>) + Send>;

// Keep aliases and accounting facts only. In particular, capture certainty *at settlement*,
// so changing an unconfirmed update to Unknown only after returning would fail the check.
#[derive(Default)]
pub(super) struct Log {
    grants: Vec<AttemptId>,
    debits: Vec<AttemptId>,
    heads: Vec<(AttemptId, u16)>,
    settled: Vec<(AttemptId, Certainty)>,
    pub(super) lose_post_ack: bool,
    pub(super) post_check: Option<PostCheck>,
    pub(super) after_head: Option<(Purpose, Box<dyn FnOnce() + Send>)>,
    pub(super) registration: Option<(bool, bool)>,
}

impl Log {
    pub(super) fn check(&self, evidence: &Evidence) -> usize {
        assert!(self.post_check.is_none());
        let rows = &evidence.attempts;
        assert!(
            self.grants
                .iter()
                .copied()
                .eq(rows.iter().map(|row| row.id))
        );
        // The parent is allocated first but has no HTTP slot during nonce acquisition.
        let order = rows
            .iter()
            .skip(1)
            .chain(rows.first())
            .filter(|row| row.dispatched());
        assert!(
            self.debits
                .iter()
                .copied()
                .eq(order.clone().map(|row| row.id))
        );
        assert!(
            self.heads.iter().copied().eq(order
                .clone()
                .filter_map(|row| { row.status.map(|status| (row.id, status)) }))
        );
        assert!(
            self.settled
                .iter()
                .copied()
                .eq(order.clone().map(|row| (row.id, row.effect)))
        );
        for row in order {
            assert!(row.handed_off() && row.retry_of.is_none());
            assert_eq!(row.headers_recorded, row.status.is_some());
            assert_eq!(
                row.settled,
                !(self.lose_post_ack && row.method == Method::Post)
            );
        }
        self.debits.len()
    }
}

impl Observer for Journal {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        self.inner.allocate(request)
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let id = request.plan().attempt();
        let decision = self.inner.admit(request).await?;
        if matches!(decision, Admission::Grant(_)) {
            self.log.lock().unwrap().grants.push(id);
        }
        Ok(decision)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let plan = request.plan();
        let id = plan.attempt();
        assert_eq!(
            plan.binding(),
            request.witness().map(ExclusionWitness::binding)
        );
        if plan.binding().is_none() {
            assert!(plan.terms_consent().is_none() && !plan.uses_external_binding());
        } else {
            let expected = self.log.lock().unwrap().registration.unwrap();
            assert_eq!(
                (plan.terms_consent().is_some(), plan.uses_external_binding()),
                expected
            );
            if let Some(approval) = plan.terms_consent() {
                assert!(
                    approval.is_local_fixture() || approval.revision() == Some("private-revision")
                );
            }
        }
        let decision = self.inner.dispatch(request).await?;
        if matches!(decision, Dispatch::Recorded(_)) {
            self.log.lock().unwrap().debits.push(id);
        }
        Ok(decision)
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        self.inner.close_unsent(request)
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let purpose = event.plan().purpose();
        let head = matches!(
            event.kind(),
            ObservationKind::Headers | ObservationKind::FramingRefused
        )
        .then(|| (event.plan().attempt(), event.receipt().status()));
        self.inner.observe(event).await?;
        if let Some(head) = head {
            let mut log = self.log.lock().unwrap();
            log.heads.push(head);
            if log
                .after_head
                .as_ref()
                .is_some_and(|(target, _)| *target == purpose)
            {
                let (_, action) = log.after_head.take().unwrap();
                drop(log);
                action();
            }
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let row = settlement.attempt();
        let fact = (row.id, row.effect);
        let posted = row.method == Method::Post;
        let stage = row.stage;
        let failure = settlement.failure();
        self.inner.settle(settlement).await?;
        let mut log = self.log.lock().unwrap();
        log.settled.push(fact);
        if posted {
            let lose = log.lose_post_ack;
            let check = log.post_check.take();
            drop(log);
            if let Some(check) = check {
                check(stage, failure);
            }
            if lose {
                return Err(AdapterError::Failed);
            }
        }
        Ok(())
    }
}
