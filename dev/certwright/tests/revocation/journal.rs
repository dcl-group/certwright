//! Exercise the real isolated journal. Only the badNonce tests simulate durable callbacks
//! in memory, without claiming evidence of survival across a process exit (design §§5.2, 10.2).

use std::{
    future::pending,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    AttemptId, AttemptOrigin, CancelSignal, Certainty, CloseRequest, Dispatch, DispatchRequest,
    Durability, Evidence, FailureKind, IssuanceRecord, JournalId, Method, Observation,
    ObservationKind, Observer, OperationId, Plan, Purpose, Rejection, RevocationAccess,
    RevocationReason, Settlement, Stage, Target, UnsentProof, VolatileObserver,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Route {
    Active,
    Refresh,
    Retired,
}

pub(super) struct Approval {
    pub(super) operation: OperationId,
    pub(super) record: IssuanceRecord,
    pub(super) route: Route,
    pub(super) target: Target,
    pub(super) reason: Option<RevocationReason>,
}

impl Approval {
    fn matches(&self, plan: &Plan) -> bool {
        let intent = plan.revocation().unwrap();
        super::peer::masked(intent);
        let actual = intent.record();
        let expected = self.record.account();
        let (purpose, access) = match self.route {
            Route::Active => (Purpose::RevokeCert, RevocationAccess::Active),
            Route::Refresh => (Purpose::ReadAccountForRevocation, RevocationAccess::Retired),
            Route::Retired => (Purpose::RevokeCert, RevocationAccess::Retired),
        };
        assert_eq!(plan.scope(), actual.account().scope());
        assert!(plan.binding().is_none() && plan.issuance().is_none());
        assert!(plan.terms_consent().is_none() && !plan.uses_external_binding());
        if let AttemptOrigin::NonceFor(_) = plan.origin() {
            assert_eq!(plan.purpose(), Purpose::NewNonce);
            assert!(matches!(plan.method(), Method::Head | Method::Get));
            assert!(plan.claim().is_none() && plan.account_url().is_none());
        } else {
            assert_eq!(plan.purpose(), intent.purpose());
            assert_eq!(plan.target(), intent.target());
            assert_eq!(plan.method(), Method::Post);
            assert_eq!(plan.claim(), Some(actual.account().claim()));
            assert_eq!(plan.account_url(), Some(actual.account().url()));
        }
        self.operation == plan.operation()
            && self.record.issuance() == actual.issuance()
            && self.record.digest() == actual.digest()
            && expected.scope() == actual.account().scope()
            && expected.claim() == actual.account().claim()
            && expected.url() == actual.account().url()
            && intent.purpose() == purpose
            && intent.target() == &self.target
            && intent.access() == access
            && intent.reason() == self.reason
    }
}

// One task drives each test operation. Wake the pending authorization inquiry on a stop.
#[derive(Default)]
pub(super) struct Stop(Mutex<(bool, Option<Waker>)>);

impl Stop {
    pub(super) fn request(&self) {
        let waiter = {
            let mut state = self.0.lock().unwrap();
            state.0 = true;
            state.1.take()
        };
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
            Poll::Ready(())
        } else {
            state.1 = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Point {
    CheckApproval,
    BeforeDebit(Purpose),
    AfterDebit(Purpose),
    Header(Purpose),
    Rejected(Rejection),
    Settlement(Purpose),
}

type Hook = Box<dyn FnOnce(&mut Log) + Send>;

#[derive(Default)]
pub(super) struct Log {
    pub(super) approval: Option<Approval>,
    pub(super) hook: Option<(Point, Hook)>,
    pub(super) disabled: bool,
    pub(super) suspend: bool,
    pub(super) fail: bool,
    pub(super) lost_hold: Option<AttemptId>,
    pub(super) checks: Vec<AttemptId>,
    pub(super) debits: Vec<AttemptId>,
    issued: u128,
    admitted: Vec<AttemptId>,
    observed: Vec<(AttemptId, ObservationKind)>,
    closed: Vec<(AttemptId, FailureKind)>,
    settled: Vec<(AttemptId, Certainty, Stage, Option<usize>)>,
}

impl Log {
    fn allowed(&self, plan: &Plan) -> bool {
        if plan.revocation().is_some() {
            self.approval
                .as_ref()
                .is_some_and(|item| item.matches(plan))
        } else {
            !matches!(
                plan.purpose(),
                Purpose::RevokeCert | Purpose::ReadAccountForRevocation
            )
        }
    }

    fn hit(&mut self, point: Point) -> AdapterResult<()> {
        if self.hook.as_ref().is_some_and(|(cut, _)| *cut == point) {
            let (_, hook) = self.hook.take().unwrap();
            hook(self);
        }
        if std::mem::take(&mut self.fail) {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }

    pub(super) fn compare(&self, evidence: &Evidence) {
        for row in &evidence.attempts {
            let admitted = self.admitted.iter().filter(|&&id| id == row.id).count();
            let charged = self.debits.iter().filter(|&&id| id == row.id).count();
            assert_eq!(admitted, usize::from(row.stage != Stage::Allocated));
            assert_eq!(charged, usize::from(row.dispatched()));
            if row.settled {
                assert!(self.settled.iter().any(|&(id, effect, stage, bytes)| {
                    id == row.id
                        && stage == row.stage
                        && bytes == row.body_bytes
                        && (effect == row.effect
                            || (!row.handed_off() && row.effect == Certainty::Unsent))
                }));
            }
            if row.headers_recorded {
                assert!(self.observed.contains(&(row.id, ObservationKind::Headers)));
            }
            if let Some(rejection) = row.rejection {
                assert!(
                    self.observed
                        .contains(&(row.id, ObservationKind::Rejected(rejection.reason)))
                );
            }
            if row.parent.is_some() {
                assert_eq!(row.effect, Certainty::NotApplicable);
                assert!(row.pin.is_none() && row.retry_of.is_none());
            }
            if row.purpose == Purpose::RevokeCert
                || row.purpose == Purpose::ReadAccountForRevocation
            {
                assert!(row.pin.is_none() && row.parent.is_none());
                if !row.dispatched() && row.stage != Stage::Signed {
                    assert!(self.closed.iter().any(|&(id, _)| id == row.id));
                }
            }
        }
    }
}

pub(super) struct Journal {
    pub(super) inner: VolatileObserver,
    pub(super) log: Arc<Mutex<Log>>,
    pub(super) durable: bool,
}

impl Observer for Journal {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    fn durability(&self) -> Durability {
        if self.durable {
            Durability::Durable
        } else {
            Durability::Volatile
        }
    }

    fn supports_revocation(&self) -> bool {
        self.inner.supports_revocation() && !self.log.lock().unwrap().disabled
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        if !self.durable {
            return self.inner.allocate(request).await;
        }
        let mut log = self.log.lock().unwrap();
        log.issued = log.issued.checked_add(1).unwrap();
        Ok(request.allocated(AttemptId::new(log.issued.to_be_bytes()).unwrap()))
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan();
        let id = plan.attempt();
        {
            let log = self.log.lock().unwrap();
            if !log.allowed(plan) {
                return Ok(Admission::Deny);
            }
            match plan.origin() {
                AttemptOrigin::NonceFor(parent) => assert!(log.admitted.contains(&parent)),
                AttemptOrigin::RetryOf(prior) => {
                    assert!(self.durable);
                    assert!(
                        log.observed
                            .contains(&(prior, ObservationKind::Rejected(Rejection::BadNonce)))
                    );
                    assert!(log.settled.iter().any(|&(attempt, ..)| attempt == prior));
                }
                _ => {}
            }
        }
        let grant = if self.durable {
            request.grant()
        } else {
            self.inner.admit(request).await?
        };
        if matches!(grant, Admission::Grant(_)) {
            self.log.lock().unwrap().admitted.push(id);
        }
        Ok(grant)
    }

    async fn check_revocation(&self, plan: &Plan) -> AdapterResult<bool> {
        assert_eq!(plan.method(), Method::Post);
        assert!(plan.revocation().is_some());
        if !self.durable && !self.inner.check_revocation(plan).await? {
            return Ok(false);
        }
        let (suspend, eligible) = {
            let mut log = self.log.lock().unwrap();
            assert!(log.admitted.contains(&plan.attempt()));
            log.checks.push(plan.attempt());
            log.hit(Point::CheckApproval)?;
            (log.suspend, log.allowed(plan))
        };
        if suspend {
            pending::<()>().await;
        }
        Ok(eligible)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let plan = request.plan();
        let purpose = plan.purpose();
        let id = plan.attempt();
        let allowance = plan.body_limit();
        {
            let mut log = self.log.lock().unwrap();
            assert!(log.admitted.contains(&id));
            assert!(!log.debits.contains(&id));
            log.hit(Point::BeforeDebit(purpose))?;
            if !log.allowed(plan) {
                return Ok(request.deny());
            }
            if plan.revocation().is_some() {
                assert!(request.witness().is_none());
                let parent = match plan.origin() {
                    AttemptOrigin::NonceFor(parent) => parent,
                    _ => id,
                };
                assert!(log.checks.contains(&parent));
            }
        }
        let outcome = if self.durable {
            request.record(allowance)
        } else {
            self.inner.dispatch(request).await?
        };
        if matches!(outcome, Dispatch::Recorded(_)) {
            let mut log = self.log.lock().unwrap();
            log.debits.push(id);
            log.hit(Point::AfterDebit(purpose))?;
        }
        Ok(outcome)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.log
            .lock()
            .unwrap()
            .closed
            .push((request.plan().attempt(), request.reason()));
        if self.durable {
            Ok(request.closed())
        } else {
            self.inner.close_unsent(request).await
        }
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let id = event.plan().attempt();
        let purpose = event.plan().purpose();
        let kind = event.kind();
        if !self.durable {
            self.inner.observe(event).await?;
        }
        let suspended = {
            let mut log = self.log.lock().unwrap();
            assert!(log.debits.contains(&id));
            log.observed.push((id, kind));
            match kind {
                ObservationKind::Headers => log.hit(Point::Header(purpose))?,
                ObservationKind::Rejected(reason) => log.hit(Point::Rejected(reason))?,
                _ => {}
            }
            log.suspend
        };
        if suspended {
            pending::<()>().await;
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let row = settlement.attempt();
        let fact = (row.id, row.effect, row.stage, row.body_bytes);
        let purpose = row.purpose;
        let lost = settlement.may_have_lost_hold();
        if !self.durable {
            self.inner.settle(settlement).await?;
        }
        let mut log = self.log.lock().unwrap();
        assert!(log.debits.contains(&fact.0));
        assert!(!log.settled.iter().any(|&(id, ..)| id == fact.0));
        if lost {
            log.lost_hold = Some(fact.0);
        }
        log.settled.push(fact);
        log.hit(Point::Settlement(purpose))
    }
}
