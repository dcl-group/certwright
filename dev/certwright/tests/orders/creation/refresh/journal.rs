//! Pause one public dispatch transaction on either side of the volatile journal's debit.
//! The caller polls the other operation to completion before polling this one again.

use std::{
    collections::BTreeMap,
    future::poll_fn,
    sync::{Arc, Mutex},
    task::Poll,
};

use certwright::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptId,
    CloseRequest, Dispatch, DispatchRequest, FailureKind, JournalId, Method, Observation, Observer,
    Purpose, Settlement, UnsentProof, VolatileObserver,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cut {
    Before(Method),
    After(Method),
}

impl Cut {
    pub(super) fn method(self) -> Method {
        match self {
            Self::Before(method) | Self::After(method) => method,
        }
    }

    pub(super) fn debited(self) -> bool {
        matches!(self, Self::After(_))
    }

    // RFC 8555 §7.2. The cold parent waits for a 405 HEAD followed by a 204 GET.
    pub(super) fn completed(self) -> usize {
        match self.method() {
            Method::Head => 0,
            Method::Get => 1,
            Method::Post => 2,
            _ => panic!("unexpected method"),
        }
    }
}

#[derive(Default)]
struct State {
    cut: Option<Cut>,
    unsettled: BTreeMap<AttemptId, usize>,
    sent: usize,
    withheld: usize,
}

#[derive(Default, Clone)]
pub(super) struct Gate(Arc<Mutex<State>>);

impl Gate {
    pub(super) fn arm(&self, cut: Cut) {
        assert!(self.0.lock().unwrap().cut.replace(cut).is_none());
    }

    pub(super) fn paused(&self) -> bool {
        self.0.lock().unwrap().cut.is_none()
    }

    pub(super) fn check(&self, requests: usize, withheld: bool) {
        let state = self.0.lock().unwrap();
        assert!(state.cut.is_none() && state.unsettled.is_empty());
        assert_eq!(
            (state.sent, state.withheld),
            (requests, usize::from(withheld))
        );
    }

    async fn pause(&self, cut: Cut) {
        let mut stop = self.0.lock().unwrap().cut.take_if(|wanted| *wanted == cut);
        poll_fn(|cx| {
            if stop.take().is_some() {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }
}

pub(super) struct Journal {
    pub(super) inner: VolatileObserver,
    pub(super) gate: Gate,
}

impl Observer for Journal {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    fn supports_issuance(&self) -> bool {
        self.inner.supports_issuance()
    }

    async fn check_budget(
        &self,
        plan: &certwright::Plan,
    ) -> AdapterResult<certwright::BudgetStatus> {
        self.inner.check_budget(plan).await
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        self.inner.allocate(request).await
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        self.inner.admit(request).await
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let id = request.plan().attempt();
        let method = request.plan().method();
        let directory = request.plan().purpose() == Purpose::Directory;
        if !directory {
            self.gate.pause(Cut::Before(method)).await;
        }
        let result = self.inner.dispatch(request).await?;
        if let Dispatch::Recorded(receipt) = &result {
            let previous = self
                .gate
                .0
                .lock()
                .unwrap()
                .unsettled
                .insert(id, receipt.body_limit());
            assert!(previous.is_none());
            if !directory {
                self.gate.pause(Cut::After(method)).await;
            }
        }
        Ok(result)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.inner.close_unsent(request).await
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        self.inner.observe(event).await
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let sent = settlement.attempt().handed_off();
        let id = settlement.plan().attempt();
        let grant = settlement.body_limit();
        if !sent {
            assert_eq!(settlement.failure(), Some(FailureKind::BindingMismatch));
            assert_eq!(settlement.body_charge(), 0);
            assert!(!settlement.may_have_lost_hold());
        }
        self.inner.settle(settlement).await?;
        let mut state = self.gate.0.lock().unwrap();
        assert_eq!(state.unsettled.remove(&id), Some(grant));
        let count = if sent {
            &mut state.sent
        } else {
            &mut state.withheld
        };
        *count = count.checked_add(1).unwrap();
        Ok(())
    }
}
