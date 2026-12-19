//! Serialize the actual process-local inventory decision with the debit (design §5.5).

use std::{pin::pin, sync::Arc};

use crate::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, Certainty,
    CloseRequest, Dispatch, DispatchRequest, FailureKind, JournalId, Method, Observation, Observer,
    OperationId, Purpose, ReleaseKind, Settlement, Target, UnsentProof, VolatileObserver,
};

use super::{Access, Log, Mark, Reply, Scenario, drive, registration, scenario};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Gate {
    Post(u128),
    HeadSettled,
}

struct Pause {
    gate: Gate,
    log: Arc<Log>,
    observer: VolatileObserver,
}

impl Observer for Pause {
    fn namespace(&self) -> JournalId {
        self.observer.namespace()
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        self.observer.allocate(request).await
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        self.observer.admit(request).await
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        if let Gate::Post(id) = self.gate
            && request.plan().operation() == OperationId::new(id.to_be_bytes()).unwrap()
            && request.plan().purpose() == Purpose::NewAccount
        {
            self.log.control.wait_for_release().await;
        }
        let decision = self.observer.dispatch(request).await?;
        if matches!(decision, Dispatch::Recorded(_)) {
            self.log.note(Mark::Debit)?;
        }
        Ok(decision)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.observer.close_unsent(request).await
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        self.observer.observe(event).await
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let head = settlement.plan().method() == Method::Head;
        self.observer.settle(settlement).await?;
        self.log.note(Mark::Settle)?;
        if head && self.gate == Gate::HeadSettled {
            self.log.control.wait_for_release().await;
        }
        Ok(())
    }
}

fn paused(gate: Gate, steps: Vec<Reply>) -> Scenario<Pause> {
    scenario(Log::default(), steps, |log, registry| Pause {
        gate,
        log,
        observer: VolatileObserver::for_account(registry).unwrap(),
    })
}

fn confirm(h: &Scenario<Pause>) {
    let location = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
    h.registry
        .isolated
        .record_confirmation(h.client.scope(), &h.claim, &location)
        .unwrap();
    h.log.control.release();
}

#[test]
fn confirmation_before_debit_stops_the_signed_parent_and_preserves_its_child() {
    let h = paused(
        Gate::Post(1),
        vec![Reply::head(200, Some("AA")), Reply::success("AA", None)],
    );
    let mut op = pin!(h.submit(
        1,
        3,
        Access::Register {
            external: None,
            encode: &registration
        }
    ));
    assert!(super::super::poll(op.as_mut()).is_pending());
    assert_eq!(h.log.count(Mark::Sign), 1);
    confirm(&h);
    let error = drive(op).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::KeyConflict, Certainty::Unsent)
    );
    let [parent, head] = error.evidence.attempts.as_slice() else {
        panic!("one signed attempt and one HEAD expected")
    };
    assert!(head.dispatched() && head.settled);
    assert!(!parent.dispatched());
    assert_eq!(
        parent.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Fenced)
    );
    assert_eq!(h.log.count(Mark::Debit), 1);
    assert_eq!(h.log.count(Mark::Settle), 1);
    assert_eq!(h.log.count(Mark::Write), 0);
    assert_eq!(h.log.count(Mark::Release), 1);
}

#[test]
fn retiring_an_active_key_before_a_lookup_debit_prevents_the_post() {
    let h = paused(
        Gate::Post(2),
        vec![
            Reply::head(200, Some("AA")),
            Reply::success("AA", Some("AQ")),
            Reply::success("AQ", None),
        ],
    );
    h.register(1, 2).unwrap();
    let location = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
    h.registry
        .isolated
        .record_confirmation(h.client.scope(), &h.claim, &location)
        .unwrap();
    let mut op = pin!(h.submit(
        2,
        1,
        Access::Lookup {
            payload: br#"{"onlyReturnExisting":true}"#
        }
    ));
    assert!(super::super::poll(op.as_mut()).is_pending());
    h.registry
        .isolated
        .retire(h.client.scope(), &h.claim)
        .unwrap();
    h.log.control.release();
    let error = drive(op).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::KeyConflict, Certainty::NotApplicable)
    );
    let [parent] = error.evidence.attempts.as_slice() else {
        panic!("one lookup expected")
    };
    assert!(!parent.dispatched() && parent.pin.is_none());
    assert_eq!(h.log.count(Mark::Debit), 2);
    assert_eq!(h.log.count(Mark::Write), 1);
    assert_eq!(h.log.count(Mark::Release), 1);
}

#[test]
fn the_settled_head_cannot_authorize_a_get_with_a_stale_parent_witness() {
    let h = paused(Gate::HeadSettled, vec![Reply::head(405, None)]);
    let mut op = pin!(h.submit(
        1,
        4,
        Access::Register {
            external: None,
            encode: &registration
        }
    ));
    assert!(super::super::poll(op.as_mut()).is_pending());
    confirm(&h);
    let error = drive(op).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::KeyConflict, Certainty::Unsent)
    );
    assert_eq!(h.log.count(Mark::Debit), 1);
    assert_eq!(h.log.count(Mark::Settle), 1);
    assert_eq!(h.log.count(Mark::Write), 0);
    assert_eq!(h.log.count(Mark::Sign), 0);
    assert_eq!(h.log.count(Mark::Release), 1);
}
