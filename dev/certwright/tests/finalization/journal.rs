//! Model one authenticated order record and its journal and inventory transactions in memory.
//! Design §§4.1, 5.5, 7.4 and 10.1. All workers see the same owner, even across operation IDs.

use std::{
    collections::BTreeMap,
    future::poll_fn,
    sync::{Arc, Mutex, MutexGuard},
    task::Poll,
    time::{Duration, SystemTime},
};

use aws_lc_rs::digest::{SHA256, digest};
use certwright::{
    AccountReference, AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation,
    AllocationRequest, AttemptId, AttemptOrigin, Certainty, CloseRequest, Deferral, Dispatch,
    DispatchRequest, Durability, ExclusionWitness, Finalization, FinalizeRetry, Issuance,
    JournalId, Method, Observation, ObservationKind, Observer, OperationId, OrderObservation,
    OrderReference, OrderStatus, PinBinding, PinId, PinPurpose, Plan, Purpose, ReadyOrder,
    Rejection, ReleaseKind, RetryHandoff, Settlement, Target, UnsentProof,
};

#[path = "inventory.rs"]
mod inventory;

pub(super) fn journal_id() -> JournalId {
    JournalId::new([4; 16]).unwrap()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Cut {
    BeforeAdmission,
    BeforeRetryAdmission,
    Admitted,
    BeforeDispatch,
    BeforeRetryDispatch,
    Rejected,
    Reserved,
    RetryPinned,
    Transferred,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Fault {
    RejectionReply,
    SettlementReply,
    Release,
    AllocationReply,
    Repin,
    PinReply,
    AdmissionReply,
    Fence,
    Close,
    CloseReply,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Claim {
    #[default]
    Open,
    Admitted(AttemptId),
    InFlight(AttemptId),
    Reserved(AttemptId, Option<AttemptId>),
    // A definitive refusal with no remaining authority. A fresh decision is external.
    Closed(AttemptId),
    // A confirmed effect awaiting application commit, or an unresolved submission.
    Blocked(AttemptId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Allocated,
    Admitted,
    Debited,
    Headers(u16),
    Rejected,
    Settled(FinalizeRetry),
    Fenced,
}

struct Row {
    operation: OperationId,
    limit: u32,
    origin: AttemptOrigin,
    binding: Option<PinBinding>,
    pin: Option<PinId>,
    released: Option<ReleaseKind>,
    phase: Phase,
    grant: Option<usize>,
    handoff: Option<RetryHandoff>,
}

#[derive(Default)]
struct State {
    rows: BTreeMap<AttemptId, Row>,
    ready: Option<OrderObservation>,
    claim: Claim,
    cut: Option<Cut>,
    fault: Option<Fault>,
    closes: usize,
}

impl State {
    fn row(&mut self, id: AttemptId) -> &mut Row {
        self.rows.get_mut(&id).unwrap()
    }

    fn fail(&mut self, fault: Fault) -> bool {
        self.fault.take_if(|f| *f == fault).is_some()
    }

    fn spent(&self, operation: OperationId) -> u32 {
        u32::try_from(
            self.rows
                .values()
                .filter(|r| r.operation == operation && r.grant.is_some())
                .count(),
        )
        .unwrap()
    }

    fn current(&self, plan: &Plan) -> bool {
        let Some(Issuance::Finalize { order, .. }) = plan.issuance() else {
            return true;
        };
        let presented = order.observation();
        self.ready.as_ref().is_some_and(|latest| {
            latest.revision() == presented.revision()
                && latest.observed_by() == presented.observed_by()
                && latest.details() == presented.details()
                && latest.details().status() == &OrderStatus::Ready
                && latest
                    .details()
                    .expires()
                    .is_none_or(|end| SystemTime::now() < end)
        })
    }

    // Permanently invalidate this permit. Reopen an admitted owner's order only after
    // acknowledged pin release. A loser or nonce child cannot close anyone else's claim.
    fn fence(&mut self, id: AttemptId) {
        let row = self.row(id);
        assert!(matches!(row.phase, Phase::Allocated | Phase::Admitted));
        assert!(row.grant.is_none());
        row.phase = Phase::Fenced;
    }

    fn assign(&mut self, previous: AttemptId, binding: &PinBinding) {
        assert_eq!(self.claim, Claim::Reserved(previous, None));
        let prior = &self.rows[&previous];
        assert_eq!(prior.phase, Phase::Settled(FinalizeRetry::Reserve));
        assert_eq!(prior.released, Some(ReleaseKind::Settled));
        assert!(prior.handoff.is_none());
        let before = prior.binding.as_ref().unwrap();
        assert_eq!(before.journal(), binding.journal());
        assert_eq!(before.intent().scope(), binding.intent().scope());
        assert_eq!(before.intent().operation(), binding.intent().operation());
        assert_eq!(before.intent().claim(), binding.intent().claim());
        let old = submission(before);
        let new = submission(binding);
        assert_eq!(new.retry_of(), Some(before.attempt()));
        assert_eq!(new.account(), old.account());
        assert_eq!(new.order(), old.order());
        assert_eq!(new.target(), old.target());
        assert_eq!(new.revision(), old.revision());
        assert_eq!(new.leaf_fingerprint(), old.leaf_fingerprint());
        assert_eq!(new.csr_digest(), old.csr_digest());
        self.claim = Claim::Reserved(previous, Some(binding.attempt()));
    }

    fn close(&mut self, binding: &PinBinding) -> AdapterResult<()> {
        self.closes = self.closes.checked_add(1).unwrap();
        if self.fail(Fault::Close) {
            return Err(AdapterError::Failed);
        }
        let id = binding.attempt();
        let prior = self.rows.get(&id).ok_or(AdapterError::PolicyDenied)?;
        if prior.binding.as_ref() != Some(binding)
            || prior.phase != Phase::Settled(FinalizeRetry::Reserve)
            || prior.released != Some(ReleaseKind::Settled)
        {
            return Err(AdapterError::PolicyDenied);
        }
        if prior.handoff == Some(RetryHandoff::Closed) {
            return Ok(());
        }
        let Claim::Reserved(owner, successor) = self.claim else {
            return Err(AdapterError::PolicyDenied);
        };
        if owner != id
            || successor.is_some_and(|other| {
                let row = &self.rows[&other];
                row.phase != Phase::Fenced || row.released != Some(ReleaseKind::Fenced)
            })
        {
            return Err(AdapterError::PolicyDenied);
        }
        self.row(id).handoff = Some(RetryHandoff::Closed);
        self.claim = Claim::Closed(id);
        if self.fail(Fault::CloseReply) {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }
}

fn submission(binding: &PinBinding) -> &Finalization {
    let PinPurpose::Finalize(submission) = binding.intent().purpose() else {
        panic!("only finalization can request a pin in this fixture")
    };
    submission
}

#[derive(Clone)]
pub(super) struct Store {
    pub(super) account: AccountReference,
    order: OrderReference,
    target: Target,
    state: Arc<Mutex<State>>,
}

impl Store {
    pub(super) fn new(account: AccountReference, order: OrderReference, target: Target) -> Self {
        Self {
            account,
            order,
            target,
            state: Arc::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub(super) fn commit_ready(&self, ready: &ReadyOrder) {
        let current = ready.observation();
        let mut state = self.lock();
        assert!(
            state
                .ready
                .as_ref()
                .is_none_or(|old| current.revision() > old.revision())
        );
        assert_eq!(current.reference().url(), self.order.url());
        assert_eq!(
            current.reference().intent().creation(),
            self.order.intent().creation()
        );
        assert_eq!(current.details().finalize(), &self.target);
        assert_eq!(current.details().status(), &OrderStatus::Ready);
        state.ready = Some(current.clone());
    }

    pub(super) fn claim(&self) -> Claim {
        self.lock().claim
    }

    pub(super) fn reference(&self) -> OrderReference {
        self.lock()
            .ready
            .as_ref()
            .map_or_else(|| self.order.clone(), |latest| latest.reference().clone())
    }

    // A caller can make a new decision on the freshly read order after proven closure.
    pub(super) fn approve_again(&self, predecessor: AttemptId) {
        let mut state = self.lock();
        assert_eq!(state.claim, Claim::Closed(predecessor));
        let old = &state.rows[&predecessor];
        assert_eq!(old.handoff, Some(RetryHandoff::Closed));
        let prior = submission(old.binding.as_ref().unwrap());
        assert!(state.ready.as_ref().unwrap().revision() > prior.revision());
        state.claim = Claim::Open;
    }

    pub(super) fn closes(&self) -> usize {
        self.lock().closes
    }

    pub(super) fn binding(&self, id: AttemptId) -> PinBinding {
        self.lock().rows[&id].binding.clone().unwrap()
    }

    pub(super) fn handoff(&self, id: AttemptId) -> Option<RetryHandoff> {
        self.lock().rows[&id].handoff
    }

    pub(super) fn fault(&self, fault: Fault) {
        assert!(self.lock().fault.replace(fault).is_none());
    }

    pub(super) fn arm(&self, cut: Cut) {
        assert!(self.lock().cut.replace(cut).is_none());
    }

    pub(super) fn paused(&self) -> bool {
        self.lock().cut.is_none()
    }

    async fn pause(&self, cut: Cut) {
        let mut stop = self.lock().cut.take_if(|armed| *armed == cut);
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

    pub(super) fn check_totals(&self, requests: usize) {
        let state = self.lock();
        assert!(state.cut.is_none() && state.fault.is_none());
        assert_eq!(
            state.rows.values().filter(|r| r.grant.is_some()).count(),
            requests
        );
        for row in state.rows.values() {
            assert_eq!(row.grant.is_some(), matches!(row.phase, Phase::Settled(_)));
            if row.handoff.is_some() {
                assert_eq!(row.phase, Phase::Settled(FinalizeRetry::Reserve));
                assert_eq!(row.released, Some(ReleaseKind::Settled));
            }
        }
    }

    // The full order, account, generation, checked DER and ready observation are available
    // at both transactions. The order record, including the owner, is independent of the CSR.
    fn check(&self, state: &State, plan: &Plan) {
        let row = &state.rows[&plan.attempt()];
        assert_eq!(plan.journal(), journal_id());
        assert_eq!(plan.scope(), self.account.scope());
        assert_eq!(plan.operation(), row.operation);
        assert_eq!(plan.origin(), row.origin);
        assert_eq!(plan.attempt_limit(), row.limit);
        assert_eq!(plan.binding(), row.binding.as_ref());
        match plan.purpose() {
            Purpose::Finalize => {
                let Some(Issuance::Finalize { order, csr }) = plan.issuance() else {
                    panic!("missing ready revision")
                };
                let saved = order.observation();
                let binding = plan.binding().unwrap();
                let pin = submission(binding);
                assert_eq!(binding.attempt(), plan.attempt());
                assert_eq!(binding.journal(), plan.journal());
                assert_eq!(binding.intent().operation(), plan.operation());
                assert_eq!(binding.intent().scope(), plan.scope());
                assert_eq!(binding.intent().claim(), self.account.claim());
                assert_eq!(plan.claim(), Some(self.account.claim()));
                assert_eq!(plan.account_url(), Some(self.account.url()));
                assert_eq!(pin.account(), self.account.url());
                assert_eq!(pin.order(), self.order.url());
                assert_eq!(pin.order(), saved.reference().url());
                assert_eq!(pin.target(), &self.target);
                assert_eq!(pin.target(), plan.target());
                assert_eq!(pin.revision(), saved.revision());
                assert_eq!(plan.expires_at(), saved.details().expires());
                assert_eq!(plan.method(), Method::Post);
                assert_eq!(
                    pin.retry_of()
                        .map_or(AttemptOrigin::Initial, AttemptOrigin::RetryOf),
                    row.origin
                );
                assert!(pin.csr_digest().as_bytes() == digest(&SHA256, csr.der()).as_ref());
                assert!(
                    pin.leaf_fingerprint().as_bytes()
                        == digest(&SHA256, csr.public_key().spki_der()).as_ref()
                );
            }
            Purpose::NewNonce => {
                assert!(matches!(row.origin, AttemptOrigin::NonceFor(_)));
                assert!(plan.binding().is_none() && plan.issuance().is_none());
                assert_eq!(plan.method(), Method::Head);
            }
            Purpose::Directory | Purpose::ReadAccount | Purpose::ReadOrder => {
                assert_eq!(row.origin, AttemptOrigin::Initial);
                assert!(plan.binding().is_none());
            }
            _ => panic!("unscripted operation"),
        }
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "unpolled transactions must leave the journal untouched"
)]
impl Observer for Store {
    fn namespace(&self) -> JournalId {
        journal_id()
    }

    fn durability(&self) -> Durability {
        // Model the acknowledgment contract only. This fixture cannot survive process loss.
        Durability::Durable
    }

    fn supports_issuance(&self) -> bool {
        true
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        assert_eq!(request.journal(), journal_id());
        assert_eq!(request.scope(), self.account.scope());
        let mut state = self.lock();
        let next = u128::try_from(state.rows.len())
            .unwrap()
            .checked_add(1)
            .unwrap();
        let id = AttemptId::new(next.to_be_bytes()).unwrap();
        let operation = request.operation();
        let origin = request.origin();
        let limit = request.attempt_limit();
        if let Some(intent) = request.pin_intent() {
            assert_eq!(intent.operation(), operation);
            assert_eq!(intent.scope(), request.scope());
            assert_eq!(intent.claim(), self.account.claim());
        }
        let allocation = request.allocated(id);
        let binding = allocation.binding().cloned();
        match origin {
            AttemptOrigin::Initial => {
                assert!(!state.rows.values().any(|r| r.operation == operation));
            }
            AttemptOrigin::NonceFor(parent) => {
                assert!(binding.is_none());
                let waiting = &state.rows[&parent];
                assert_eq!(waiting.phase, Phase::Admitted);
                assert_eq!(waiting.operation, operation);
                assert_eq!(waiting.limit, limit);
            }
            AttemptOrigin::RetryOf(previous) => {
                assert_eq!(state.rows[&previous].limit, limit);
                state.assign(previous, binding.as_ref().unwrap());
            }
            _ => panic!("unexpected allocation"),
        }
        let row = Row {
            operation,
            limit,
            origin,
            binding,
            phase: Phase::Allocated,
            pin: None,
            released: None,
            grant: None,
            handoff: None,
        };
        assert!(state.rows.insert(id, row).is_none());
        if matches!(origin, AttemptOrigin::RetryOf(_)) && state.fail(Fault::AllocationReply) {
            return Err(AdapterError::Failed);
        }
        Ok(allocation)
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan();
        let id = plan.attempt();
        let finalize = plan.purpose() == Purpose::Finalize;
        if finalize {
            self.pause(match plan.origin() {
                AttemptOrigin::RetryOf(_) => Cut::BeforeRetryAdmission,
                _ => Cut::BeforeAdmission,
            })
            .await;
        }
        let mut cut = Cut::Admitted;
        let permit = {
            let mut state = self.lock();
            self.check(&state, plan);
            assert_eq!(state.rows[&id].phase, Phase::Allocated);
            if !state.current(plan) {
                return Ok(Admission::Deny);
            }
            if finalize {
                assert!(state.rows[&id].pin.is_some());
                match (state.claim, plan.origin()) {
                    (Claim::Open, AttemptOrigin::Initial) => {}
                    (Claim::Reserved(owner, Some(next)), AttemptOrigin::RetryOf(prior))
                        if owner == prior && next == id =>
                    {
                        let row = state.row(prior);
                        assert!(row.handoff.replace(RetryHandoff::Admitted(id)).is_none());
                        cut = Cut::Transferred;
                    }
                    (_, AttemptOrigin::Initial) => {
                        return Ok(Admission::Defer(
                            Deferral::new(Duration::from_secs(1)).unwrap(),
                        ));
                    }
                    _ => return Ok(Admission::Deny),
                }
                state.claim = Claim::Admitted(id);
            }
            state.row(id).phase = Phase::Admitted;
            request.grant()
        };
        if finalize {
            self.pause(cut).await;
        }
        if cut == Cut::Transferred && self.lock().fail(Fault::AdmissionReply) {
            return Err(AdapterError::Failed);
        }
        Ok(permit)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let plan = request.plan();
        let id = plan.attempt();
        let finalize = plan.purpose() == Purpose::Finalize;
        if finalize {
            self.pause(match plan.origin() {
                AttemptOrigin::RetryOf(_) => Cut::BeforeRetryDispatch,
                _ => Cut::BeforeDispatch,
            })
            .await;
        }
        let mut state = self.lock();
        self.check(&state, plan);
        let row = &state.rows[&id];
        assert_eq!(row.phase, Phase::Admitted);
        assert_eq!(
            request.witness().map(ExclusionWitness::binding),
            plan.binding()
        );
        assert_eq!(request.witness().map(ExclusionWitness::pin), row.pin);
        assert!(row.released.is_none());
        if !state.current(plan) || (finalize && state.claim != Claim::Admitted(id)) {
            state.fence(id);
            return Ok(request.deny());
        }
        assert!(state.spent(plan.operation()) < plan.attempt_limit());
        let grant = plan.body_limit();
        let decision = request.record(grant);
        let Dispatch::Recorded(receipt) = &decision else {
            panic!("unexpected refusal at the permit clock check")
        };
        let row = state.row(id);
        assert!(row.grant.replace(receipt.body_limit()).is_none());
        row.phase = Phase::Debited;
        if finalize {
            state.claim = Claim::InFlight(id);
        }
        Ok(decision)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        let mut state = self.lock();
        self.check(&state, request.plan());
        if state.fail(Fault::Fence) {
            return Err(AdapterError::Failed);
        }
        state.fence(request.plan().attempt());
        Ok(request.closed())
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let id = event.plan().attempt();
        let status = event.receipt().status();
        {
            let mut state = self.lock();
            let row = state.row(id);
            match event.kind() {
                ObservationKind::Headers => {
                    assert_eq!(row.phase, Phase::Debited);
                    row.phase = Phase::Headers(status);
                    return Ok(());
                }
                ObservationKind::Rejected(Rejection::BadNonce) => {
                    assert_eq!((status, row.phase), (400, Phase::Headers(400)));
                    row.phase = Phase::Rejected;
                    if event.plan().purpose() == Purpose::Finalize {
                        assert_eq!(state.claim, Claim::InFlight(id));
                    }
                    if state.fail(Fault::RejectionReply) {
                        return Err(AdapterError::Failed);
                    }
                }
                _ => panic!("unexpected observation"),
            }
        }
        self.pause(Cut::Rejected).await;
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let attempt = settlement.attempt();
        let id = attempt.id;
        let disposition = settlement.finalize_retry();
        {
            let mut state = self.lock();
            assert_eq!(id, settlement.plan().attempt());
            let row = &state.rows[&id];
            assert_eq!(row.grant, Some(settlement.body_limit()));
            assert_eq!(row.pin, attempt.pin.as_ref().and_then(|pin| pin.id));
            assert!(attempt.headers_recorded && attempt.handed_off() && !attempt.settled);
            let rejected = attempt
                .rejection
                .is_some_and(|r| r.acknowledged && r.reason == Rejection::BadNonce);
            if attempt.rejection.is_some() {
                assert_eq!(row.phase, Phase::Rejected);
                assert_eq!(
                    attempt.effect,
                    if attempt.purpose == Purpose::ReadOrder {
                        Certainty::NotApplicable
                    } else {
                        Certainty::Rejected
                    }
                );
            } else {
                assert_eq!(row.phase, Phase::Headers(attempt.status.unwrap()));
            }
            if let AttemptOrigin::NonceFor(parent) = row.origin
                && state.rows[&parent].binding.is_some()
            {
                assert_eq!(state.claim, Claim::Admitted(parent));
                assert!(state.rows[&parent].released.is_none());
            }
            if disposition == FinalizeRetry::Reserve {
                assert!(rejected && attempt.purpose == Purpose::Finalize);
                assert_eq!(settlement.failure(), Some(certwright::FailureKind::Acme));
                assert!(state.spent(row.operation) < row.limit);
            }
            if attempt.purpose == Purpose::Finalize {
                assert_eq!(state.claim, Claim::InFlight(id));
                state.claim = if disposition == FinalizeRetry::Reserve {
                    Claim::Reserved(id, None)
                } else if rejected {
                    Claim::Closed(id)
                } else {
                    Claim::Blocked(id)
                };
            }
            state.row(id).phase = Phase::Settled(disposition);
            if disposition == FinalizeRetry::Reserve && state.fail(Fault::SettlementReply) {
                return Err(AdapterError::Failed);
            }
        }
        if disposition == FinalizeRetry::Reserve {
            self.pause(Cut::Reserved).await;
        }
        Ok(())
    }

    async fn close_finalization_retry(&self, predecessor: &PinBinding) -> AdapterResult<()> {
        self.lock().close(predecessor)
    }
}
