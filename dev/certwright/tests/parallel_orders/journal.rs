//! Observe the real volatile journal and registry. The test only controls callback timing.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::poll_fn,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::Poll,
    time::SystemTime,
};

use aws_lc_rs::digest::{SHA256, digest};
use certwright::{
    AccountClaim, AccountRole, AdapterResult, Admission, AdmissionRequest, Allocation,
    AllocationRequest, AttemptId, AttemptOrigin, AttemptSummary, BudgetStatus, CloseRequest,
    Dispatch, DispatchRequest, Evidence, ExclusionWitness, IsolatedRegistry, Issuance, JournalId,
    Method, Observation, ObservationKind, Observer, OperationContext, OperationId, PinBinding,
    PinPurpose, PinReservation, Plan, Purpose, Registry, RegistryId, RegistryResult, ReleaseKind,
    ReleaseProof, Scope, Settlement, Stage, UnsentProof, VolatileObserver,
};

#[derive(Default)]
pub(super) struct Gates {
    pub(super) before_admission: AtomicBool,
    pub(super) after_admission: AtomicBool,
    pub(super) headers: AtomicBool,
    pub(super) settlement: AtomicBool,
    pub(super) dispatch: AtomicBool,
}

// Only the selected, pinned future is polled. Yield once at the requested boundary.
async fn pause(gate: &AtomicBool) {
    poll_fn(|cx| {
        if gate.swap(false, SeqCst) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

#[derive(Default)]
pub(super) struct Log {
    allocations: Vec<(OperationId, AttemptOrigin)>,
    grants: BTreeMap<AttemptId, (OperationId, Purpose, Option<SystemTime>)>,
    debits: Vec<AttemptId>,
    heads: Vec<AttemptId>,
    closed: BTreeSet<AttemptId>,
    pub(super) unsent_triggers: BTreeSet<AttemptId>,
    pub(super) committed: Vec<AttemptSummary>,
    pub(super) decoded: Vec<AttemptId>,
    pins: BTreeMap<AttemptId, ExclusionWitness>,
    releases: BTreeMap<AttemptId, ReleaseKind>,
}

impl Log {
    pub(super) fn pin_for(&self, op: OperationId) -> ExclusionWitness {
        self.pins
            .values()
            .find(|pin| pin.binding().intent().operation() == op)
            .unwrap()
            .clone()
    }

    pub(super) fn dispatched(&self) -> impl Iterator<Item = &AttemptSummary> {
        self.debits
            .iter()
            .map(|id| self.committed.iter().find(|row| row.id == *id).unwrap())
    }

    pub(super) fn check(&self, op: &OperationContext<'_>, evidence: &Evidence) {
        assert_eq!(evidence.operation, op.operation);
        if !evidence.attempts.is_empty() {
            assert_eq!(
                evidence.attempts.len(),
                usize::try_from(op.attempt_limit).unwrap()
            );
        }
        let origins = self
            .allocations
            .iter()
            .filter(|(id, _)| *id == op.operation);
        let mut expected = origins.map(|(_, origin)| *origin);
        for row in &evidence.attempts {
            assert!(row.retry_of.is_none() && row.retry_handoff.is_none());
            let origin = row
                .parent
                .map_or(AttemptOrigin::Initial, AttemptOrigin::NonceFor);
            assert_eq!(expected.next(), Some(origin));
            if row.purpose == Purpose::NewNonce {
                assert_eq!(row.parent, Some(evidence.attempts[0].id));
                let expected = row.dispatched().then_some(0);
                assert_eq!(
                    (row.method, row.body_grant, row.body_bytes),
                    (Method::Head, expected, expected)
                );
                assert!(row.pin.is_none());
            } else {
                assert!(row.parent.is_none());
            }
            if row.dispatched() {
                let (operation, purpose, _) = self.grants[&row.id];
                assert_eq!((operation, purpose), (op.operation, row.purpose));
                assert!(row.handed_off() && row.headers_recorded && row.settled);
                let saved = self
                    .committed
                    .iter()
                    .find(|saved| saved.id == row.id)
                    .unwrap();
                assert_eq!(
                    (saved.status, saved.stage, saved.effect),
                    (row.status, row.stage, row.effect)
                );
                assert_eq!(
                    (saved.body_bytes, saved.body_grant),
                    (row.body_bytes, row.body_grant)
                );
            } else {
                assert!(self.closed.contains(&row.id) && !self.debits.contains(&row.id));
                assert_eq!(
                    self.grants.contains_key(&row.id),
                    matches!(row.stage, Stage::Admitted | Stage::Signed)
                );
                assert!(row.body_grant.is_none() && !row.settled);
            }
            assert_eq!(
                row.pin.as_ref().and_then(|pin| pin.id),
                self.pins.get(&row.id).map(ExclusionWitness::pin)
            );
            assert_eq!(
                row.pin.as_ref().and_then(|pin| pin.released),
                self.releases.get(&row.id).copied()
            );
        }
        assert_eq!(expected.next(), None);
    }

    pub(super) fn pending(&self, operations: &[OperationId]) {
        assert_eq!(self.heads, self.debits);
        let pending: Vec<_> = self
            .debits
            .iter()
            .filter(|id| !self.committed.iter().any(|row| row.id == **id))
            .map(|id| self.grants[id].0)
            .collect();
        assert_eq!(pending, operations);
    }

    pub(super) fn window(&self, evidence: &Evidence, until: SystemTime) {
        for row in &evidence.attempts {
            assert_eq!(self.grants[&row.id].2, Some(until));
        }
    }

    pub(super) fn totals(&self, requests: usize, settled: usize, fenced: usize, retained: usize) {
        self.pending(&[]);
        assert_eq!(
            self.allocations.len(),
            requests.checked_add(fenced).unwrap()
        );
        assert_eq!(self.closed.len(), fenced);
        assert_eq!(
            (self.grants.len(), self.debits.len(), self.committed.len()),
            (requests, requests, requests)
        );
        let released = |kind| {
            self.releases
                .values()
                .filter(|&&saved| saved == kind)
                .count()
        };
        assert_eq!(released(ReleaseKind::Settled), settled);
        assert_eq!(released(ReleaseKind::Fenced), fenced);
        assert_eq!(
            self.pins.len(),
            self.releases.len().checked_add(retained).unwrap()
        );
    }
}

pub(super) struct Journal {
    pub(super) inner: VolatileObserver,
    pub(super) gates: Arc<Gates>,
    pub(super) log: Arc<Mutex<Log>>,
}

// Design §§5.4–5 and 7.4. Compare the exact checked input and ownership at the debit.
fn check_pin(plan: &Plan) {
    let Some(Issuance::Finalize { order, csr }) = plan.issuance() else {
        return;
    };
    let ready = order.observation();
    let binding = plan.binding().unwrap();
    let intent = binding.intent();
    let PinPurpose::Finalize(pin) = intent.purpose() else {
        panic!("missing leaf reservation")
    };
    assert_eq!(binding.attempt(), plan.attempt());
    assert_eq!(intent.operation(), plan.operation());
    assert_eq!(intent.claim(), ready.reference().intent().account().claim());
    assert_eq!(Some(pin.account()), plan.account_url());
    assert_eq!(pin.account(), ready.reference().intent().account().url());
    assert_eq!(pin.order(), ready.reference().url());
    assert_eq!(pin.target(), ready.details().finalize());
    assert_eq!(pin.target(), plan.target());
    assert_eq!(pin.revision(), ready.revision());
    assert!(pin.retry_of().is_none());
    assert_ne!(pin.leaf_fingerprint(), intent.claim().fingerprint());
    assert!(
        pin.leaf_fingerprint().as_bytes() == digest(&SHA256, csr.public_key().spki_der()).as_ref()
    );
    assert!(pin.csr_digest().as_bytes() == digest(&SHA256, csr.der()).as_ref());
}

impl Observer for Journal {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    fn supports_issuance(&self) -> bool {
        self.inner.supports_issuance()
    }

    async fn check_budget(&self, plan: &Plan) -> AdapterResult<BudgetStatus> {
        self.inner.check_budget(plan).await
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        let origin = (request.operation(), request.origin());
        let allocation = self.inner.allocate(request).await?;
        self.log.lock().unwrap().allocations.push(origin);
        Ok(allocation)
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan();
        check_pin(plan);
        let id = plan.attempt();
        let fields = (plan.operation(), plan.purpose(), plan.expires_at());
        let controlled = matches!(
            plan.purpose(),
            Purpose::ReadAuthorization | Purpose::Acknowledge | Purpose::NewNonce
        );
        if controlled {
            pause(&self.gates.before_admission).await;
        }
        let admission = self.inner.admit(request).await?;
        if matches!(admission, Admission::Grant(_)) {
            assert!(self.log.lock().unwrap().grants.insert(id, fields).is_none());
        }
        if controlled {
            pause(&self.gates.after_admission).await;
        }
        Ok(admission)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let plan = request.plan();
        let id = plan.attempt();
        let fields = (plan.operation(), plan.purpose(), plan.expires_at());
        check_pin(plan);
        assert_eq!(
            request.witness().map(ExclusionWitness::binding),
            plan.binding()
        );
        if matches!(plan.purpose(), Purpose::Finalize | Purpose::Acknowledge) {
            pause(&self.gates.dispatch).await;
        }
        let result = self.inner.dispatch(request).await?;
        let mut log = self.log.lock().unwrap();
        assert!(!log.debits.contains(&id));
        assert_eq!(log.grants[&id], fields);
        match result {
            Dispatch::Recorded(_) => log.debits.push(id),
            Dispatch::Unsent(certwright::FailureKind::BindingMismatch, _)
                if fields.1 == Purpose::Acknowledge =>
            {
                assert!(log.closed.insert(id) && log.unsent_triggers.insert(id));
            }
            _ => panic!("unexpected dispatch decision"),
        }
        Ok(result)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        let id = request.plan().attempt();
        let proof = self.inner.close_unsent(request).await?;
        assert!(self.log.lock().unwrap().closed.insert(id));
        Ok(proof)
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        assert_eq!(event.kind(), ObservationKind::Headers);
        let id = event.plan().attempt();
        let signed = event.plan().method() == Method::Post;
        self.inner.observe(event).await?;
        self.log.lock().unwrap().heads.push(id);
        if signed {
            pause(&self.gates.headers).await;
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let row = settlement.attempt().clone();
        assert!(row.handed_off() && row.headers_recorded && !row.settled);
        assert_eq!(
            settlement.body_charge(),
            row.body_bytes.unwrap_or(settlement.body_limit())
        );
        if row.purpose == Purpose::ReadAuthorization {
            assert!(row.issuance.authorization().is_some());
            self.log.lock().unwrap().decoded.push(row.id);
            pause(&self.gates.settlement).await;
        }
        self.inner.settle(settlement).await?;
        let mut log = self.log.lock().unwrap();
        assert!(
            log.heads.contains(&row.id) && !log.committed.iter().any(|prior| prior.id == row.id)
        );
        log.committed.push(row);
        Ok(())
    }
}

pub(super) struct Inventory {
    pub(super) inner: Arc<IsolatedRegistry>,
    pub(super) log: Arc<Mutex<Log>>,
}

impl Inventory {
    fn remember(&self, pin: PinReservation) -> PinReservation {
        let PinReservation::Pinned(witness) = &pin else {
            panic!("missing attempt pin")
        };
        let mut log = self.log.lock().unwrap();
        assert!(log.pins.values().all(|other| other.pin() != witness.pin()));
        assert!(
            log.pins
                .insert(witness.binding().attempt(), witness.clone())
                .is_none()
        );
        pin
    }
}

impl Registry for Inventory {
    fn namespace(&self) -> RegistryId {
        self.inner.namespace()
    }

    async fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> RegistryResult<AccountRole> {
        self.inner.account_role(scope, claim).await
    }

    async fn reserve_account_key(
        &self,
        claim: &AccountClaim,
        binding: &PinBinding,
    ) -> RegistryResult<PinReservation> {
        Ok(self.remember(self.inner.reserve_account_key(claim, binding).await?))
    }

    async fn pin_csr_exclusion(&self, binding: &PinBinding) -> RegistryResult<PinReservation> {
        Ok(self.remember(self.inner.pin_csr_exclusion(binding).await?))
    }

    async fn revalidate_pin(&self, witness: &ExclusionWitness) -> RegistryResult<()> {
        self.inner.revalidate_pin(witness).await
    }

    async fn release_pin(&self, binding: &PinBinding, proof: &ReleaseProof) -> RegistryResult<()> {
        assert_eq!(proof.binding(), binding);
        self.inner.release_pin(binding, proof).await?;
        let id = binding.attempt();
        let mut log = self.log.lock().unwrap();
        assert_eq!(log.pins[&id].binding(), binding);
        match proof.kind() {
            ReleaseKind::Settled => assert!(log.committed.iter().any(|row| row.id == id)),
            ReleaseKind::Fenced => assert!(log.closed.contains(&id)),
            _ => panic!("unexpected pin disposition"),
        }
        assert!(log.releases.insert(id, proof.kind()).is_none());
        Ok(())
    }
}
