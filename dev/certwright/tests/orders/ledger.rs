//! Observe public journal transactions without replacing the order fence (design §§4.1 and 7.4).

use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{SHA256, digest};
use certwright::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptId,
    AttemptOrigin, AttemptSummary, BindingConflict, Certainty, CloseRequest, CollectionBudget,
    Dispatch, DispatchRequest, Evidence, ExclusionWitness, FinalizeRetry, HttpWrite, Issuance,
    JournalId, Method, Observation, ObservationId, ObservationKind, Observer, OperationId, PinId,
    PinPurpose, Plan, Purpose, Receipt, Settlement, Stage, UnsentProof, VolatileObserver,
};

#[path = "budget.rs"]
mod budget;

pub(super) struct Journal {
    pub(super) inner: VolatileObserver,
    pub(super) log: Arc<Mutex<Log>>,
}

#[derive(Debug, PartialEq, Eq)]
enum Fact {
    Allocate(OperationId, AttemptOrigin, bool),
    Admit(AttemptId, Purpose, bool),
    Dispatch(AttemptId, Option<PinId>, Option<usize>),
    Observe(AttemptId, u16, ObservationKind, bool),
    Settle(
        AttemptId,
        Stage,
        Certainty,
        Option<usize>,
        Option<ObservationId>,
        Option<BindingConflict>,
    ),
    Close(AttemptId),
}

impl Fact {
    fn settlement(row: &AttemptSummary) -> Self {
        Self::Settle(
            row.id,
            row.stage,
            row.effect,
            row.body_bytes,
            row.issuance.creation(),
            row.issuance.binding_conflict(),
        )
    }
}

type HeadAction = Box<dyn FnOnce() -> AdapterResult<()> + Send>;
type DispatchAction = (Purpose, Box<dyn FnOnce() + Send>);

#[derive(Default)]
pub(super) struct Log {
    facts: Vec<Fact>,
    pause_budget: Option<budget::Pause>,
    pub(super) collection: Option<CollectionBudget>,
    pub(super) retained_expiry: Option<std::time::SystemTime>,
    pub(super) stop_at_order_commit: Option<Arc<super::peer::Stop>>,
    pub(super) conflict: Option<ObservationId>,
    pub(super) budget: Option<AdapterResult<certwright::BudgetStatus>>,
    pub(super) before_dispatch: Option<DispatchAction>,
    pub(super) after_dispatch: Option<DispatchAction>,
    pub(super) during_resolution: Option<Box<dyn FnOnce() + Send>>,
    pub(super) after_head: Option<(Method, HeadAction)>,
    pub(super) after_settlement: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(feature = "mtc")]
    pub(super) before_receipt: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(feature = "mtc")]
    pub(super) on_settlement: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Log {
    #[cfg(feature = "mtc")]
    pub(super) fn check_withdrawn_poll(&self, evidence: &Evidence) {
        let [row] = evidence.attempts.as_slice() else {
            panic!("expected one withdrawn poll")
        };
        assert_eq!(row.stage, Stage::Signed);
        assert!(!row.dispatched() && !row.handed_off() && row.tls.is_none());
        assert_eq!(
            self.facts,
            [
                Fact::Allocate(evidence.operation, AttemptOrigin::Initial, false),
                Fact::Admit(row.id, Purpose::Download, true),
                Fact::Close(row.id),
            ]
        );
    }

    // One slot is occupied by a sibling response. Both the second branch and its
    // nonce child have permits, without any further dispatch (design §§4.1 and 8.3).
    pub(super) fn check_waiting_download(&self, operation: OperationId) {
        assert!(matches!(
            self.facts.as_slice(),
            [
                Fact::Allocate(first, AttemptOrigin::Initial, false),
                Fact::Admit(parent, Purpose::Download, true),
                Fact::Allocate(second, AttemptOrigin::NonceFor(owner), false),
                Fact::Admit(child, Purpose::NewNonce, true),
            ] if *first == operation && *second == operation && owner == parent && child != parent
        ));
    }

    // The parent is admitted first, then its nonce children complete before its own dispatch.
    // These scripts use no durable retries or concurrent operations.
    pub(super) fn check(&self, evidence: &Evidence) {
        assert!(self.before_dispatch.is_none() && self.after_dispatch.is_none());
        assert!(self.during_resolution.is_none());
        assert!(self.stop_at_order_commit.is_none() && self.pause_budget.is_none());
        assert!(self.after_head.is_none() && self.budget.is_none() && self.conflict.is_none());
        let mut expected = Vec::new();
        let rows = &evidence.attempts;
        for row in rows {
            assert_eq!(row.dispatched(), row.body_grant.is_some());
            let origin = row
                .parent
                .map_or(AttemptOrigin::Initial, AttemptOrigin::NonceFor);
            expected.push(Fact::Allocate(
                evidence.operation,
                origin,
                row.pin.is_some(),
            ));
            expected.push(Fact::Admit(
                row.id,
                row.purpose,
                row.stage != Stage::Allocated,
            ));
            if row.parent.is_some() {
                if row.stage == Stage::Admitted {
                    // The fallback nonce can expire inside dispatch, before its debit.
                    assert_eq!((row.method, row.purpose), (Method::Get, Purpose::NewNonce));
                    assert!(!row.dispatched() && !row.settled && !row.handed_off());
                    expected.push(Fact::Dispatch(row.id, None, None));
                } else {
                    completed(&mut expected, row);
                }
            }
        }
        if let Some(parent) = rows.first() {
            if parent.dispatched() {
                completed(&mut expected, parent);
            } else if parent.stage == Stage::Signed
                || (parent.purpose == Purpose::RenewalInfo && parent.stage == Stage::Admitted)
            {
                expected.push(Fact::Dispatch(
                    parent.id,
                    parent.pin.as_ref().and_then(|p| p.id),
                    None,
                ));
            } else {
                expected.push(Fact::Close(parent.id));
            }
        }
        assert_eq!(self.facts, expected);
    }
}

fn completed(expected: &mut Vec<Fact>, row: &AttemptSummary) {
    assert!(row.dispatched() && row.settled);
    if !row.handed_off() {
        assert_eq!(row.stage, Stage::Dispatched);
        assert!(row.status.is_none() && row.body_bytes.is_none());
    }
    expected.push(Fact::Dispatch(
        row.id,
        row.pin.as_ref().and_then(|p| p.id),
        row.body_grant,
    ));
    assert_eq!(row.status, row.metadata.as_ref().map(Receipt::status));
    if let Some(status) = row.status {
        let kind = match row.metadata {
            Some(Receipt::Headers(_)) => ObservationKind::Headers,
            Some(Receipt::FramingRefused(_)) => ObservationKind::FramingRefused,
            _ => panic!("missing head evidence"),
        };
        expected.push(Fact::Observe(row.id, status, kind, row.headers_recorded));
        let mut observed = |kind| expected.push(Fact::Observe(row.id, status, kind, true));
        if let Some(rejection) = row.rejection {
            assert!(rejection.acknowledged);
            observed(ObservationKind::Rejected(rejection.reason));
        }
        if row.body_limit_recorded {
            observed(ObservationKind::BodyLimit);
        }
        if row.issuance.binding_conflict() == Some(BindingConflict::Confirmed) {
            observed(ObservationKind::Quarantine(
                row.issuance.creation().unwrap(),
            ));
        }
    } else {
        assert!(!row.headers_recorded);
    }
    let mut before_ack = Fact::settlement(row);
    if row.stage == Stage::Dispatched && row.effect == Certainty::Unsent {
        // A mutation becomes provably unsent only *after* acknowledgment of no handoff.
        let Fact::Settle(_, _, effect, ..) = &mut before_ack else {
            panic!("expected a settlement")
        };
        *effect = Certainty::Unknown;
    }
    expected.push(before_ack);
}

// Design §8.3. Only the download parent consumes a path slot. Every child shares its budget.
fn check_collection(plan: &Plan, expected: Option<CollectionBudget>) {
    assert_eq!(plan.download().map(|request| *request.budget()), expected);
    if let Some(request) = plan.download() {
        let certificate = request.certificate();
        let order = certificate.order();
        assert_eq!(order.details().certificate(), Some(certificate.url()));
        assert_eq!(
            plan.expires_at(),
            Some(
                request
                    .budget()
                    .expires()
                    .min(order.details().expires().unwrap())
            )
        );
        assert_eq!(request.formats(), order.reference().intent().formats());
        assert!(plan.binding().is_none());
        if plan.purpose() == Purpose::Download {
            assert!(matches!(plan.issuance(), Some(Issuance::Download(_))));
            assert_eq!(plan.target(), request.target());
            if let Some(path) = request.path() {
                assert_eq!(path.url(), plan.target());
                assert_eq!(path.budget(), request.budget());
                assert_eq!(path.source_attempt().journal(), plan.journal());
                assert_eq!(path.primary_attempt().journal(), plan.journal());
                assert_eq!(path.source_metadata().scope(), plan.scope());
                assert_eq!(path.source_metadata().status(), 200);
                assert!(
                    path.relations().contains(&certwright::Relation::Alternate)
                        || (request.formats().is_mtc()
                            && path
                                .relations()
                                .contains(&certwright::Relation::OptionalAlternate))
                );
                #[cfg(feature = "mtc")]
                if let Some(approval) = request.poll() {
                    assert_eq!(path.pending().unwrap().as_ref(), Some(approval.schedule()));
                }
                assert!(
                    path.source_metadata()
                        .info()
                        .links()
                        .iter()
                        .any(|link| link.target() == plan.target().as_str()
                            && link.relations() == path.relations())
                );
                assert!(
                    path.incoming_sources()
                        .unwrap()
                        .contains(&path.source_attempt())
                );
                assert_eq!(path.fetched_by().unwrap(), None);
            } else {
                assert_eq!(plan.target(), certificate.url());
            }
            assert_eq!(
                plan.account_url(),
                Some(order.reference().intent().account().url())
            );
        } else {
            assert_eq!(plan.purpose(), Purpose::NewNonce);
        }
    }
}

// RFC 8555 §7.1.2.1 and design §10.4. Keep listed resources outside the issuance lineage.
fn check_search(plan: &Plan) {
    let source = match plan.issuance() {
        Some(Issuance::ListOrders(page)) => {
            assert_eq!(plan.purpose(), Purpose::ListOrders);
            assert_eq!(page.before().next(), Some(page.url()));
            assert_eq!(plan.target(), page.url());
            page.before()
        }
        Some(Issuance::InspectOrder(hit)) => {
            assert_eq!(plan.purpose(), Purpose::ReadOrder);
            assert!(hit.source().candidates().contains(&hit.digest()));
            assert_eq!(plan.target(), hit.url());
            hit.source()
        }
        _ => panic!("missing investigation binding"),
    };
    assert_eq!(plan.listing(), Some(source.budget()));
    assert_eq!(plan.expires_at(), Some(source.budget().expires()));
    assert_eq!(plan.account_url(), Some(source.account().url()));
    assert!(plan.binding().is_none() && plan.download().is_none());
}

// RFC 8555 §7.2. A nonce child keeps the selected deadline and owns no pin.
fn check_nonce(plan: &Plan, retained_expiry: Option<std::time::SystemTime>) {
    assert!(plan.issuance().is_none() && plan.binding().is_none());
    assert!(plan.predecessor().is_none());
    assert!(plan.claim().is_none() && plan.account_url().is_none());
    if let Some(expected) = retained_expiry {
        assert_eq!(plan.expires_at(), Some(expected));
    }
}

// Design §§5.5 and 7.4. The parent owns the exact leaf and DER. Nonce children have no pin.
fn check_plan(plan: &Plan, retained_expiry: Option<std::time::SystemTime>) {
    match plan.purpose() {
        Purpose::NewNonce => check_nonce(plan, retained_expiry),
        Purpose::RenewalInfo => {
            let certificate = plan.predecessor().unwrap();
            assert_eq!(plan.scope(), certificate.account().scope());
            assert_eq!(plan.expires_at(), Some(certificate.expires()));
            assert_eq!(plan.method(), Method::Get);
            assert!(
                plan.target()
                    .as_str()
                    .ends_with(certificate.identifier().as_str())
            );
            assert!(plan.issuance().is_none() && plan.binding().is_none());
            assert!(plan.claim().is_none() && plan.account_url().is_none());
        }
        Purpose::NewOrder => {
            let Some(Issuance::Create(input)) = plan.issuance() else {
                panic!("missing creation request");
            };
            if let Some(approval) = input.predecessor() {
                let certificate = plan.predecessor().unwrap();
                assert_eq!(certificate.issuance(), approval.certificate().issuance());
                assert_eq!(certificate.account().url(), plan.account_url().unwrap());
                assert_eq!(plan.expires_at(), Some(certificate.expires()));
            } else {
                assert!(plan.predecessor().is_none());
            }
            assert!(plan.account_url().is_some() && plan.binding().is_none());
        }
        Purpose::ListOrders => check_search(plan),
        Purpose::ReadOrder if plan.listing().is_some() => check_search(plan),
        Purpose::ReadOrder => {
            let Some(Issuance::ReadOrder(saved)) = plan.issuance() else {
                panic!("missing read binding")
            };
            assert_eq!(plan.target(), saved.url());
            assert_eq!(plan.account_url(), Some(saved.intent().account().url()));
            assert!(plan.binding().is_none());
        }
        Purpose::ReadAuthorization => {
            let reference = match plan.issuance() {
                Some(Issuance::ReadAuthorization(member)) => {
                    assert_eq!(
                        plan.expires_at(),
                        member.order().details().expires().or(retained_expiry)
                    );
                    member
                }
                Some(Issuance::InspectAuthorization(member)) => {
                    assert_eq!(
                        member.order().details().status(),
                        &certwright::OrderStatus::Invalid
                    );
                    assert!(plan.expires_at().is_none());
                    member
                }
                _ => panic!("missing authorization binding"),
            };
            let order = reference.order();
            assert!(order.details().authorizations().contains(plan.target()));
            assert_eq!(
                plan.account_url(),
                Some(order.reference().intent().account().url())
            );
            assert_eq!(plan.target(), reference.url());
            assert!(plan.binding().is_none());
        }
        Purpose::Acknowledge | Purpose::ReadChallenge => {
            let selected = match (plan.purpose(), plan.issuance()) {
                (Purpose::Acknowledge, Some(Issuance::Acknowledge(proof))) => proof.challenge(),
                (Purpose::ReadChallenge, Some(Issuance::ReadChallenge(reference))) => reference,
                _ => panic!("missing challenge binding"),
            };
            let order = selected.authorization().order();
            let auth = selected.authorization_observation();
            assert_eq!(auth.creation(), order.reference().intent().creation());
            assert_eq!(auth.url(), selected.authorization().url());
            assert!(order.details().authorizations().contains(auth.url()));
            assert_eq!(
                plan.account_url(),
                Some(order.reference().intent().account().url())
            );
            assert_eq!(plan.target(), selected.url());
            assert_eq!(
                plan.expires_at(),
                order
                    .details()
                    .expires()
                    .into_iter()
                    .chain(auth.expires())
                    .chain(retained_expiry)
                    .min()
            );
            assert!(plan.binding().is_none());
        }
        Purpose::Finalize => check_finalization(plan, retained_expiry),
        _ => {}
    }
}

fn check_finalization(plan: &Plan, retained_expiry: Option<std::time::SystemTime>) {
    let Some(Issuance::Finalize { order, csr }) = plan.issuance() else {
        panic!("missing finalization binding")
    };
    let ready = order.observation();
    let binding = plan.binding().unwrap();
    assert_eq!(binding.attempt(), plan.attempt());
    assert_eq!(binding.journal(), plan.journal());
    let intent = binding.intent();
    assert_eq!(intent.operation(), plan.operation());
    assert_eq!(Some(intent.claim()), plan.claim());
    let PinPurpose::Finalize(pin) = intent.purpose() else {
        panic!("expected a leaf reservation")
    };
    assert_eq!(Some(pin.account()), plan.account_url());
    assert_eq!(pin.account(), ready.reference().intent().account().url());
    assert_eq!(pin.order(), ready.reference().url());
    assert_eq!(pin.target(), ready.details().finalize());
    assert_eq!(pin.target(), plan.target());
    assert_eq!(pin.revision(), ready.revision());
    assert_eq!(
        plan.expires_at(),
        ready
            .details()
            .expires()
            .into_iter()
            .chain(retained_expiry)
            .min()
    );
    assert!(pin.retry_of().is_none());
    assert_ne!(pin.leaf_fingerprint(), intent.claim().fingerprint());
    assert!(
        pin.leaf_fingerprint().as_bytes() == digest(&SHA256, csr.public_key().spki_der()).as_ref()
    );
    assert!(pin.csr_digest().as_bytes() == digest(&SHA256, csr.der()).as_ref());
}

fn check_validation_evidence(settlement: &Settlement<'_>, id: ObservationId) {
    let plan = settlement.plan();
    let response = &settlement.attempt().issuance;
    if let Some(auth) = response.authorization() {
        assert_eq!(plan.purpose(), Purpose::ReadAuthorization);
        assert_eq!(auth.url(), plan.target());
        assert_eq!(auth.observed_by(), id);
        if let Some(Issuance::InspectAuthorization(member)) = plan.issuance() {
            assert_eq!(
                auth.creation(),
                member.order().reference().intent().creation()
            );
            assert!(
                member
                    .order()
                    .reference()
                    .intent()
                    .names()
                    .contains(auth.name())
            );
            assert_eq!(settlement.attempt().effect, Certainty::NotApplicable);
            assert!(response.order().is_none() && response.challenge().is_none());
        }
    }
    if let Some(challenge) = response.challenge() {
        assert!(matches!(
            plan.purpose(),
            Purpose::Acknowledge | Purpose::ReadChallenge
        ));
        assert_eq!(challenge.details().url(), plan.target());
        assert_eq!(challenge.observed_by(), id);
    }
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
        // The inquiry must neither allocate a second parent nor spend a child permit.
        assert_eq!(plan.method(), Method::Post);
        assert!(plan.listing().is_some() ^ plan.download().is_some());
        let reply = self.log.lock().unwrap().budget.take();
        if let Some(result) = reply {
            return result;
        }
        let pause = self.log.lock().unwrap().take_budget_pause();
        if let Some(pause) = pause {
            return pause.check(&self.inner, plan).await;
        }
        self.inner.check_budget(plan).await
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        let fact = Fact::Allocate(
            request.operation(),
            request.origin(),
            request.pin_intent().is_some(),
        );
        let result = self.inner.allocate(request).await?;
        self.log.lock().unwrap().facts.push(fact);
        Ok(result)
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan();
        check_plan(plan, self.log.lock().unwrap().retained_expiry);
        check_collection(plan, self.log.lock().unwrap().collection);
        let id = plan.attempt();
        let purpose = plan.purpose();
        let lifetime = self.log.lock().unwrap().permit_lifetime();
        let result = if let Some(lifetime) = lifetime {
            request.grant_for(lifetime)?
        } else {
            self.inner.admit(request).await?
        };
        self.log.lock().unwrap().facts.push(Fact::Admit(
            id,
            purpose,
            matches!(result, Admission::Grant(_)),
        ));
        Ok(result)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let plan = request.plan();
        let purpose = plan.purpose();
        check_plan(plan, self.log.lock().unwrap().retained_expiry);
        check_collection(plan, self.log.lock().unwrap().collection);
        let id = plan.attempt();
        assert_eq!(
            plan.binding(),
            request.witness().map(ExclusionWitness::binding)
        );
        let pin = request.witness().map(ExclusionWitness::pin);
        {
            let mut log = self.log.lock().unwrap();
            if log
                .before_dispatch
                .as_ref()
                .is_some_and(|(purpose, _)| *purpose == plan.purpose())
            {
                let (_, action) = log.before_dispatch.take().unwrap();
                drop(log);
                action();
            }
        }
        let result = self.inner.dispatch(request).await?;
        let grant = match &result {
            Dispatch::Recorded(receipt) => Some(receipt.body_limit()),
            _ => None,
        };
        let mut log = self.log.lock().unwrap();
        log.facts.push(Fact::Dispatch(id, pin, grant));
        if log
            .after_dispatch
            .as_ref()
            .is_some_and(|(p, _)| *p == purpose)
        {
            let (_, action) = log.after_dispatch.take().unwrap();
            assert!(grant.is_some());
            drop(log);
            action();
        }
        Ok(result)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        let id = request.plan().attempt();
        let proof = self.inner.close_unsent(request).await?;
        self.log.lock().unwrap().facts.push(Fact::Close(id));
        Ok(proof)
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let bound = match event.plan().issuance() {
            Some(Issuance::ReadOrder(reference)) => Some(reference),
            Some(Issuance::Finalize { order, .. }) => Some(order.observation().reference()),
            _ => None,
        };
        let expected = match (event.kind(), event.receipt(), bound) {
            (ObservationKind::Headers, certwright::Receipt::Headers(head), Some(reference))
                if head.status() == 200
                    && head
                        .info()
                        .location()
                        .is_some_and(|url| url != reference.url().as_str()) =>
            {
                Some(reference.intent().creation())
            }
            _ => None,
        };
        assert_eq!(event.conflicting_order_location(), expected);
        let selection = if event.kind() == ObservationKind::Headers
            && matches!(
                event.plan().purpose(),
                Purpose::ReadChallenge | Purpose::Acknowledge
            ) {
            self.log.lock().unwrap().conflict.take()
        } else {
            None
        };
        assert_eq!(event.conflicting_challenge(), selection);
        let id = event.plan().attempt();
        let method = event.plan().method();
        let status = event.receipt().status();
        let kind = event.kind();
        self.inner.observe(event).await?;
        let action = {
            let mut log = self.log.lock().unwrap();
            log.after_head
                .take_if(|(wanted, _)| kind == ObservationKind::Headers && method == *wanted)
        };
        let result = action.map_or(Ok(()), |(_, run)| run());
        self.log
            .lock()
            .unwrap()
            .facts
            .push(Fact::Observe(id, status, kind, result.is_ok()));
        result
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let fact = Fact::settlement(settlement.attempt());
        assert_eq!(settlement.finalize_retry(), FinalizeRetry::NoReservation);
        let plan = settlement.plan();
        let id = ObservationId::new(plan.journal(), plan.attempt());
        let response = &settlement.attempt().issuance;
        let grant = settlement.attempt().body_grant.unwrap();
        assert_eq!(settlement.body_limit(), grant);
        if settlement.attempt().handed_off() {
            assert_eq!(
                settlement.body_charge(),
                settlement.attempt().body_bytes.unwrap_or(grant)
            );
        } else {
            assert_eq!(settlement.body_charge(), 0);
            assert!(!settlement.may_have_lost_hold());
        }
        if settlement.attempt().handed_off() && !settlement.attempt().headers_recorded {
            assert_eq!(
                settlement.may_have_lost_hold(),
                settlement.attempt().http_write() == HttpWrite::Possible
            );
        }
        if let Some(page) = response.page() {
            assert_eq!(plan.purpose(), Purpose::ListOrders);
            assert_eq!(plan.listing(), Some(page.cursor().budget()));
            assert_eq!(page.observed_by(), id);
            assert!(response.order().is_none() && response.candidate().is_none());
        }
        if let Some(hit) = response.candidate() {
            assert_eq!(plan.purpose(), Purpose::ReadOrder);
            assert_eq!(plan.target(), hit.candidate().url());
            assert_eq!(hit.observed_by(), id);
            assert!(response.order().is_none() && response.page().is_none());
        }
        if let Some(primary) = response.primary() {
            assert_eq!(plan.purpose(), Purpose::Download);
            assert_eq!(primary.source(), plan.target());
            assert_eq!(primary.budget(), plan.download().unwrap().budget());
            assert_eq!(primary.observed_by(), id);
            assert_eq!(settlement.body_charge(), primary.pem().len());
            assert!(primary.paths().is_empty() && response.alternate().is_none());
        }
        if let Some(alternate) = response.alternate() {
            let path = plan.download().unwrap().path().unwrap();
            assert_eq!(plan.purpose(), Purpose::Download);
            assert_eq!(alternate.source(), plan.target());
            assert_eq!(alternate.budget(), path.budget());
            assert_eq!(alternate.observed_by(), id);
            assert_eq!(alternate.advertised_by(), path.source_attempt());
            assert_ne!(alternate.observed_by(), alternate.advertised_by());
            assert_eq!(settlement.body_charge(), alternate.pem().len());
            assert!(alternate.paths().is_empty() && response.primary().is_none());
        }
        #[cfg(feature = "mtc")]
        if let Some(pending) = response.pending_download() {
            let path = plan.download().unwrap().path().unwrap();
            assert_eq!(pending.metadata().status(), 202);
            assert_eq!(pending.schedule().observed_by(), id);
            assert_eq!(pending.advertised_by(), path.source_attempt());
            assert_eq!(pending.schedule().target(), plan.target());
            assert_eq!(pending.body_bytes(), settlement.body_charge());
            assert!(response.primary().is_none() && response.alternate().is_none());
        }
        check_validation_evidence(&settlement, id);
        if plan.purpose() == Purpose::ReadOrder
            && let Some(stop) = self.log.lock().unwrap().stop_at_order_commit.take()
        {
            assert_eq!(
                response.order().unwrap().details().status(),
                &certwright::OrderStatus::Invalid
            );
            assert!(settlement.attempt().problem.is_none());
            assert!(
                response
                    .order_error()
                    .unwrap()
                    .detail()
                    .is_some_and(|s| s == "remote-reason")
            );
            stop.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.inner.settle(settlement).await?;
        self.log.lock().unwrap().facts.push(fact);
        let action = self.log.lock().unwrap().after_settlement.take();
        if let Some(action) = action {
            action();
        }
        #[cfg(feature = "mtc")]
        {
            let signal = self.log.lock().unwrap().on_settlement.take();
            if let Some(signal) = signal {
                signal.store(true, std::sync::atomic::Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }
        Ok(())
    }
}
