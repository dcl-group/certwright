//! One isolated account, one clock domain and one append-only attempt namespace.
//! Design §§7.1, 7.4 and 10.1. All transitions run under the journal transaction.

use std::{collections::BTreeMap, time::Duration};

use crate::{
    AdapterError, AdapterResult, AttemptId, AttemptOrigin, BindingConflict, CheckedCsr, Deferral,
    Digest, FailureKind, Issuance, KeyFingerprint, ObservationId, OperationId, OrderInput,
    OrderObservation, OrderReference, OrderStatus, PinPurpose, Receipt, Rejection, Target,
};

use super::{Observation, ObservationKind, Plan, Settlement};

mod validation;

#[derive(Default)]
pub(super) struct Orders {
    // At most one entry per allocated attempt. A second association to the same URL
    // is refused even when the caller uses a different operation ID.
    rows: BTreeMap<ObservationId, Row>,
    validation: validation::Validation,
}

struct Row {
    input: OrderInput,
    operation: OperationId,
    account: Target,
    url: Option<Target>,
    unresolved: bool,
    quarantined: bool,
    latest: Option<OrderObservation>,
    // Only a read allocated after the discrepancy can restore a current observation.
    suspended_through: Option<usize>,
    fence: Fence,
}

#[derive(Default)]
struct Fence {
    owner: Option<Owner>,
    blocked: bool,
    // A checked reply can bar submission even when another read won publication.
    restricted: Option<OrderStatus>,
    // At refusal settlement, record the entire allocation high water mark.
    // A read already in flight cannot qualify as a fresh observation after refusal.
    read_after: Option<usize>,
    required: Option<(Digest, KeyFingerprint)>,
}

struct Owner {
    attempt: AttemptId,
    recorded: bool,
}

impl Fence {
    fn restrict(&mut self, status: &OrderStatus) {
        if matches!(
            status,
            OrderStatus::Processing | OrderStatus::Valid | OrderStatus::Invalid
        ) {
            self.blocked = true;
            if self.permits(status) {
                self.restricted = Some(status.clone());
            }
        }
    }

    fn permits(&self, status: &OrderStatus) -> bool {
        self.restricted
            .as_ref()
            .is_none_or(|old| old.accepts_later(status))
    }

    fn check(
        &self,
        observed: AttemptId,
        keys: (Digest, KeyFingerprint),
    ) -> Result<(), FailureKind> {
        if self.blocked
            || self
                .read_after
                .is_some_and(|floor| u128::from_be_bytes(*observed.as_bytes()) <= floor as u128)
            || self.required.is_some_and(|pair| pair != keys)
        {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }

    fn release_unsent(&mut self, id: AttemptId) {
        if self
            .owner
            .as_ref()
            .is_some_and(|owner| owner.attempt == id && !owner.recorded)
        {
            self.owner = None;
        }
    }

    fn settle(
        &mut self,
        id: AttemptId,
        handed_off: bool,
        rejection: Option<Rejection>,
        keys: (Digest, KeyFingerprint),
        allocated: usize,
    ) {
        if !self
            .owner
            .as_ref()
            .is_some_and(|owner| owner.attempt == id && owner.recorded)
        {
            self.blocked = true;
            return;
        }
        self.owner = None;
        if !handed_off {
            return;
        }
        match rejection {
            Some(Rejection::BadNonce) => {}
            // RFC 8555 §§7.3.3, 7.4 and design §10.1. Both are definite refusals.
            // Consent is a separate scope-wide check. Neither the old ready revision
            // nor another CSR becomes eligible when the operator confirms the change.
            Some(Rejection::OrderNotReady | Rejection::UserActionRequired) => {
                self.read_after = Some(allocated);
                self.required = Some(keys);
            }
            Some(Rejection::BadCsr) => {
                self.read_after = Some(allocated);
                self.required = None;
            }
            // An uncertain POST has no automatic path back to ready. The volatile
            // observer cannot prove delayed acceptance impossible after interruption.
            _ => self.blocked = true,
        }
    }
}

impl Row {
    fn matches(&self, reference: &OrderReference) -> bool {
        let intent = reference.intent();
        !self.quarantined
            && self.url.as_ref() == Some(reference.url())
            && self.operation == intent.operation()
            && &self.account == intent.account().url()
            && self.input.names() == intent.names()
            && self.input.profile().map(crate::ProfileSelection::name) == intent.requested_profile()
            && intent.same_predecessor(
                self.input
                    .predecessor()
                    .map(crate::EligiblePredecessor::certificate),
            )
    }

    fn ready(&self, current: &OrderObservation, csr: &CheckedCsr) -> Result<(), FailureKind> {
        if !self.latest.as_ref().is_some_and(|saved| {
            saved.observed_by() == current.observed_by()
                && saved.revision() == current.revision()
                && saved.details() == current.details()
                && saved.details().status() == &OrderStatus::Ready
        }) {
            return Err(FailureKind::BindingMismatch);
        }
        self.fence.check(
            current.observed_by().attempt(),
            (csr.digest(), csr.fingerprint()),
        )
    }

    fn restrict(&mut self, status: &OrderStatus) {
        self.fence.restrict(status);
        if self
            .latest
            .as_ref()
            .is_some_and(|old| !status.accepts_later(old.details().status()))
        {
            self.latest = None;
        }
    }

    fn commit(&mut self, observed: &OrderObservation) {
        if !self.matches(observed.reference()) {
            self.quarantined = true;
            return;
        }
        let status = observed.details().status();
        if !self.fence.permits(status) {
            return;
        }
        self.restrict(status);
        if self.suspended_through.is_some_and(|floor| {
            observed.origin() != crate::OrderOrigin::Read
                || u128::from_be_bytes(*observed.observed_by().attempt().as_bytes())
                    <= floor as u128
        }) {
            return;
        }
        if self
            .latest
            .as_ref()
            .is_none_or(|old| observed.revision() > old.revision())
        {
            self.latest = Some(observed.clone());
            self.suspended_through = None;
            self.unresolved = false;
        }
    }
}

pub(super) fn allowed(plan: &Plan, action: &Issuance) -> bool {
    if action.purpose() != plan.purpose() || plan.account_url().is_none() {
        return false;
    }
    match action {
        Issuance::Finalize { order, csr } => plan.binding().is_some_and(|binding| {
            let intent = binding.intent();
            let saved = order.observation();
            intent.operation() == plan.operation()
                && Some(intent.claim()) == plan.claim()
                && matches!(intent.purpose(), PinPurpose::Finalize(pin)
                    if pin.retry_of().is_none()
                        && Some(pin.account()) == plan.account_url()
                        && pin.order() == saved.reference().url()
                        && pin.target() == plan.target()
                        && pin.revision() == saved.revision()
                        && pin.csr_digest() == csr.digest()
                        && pin.leaf_fingerprint() == csr.fingerprint())
        }),
        _ => plan.binding().is_none(),
    }
}

fn creation(plan: &Plan) -> Option<ObservationId> {
    creation_of(plan, plan.attempt(), plan.issuance()?)
}

fn creation_of(plan: &Plan, attempt: AttemptId, action: &Issuance) -> Option<ObservationId> {
    match action {
        Issuance::Create(_) => Some(ObservationId::new(plan.journal(), attempt)),
        Issuance::ReadOrder(reference) => Some(reference.intent().creation()),
        Issuance::ListOrders(_) | Issuance::InspectOrder(_) => None,
        Issuance::Download(request) => Some(
            request
                .certificate()
                .order()
                .reference()
                .intent()
                .creation(),
        ),
        Issuance::ReadAuthorization(reference) | Issuance::InspectAuthorization(reference) => {
            Some(reference.order().reference().intent().creation())
        }
        Issuance::ReadChallenge(reference) => {
            Some(reference.authorization_observation().creation())
        }
        Issuance::Acknowledge(proof) => {
            Some(proof.challenge().authorization_observation().creation())
        }
        Issuance::Finalize { order, .. } => {
            Some(order.observation().reference().intent().creation())
        }
    }
}

fn competing() -> FailureKind {
    // A scheduling hint only. Waiting never clears an outstanding owner.
    Deferral::new(Duration::from_secs(1)).map_or(FailureKind::PolicyDenied, FailureKind::Deferred)
}

impl Orders {
    fn bound(&mut self, reference: &OrderReference) -> Result<&mut Row, FailureKind> {
        self.rows
            .get_mut(&reference.intent().creation())
            .filter(|row| row.matches(reference))
            .ok_or(FailureKind::BindingMismatch)
    }

    // Design §10.1. Only actions derived from a live observation require
    // its revision. A saved reference is sufficient for reconciliation.
    fn current(&self, action: &Issuance) -> Result<(), FailureKind> {
        let observed = match action {
            Issuance::ReadAuthorization(reference) | Issuance::InspectAuthorization(reference) => {
                reference.order()
            }
            Issuance::ReadChallenge(reference) => reference.authorization().order(),
            Issuance::Acknowledge(proof) => proof.challenge().authorization().order(),
            Issuance::Download(request) => request.certificate().order(),
            // Finalization checks the ready revision, CSR and owner together.
            _ => return Ok(()),
        };
        let reference = observed.reference();
        self.rows
            .get(&reference.intent().creation())
            .filter(|row| row.matches(reference))
            .and_then(|row| row.latest.as_ref())
            .filter(|latest| latest.observed_by() == observed.observed_by())
            .map(|_| ())
            .ok_or(FailureKind::BindingMismatch)
    }

    pub(super) fn admit(&mut self, plan: &Plan) -> Result<(), FailureKind> {
        // RFC 8555 §7.2 and design §10.1. A nonce can use the parent's
        // existing reservation only. Never begin a second read or take a fence.
        if matches!(plan.origin(), AttemptOrigin::NonceFor(_)) {
            return self.check(plan);
        }
        match plan.issuance() {
            Some(Issuance::Create(input)) => {
                if self.rows.values().any(|row| {
                    row.unresolved
                        && (row.input.names() == input.names()
                            || row
                                .input
                                .predecessor()
                                .zip(input.predecessor())
                                .is_some_and(|(previous, requested)| {
                                    previous.certificate().identifier()
                                        == requested.certificate().identifier()
                                }))
                }) {
                    return Err(FailureKind::PolicyDenied);
                }
                let id = ObservationId::new(plan.journal(), plan.attempt());
                self.rows.insert(
                    id,
                    Row {
                        account: plan.account_url().ok_or(FailureKind::PolicyDenied)?.clone(),
                        input: input.clone(),
                        operation: plan.operation(),
                        url: None,
                        unresolved: true,
                        quarantined: false,
                        latest: None,
                        suspended_through: None,
                        fence: Fence::default(),
                    },
                );
            }
            Some(Issuance::ReadOrder(reference)) => {
                self.bound(reference)?;
            }
            Some(Issuance::Finalize { order, csr }) => {
                self.validation.admit(plan)?;
                let observed = order.observation();
                let row = self.bound(observed.reference())?;
                row.ready(observed, csr)?;
                if row.fence.owner.is_some() {
                    return Err(competing());
                }
                row.fence.owner = Some(Owner {
                    attempt: plan.attempt(),
                    recorded: false,
                });
                return Ok(());
            }
            Some(action) => self.current(action)?,
            None => {}
        }
        self.validation.admit(plan)
    }

    pub(super) fn check(&self, plan: &Plan) -> Result<(), FailureKind> {
        // The private parent action is shared with the nonce. Its public
        // projection and all state transitions still belong to the POST.
        let Some(issue) = &plan.issuance else {
            return Ok(());
        };
        let attempt = match plan.origin() {
            AttemptOrigin::NonceFor(parent) => parent,
            _ => plan.attempt(),
        };
        self.current(&issue.action)?;
        self.validation.check(plan, attempt, &issue.action)?;
        let Some(id) = creation_of(plan, attempt, &issue.action) else {
            return Ok(());
        };
        let row = self
            .rows
            .get(&id)
            .filter(|row| {
                !row.quarantined
                    && (row.suspended_through.is_none()
                        || matches!(issue.action, Issuance::ReadOrder(_)))
            })
            .ok_or(FailureKind::PolicyDenied)?;
        if let Issuance::Finalize { order, csr } = &issue.action {
            row.ready(order.observation(), csr)?;
            if !row
                .fence
                .owner
                .as_ref()
                .is_some_and(|o| o.attempt == attempt && !o.recorded)
            {
                return Err(FailureKind::PolicyDenied);
            }
        }
        Ok(())
    }

    pub(super) fn record(&mut self, plan: &Plan) {
        self.validation.record(plan.attempt());
        if let Some(Issuance::Finalize { .. }) = plan.issuance()
            && let Some(owner) = creation(plan)
                .and_then(|id| self.rows.get_mut(&id))
                .and_then(|r| r.fence.owner.as_mut())
        {
            owner.recorded = true;
        }
    }

    pub(super) fn fence(&mut self, plan: &Plan) {
        self.validation.fence(plan.attempt());
        if let Some(id) = creation(plan) {
            if matches!(plan.issuance(), Some(Issuance::Create(_))) {
                self.rows.remove(&id);
            } else if let Some(row) = self.rows.get_mut(&id) {
                row.fence.release_unsent(plan.attempt());
            }
        }
    }

    pub(super) fn observe(
        &mut self,
        event: &Observation<'_>,
        allocated: usize,
    ) -> AdapterResult<()> {
        let Some(id) = creation(event.plan()) else {
            return Ok(());
        };
        if let Some(read) = event.conflicting_challenge() {
            self.validation.withdraw(read);
        }
        if let Some(source) = event.conflicting_order_location() {
            if source != id {
                return Err(AdapterError::PolicyDenied);
            }
            let row = self.rows.get_mut(&id).ok_or(AdapterError::PolicyDenied)?;
            row.suspended_through = Some(allocated);
            row.latest = None;
        }
        if event.kind() == ObservationKind::Headers
            && matches!(event.plan().issuance(), Some(Issuance::Create(_)))
            && let Receipt::Headers(head) = event.receipt()
            && head.status() == 201
            && let Some(target) = head.info().location_target()
        {
            let duplicate = self
                .rows
                .iter()
                .any(|(key, row)| *key != id && row.url.as_ref() == Some(target));
            let row = self.rows.get_mut(&id).ok_or(AdapterError::PolicyDenied)?;
            row.url = Some(target.clone());
            row.quarantined |= duplicate;
        }
        if let ObservationKind::Quarantine(observed) = event.kind() {
            if id != observed {
                return Err(AdapterError::PolicyDenied);
            }
            self.rows
                .get_mut(&id)
                .ok_or(AdapterError::PolicyDenied)?
                .quarantined = true;
        }
        Ok(())
    }

    pub(super) fn finish(
        &mut self,
        settlement: &Settlement<'_>,
        allocated: usize,
    ) -> AdapterResult<()> {
        self.validation.finish(settlement)?;
        let plan = settlement.plan();
        let Some(id) = creation(plan) else {
            return Ok(());
        };
        let Some(row) = self.rows.get_mut(&id) else {
            return Ok(());
        };
        let attempt = settlement.attempt();
        if let Some(Issuance::Finalize { csr, .. }) = plan.issuance() {
            row.fence.settle(
                attempt.id,
                attempt.handed_off(),
                attempt
                    .rejection
                    .filter(|r| r.acknowledged)
                    .map(|r| r.reason),
                (csr.digest(), csr.fingerprint()),
                allocated,
            );
        }
        if matches!(plan.issuance(), Some(Issuance::Create(_)))
            && (!attempt.handed_off() || attempt.rejection.is_some_and(|r| r.acknowledged))
        {
            self.rows.remove(&id);
            return Ok(());
        }
        if attempt.issuance.binding_conflict() == Some(BindingConflict::Confirmed) {
            row.quarantined = true;
        }
        if let Some(late) = attempt.issuance.superseded_order() {
            row.restrict(late.status());
            if attempt.issuance.binding_conflict() == Some(BindingConflict::Provisional)
                || late.suspends(row.latest.as_ref().map(OrderObservation::reference))
            {
                // A different profile, an unknown state or a tighter expiry can
                // suspend even a ready revision. Require a newly authorized read.
                row.suspended_through = Some(allocated);
                row.latest = None;
            }
        }
        if let Some(observed) = attempt.issuance.order() {
            row.commit(observed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
