//! Authorization commits and challenge exclusivity in one isolated account.
//! Design §§7.2, 7.3 and 10.3. Never persist an approval or token.

use crate::{
    AttemptId, AuthorizationRef, AuthorizationStatus, ChallengeRef, ChallengeStatus, DnsName,
    FailureKind, Issuance, ObservationId, OrderObservation, Target,
    validation::{AuthorizationExpiry, ValidationWindow},
};

use super::{Owner, Plan, Settlement, competing};

#[derive(Default)]
pub(super) struct Validation {
    // At most one entry per admitted read or trigger. The parent ledger bounds both.
    observed: Vec<Authorization>,
    triggers: Vec<(Target, Owner)>,
}

struct Authorization {
    url: Target,
    name: Option<DnsName>,
    read: Option<ObservationId>,
    pending: Option<Target>,
    valid: bool,
    terminal: bool,
    suspended: bool,
    expiry: AuthorizationExpiry,
    window: ValidationWindow,
}

// Inspect the journal separately from the client's preflight in the in-memory tests.
#[cfg(test)]
impl crate::VolatileObserver {
    pub(in crate::exchange) fn member_for_test(
        &self,
        url: &Target,
    ) -> Option<(bool, Option<std::time::SystemTime>, bool)> {
        let ledger = self.ledger().ok()?;
        let row = ledger
            .orders
            .validation
            .observed
            .iter()
            .find(|row| row.url == *url)?;
        Some((row.suspended, row.expiry.known(), row.pending.is_some()))
    }
}

impl Authorization {
    // Nothing already outstanding can clear a newly observed ambiguity.
    fn suspend(&mut self) {
        self.read = None;
        self.pending = None;
        self.valid = false;
        self.suspended = true;
        self.window = ValidationWindow::default();
    }

    fn stop(&mut self) {
        self.terminal = true;
        self.window = ValidationWindow::default();
    }

    fn blocks(&self, plan: &Plan, order: &OrderObservation) -> bool {
        // Check the whole name, including the wildcard, against this order.
        // The plan's deadline must include each required member's cutoff.
        self.terminal
            || self.suspended
            || self
                .name
                .as_ref()
                .is_some_and(|name| !order.reference().intent().names().contains(name))
            || self
                .expiry
                .known()
                .is_some_and(|end| plan.expires_at().is_none_or(|cutoff| cutoff > end))
    }
}

impl Validation {
    fn begin(&mut self, plan: &Plan, reference: &AuthorizationRef) -> Result<(), FailureKind> {
        // The observer checked the live guard under this same ledger lock.
        let read = Some(ObservationId::new(plan.journal(), plan.attempt()));
        if let Some(row) = self
            .observed
            .iter_mut()
            .find(|row| &row.url == reference.url())
        {
            row.read = read;
            row.pending = None;
            row.valid = false;
            row.expiry.begin();
        } else {
            self.observed
                .try_reserve(1)
                .map_err(|_| FailureKind::BudgetExhausted)?;
            self.observed.push(Authorization {
                url: reference.url().clone(),
                name: None,
                read,
                pending: None,
                valid: false,
                terminal: false,
                suspended: false,
                expiry: AuthorizationExpiry::default(),
                window: ValidationWindow::default(),
            });
        }
        Ok(())
    }

    // A delayed response must not erase a newer authorization observation.
    pub(super) fn withdraw(&mut self, read: ObservationId) {
        if let Some(row) = self.observed.iter_mut().find(|row| row.read == Some(read)) {
            row.pending = None;
        }
    }

    fn selected(&self, plan: &Plan, challenge: &ChallengeRef) -> Result<(), FailureKind> {
        let parent = challenge.authorization_observation();
        if self.observed.iter().any(|row| {
            row.url == *parent.url()
                && row.read == Some(parent.observed_by())
                && row.pending.as_ref() == Some(challenge.url())
                && !row.blocks(plan, challenge.authorization().order())
        }) {
            Ok(())
        } else {
            Err(FailureKind::BindingMismatch)
        }
    }

    // RFC 8555 §7.1.6 and design §7.2. A terminal sibling rules out
    // validation work, while reconciliation reads stay independent.
    fn trigger(&self, plan: &Plan, challenge: &ChallengeRef) -> Result<(), FailureKind> {
        self.selected(plan, challenge)?;
        let order = challenge.authorization().order();
        if self.observed.iter().any(|row| {
            order.details().authorizations().contains(&row.url) && row.blocks(plan, order)
        }) {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }

    fn ready(&self, plan: &Plan, order: &OrderObservation) -> Result<(), FailureKind> {
        if self.observed.iter().any(|row| {
            order.details().authorizations().contains(&row.url)
                && (!row.valid || row.blocks(plan, order))
        }) {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }

    // Keep an admitted plan subject to the journal's own settlement order
    // through handoff. A currently unread sibling has no pending settlement
    // until its first admission, which creates the row before decoding.
    fn protect(&mut self, plan: &Plan, members: &[Target]) -> Result<(), FailureKind> {
        let guard = plan
            .issuance
            .as_ref()
            .and_then(|issue| issue.guard.as_ref())
            .ok_or(FailureKind::BindingMismatch)?;
        let mut epochs = Vec::new();
        epochs
            .try_reserve_exact(members.len())
            .map_err(|_| FailureKind::BudgetExhausted)?;
        for row in &mut self.observed {
            if members.contains(&row.url) {
                let until = plan.expires_at().ok_or(FailureKind::BindingMismatch)?;
                epochs.push(row.window.protect(until));
            }
        }
        guard.bind_admission(epochs)
    }

    pub(super) fn admit(&mut self, plan: &Plan) -> Result<(), FailureKind> {
        match plan.issuance() {
            Some(
                Issuance::ReadAuthorization(reference) | Issuance::InspectAuthorization(reference),
            ) => self.begin(plan, reference),
            Some(Issuance::ReadChallenge(reference)) => {
                self.selected(plan, reference)?;
                self.protect(plan, std::slice::from_ref(reference.authorization().url()))
            }
            Some(Issuance::Acknowledge(proof)) => {
                self.trigger(plan, proof.challenge())?;
                if let Some((_, owner)) = self
                    .triggers
                    .iter()
                    .find(|(target, _)| target == plan.target())
                {
                    return Err(if owner.recorded {
                        FailureKind::PolicyDenied
                    } else {
                        competing()
                    });
                }
                self.triggers
                    .try_reserve(1)
                    .map_err(|_| FailureKind::BudgetExhausted)?;
                self.protect(
                    plan,
                    proof
                        .challenge()
                        .authorization()
                        .order()
                        .details()
                        .authorizations(),
                )?;
                self.triggers.push((
                    plan.target().clone(),
                    Owner {
                        attempt: plan.attempt(),
                        recorded: false,
                    },
                ));
                Ok(())
            }
            Some(Issuance::Finalize { order, .. }) => {
                self.ready(plan, order.observation())?;
                self.protect(plan, order.observation().details().authorizations())
            }
            _ => Ok(()),
        }
    }

    pub(super) fn check(
        &self,
        plan: &Plan,
        attempt: AttemptId,
        action: &Issuance,
    ) -> Result<(), FailureKind> {
        match action {
            Issuance::ReadAuthorization(reference) | Issuance::InspectAuthorization(reference) => {
                let read = ObservationId::new(plan.journal(), attempt);
                if self
                    .observed
                    .iter()
                    .any(|row| row.url == *reference.url() && row.read == Some(read))
                {
                    Ok(())
                } else {
                    Err(FailureKind::BindingMismatch)
                }
            }
            Issuance::ReadChallenge(reference) => self.selected(plan, reference),
            Issuance::Acknowledge(proof) => {
                self.trigger(plan, proof.challenge())?;
                if self.triggers.iter().any(|(target, owner)| {
                    target == proof.challenge().url() && owner.attempt == attempt && !owner.recorded
                }) {
                    Ok(())
                } else {
                    Err(FailureKind::PolicyDenied)
                }
            }
            Issuance::Finalize { order, .. } => self.ready(plan, order.observation()),
            _ => Ok(()),
        }
    }

    pub(super) fn record(&mut self, id: AttemptId) {
        if let Some((_, owner)) = self
            .triggers
            .iter_mut()
            .find(|(_, owner)| owner.attempt == id)
        {
            owner.recorded = true;
        }
    }

    pub(super) fn fence(&mut self, id: AttemptId) {
        self.triggers
            .retain(|(_, owner)| owner.attempt != id || owner.recorded);
    }

    pub(super) fn finish(&mut self, settlement: &Settlement<'_>) {
        let attempt = settlement.attempt();
        if let Some(facts) = attempt.issuance.authorization()
            && let Some(row) = self.observed.iter_mut().find(|row| &row.url == facts.url())
        {
            let name = row.name.get_or_insert_with(|| facts.name().clone());
            if *name != *facts.name() || facts.stops_issuance() {
                row.stop();
            }
            // Inspection and a refused challenge route can only narrow eligibility.
            // A checked body alone does not establish a successful active refresh.
            let suspended = facts.suspends_issuance();
            let current = !suspended
                && attempt.stage == crate::Stage::Validated
                && row.read == Some(facts.observed_by())
                && matches!(
                    settlement.plan().issuance(),
                    Some(Issuance::ReadAuthorization(_))
                );
            if let Some(end) = facts.expires() {
                let effective = row.expiry.observe(current, end);
                row.window.restrict(effective);
            }
            if suspended {
                row.suspend();
            } else if current {
                row.valid = facts.status() == &AuthorizationStatus::Valid;
                row.suspended = false;
            }
            if current && !row.suspended && facts.status() == &AuthorizationStatus::Pending {
                row.pending = facts
                    .pending_dns()
                    .filter(|c| c.status() != &ChallengeStatus::Invalid)
                    .map(|c| c.url().clone());
            }
        } else if let Some(
            Issuance::ReadAuthorization(reference) | Issuance::InspectAuthorization(reference),
        ) = settlement.plan().issuance()
            && attempt.status == Some(200)
            && attempt.stage == crate::Stage::BodyComplete
            && let Some(row) = self
                .observed
                .iter_mut()
                .find(|row| row.url == *reference.url())
        {
            row.suspend();
        }
        if let Some(challenge) = attempt.issuance.challenge() {
            let parent = match settlement.plan().issuance() {
                Some(Issuance::ReadChallenge(reference)) => Some(reference.authorization()),
                Some(Issuance::Acknowledge(proof)) => Some(proof.challenge().authorization()),
                _ => None,
            };
            if let Some(parent) = parent
                && let Some(row) = self
                    .observed
                    .iter_mut()
                    .find(|row| &row.url == parent.url())
            {
                if challenge.details().status() == &ChallengeStatus::Invalid {
                    row.stop();
                }
                if matches!(challenge.details().status(), ChallengeStatus::Unknown(_)) {
                    row.suspend();
                }
            }
        }
        // An independent host can reconcile with both reads plus evidence that excludes a
        // delayed effect. This isolated observer has no such proof. Never release on silence.
        if !attempt.handed_off() || attempt.rejection.is_some_and(|r| r.acknowledged) {
            self.triggers
                .retain(|(_, owner)| owner.attempt != attempt.id);
        }
    }
}
