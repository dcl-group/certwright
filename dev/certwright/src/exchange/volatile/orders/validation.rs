//! Authorization commits and challenge exclusivity in one isolated account.
//! Design §§7.2, 7.3 and 10.3. Never persist an approval or token.

use std::time::SystemTime;

use crate::{
    AttemptId, AuthorizationRef, AuthorizationStatus, ChallengeRef, ChallengeStatus, FailureKind,
    Issuance, ObservationId, OrderObservation, Target,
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
    read: ObservationId,
    pending: Option<Target>,
    valid: bool,
    terminal: bool,
    suspended: bool,
    expires: Option<SystemTime>,
}

impl Authorization {
    fn blocks(&self, plan: &Plan) -> bool {
        // The plan's deadline must include every known sibling cutoff.
        self.terminal
            || self.suspended
            || self
                .expires
                .is_some_and(|end| plan.expires_at().is_none_or(|cutoff| cutoff > end))
    }
}

impl Validation {
    fn begin(&mut self, plan: &Plan, reference: &AuthorizationRef) -> Result<(), FailureKind> {
        let fresh = Authorization {
            url: reference.url().clone(),
            read: ObservationId::new(plan.journal(), plan.attempt()),
            pending: None,
            valid: false,
            terminal: false,
            suspended: false,
            expires: None,
        };
        if let Some(row) = self.observed.iter_mut().find(|row| row.url == fresh.url) {
            *row = Authorization {
                terminal: row.terminal,
                suspended: row.suspended,
                expires: row.expires,
                ..fresh
            };
        } else {
            self.observed
                .try_reserve(1)
                .map_err(|_| FailureKind::BudgetExhausted)?;
            self.observed.push(fresh);
        }
        Ok(())
    }

    // A delayed response must not erase a newer authorization observation.
    pub(super) fn withdraw(&mut self, read: ObservationId) {
        if let Some(row) = self.observed.iter_mut().find(|row| row.read == read) {
            row.pending = None;
        }
    }

    fn selected(&self, challenge: &ChallengeRef) -> Result<(), FailureKind> {
        let parent = challenge.authorization_observation();
        if self.observed.iter().any(|row| {
            row.url == *parent.url()
                && row.read == parent.observed_by()
                && row.pending.as_ref() == Some(challenge.url())
        }) {
            Ok(())
        } else {
            Err(FailureKind::BindingMismatch)
        }
    }

    // RFC 8555 §7.1.6 and design §7.2. A terminal sibling rules out
    // validation work, while reconciliation reads stay independent.
    fn trigger(&self, plan: &Plan, challenge: &ChallengeRef) -> Result<(), FailureKind> {
        self.selected(challenge)?;
        let order = challenge.authorization().order();
        if self
            .observed
            .iter()
            .any(|row| row.blocks(plan) && order.details().authorizations().contains(&row.url))
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }

    fn ready(&self, plan: &Plan, order: &OrderObservation) -> Result<(), FailureKind> {
        if self.observed.iter().any(|row| {
            (!row.valid || row.blocks(plan)) && order.details().authorizations().contains(&row.url)
        }) {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }

    pub(super) fn admit(&mut self, plan: &Plan) -> Result<(), FailureKind> {
        match plan.issuance() {
            Some(Issuance::ReadAuthorization(reference)) => self.begin(plan, reference),
            Some(Issuance::ReadChallenge(reference)) => self.selected(reference),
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
                self.triggers.push((
                    plan.target().clone(),
                    Owner {
                        attempt: plan.attempt(),
                        recorded: false,
                    },
                ));
                Ok(())
            }
            Some(Issuance::Finalize { order, .. }) => self.ready(plan, order.observation()),
            _ => Ok(()),
        }
    }

    pub(super) fn check(&self, plan: &Plan) -> Result<(), FailureKind> {
        match plan.issuance() {
            Some(Issuance::ReadChallenge(reference)) => self.selected(reference),
            Some(Issuance::Acknowledge(proof)) => {
                self.trigger(plan, proof.challenge())?;
                if self.triggers.iter().any(|(target, owner)| {
                    target == plan.target() && owner.attempt == plan.attempt() && !owner.recorded
                }) {
                    Ok(())
                } else {
                    Err(FailureKind::PolicyDenied)
                }
            }
            Some(Issuance::Finalize { order, .. }) => self.ready(plan, order.observation()),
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
            row.terminal |= facts.stops_issuance();
            if row.read == facts.observed_by() {
                row.valid = facts.status() == &AuthorizationStatus::Valid;
                row.suspended = facts.suspends_issuance();
                row.expires = facts.expires().or(row.expires);
            }
            if row.read == facts.observed_by() && facts.status() == &AuthorizationStatus::Pending {
                row.pending = facts
                    .challenges()
                    .iter()
                    .find(|c| {
                        c.challenge_type() == "dns-01" && c.status() != &ChallengeStatus::Invalid
                    })
                    .map(|c| c.url().clone());
            }
        } else if let Some(Issuance::ReadAuthorization(reference)) = settlement.plan().issuance()
            && attempt.status == Some(200)
            && attempt.stage == crate::Stage::BodyComplete
            && let Some(row) = self
                .observed
                .iter_mut()
                .find(|row| row.url == *reference.url() && row.read.attempt() == attempt.id)
        {
            row.suspended = true;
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
                row.terminal |= challenge.details().status() == &ChallengeStatus::Invalid;
                row.suspended |= row.read == challenge.authorization()
                    && matches!(challenge.details().status(), ChallengeStatus::Unknown(_));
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
