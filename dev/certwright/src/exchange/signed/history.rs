//! Preserve allocation order independently of handoff order and mutation certainty.

use crate::{
    AttemptOrigin, Certainty, Evidence, FailureKind, JournalId, Observed, OperationContext,
    Outcome, Plan,
};

use super::super::Attempt;

pub(super) struct History {
    pub(super) evidence: Evidence,
    effect: Certainty,
    limit: u32,
}

impl History {
    pub(super) fn new(op: &OperationContext<'_>, effect: Certainty) -> Self {
        Self {
            evidence: Evidence::local(op),
            effect,
            limit: op.attempt_limit,
        }
    }

    pub(super) fn credit(&self) -> Result<(), FailureKind> {
        let spent = self
            .evidence
            .attempts
            .iter()
            .filter(|a| a.dispatched())
            .count();
        if u32::try_from(spent).is_ok_and(|spent| spent < self.limit) {
            Ok(())
        } else {
            Err(FailureKind::BudgetExhausted)
        }
    }

    // Reject a repeated attempt ID rather than issuing a close against an ambiguous allocation.
    // The operator locates ambiguous acknowledgments by the operation and journal.
    pub(super) fn begin(
        &mut self,
        journal: JournalId,
        plan: &Plan,
        effect: Certainty,
    ) -> Result<Attempt, FailureKind> {
        if plan.journal() != journal
            || self
                .evidence
                .attempts
                .iter()
                .any(|a| a.id == plan.attempt())
        {
            return Err(FailureKind::Observer);
        }
        let attempt = Attempt::new(plan, effect);
        self.evidence.journal = Some(journal);
        self.evidence.attempts.push(attempt.summary.clone());
        if !matches!(plan.origin(), AttemptOrigin::NonceFor(_)) {
            self.evidence.decisive = Some(plan.attempt());
        }
        Ok(attempt)
    }

    pub(super) fn end(&mut self, attempt: Attempt, decisive: bool) -> Result<(), FailureKind> {
        let id = attempt.summary.id;
        let row = self
            .evidence
            .attempts
            .iter_mut()
            .find(|row| row.id == id)
            .ok_or(FailureKind::Observer)?;
        if attempt.summary.parent.is_none()
            && (attempt.summary.effect != Certainty::Unsent || self.effect != Certainty::Rejected)
        {
            self.effect = attempt.summary.effect;
        }
        if decisive {
            self.evidence.decisive = Some(id);
        }
        *row = attempt.summary;
        Ok(())
    }

    // RFC 8555 §§7.3 and 7.3.1. A successful lookup requires 200. Only a pinned
    // registration attempt may also contribute a 201. This is comparison evidence
    // even after a lost observation acknowledgment, never independent read authority.
    pub(super) fn retain_account_location(&mut self, claim: &crate::AccountClaim) {
        let Some(row) = self.evidence.decisive_attempt() else {
            return;
        };
        let (Some(crate::Receipt::Headers(head)), Some(journal)) =
            (&row.metadata, self.evidence.journal)
        else {
            return;
        };
        if row.parent.is_none()
            && row.purpose == crate::Purpose::NewAccount
            && row.method == crate::Method::Post
            && (head.status() == 200 || (head.status() == 201 && row.pin.is_some()))
            && let Some(target) = head.info().location_target()
        {
            self.evidence.provisional_account = Some(crate::ProvisionalAccountLocation::observed(
                head.scope(),
                claim,
                self.evidence.operation,
                journal,
                row.id,
                target,
            ));
        }
    }

    pub(super) fn finish<R>(
        mut self,
        op: &OperationContext<'_>,
        result: Result<R, FailureKind>,
    ) -> Outcome<R> {
        self.evidence.sample_stop(op);
        match result {
            Ok(value) => Ok(Observed {
                value,
                evidence: self.evidence,
            }),
            Err(kind) => {
                let mut failure = self.evidence.failure(kind);
                failure.effect = self.effect;
                Err(failure)
            }
        }
    }
}
