//! Preserve allocation order independently of handoff order and mutation certainty.

use crate::{
    AccountClaim, AttemptOrigin, Certainty, Evidence, FailureKind, JournalId, Observed,
    OperationContext, Outcome, PinBinding, Plan, ProvisionalAccountLocation,
};

use super::super::Attempt;

pub(super) struct History {
    pub(super) evidence: Evidence,
    effect: Certainty,
    limit: u32,
    pub(super) reserved: Option<PinBinding>,
}

impl History {
    pub(super) fn new(op: &OperationContext<'_>, effect: Certainty) -> Self {
        Self {
            evidence: Evidence::local(op),
            effect,
            limit: op.attempt_limit,
            reserved: None,
        }
    }

    pub(super) fn credit(&self) -> Result<(), FailureKind> {
        self.available(1)
    }

    // Before emit, the current POST has no debit in the history yet.
    pub(super) fn can_retry(&self) -> bool {
        self.available(2).is_ok()
    }

    fn available(&self, needed: u32) -> Result<(), FailureKind> {
        let spent = self
            .evidence
            .attempts
            .iter()
            .filter(|a| a.dispatched())
            .count();
        if u32::try_from(spent).is_ok_and(|spent| self.limit.saturating_sub(spent) >= needed) {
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
        if let Some(discrepancy) = attempt.summary.issuance.binding_conflict() {
            self.evidence.binding_conflict = Some(discrepancy);
        }
        *row = attempt.summary;
        Ok(())
    }

    // RFC 8555 §§7.3 and 7.3.1. A successful lookup requires 200. Only a pinned
    // registration attempt may also contribute a 201. This is comparison evidence
    // even after a lost observation acknowledgment, never independent read authority.
    pub(super) fn retain_account_location(&mut self, claim: &AccountClaim) {
        let Some(row) = self.evidence.decisive_attempt() else {
            return;
        };
        if let (Some((scope, target)), Some(journal)) =
            (row.account_location(), self.evidence.journal)
        {
            self.evidence.provisional_account = Some(ProvisionalAccountLocation::observed(
                scope,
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
