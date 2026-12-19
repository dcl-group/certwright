//! Preserve allocation order independently of handoff order and mutation certainty.

use crate::{
    AttemptOrigin, Certainty, Evidence, FailureKind, JournalId, Observed, OperationContext,
    Outcome, Plan, Problem,
};

use super::super::Attempt;

pub(super) struct History {
    pub(super) evidence: Evidence,
    problem: Option<Problem>,
    effect: Certainty,
    limit: u32,
}

impl History {
    pub(super) fn new(op: &OperationContext<'_>, effect: Certainty) -> Self {
        Self {
            evidence: Evidence::local(op),
            problem: None,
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
            self.problem = None;
        }
        Ok(attempt)
    }

    pub(super) fn end(&mut self, attempt: Attempt, child_failed: bool) -> Result<(), FailureKind> {
        let id = attempt.summary.id;
        let row = self
            .evidence
            .attempts
            .iter_mut()
            .find(|row| row.id == id)
            .ok_or(FailureKind::Observer)?;
        if attempt.summary.parent.is_none() {
            if attempt.summary.effect != Certainty::Unsent || self.effect != Certainty::Rejected {
                self.effect = attempt.summary.effect;
            }
        } else if child_failed {
            self.evidence.decisive = Some(id);
        }
        if self.evidence.decisive == Some(id) {
            self.problem = attempt.problem;
        }
        *row = attempt.summary;
        Ok(())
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
                let mut failure = self.evidence.failure(kind, self.problem);
                failure.effect = self.effect;
                Err(failure)
            }
        }
    }
}
