//! Design §8.3. All accounting changes share the dispatch or settlement transaction.
//! Only the ordinary primary is executable. Nonce children never consume a path slot.

use std::{collections::BTreeMap, time::Duration};

use crate::{
    AdapterError, AdapterResult, AttemptId, CollectionBudget, Deferral, Download, FailureKind,
    Formats, ObservationId, Plan, Purpose, RecordId, Settlement, Target,
};

#[derive(Default)]
pub(super) struct Collections(BTreeMap<RecordId, Collection>);

struct Collection {
    grant: CollectionBudget,
    creation: ObservationId,
    target: Target,
    formats: Formats,
    active: Option<AttemptId>,
    completed: bool,
    path_used: bool,
    credit: Credit,
}

fn busy() -> FailureKind {
    Deferral::new(Duration::from_secs(1)).map_or(FailureKind::PolicyDenied, FailureKind::Deferred)
}

#[derive(Default)]
struct Credit {
    attempts: u32,
    spent: usize,
    held: usize,
}

impl Credit {
    fn remaining(&self, grant: &CollectionBudget) -> Result<usize, FailureKind> {
        if self.attempts >= grant.attempt_limit() || self.spent >= grant.byte_limit() {
            return Err(FailureKind::BudgetExhausted);
        }
        let bytes = grant
            .byte_limit()
            .checked_sub(self.spent)
            .ok_or(FailureKind::Observer)?;
        if bytes == self.held {
            return Err(busy());
        }
        bytes.checked_sub(self.held).ok_or(FailureKind::Observer)
    }

    fn debit(&mut self, grant: &CollectionBudget, reservation: usize) -> AdapterResult<()> {
        if self.remaining(grant).map_err(|_| AdapterError::Failed)? < reservation {
            return Err(AdapterError::Failed);
        }
        // Both additions were checked against positive, finite limits by remaining.
        let attempts = self.attempts.checked_add(1).ok_or(AdapterError::Failed)?;
        self.held = self
            .held
            .checked_add(reservation)
            .ok_or(AdapterError::Failed)?;
        self.attempts = attempts;
        Ok(())
    }

    fn settle(
        &mut self,
        grant: &CollectionBudget,
        reserved: usize,
        charged: usize,
    ) -> AdapterResult<()> {
        if charged > reserved || self.held < reserved {
            return Err(AdapterError::Failed);
        }
        self.spent = self
            .spent
            .checked_add(charged)
            .filter(|sum| *sum <= grant.byte_limit())
            .ok_or(AdapterError::Failed)?;
        self.held = self
            .held
            .checked_sub(reserved)
            .ok_or(AdapterError::Failed)?;
        Ok(())
    }
}

impl Collection {
    fn new(request: &Download) -> Self {
        Self {
            grant: *request.budget(),
            creation: request
                .certificate()
                .order()
                .reference()
                .intent()
                .creation(),
            target: request.certificate().url().clone(),
            formats: request.formats(),
            active: None,
            completed: false,
            path_used: false,
            credit: Credit::default(),
        }
    }

    fn allowance(&self, request: &Download, plan: &Plan) -> Result<usize, FailureKind> {
        if request.budget() != &self.grant
            || self.formats != request.formats()
            || self.target != *request.certificate().url()
            || self.creation
                != request
                    .certificate()
                    .order()
                    .reference()
                    .intent()
                    .creation()
            || self.completed
        {
            return Err(FailureKind::PolicyDenied);
        }
        if self.active.is_some() {
            return Err(busy());
        }
        if plan.purpose() == Purpose::Download {
            if plan.target() != &self.target || (!self.path_used && self.grant.path_limit() == 0) {
                return Err(FailureKind::PolicyDenied);
            }
        } else if plan.purpose() != Purpose::NewNonce {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(self.credit.remaining(&self.grant)?.min(plan.body_limit()))
    }
}

impl Collections {
    pub(super) fn admit(&mut self, plan: &Plan) -> Result<(), FailureKind> {
        if let Some(request) = plan.download() {
            self.0
                .entry(request.budget().collection())
                .or_insert_with(|| Collection::new(request))
                .allowance(request, plan)?;
        }
        Ok(())
    }

    pub(super) fn allowance(&self, plan: &Plan) -> Result<usize, FailureKind> {
        let Some(request) = plan.download() else {
            return Ok(plan.body_limit());
        };
        self.0
            .get(&request.budget().collection())
            .ok_or(FailureKind::PolicyDenied)?
            .allowance(request, plan)
    }

    pub(super) fn record(&mut self, plan: &Plan, reserved: usize) -> AdapterResult<()> {
        if let Some(request) = plan.download() {
            let item = self
                .0
                .get_mut(&request.budget().collection())
                .ok_or(AdapterError::Failed)?;
            item.credit.debit(&item.grant, reserved)?;
            if plan.purpose() == Purpose::Download {
                item.active = Some(plan.attempt());
                item.path_used = true;
            }
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, settlement: &Settlement<'_>) -> AdapterResult<()> {
        let plan = settlement.plan();
        if let Some(request) = plan.download() {
            let item = self
                .0
                .get_mut(&request.budget().collection())
                .ok_or(AdapterError::Failed)?;
            if plan.purpose() == Purpose::Download && item.active != Some(plan.attempt()) {
                return Err(AdapterError::Failed);
            }
            item.credit.settle(
                &item.grant,
                settlement.body_limit(),
                settlement.body_charge(),
            )?;
            if plan.purpose() == Purpose::Download {
                item.active = None;
                item.completed = settlement.attempt().issuance.primary().is_some();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
