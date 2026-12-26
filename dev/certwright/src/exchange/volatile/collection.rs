//! Design §8.3. All accounting changes share the dispatch or settlement transaction.
//! Only a signed path dispatch consumes a distinct target slot. Keep failed visits.

use std::{collections::BTreeMap, time::Duration};

use crate::{
    AdapterError, AdapterResult, AttemptId, CollectionBudget, Deferral, Digest, Download,
    FailureKind, Formats, ObservationId, Plan, Purpose, RecordId, Settlement, Target,
};

#[derive(Default)]
pub(super) struct Collections(BTreeMap<RecordId, Collection>);

struct Collection {
    grant: CollectionBudget,
    creation: ObservationId,
    target: Target,
    formats: Formats,
    visits: Vec<Visit>,
    credit: Credit,
}

// The live edges belong to the successful source observations. The journal
// remembers their exact fetch identities independently of the caller's handles.
struct Visit {
    target: Target,
    state: State,
}

enum State {
    Active(AttemptId),
    Interrupted,
    Completed(
        ObservationId,
        Digest,
        Option<crate::certificate::Publication>,
    ),
    Failed,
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
            visits: Vec::with_capacity(request.budget().path_limit()),
            credit: Credit::default(),
        }
    }

    fn state(&self, target: &Target) -> Option<&State> {
        self.visits
            .iter()
            .find(|row| &row.target == target)
            .map(|row| &row.state)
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
        {
            return Err(FailureKind::PolicyDenied);
        }
        if let Some(path) = request.path()
            && (self.formats == Formats::LocalPebble
                || !matches!(self.state(&self.target), Some(State::Completed(id, _, None))
                    if *id == path.primary_attempt())
                || !matches!(self.state(path.source_metadata().target()),
                    Some(State::Completed(id, digest, publication))
                    if *id == path.source_attempt() && *digest == path.source_digest()
                        && publication.as_ref().is_none_or(|value| !value.rejected())))
        {
            return Err(FailureKind::BindingMismatch);
        }
        let target = request.target();
        match plan.purpose() {
            Purpose::Download if plan.target() == target => {}
            Purpose::NewNonce => {}
            _ => return Err(FailureKind::PolicyDenied),
        }
        match self.state(target) {
            Some(State::Active(_)) => return Err(busy()),
            // A rejected edge spent its original credit. Only a separately admitted
            // visit can proceed, with the remaining budget and the same slot.
            Some(State::Completed(_, _, Some(publication))) if publication.rejected() => {}
            Some(State::Interrupted | State::Completed(..)) => {
                return Err(FailureKind::PolicyDenied);
            }
            None if self.visits.len() >= self.grant.path_limit() => {
                return Err(FailureKind::BudgetExhausted);
            }
            Some(State::Failed) | None => {}
        }
        Ok(self.credit.remaining(&self.grant)?.min(plan.body_limit()))
    }
}

impl Collections {
    pub(super) fn admit(&mut self, plan: &Plan) -> Result<(), FailureKind> {
        // Only the original primary can establish a grant. A nonce child or
        // alternate must find the same preexisting, authenticated ledger.
        if let Some(request) = plan.download()
            && request.path().is_none()
            && plan.purpose() == Purpose::Download
        {
            self.0
                .entry(request.budget().collection())
                .or_insert_with(|| Collection::new(request));
        }
        self.allowance(plan).map(drop)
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
                let state = State::Active(plan.attempt());
                if let Some(row) = item
                    .visits
                    .iter_mut()
                    .find(|row| &row.target == plan.target())
                {
                    row.state = state;
                } else {
                    item.visits.push(Visit {
                        target: plan.target().clone(),
                        state,
                    });
                }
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
            let completion = if plan.purpose() == Purpose::Download {
                let row = item
                    .visits
                    .iter_mut()
                    .find(|row| {
                        &row.target == plan.target()
                            && matches!(row.state, State::Active(id) if id == plan.attempt())
                    })
                    .ok_or(AdapterError::Failed)?;
                let facts = &settlement.attempt().issuance;
                if let Some(path) = request.path()
                    && settlement.attempt().handed_off()
                {
                    // Cancellation, expiry or loss can occur after this transaction.
                    path.withhold_until_delivery()
                        .map_err(|_| AdapterError::Failed)?;
                }
                let state = match (request.path(), facts.primary(), facts.alternate()) {
                    (Some(_), _, _)
                        if settlement.attempt().handed_off()
                            && matches!(
                                settlement.failure(),
                                Some(FailureKind::Cancelled | FailureKind::Deadline)
                            ) =>
                    {
                        State::Interrupted
                    }
                    (None, Some(primary), None) => {
                        State::Completed(primary.observed_by(), primary.digest(), None)
                    }
                    (Some(_), None, Some(path)) => State::Completed(
                        path.observed_by(),
                        path.digest(),
                        Some(path.publication()),
                    ),
                    (_, None, None) => State::Failed,
                    _ => return Err(AdapterError::Failed),
                };
                Some((row, state))
            } else {
                None
            };
            item.credit.settle(
                &item.grant,
                settlement.body_limit(),
                settlement.body_charge(),
            )?;
            if let Some((row, state)) = completion {
                row.state = state;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
