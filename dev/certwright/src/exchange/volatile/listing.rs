//! Order search accounting for one isolated account (design §10.4). A successful
//! candidate read cannot insert into the order table or grant a submission permission.

use std::{collections::BTreeMap, time::Duration};

use crate::{
    AdapterError, AdapterResult, AttemptId, Deferral, Digest, FailureKind, Issuance, ListCursor,
    Plan, RecordId, Settlement,
};

#[derive(Default)]
pub(super) struct Searches(BTreeMap<RecordId, Search>);

struct Search {
    cursor: ListCursor,
    used: u32,
    page: Option<AttemptId>,
    inspecting: BTreeMap<Digest, AttemptId>,
}

fn busy() -> FailureKind {
    Deferral::new(Duration::from_secs(1)).map_or(FailureKind::PolicyDenied, FailureKind::Deferred)
}

impl Search {
    fn check(&self, plan: &Plan) -> Result<(), FailureKind> {
        if Some(self.cursor.budget()) != plan.listing() {
            return Err(FailureKind::PolicyDenied);
        }
        if self.used >= self.cursor.budget().attempt_limit() {
            return Err(FailureKind::BudgetExhausted);
        }
        // A nonce child must still have a current parent. It has no independent right
        // to advance the cursor or mark an inspection as started.
        match plan.issuance.as_ref().map(|plan| &plan.action) {
            Some(Issuance::ListOrders(page)) => {
                if !self.cursor.same_state(page.before()) || self.cursor.next() != Some(page.url())
                {
                    return Err(FailureKind::BindingMismatch);
                }
                if self.page.is_some() {
                    return Err(busy());
                }
            }
            Some(Issuance::InspectOrder(candidate)) => {
                if !self.cursor.candidates().contains(&candidate.digest())
                    || candidate.source().root() != self.cursor.root()
                {
                    return Err(FailureKind::BindingMismatch);
                }
                if self.inspecting.contains_key(&candidate.digest()) {
                    return Err(busy());
                }
            }
            _ => return Err(FailureKind::PolicyDenied),
        }
        Ok(())
    }
}

impl Searches {
    pub(super) fn admit(&mut self, plan: &Plan) -> Result<(), FailureKind> {
        if let Some(Issuance::ListOrders(page)) = plan.issuance()
            && page.before().pages().is_empty()
        {
            self.0
                .entry(page.before().budget().search())
                .or_insert_with(|| Search {
                    cursor: page.before().clone(),
                    page: None,
                    used: 0,
                    inspecting: BTreeMap::new(),
                });
        }
        self.check(plan)
    }

    pub(super) fn check(&self, plan: &Plan) -> Result<(), FailureKind> {
        if let Some(budget) = plan.listing() {
            self.0
                .get(&budget.search())
                .ok_or(FailureKind::PolicyDenied)?
                .check(plan)?;
        }
        Ok(())
    }

    pub(super) fn record(&mut self, plan: &Plan) -> AdapterResult<()> {
        if let Some(budget) = plan.listing() {
            let search = self
                .0
                .get_mut(&budget.search())
                .ok_or(AdapterError::Failed)?;
            search.used = search.used.checked_add(1).ok_or(AdapterError::Failed)?;
            match plan.issuance() {
                Some(Issuance::ListOrders(_)) => search.page = Some(plan.attempt()),
                Some(Issuance::InspectOrder(candidate)) => {
                    search.inspecting.insert(candidate.digest(), plan.attempt());
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, settlement: &Settlement<'_>) -> AdapterResult<()> {
        let plan = settlement.plan();
        let Some(budget) = plan.listing() else {
            return Ok(());
        };
        let search = self
            .0
            .get_mut(&budget.search())
            .ok_or(AdapterError::Failed)?;
        let attempt = settlement.attempt();
        // Design §§10.2 and 10.4. A settled HTTP error cannot deliver a page or
        // candidate. The journal enforces its hold separately from read ownership.
        let failed_read = attempt.headers_recorded
            && matches!(attempt.status, Some(400..=599))
            && !settlement.may_have_lost_hold();
        let closed = !attempt.handed_off()
            || failed_read
            || attempt.body_bytes.is_some()
            || attempt.rejection.is_some_and(|r| r.acknowledged);
        match plan.issuance() {
            Some(Issuance::ListOrders(_)) => {
                if search.page != Some(attempt.id) {
                    return Err(AdapterError::Failed);
                }
                if let Some(page) = attempt.issuance.page() {
                    search.cursor = page.cursor().clone();
                }
                if closed {
                    search.page = None;
                }
            }
            Some(Issuance::InspectOrder(candidate)) => {
                if search.inspecting.get(&candidate.digest()) != Some(&attempt.id) {
                    return Err(AdapterError::Failed);
                }
                if closed {
                    search.inspecting.remove(&candidate.digest());
                }
            }
            _ => {}
        }
        Ok(())
    }
}
