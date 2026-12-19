//! Withdraw stale local views without holding a lock across signing, a commit or I/O.
//! An authoritative observer must also coordinate all processes and uncommitted attempts.

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use crate::{AccountReference, FailureKind, account::AccountGuard};

use super::{BindingConflict, ObservationId, OrderDetails, OrderReference};

// Separate from the bounded observer ledger. Never evict a live lineage or a quarantine.
const CAPACITY: usize = 1_024;

#[derive(Default)]
pub(crate) struct OrderBook {
    owner: Arc<()>,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    entries: Vec<Entry>,
    conflicts: Vec<ObservationId>,
    blocked: bool,
}

struct Entry {
    known: OrderReference,
    current: Arc<()>,
    revision: u64,
    quarantined: bool,
}

/// An in-process observation cannot outlive a new observation, its account or its client.
#[derive(Clone)]
pub(crate) struct Guard {
    owner: Weak<()>,
    account: AccountGuard,
    order: Weak<()>,
    dependencies: Option<Arc<[Weak<()>]>>,
}

impl Guard {
    pub(crate) fn live(&self) -> bool {
        self.owner.strong_count() != 0
            && self.account.live()
            && self.order.strong_count() != 0
            && self
                .dependencies
                .as_ref()
                .is_none_or(|rows| rows.iter().all(|epoch| epoch.strong_count() != 0))
    }

    pub(crate) fn restricted(&self, rows: Vec<Weak<()>>) -> Self {
        Self {
            dependencies: Some(rows.into()),
            ..self.clone()
        }
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.order.ptr_eq(&other.order) && self.live() && other.live()
    }
}

pub(crate) fn same_account(a: &AccountReference, b: &AccountReference) -> bool {
    a.scope() == b.scope() && a.claim() == b.claim() && a.url() == b.url()
}

impl OrderBook {
    fn table(&self) -> Result<MutexGuard<'_, Table>, FailureKind> {
        let table = self.table.lock().map_err(|_| FailureKind::Observer)?;
        if table.blocked {
            return Err(FailureKind::BudgetExhausted);
        }
        Ok(table)
    }

    fn guard(&self, row: &Entry, account: &AccountGuard) -> Guard {
        Guard {
            owner: Arc::downgrade(&self.owner),
            account: account.clone(),
            order: Arc::downgrade(&row.current),
            dependencies: None,
        }
    }

    pub(crate) fn current(&self, guard: &Guard) -> Result<(), FailureKind> {
        if guard.owner.ptr_eq(&Arc::downgrade(&self.owner)) && guard.live() {
            Ok(())
        } else {
            Err(FailureKind::BindingMismatch)
        }
    }

    pub(super) fn begin(
        &self,
        known: &OrderReference,
        account: &AccountGuard,
    ) -> Result<Guard, FailureKind> {
        let mut table = self.table()?;
        let row = table.entry(known)?;
        Ok(self.guard(row, account))
    }

    /// Retain the checked coordinates once. A competing later observation must be compared
    /// with the same trusted record, even if the caller presents the earlier Location again.
    pub(super) fn publish(
        &self,
        known: &OrderReference,
        expected: Option<&Guard>,
        account: &AccountGuard,
        details: &Arc<OrderDetails>,
    ) -> Result<(u64, Guard), Change> {
        let mut table = self.table().map_err(Change::Local)?;
        let row = table.entry(known).map_err(Change::Local)?;
        for prior in [row.known.details(), known.details()].into_iter().flatten() {
            prior.compare(details).map_err(Change::Conflict)?;
        }
        if !account.live()
            || expected.is_some_and(|guard| !guard.matches(&self.guard(row, account)))
        {
            return Err(Change::Local(FailureKind::BindingMismatch));
        }
        row.revision = row
            .revision
            .checked_add(1)
            .ok_or(Change::Local(FailureKind::BudgetExhausted))?;
        row.current = Arc::new(());
        row.known = known.clone().bound(Arc::clone(details));
        Ok((row.revision, self.guard(row, account)))
    }

    // Before reporting a confirmed conflict to the observer, invalidate every retained
    // local permission. Never resurrect it if the external acknowledgment is lost.
    pub(super) fn withdraw(
        &self,
        id: ObservationId,
        strength: BindingConflict,
    ) -> Result<(), FailureKind> {
        let mut table = self.table()?;
        let confirmed = strength == BindingConflict::Confirmed;
        if let Some(row) = table
            .entries
            .iter_mut()
            .find(|r| r.known.intent().creation() == id)
        {
            row.current = Arc::new(());
            row.quarantined |= confirmed;
        }
        if confirmed && !table.conflicts.contains(&id) {
            if table.conflicts.len() == CAPACITY || table.conflicts.try_reserve(1).is_err() {
                table.blocked = true;
                for row in &mut table.entries {
                    row.current = Arc::new(());
                }
                return Err(FailureKind::BudgetExhausted);
            }
            table.conflicts.push(id);
        }
        Ok(())
    }
}

pub(super) enum Change {
    Conflict(BindingConflict),
    Local(FailureKind),
}

impl Table {
    fn entry(&mut self, reference: &OrderReference) -> Result<&mut Entry, FailureKind> {
        let intent = reference.intent();
        if self.conflicts.contains(&intent.creation()) {
            return Err(FailureKind::BindingMismatch);
        }
        let index = self.entries.iter().position(|row| {
            row.known.intent().creation() == intent.creation() || row.known.url() == reference.url()
        });
        if let Some(index) = index {
            let row = self.entries.get_mut(index).ok_or(FailureKind::Observer)?;
            let prior = row.known.intent();
            if row.quarantined
                || row.known.url() != reference.url()
                || !same_account(prior.account(), intent.account())
                || prior.creation() != intent.creation()
                || prior.operation() != intent.operation()
                || prior.names() != intent.names()
                || prior.requested_profile() != intent.requested_profile()
            {
                return Err(FailureKind::BindingMismatch);
            }
            return Ok(row);
        }
        if self.entries.len() >= CAPACITY {
            return Err(FailureKind::BudgetExhausted);
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| FailureKind::BudgetExhausted)?;
        self.entries.push(Entry {
            known: reference.clone(),
            current: Arc::new(()),
            revision: 0,
            quarantined: false,
        });
        self.entries.last_mut().ok_or(FailureKind::Observer)
    }
}
