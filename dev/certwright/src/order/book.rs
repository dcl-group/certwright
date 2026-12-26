//! Withdraw stale local views without holding a lock across signing, a commit or I/O.
//! An authoritative observer must also coordinate all processes and uncommitted attempts.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use crate::{AccountReference, DnsName, DnsNames, FailureKind, account::AccountGuard};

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
    #[cfg(feature = "mtc")]
    poll_origins: Arc<crate::certificate::PollOrigins>,
    #[cfg(feature = "mtc")]
    paths: Option<Arc<()>>,
    // Comparison baseline only. A slower response may tighten these restrictions
    // without publishing a revision or renewing the permission in current.
    known: OrderReference,
    current: Arc<()>,
    revision: u64,
    quarantined: bool,
}

impl Entry {
    // Carry forward all positive bindings and the strongest status restriction.
    // These private constraints can never be returned as an observed snapshot.
    fn retain(&mut self, late: &Arc<OrderDetails>) {
        if late.suspends(Some(&self.known)) {
            self.current = Arc::new(());
        }
        let cutoff = self
            .known
            .known_expiry
            .into_iter()
            .chain(late.expires())
            .min();
        self.retain_bindings(late);
        self.known.known_expiry = cutoff;
    }

    fn retain_bindings(&mut self, late: &Arc<OrderDetails>) {
        let Some(current) = self.known.details() else {
            self.known = self.known.clone().bound(Arc::clone(late));
            self.current = Arc::new(());
            return;
        };
        if late.status().accepts_later(current.status())
            && (current.certificate.is_some() || late.certificate.is_none())
            && (current.not_before.is_some() || late.not_before.is_none())
            && (current.not_after.is_some() || late.not_after.is_none())
        {
            return;
        }
        let mut baseline = current.clone();
        if !late.status().accepts_later(current.status()) {
            self.current = Arc::new(());
            if current.status().accepts_later(late.status()) {
                baseline.status = late.status().clone();
            }
        }
        if baseline.certificate.is_none() {
            baseline.certificate.clone_from(&late.certificate);
        }
        baseline.not_before = baseline.not_before.or(late.not_before);
        baseline.not_after = baseline.not_after.or(late.not_after);
        self.known = self.known.clone().bound(baseline);
    }
}

// Design §7.2. A sibling may still be unread at approval. Learning its
// name must withdraw only the orders that do not include that name.
#[derive(Clone)]
pub(crate) enum Dependency {
    Epoch(Weak<()>),
    #[cfg(feature = "mtc")]
    Paths(Weak<()>),
    Member(Arc<OnceLock<DnsName>>, DnsNames),
}

impl Dependency {
    fn live(&self) -> bool {
        match self {
            Self::Epoch(epoch) => epoch.strong_count() != 0,
            #[cfg(feature = "mtc")]
            Self::Paths(epoch) => epoch.strong_count() != 0,
            Self::Member(binding, names) => binding.get().is_none_or(|name| names.contains(name)),
        }
    }
}

/// An in-process observation cannot outlive a new observation, its account or its client.
#[derive(Clone)]
pub(crate) struct Guard {
    owner: Weak<()>,
    account: AccountGuard,
    order: Weak<()>,
    dependencies: Option<Arc<[Dependency]>>,
}

impl Guard {
    pub(crate) fn live(&self) -> bool {
        self.owner.strong_count() != 0
            && self.account.live()
            && self.order.strong_count() != 0
            && self
                .dependencies
                .as_ref()
                .is_none_or(|rows| rows.iter().all(Dependency::live))
    }

    pub(crate) fn restricted(&self, mut rows: Vec<Dependency>) -> Self {
        if let Some(prior) = &self.dependencies {
            rows.extend_from_slice(prior);
        }
        Self {
            dependencies: Some(rows.into()),
            ..self.clone()
        }
    }

    // A still-live certificate borrowed from a download plan can already have
    // a path constraint. Replace only that generation, retaining every other guard.
    #[cfg(feature = "mtc")]
    pub(crate) fn with_path_epoch(&self, epoch: Weak<()>) -> Self {
        let mut rows = vec![Dependency::Paths(epoch)];
        if let Some(prior) = &self.dependencies {
            rows.extend(
                prior
                    .iter()
                    .filter(|row| !matches!(row, Dependency::Paths(_)))
                    .cloned(),
            );
        }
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

// A proposed rebind owns a private timer table. Holding the prior sample alive
// cannot prolong any earlier path permission.
#[cfg(feature = "mtc")]
pub(crate) struct PathRebind {
    prior: Arc<crate::certificate::PollOrigins>,
    pub(crate) origins: crate::certificate::PollOrigins,
    pub(crate) epoch: Arc<()>,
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

    #[cfg(feature = "mtc")]
    pub(crate) fn path_epoch(&self, guard: &Guard) -> Result<Weak<()>, FailureKind> {
        let mut table = self.table()?;
        self.current(guard)?;
        let row = table.by_guard(guard)?;
        Ok(Arc::downgrade(row.paths.get_or_insert_with(Arc::default)))
    }

    #[cfg(feature = "mtc")]
    pub(crate) fn prepare_paths(&self, guard: &Guard) -> Result<PathRebind, FailureKind> {
        let mut table = self.table()?;
        self.current(guard)?;
        let prior = Arc::clone(&table.by_guard(guard)?.poll_origins);
        drop(table);
        Ok(PathRebind {
            origins: (*prior).clone(),
            prior,
            epoch: Arc::new(()),
        })
    }

    // Publish the order's path generation and its timing origins together. A 202
    // or another rebind during reconstruction must win over the stale snapshot.
    #[cfg(feature = "mtc")]
    pub(crate) fn install_paths(&self, guard: &Guard, next: PathRebind) -> Result<(), FailureKind> {
        let mut table = self.table()?;
        self.current(guard)?;
        let row = table.by_guard(guard)?;
        if !Arc::ptr_eq(&row.poll_origins, &next.prior) {
            return Err(FailureKind::BindingMismatch);
        }
        row.poll_origins = Arc::new(next.origins);
        row.paths = Some(next.epoch);
        Ok(())
    }

    // Keep timing data on its order row. No clock or external callback runs under
    // this lock and no temporary strong reference can extend the order permission.
    #[cfg(feature = "mtc")]
    pub(crate) fn poll_origin(
        &self,
        guard: &Guard,
        target: &crate::Target,
        attempt: ObservationId,
        sample: crate::certificate::PollOrigin,
        budget: crate::CollectionBudget,
    ) -> Result<Arc<crate::certificate::PollClock>, FailureKind> {
        let mut table = self.table()?;
        self.current(guard)?;
        let row = table.by_guard(guard)?;
        Arc::make_mut(&mut row.poll_origins).observe(target, attempt, sample, budget)
    }

    #[cfg(feature = "mtc")]
    pub(crate) fn commit_poll(
        &self,
        guard: &Guard,
        schedule: &crate::PollSchedule,
    ) -> Result<(), FailureKind> {
        let mut table = self.table()?;
        self.current(guard)?;
        let row = table.by_guard(guard)?;
        Arc::make_mut(&mut row.poll_origins).confirm(schedule)
    }

    pub(super) fn begin(
        &self,
        known: &OrderReference,
        account: &AccountGuard,
    ) -> Result<(Guard, OrderReference), FailureKind> {
        let mut table = self.table()?;
        let row = table.entry(known)?;
        // Keep the comparison fields and their permission from one observation.
        // An older saved Location can lack the current immutable fields.
        Ok((self.guard(row, account), row.known.clone()))
    }

    /// Retain the checked coordinates once. A competing later observation must be compared
    /// with the same trusted record, even if the caller presents the earlier Location again.
    pub(super) fn publish(
        &self,
        known: &OrderReference,
        expected: Option<&Guard>,
        account: &AccountGuard,
        details: &Arc<OrderDetails>,
        checked: Result<(), Change>,
    ) -> Result<(u64, Guard, OrderReference), Change> {
        // A checked order can establish restrictions even if the client may
        // not follow one of its links. Other unusable creations have no row.
        let denied = matches!(checked, Err(Change::Local(FailureKind::PolicyDenied)));
        if let Err(change) = checked
            && ((expected.is_none() && !denied)
                || matches!(change, Change::Conflict(BindingConflict::Confirmed)))
        {
            return Err(change);
        }
        let mut table = self.table().map_err(Change::Local)?;
        let row = table.entry(known).map_err(Change::Local)?;
        if row
            .known
            .details()
            .is_some_and(|prior| prior.concurrent_conflict(details))
        {
            return Err(Change::Conflict(BindingConflict::Confirmed));
        }
        if !denied {
            checked?;
        }
        // A concurrent reply can add fields without publishing a revision.
        // Confirmed omissions against the starting basis were checked above.
        // Keep a newly learned field for subsequent reads, without requiring
        // an already outstanding response to echo it (design §§7.2 and 16.18).
        let prior = row.known.details();
        let profile_changed =
            prior.is_some_and(|old| old.selected_profile() != details.selected_profile());
        if denied
            || !account.live()
            || expected.is_some_and(|guard| !guard.matches(&self.guard(row, account)))
            || prior.is_some_and(|old| old.compare(details).is_err())
        {
            if profile_changed {
                // Both observations may have started before the first default
                // was known. No permission survives conflicting selections.
                row.current = Arc::new(());
            }
            row.retain(details);
            let reason = if denied {
                FailureKind::PolicyDenied
            } else {
                FailureKind::BindingMismatch
            };
            return Err(Change::Unpublished {
                profile_changed,
                reason,
            });
        }
        row.revision = row
            .revision
            .checked_add(1)
            .ok_or(Change::Local(FailureKind::BudgetExhausted))?;
        row.current = Arc::new(());
        // A caller can still hold an older provisional reference. Carry the
        // latest checked deadline even if this ready response omits expires.
        row.known.known_expiry = row.known.known_expiry.or(known.known_expiry);
        row.known = row.known.clone().bound(Arc::clone(details));
        Ok((row.revision, self.guard(row, account), row.known.clone()))
    }

    // Before reporting a confirmed conflict to the observer, invalidate every retained
    // local permission. Never resurrect it if the external acknowledgment is lost.
    pub(crate) fn withdraw(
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

#[derive(Clone, Copy)]
pub(super) enum Change {
    Unpublished {
        profile_changed: bool,
        reason: FailureKind,
    },
    Conflict(BindingConflict),
    Local(FailureKind),
}

impl Table {
    #[cfg(feature = "mtc")]
    fn by_guard(&mut self, guard: &Guard) -> Result<&mut Entry, FailureKind> {
        self.entries
            .iter_mut()
            .find(|row| guard.order.ptr_eq(&Arc::downgrade(&row.current)))
            .ok_or(FailureKind::BindingMismatch)
    }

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
            if row.quarantined || !row.known.same_resource(reference) {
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
            #[cfg(feature = "mtc")]
            poll_origins: Arc::default(),
            #[cfg(feature = "mtc")]
            paths: None,
            known: reference.clone(),
            current: Arc::new(()),
            revision: 0,
            quarantined: false,
        });
        self.entries.last_mut().ok_or(FailureKind::Observer)
    }
}
