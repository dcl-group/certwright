//! A client can withdraw existing views before the caller commits a new account observation.
//! The authoritative journal and inventory remain responsible for cross-worker decisions.

use std::sync::{Arc, Mutex, Weak};

use crate::{AccountClaim, FailureKind, Target};

use super::AccountStatus;

// Design §6.2. Keep the first association and any conflict for the client's lifetime.
// An old handle must never become valid through a cache eviction or pointer reuse.
const MAX_CLAIMS: usize = 1_024;

#[derive(Default)]
pub(crate) struct AccountBook(Mutex<Vec<Entry>>);

struct Entry {
    claim: AccountClaim,
    url: Option<Target>,
    current: Arc<()>,
    quarantine: bool,
}

#[derive(Clone)]
pub(crate) struct AccountGuard(Weak<()>);

impl AccountGuard {
    pub(crate) fn live(&self) -> bool {
        self.0.strong_count() != 0
    }

    fn matches(&self, entry: &Entry) -> bool {
        self.0.ptr_eq(&Arc::downgrade(&entry.current))
    }
}

impl AccountBook {
    /// Recheck a read confirmation locally before rebuilding stored path references.
    pub(crate) fn current_confirmation(
        &self,
        confirmed: &super::Confirmed,
    ) -> Result<AccountGuard, FailureKind> {
        let reference = confirmed.as_unconfirmed().reference();
        self.begin(
            reference.claim(),
            Some(reference.url()),
            Some(confirmed.revocation.guard()),
        )
    }

    /// Capture authority before the first await. The client remains the only strong owner.
    pub(super) fn begin(
        &self,
        claim: &AccountClaim,
        url: Option<&Target>,
        required: Option<&AccountGuard>,
    ) -> Result<AccountGuard, FailureKind> {
        let mut entries = self.0.lock().map_err(|_| FailureKind::Observer)?;
        if let Some(entry) = entries.iter().find(|e| e.claim == *claim) {
            if entry.quarantine
                || required.is_some_and(|guard| !guard.matches(entry))
                || entry
                    .url
                    .as_ref()
                    .zip(url)
                    .is_some_and(|(known, proposed)| known != proposed)
            {
                return Err(FailureKind::BindingMismatch);
            }
            return Ok(AccountGuard(Arc::downgrade(&entry.current)));
        }
        if required.is_some() {
            return Err(FailureKind::BindingMismatch);
        }
        if entries.len() >= MAX_CLAIMS {
            // A refused local request need not occupy a slot forever. Under this lock
            // only a still-live weak handle could create another one. Preserve all
            // observed locations, quarantines and calls that might still receive a reply.
            entries.retain(|entry| {
                entry.url.is_some() || entry.quarantine || Arc::weak_count(&entry.current) != 0
            });
            if entries.len() >= MAX_CLAIMS {
                return Err(FailureKind::BudgetExhausted);
            }
        }
        entries
            .try_reserve(1)
            .map_err(|_| FailureKind::BudgetExhausted)?;
        let current = Arc::new(());
        let guard = AccountGuard(Arc::downgrade(&current));
        entries.push(Entry {
            claim: claim.clone(),
            url: None,
            current,
            quarantine: false,
        });
        Ok(guard)
    }

    /// Keep a comparison even when an observation callback or body read never finishes.
    /// This grants no status, credential proof, role or signing authority.
    pub(crate) fn remember(&self, claim: &AccountClaim, url: &Target) -> Result<(), FailureKind> {
        let mut entries = self.0.lock().map_err(|_| FailureKind::Observer)?;
        let entry = entries
            .iter_mut()
            .find(|e| e.claim == *claim)
            .ok_or(FailureKind::BindingMismatch)?;
        entry.compare(url)
    }

    /// Withdraw every view on a binding conflict. Only a separate, reconciled client
    /// configuration can admit a quarantined claim again.
    pub(super) fn conflict(&self, claim: &AccountClaim) -> FailureKind {
        let Ok(mut entries) = self.0.lock() else {
            return FailureKind::Observer;
        };
        if let Some(entry) = entries.iter_mut().find(|e| e.claim == *claim) {
            entry.quarantine();
        }
        FailureKind::BindingMismatch
    }

    /// A late successful observation from a superseded generation cannot restore authority.
    /// Apply adverse evidence even if delivery or the later journal settlement is lost.
    pub(super) fn observe(
        &self,
        claim: &AccountClaim,
        guard: &AccountGuard,
        url: &Target,
        status: &AccountStatus,
    ) -> Result<(), FailureKind> {
        let mut entries = self.0.lock().map_err(|_| FailureKind::Observer)?;
        let entry = entries
            .iter_mut()
            .find(|e| e.claim == *claim)
            .ok_or(FailureKind::BindingMismatch)?;
        entry.compare(url)?;
        if !guard.matches(entry) {
            // A superseded call cannot grant authority. A definitive terminal status
            // still withdraws every view, even after an intervening unknown status.
            if matches!(status, AccountStatus::Deactivated | AccountStatus::Revoked) {
                entry.quarantine();
            }
            return Err(FailureKind::BindingMismatch);
        }
        match status {
            AccountStatus::Valid => {}
            AccountStatus::Unknown(_) => entry.current = Arc::new(()),
            // RFC 8555 §§7.1.6 and 7.3.6. A disabled account cannot authorize further POSTs.
            AccountStatus::Deactivated | AccountStatus::Revoked => entry.quarantine(),
        }
        Ok(())
    }
}

impl Entry {
    fn compare(&mut self, url: &Target) -> Result<(), FailureKind> {
        if self.quarantine || self.url.as_ref().is_some_and(|known| known != url) {
            self.quarantine();
            return Err(FailureKind::BindingMismatch);
        }
        self.url.get_or_insert_with(|| url.clone());
        Ok(())
    }

    fn quarantine(&mut self) {
        if !self.quarantine {
            self.quarantine = true;
            self.current = Arc::new(());
        }
    }
}

#[cfg(test)]
mod tests;
