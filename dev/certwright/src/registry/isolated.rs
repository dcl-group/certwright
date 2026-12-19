//! A bounded single-account inventory. Every state transition fits in one critical section.

use std::sync::{Mutex, MutexGuard, OnceLock, TryLockError};

use crate::{AttemptId, Deferral, JournalId, KeyFingerprint, PinId, RegistryId, Scope, Target};

use super::{
    AccountClaim, AccountRole, ExclusionWitness, PinBinding, PinPurpose, PinReservation, Registry,
    RegistryError, RegistryResult, ReleaseKind, ReleaseProof,
};

// Match the one-shot observer's operation ceiling. Retain every row, including early fences.
const MAX_ATTEMPTS: usize = 1_024;

/// One fresh account candidate, one authorized journal and one immutable provider configuration.
///
/// A first explicit registration establishes the pending role. Lookup cannot create it. All workers
/// must share this instance. Never import existing keys, use a second inventory for the same keys
/// or rebuild this instance to recover from process loss. Use a caller-maintained [`Registry`]
/// when history, authorizations or recovery span processes.
///
/// This inventory retains at most 1,024 attempt bindings, including refusals and early fences.
/// It never evicts a role or reuses a closed ID. Exhaustion blocks new work. Operations complete
/// synchronously on the first poll, without background cleanup. A lost reply requires the caller
/// to reconcile with the trusted journal. A pin cannot authorize an automatic retry or a write.
///
/// ```
/// use std::time::Duration;
/// use certwright::{
///     AccountClaim, AccountId, Deferral, DirectoryUrl, IsolatedRegistry, JournalId, KeyFingerprint,
///     Limits, ProviderId, Registry, RegistryId, Scope,
/// };
///
/// let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(10))?;
/// let directory = DirectoryUrl::new("https://ca.example/directory", &limits)?;
/// let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
/// let registry = RegistryId::new([2; 16])?;
/// let journal = JournalId::new([3; 16])?;
/// // Synthetic fingerprint. Use the validated account key's fingerprint in an application.
/// let claim = AccountClaim::new(registry, &scope, AccountId::new([4; 16])?,
///                               KeyFingerprint::from_v1([5; 32]));
/// let delay = Deferral::new(Duration::from_secs(1))?;
/// let inventory = IsolatedRegistry::new(scope, claim, journal, delay)?;
/// assert_eq!(inventory.namespace(), registry);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct IsolatedRegistry {
    scope: Scope,
    claim: AccountClaim,
    journal: JournalId,
    deferral: Deferral,
    inventory: Mutex<Inventory>,
    linked: OnceLock<()>,
}

redacted!(IsolatedRegistry);

// Only the built-in journal takes this guard. Do not retain it across callbacks or suspension.
pub(crate) struct CheckedRole<'a> {
    _inventory: MutexGuard<'a, Inventory>,
}

#[derive(Default)]
struct Inventory {
    role: Role,
    // These fingerprints survive release even if the CSR never reaches the CA.
    leaves: Vec<KeyFingerprint>,
    attempts: Vec<Entry>,
}

#[derive(Default)]
enum Role {
    #[default]
    Fresh,
    Known(AccountRole),
    Purged,
}

struct Entry {
    binding: PinBinding,
    phase: Phase,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Pinned(PinId),
    Deferred,
    Denied(RegistryError),
    Closed(ReleaseKind),
}

impl Inventory {
    fn role(&self) -> RegistryResult<&AccountRole> {
        match &self.role {
            Role::Known(role) => Ok(role),
            Role::Fresh | Role::Purged => Err(RegistryError::KeyConflict),
        }
    }

    fn eligible(&self, binding: &PinBinding) -> bool {
        let intent = binding.intent();
        match intent.purpose() {
            PinPurpose::Register(_) => {
                matches!(self.role, Role::Fresh | Role::Known(AccountRole::Pending))
                    && !self.leaves.contains(&intent.claim().fingerprint())
            }
            PinPurpose::Finalize(request) => {
                matches!(&self.role, Role::Known(AccountRole::Active(url)) if url == request.account())
                    && request.leaf_fingerprint() != intent.claim().fingerprint()
            }
        }
    }

    fn entry(&self, journal: JournalId, attempt: AttemptId) -> Option<&Entry> {
        self.attempts
            .iter()
            .find(|row| row.binding.journal() == journal && row.binding.attempt() == attempt)
    }

    fn phase(&self, binding: &PinBinding) -> RegistryResult<Option<Phase>> {
        match self.entry(binding.journal(), binding.attempt()) {
            Some(row) if row.binding != *binding => Err(RegistryError::InvalidBinding),
            row => Ok(row.map(|entry| entry.phase)),
        }
    }

    fn registering(&self) -> bool {
        self.attempts.iter().any(|row| {
            matches!(row.phase, Phase::Pinned(_))
                && matches!(row.binding.intent().purpose(), PinPurpose::Register(_))
        })
    }

    // Only the journal can establish definitive rejection and reserve a successor. Check that
    // this store actually closed the corresponding pin for that same submission first.
    fn check_retry(&self, binding: &PinBinding) -> RegistryResult<()> {
        let PinPurpose::Finalize(request) = binding.intent().purpose() else {
            return Ok(());
        };
        let Some(predecessor) = request.retry_of() else {
            return Ok(());
        };
        let previous = self
            .entry(binding.journal(), predecessor)
            .filter(|row| row.phase == Phase::Closed(ReleaseKind::Settled))
            .ok_or(RegistryError::InvalidBinding)?;
        let prior = previous.binding.intent();
        if prior.operation() != binding.intent().operation()
            || !matches!(prior.purpose(), PinPurpose::Finalize(old) if request.same_submission(old))
        {
            return Err(RegistryError::InvalidBinding);
        }
        Ok(())
    }

    fn record(&mut self, binding: &PinBinding, phase: Phase) -> RegistryResult<()> {
        if self.attempts.len() >= MAX_ATTEMPTS {
            return Err(RegistryError::Unavailable);
        }
        self.attempts
            .try_reserve(1)
            .map_err(|_| RegistryError::Unavailable)?;
        self.attempts.push(Entry {
            binding: binding.clone(),
            phase,
        });
        Ok(())
    }

    fn pin(&mut self, binding: &PinBinding) -> RegistryResult<PinReservation> {
        let next = self
            .attempts
            .len()
            .checked_add(1)
            .and_then(|n| u128::try_from(n).ok())
            .ok_or(RegistryError::Unavailable)?;
        let pin = PinId::new(next.to_be_bytes()).map_err(|_| RegistryError::Unavailable)?;

        // Reserve storage before publishing either half of the atomic role and pin transition.
        let leaf = match binding.intent().purpose() {
            PinPurpose::Register(_) => None,
            PinPurpose::Finalize(request) => {
                let key = request.leaf_fingerprint();
                if self.leaves.contains(&key) {
                    None
                } else {
                    self.leaves
                        .try_reserve(1)
                        .map_err(|_| RegistryError::Unavailable)?;
                    Some(key)
                }
            }
        };
        self.record(binding, Phase::Pinned(pin))?;
        if let Some(key) = leaf {
            self.leaves.push(key);
        } else if matches!(self.role, Role::Fresh) {
            self.role = Role::Known(AccountRole::Pending);
        }
        Ok(PinReservation::Pinned(binding.witness(pin)))
    }

    fn close(&mut self, binding: &PinBinding, kind: ReleaseKind) -> RegistryResult<()> {
        let Some(row) = self.attempts.iter_mut().find(|row| {
            row.binding.journal() == binding.journal() && row.binding.attempt() == binding.attempt()
        }) else {
            // A fence can win the race with a delayed reservation. Settlement requires a pin.
            return match kind {
                ReleaseKind::Fenced => self.record(binding, Phase::Closed(kind)),
                ReleaseKind::Settled => Err(RegistryError::InvalidBinding),
            };
        };
        if row.binding != *binding {
            return Err(RegistryError::InvalidBinding);
        }
        match row.phase {
            Phase::Closed(prior) if prior != kind => return Err(RegistryError::InvalidBinding),
            Phase::Denied(_) | Phase::Deferred if kind != ReleaseKind::Fenced => {
                return Err(RegistryError::InvalidBinding);
            }
            _ => row.phase = Phase::Closed(kind),
        }
        Ok(())
    }
}

impl IsolatedRegistry {
    /// Select a dedicated candidate for a fresh inventory. Supply distinct, never reused store
    /// IDs and a positive scheduling delay for competing registrations. No role is enrolled yet.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent provider or directory bindings and a reused store ID.
    pub fn new(
        scope: Scope,
        claim: AccountClaim,
        journal: JournalId,
        deferral: Deferral,
    ) -> RegistryResult<Self> {
        claim.check_scope(&scope)?;
        if journal.as_bytes() == claim.registry().as_bytes() {
            return Err(RegistryError::InvalidBinding);
        }
        Ok(Self {
            scope,
            claim,
            journal,
            deferral,
            inventory: Mutex::default(),
            linked: OnceLock::new(),
        })
    }

    // A second journal would lose prior debits and reuse attempt IDs even after the first drops.
    pub(crate) fn link_journal(&self) -> RegistryResult<(JournalId, Scope)> {
        self.linked
            .set(())
            .map_err(|()| RegistryError::InvalidBinding)?;
        Ok((self.journal, self.scope.clone()))
    }

    pub(crate) fn claim(&self) -> &AccountClaim {
        &self.claim
    }

    /// Keep the role and any active pin unchanged through the volatile ledger update.
    /// The caller holds the journal mutex first. Registry operations never take that mutex.
    pub(crate) fn try_guard_dispatch(
        &self,
        parent: Option<&PinBinding>,
        account: Option<&Target>,
        revocation: Option<&crate::RevocationIntent>,
        witness: Option<&ExclusionWitness>,
        child: bool,
    ) -> RegistryResult<Option<CheckedRole<'_>>> {
        let inventory = match self.inventory.try_lock() {
            Ok(inventory) => inventory,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => return Err(RegistryError::Unavailable),
        };
        if let Some(intent) = revocation {
            // Design §9.3. Never broaden the active-only rule on an ordinary account
            // operation. A nonce child must qualify under its parent's exact access.
            let issuer = intent.record().account();
            self.check_account(issuer.scope(), issuer.claim())?;
            if parent.is_some()
                || witness.is_some()
                || account != Some(issuer.url())
                || !intent.permits(inventory.role()?)
            {
                return Err(RegistryError::KeyConflict);
            }
        } else if let Some(binding) = parent {
            self.check_stores(binding)?;
            let Some(Phase::Pinned(pin)) = inventory.phase(binding)? else {
                return Err(RegistryError::InvalidBinding);
            };
            if !child && !witness.is_some_and(|w| w.binding() == binding && w.pin() == pin) {
                return Err(RegistryError::InvalidBinding);
            }
            if binding.intent().claim() != &self.claim || !inventory.eligible(binding) {
                return Err(RegistryError::KeyConflict);
            }
        } else if let Some(expected) = account {
            // A pending claim may perform a lookup, never an account-bound POST.
            // Nonce children have no KID on the wire and check this same parent binding.
            if inventory.role()?.active_target()? != expected {
                return Err(RegistryError::KeyConflict);
            }
        } else {
            inventory.role()?.lookup_target()?;
        }
        Ok(Some(CheckedRole {
            _inventory: inventory,
        }))
    }

    #[cfg(test)]
    pub(crate) fn hold_inventory_for_test(&self, work: impl FnOnce()) {
        let _guard = self.inventory().unwrap();
        work();
    }

    fn inventory(&self) -> RegistryResult<MutexGuard<'_, Inventory>> {
        self.inventory
            .lock()
            .map_err(|_| RegistryError::Unavailable)
    }

    fn check_account(&self, scope: &Scope, claim: &AccountClaim) -> RegistryResult<()> {
        if scope != &self.scope || claim != &self.claim {
            return Err(RegistryError::KeyConflict);
        }
        Ok(())
    }

    fn check_stores(&self, binding: &PinBinding) -> RegistryResult<()> {
        if binding.journal() != self.journal
            || binding.intent().registry() != self.namespace()
            || binding.intent().scope() != &self.scope
        {
            return Err(RegistryError::InvalidBinding);
        }
        Ok(())
    }

    /// Record the caller's validated hit or registration on this existing pending claim.
    /// Keep competing registrations blocked until this commit. Never supply a provisional
    /// Location. Repeating the same confirmation is harmless.
    ///
    /// # Errors
    ///
    /// Rejects a missing or foreign claim, a different URL, retirement, purge or storage failure.
    pub fn record_confirmation(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
        account: &Target,
    ) -> RegistryResult<()> {
        self.check_account(scope, claim)?;
        let mut inventory = self.inventory()?;
        match inventory.role()? {
            AccountRole::Pending => {
                inventory.role = Role::Known(AccountRole::Active(account.clone()));
                Ok(())
            }
            AccountRole::Active(known) if known == account => Ok(()),
            _ => Err(RegistryError::KeyConflict),
        }
    }

    /// Retire the existing confirmed account locally, retaining its exact URL and fingerprint.
    /// This administrative decision cannot release any outstanding pin.
    ///
    /// # Errors
    ///
    /// Rejects a foreign claim, an unconfirmed or purged account, or an unavailable inventory.
    pub fn retire(&self, scope: &Scope, claim: &AccountClaim) -> RegistryResult<()> {
        self.check_account(scope, claim)?;
        let mut inventory = self.inventory()?;
        match inventory.role()? {
            AccountRole::Active(url) => {
                inventory.role = Role::Known(AccountRole::Retired(url.clone()));
                Ok(())
            }
            AccountRole::Retired(_) => Ok(()),
            _ => Err(RegistryError::KeyConflict),
        }
    }

    /// Permanently disable a retired account. Its fingerprint and attempt history stay excluded.
    /// This change does not erase key material in caller custody or resolve outstanding attempts.
    ///
    /// # Errors
    ///
    /// Rejects a foreign claim, an account that has yet to retire or an unavailable inventory.
    pub fn purge(&self, scope: &Scope, claim: &AccountClaim) -> RegistryResult<()> {
        self.check_account(scope, claim)?;
        let mut inventory = self.inventory()?;
        if !matches!(
            inventory.role,
            Role::Known(AccountRole::Retired(_)) | Role::Purged
        ) {
            return Err(RegistryError::KeyConflict);
        }
        inventory.role = Role::Purged;
        Ok(())
    }

    fn reserve(&self, binding: &PinBinding) -> RegistryResult<PinReservation> {
        self.check_stores(binding)?;
        let mut inventory = self.inventory()?;
        let prior = inventory.phase(binding)?;
        // A changed or closed attempt is stale independently of the current role.
        // For a live attempt, eligibility still takes precedence over reusing a pin.
        match prior {
            Some(Phase::Closed(_)) => return Err(RegistryError::InvalidBinding),
            _ if binding.intent().claim() != &self.claim || !inventory.eligible(binding) => {
                if prior.is_none() {
                    inventory.record(binding, Phase::Denied(RegistryError::KeyConflict))?;
                }
                return Err(RegistryError::KeyConflict);
            }
            Some(Phase::Pinned(pin)) => return Ok(PinReservation::Pinned(binding.witness(pin))),
            Some(Phase::Deferred) => return Ok(PinReservation::Deferred(self.deferral)),
            Some(Phase::Denied(error)) => return Err(error),
            None => {}
        }
        if matches!(binding.intent().purpose(), PinPurpose::Register(_)) && inventory.registering()
        {
            inventory.record(binding, Phase::Deferred)?;
            return Ok(PinReservation::Deferred(self.deferral));
        }
        if let Err(error) = inventory.check_retry(binding) {
            // A late predecessor settlement must never promote a refused successor while
            // the journal is still committing its no-dispatch fence.
            inventory.record(binding, Phase::Denied(error))?;
            return Err(error);
        }
        inventory.pin(binding)
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "unpolled operations must never read, reserve or close a pin"
)]
impl Registry for IsolatedRegistry {
    fn namespace(&self) -> RegistryId {
        self.claim.registry()
    }

    async fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> RegistryResult<AccountRole> {
        self.check_account(scope, claim)?;
        self.inventory()?.role().cloned()
    }

    async fn reserve_account_key(
        &self,
        claim: &AccountClaim,
        binding: &PinBinding,
    ) -> RegistryResult<PinReservation> {
        if binding.intent().claim() != claim
            || !matches!(binding.intent().purpose(), PinPurpose::Register(_))
        {
            return Err(RegistryError::InvalidBinding);
        }
        self.reserve(binding)
    }

    async fn pin_csr_exclusion(&self, binding: &PinBinding) -> RegistryResult<PinReservation> {
        if !matches!(binding.intent().purpose(), PinPurpose::Finalize(_)) {
            return Err(RegistryError::InvalidBinding);
        }
        self.reserve(binding)
    }

    async fn revalidate_pin(&self, witness: &ExclusionWitness) -> RegistryResult<()> {
        let binding = witness.binding();
        self.check_stores(binding)?;
        let inventory = self.inventory()?;
        if inventory.phase(binding)? != Some(Phase::Pinned(witness.pin())) {
            return Err(RegistryError::InvalidBinding);
        }
        if !inventory.eligible(binding) {
            return Err(RegistryError::KeyConflict);
        }
        Ok(())
    }

    async fn release_pin(&self, binding: &PinBinding, proof: &ReleaseProof) -> RegistryResult<()> {
        self.check_stores(binding)?;
        if proof.binding() != binding {
            return Err(RegistryError::InvalidBinding);
        }
        self.inventory()?.close(binding, proof.kind())
    }
}
