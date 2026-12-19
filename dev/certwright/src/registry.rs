//! Account and certificate key separation across journaled attempts (design §§5.3–5.5).

use std::{error::Error, fmt, future::Future};

use crate::{Deferral, FailureKind, RegistryId, Scope};

// Even the public parts of keys, role assignments, store identities and targets are sensitive.
macro_rules! redacted {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    };
}

mod binding;
mod claim;
mod isolated;

pub use binding::{
    ExclusionWitness, Finalization, PinBinding, PinIntent, PinPurpose, ReleaseKind, ReleaseProof,
};
pub use claim::{AccountClaim, AccountRole};
pub use isolated::IsolatedRegistry;

/// A bounded inventory failure. Keep the underlying storage error private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RegistryError {
    /// Authoritative history excludes this key or claim from the requested use.
    KeyConflict,
    /// The inventory or the history needed to decide is unavailable.
    Unavailable,
    /// A binding changed, a witness is stale or a proof does not match.
    InvalidBinding,
}

impl RegistryError {
    /// Category for the client. A failed check can never establish absence.
    #[must_use]
    pub const fn failure_kind(&self) -> FailureKind {
        match self {
            Self::KeyConflict => FailureKind::KeyConflict,
            Self::Unavailable | Self::InvalidBinding => FailureKind::Registry,
        }
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::KeyConflict => "key use conflicts with the inventory",
            Self::Unavailable => "key inventory unavailable",
            Self::InvalidBinding => "invalid key reservation binding",
        })
    }
}

impl Error for RegistryError {}

/// An inventory decision with no storage-specific error source.
pub type RegistryResult<T> = Result<T, RegistryError>;

/// Outcome of an attempt's key check before admission. Neither branch authorizes a send.
#[derive(Eq, PartialEq)]
#[non_exhaustive]
pub enum PinReservation {
    /// The registry committed the permanent role and this attempt's individual pin.
    Pinned(ExclusionWitness),
    /// Temporary contention. Fence and close this allocation before reporting the delay.
    Deferred(Deferral),
}

redacted!(PinReservation);

/// The caller's trusted inventory of account and certificate keys.
///
/// Use one permanent role per canonical public key across every provider and worker. Retain
/// the fingerprint and its version even after failure, retirement or purge. Check all retained
/// versions atomically during migration. An unknown history blocks import. A known account
/// without a verified URL can be provisioned as [`AccountRole::UnlocatedExisting`] for lookup.
///
/// Bind the inventory to its authorized journals. Compare the entire [`PinBinding`] and current
/// scope, including generation. Persist the role, attempt and pin atomically before reporting
/// success. Validate again at dispatch in the debit transaction, or verify a durable pin that
/// cannot expire or be revoked while dispatch is possible or unresolved. Only the observer
/// can grant a permit, coordinate the order revision and fence a dispatch.
///
/// # Cancellation
///
/// Return promptly and keep transactions independent of network I/O. Each commit has its own
/// timeout. Dropping a future or losing a reply can leave committed state. Recover by the
/// authenticated journal and attempt, fence stale workers and close each unresolved binding
/// with matching evidence. Never infer a release from elapsed time or a missing witness.
/// [`IsolatedRegistry`] is limited to a fresh inventory in one process.
pub trait Registry: Send + Sync {
    /// Stable identity of this inventory, available without I/O.
    fn namespace(&self) -> RegistryId;

    /// Read an existing role without changing it, enrolling a key or reserving a pin.
    /// Check [`AccountRole::lookup_target`] before lookup, including after a prior miss.
    ///
    /// # Errors
    ///
    /// Return [`RegistryError::KeyConflict`] for a missing, foreign, leaf or purged role.
    /// Return [`RegistryError::Unavailable`] if the history cannot be established.
    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send;

    /// For explicit registration only, establish the pending role and pin this exact attempt.
    /// An identical active request returns its witness. Defer another live owner. A fresh
    /// eligible attempt after a settled rejection and release needs a new witness.
    ///
    /// # Errors
    ///
    /// Reject a closed or changed binding first with [`RegistryError::InvalidBinding`].
    /// Otherwise reject a leaf, foreign claim, imported, confirmed, retired or purged account
    /// with [`RegistryError::KeyConflict`]. Fail closed if storage is unavailable.
    fn reserve_account_key(
        &self,
        claim: &AccountClaim,
        binding: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send;

    /// Check the confirmed account and reserve the approved leaf for this exact CSR and order.
    /// Repeat an identical active binding idempotently. Keep compatible pins independent.
    /// Cross-order reuse requires explicit selection and authorization for each order.
    ///
    /// # Errors
    ///
    /// Any account history for the leaf is a [`RegistryError::KeyConflict`]. Reject closed
    /// or changed bindings. Return [`RegistryError::Unavailable`] on incomplete history.
    fn pin_csr_exclusion(
        &self,
        binding: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send;

    /// Recheck the live pin ID, complete binding and current eligibility after nonce work
    /// and signing. This check gives no authority to dispatch.
    ///
    /// # Errors
    ///
    /// Reject missing, foreign, closed or changed witnesses and any unprovable reservation.
    fn revalidate_pin(
        &self,
        witness: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send;

    /// Authenticate this journal's transaction and close only its exact attempt. Remember
    /// a fence even if it arrives before the reservation. Preserve every permanent role.
    /// Replaying an identical release succeeds without affecting a new owner.
    ///
    /// # Errors
    ///
    /// Reject inconsistent evidence, including a different binding under the same ID.
    /// A lost acknowledgment requires reconciliation before further work.
    fn release_pin(
        &self,
        binding: &PinBinding,
        proof: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send;
}

#[cfg(test)]
mod tests;
