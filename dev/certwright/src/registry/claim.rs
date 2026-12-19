//! Stable account identity and read-only inventory roles (design §§3.1, 5.3 and 6.2).

use crate::{AccountId, DirectoryUrl, KeyFingerprint, ProviderId, RegistryId, Scope, Target};

use super::{RegistryError, RegistryResult};

/// Stable identity of a dedicated account key in one inventory.
///
/// The claim survives a policy generation change. The registry must independently authorize
/// the current [`Scope`] on every use. Protect all fields, including the fingerprint version,
/// in storage. Constructing a claim proves neither ownership nor a prior account role.
#[derive(Clone, Eq, PartialEq)]
pub struct AccountClaim {
    registry: RegistryId,
    provider: ProviderId,
    directory: DirectoryUrl,
    account: AccountId,
    fingerprint: KeyFingerprint,
}

redacted!(AccountClaim);

impl AccountClaim {
    /// Names one account using the provider and exact directory from the supplied scope.
    /// Use the canonical public key fingerprint, never the JWK thumbprint (design §5.4).
    #[must_use]
    pub fn new(
        registry: RegistryId,
        scope: &Scope,
        account: AccountId,
        fingerprint: KeyFingerprint,
    ) -> Self {
        Self {
            registry,
            provider: scope.provider(),
            directory: scope.directory().clone(),
            account,
            fingerprint,
        }
    }

    /// The inventory that must enforce both account and leaf exclusions.
    #[must_use]
    pub const fn registry(&self) -> RegistryId {
        self.registry
    }

    /// Stable provider identity, independent of the directory host.
    #[must_use]
    pub const fn provider(&self) -> ProviderId {
        self.provider
    }

    /// Exact configured directory, including its original query spelling.
    #[must_use]
    pub const fn directory(&self) -> &DirectoryUrl {
        &self.directory
    }

    /// Caller-assigned identity for this account, including while registration is pending.
    #[must_use]
    pub const fn account(&self) -> AccountId {
        self.account
    }

    /// Versioned identity of the account's canonical public key.
    #[must_use]
    pub const fn fingerprint(&self) -> KeyFingerprint {
        self.fingerprint
    }

    pub(super) fn check_scope(&self, scope: &Scope) -> RegistryResult<()> {
        if self.provider != scope.provider() || &self.directory != scope.directory() {
            return Err(RegistryError::KeyConflict);
        }
        Ok(())
    }
}

/// A trusted inventory's observation of an existing claim. Read it again on every attempt.
///
/// Only a validated registration or lookup hit can establish the first account URL. A lookup
/// miss never permits reclassification. A purged account remains excluded from certificate use
/// and yields [`RegistryError::KeyConflict`] on a role query.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccountRole {
    /// The original key is reserved for a pending registration and its recovery.
    Pending,
    /// A caller imported a known account with trusted key history and no trusted URL.
    /// Only original-key lookup is eligible, even after a miss.
    UnlocatedExisting,
    /// The exact confirmed account URL. Remote status and policy still apply.
    Active(Target),
    /// The locally retired account URL, eligible only for authorized revocation work.
    Retired(Target),
}

redacted!(AccountRole);

impl AccountRole {
    /// The exact URL a successful original-key lookup must match, if already known.
    /// The lookup itself always targets the directory's registration endpoint.
    ///
    /// # Errors
    ///
    /// A retired account cannot perform ordinary lookup.
    pub fn lookup_target(&self) -> RegistryResult<Option<&Target>> {
        match self {
            Self::Pending | Self::UnlocatedExisting => Ok(None),
            Self::Active(account) => Ok(Some(account)),
            Self::Retired(_) => Err(RegistryError::KeyConflict),
        }
    }

    /// The confirmed URL to compare before ordinary account-bound requests.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::KeyConflict`] unless this role is active.
    pub fn active_target(&self) -> RegistryResult<&Target> {
        match self {
            Self::Active(account) => Ok(account),
            Self::Pending | Self::UnlocatedExisting | Self::Retired(_) => {
                Err(RegistryError::KeyConflict)
            }
        }
    }
}
