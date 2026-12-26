//! Authentication and the result of a contact change are independent observations.

use std::{fmt, time::SystemTime};

use crate::{
    AccountRecord, Limits, ObservedContacts, RecordVersion, ResumeError, RoutingPolicy, Target,
};

use super::{AccountStatus, RevocationOnly, Unconfirmed};

/// Result of an original-key lookup (RFC 8555 §7.3.1).
#[derive(Debug)]
#[non_exhaustive]
pub enum AccountLookup {
    /// An exact account location and complete object from the issuer.
    Found(Box<AccountSnapshot>),
    /// The issuer reported absence at the time of this lookup. A prior submission
    /// might still take effect. This observation never grants permission to register.
    Absent,
}

/// The manner in which this particular account observation was obtained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccountOrigin {
    /// An original-key lookup found the account.
    Lookup,
    /// Explicit registration created the account.
    Created,
    /// The account already existed. Submitted registration fields may have been ignored.
    Existing,
    /// A signed POST-as-GET refreshed an existing binding.
    Read,
    /// The contact echo matched the requested multiset.
    Updated,
    /// The returned account is usable subject to status, but the effect remains unknown.
    /// Reconcile with a separately authorized read. Never automatically repeat this change.
    UpdateUnconfirmed(ContactDiscrepancy),
}

/// Why a successful HTTP response did not establish the contact change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContactDiscrepancy {
    /// No contact member was present.
    Missing,
    /// The observed values or their multiplicities differed.
    Different,
}

/// Observed orders directory (RFC 8555 §§7.1.2 and 7.1.2.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum ListingCapability {
    /// A checked absolute URL. Listing still requires a separate authorized operation.
    Available(Target),
    /// Local compatibility with issuers omitting the required member.
    Missing,
    /// Present but unusable under the grammar or current route policy.
    Malformed,
}

redacted!(ListingCapability);

/// An authenticated, valid account observation issued by one client.
///
/// Record the URL against the claim in the inventory before use. The client also checks
/// for later conflicting or inactive observations. The application must enforce the
/// current status across workers, and retain the original inventory and key.
#[derive(Clone)]
pub struct Confirmed {
    pub(super) revocation: RevocationOnly,
    pub(crate) listing: ListingCapability,
}

redacted!(Confirmed);

impl Confirmed {
    /// Borrows a reference for a fresh account read (RFC 8555 §6.3).
    #[must_use]
    pub const fn as_unconfirmed(&self) -> &Unconfirmed {
        self.revocation.as_unconfirmed()
    }

    /// Narrows this confirmation to issuing-account revocation (RFC 8555 §7.6).
    /// The original active role must still hold. After local retirement use
    /// [the dedicated refresh](crate::Client::read_account_for_revocation).
    #[must_use]
    pub const fn as_revocation_only(&self) -> &RevocationOnly {
        &self.revocation
    }

    /// The listing capability observed with this binding. No request is made.
    #[must_use]
    pub const fn listing(&self) -> &ListingCapability {
        &self.listing
    }
}

/// A complete observation of an account. It may describe an inactive account, an
/// unproven external association or an unconfirmed contact update.
///
/// Commit a usable binding to the same isolated inventory before using its account URL.
/// A shared store must additionally serialize this commitment with registration and policy.
///
/// ```
/// use certwright::{AccountSnapshot, Confirmed, IsolatedRegistry, RegistryError};
///
/// fn activate<'a>(
///     inventory: &IsolatedRegistry,
///     observation: &'a AccountSnapshot,
/// ) -> Result<Option<&'a Confirmed>, RegistryError> {
///     let Some(active) = observation.usable() else { return Ok(None) };
///     let account = active.as_unconfirmed().reference();
///     inventory.record_confirmation(account.scope(), account.claim(), account.url())?;
///     Ok(Some(active))
/// }
/// ```
pub struct AccountSnapshot {
    pub(super) origin: AccountOrigin,
    pub(super) status: AccountStatus,
    pub(super) contacts: Option<ObservedContacts>,
    pub(super) listing: ListingCapability,
    pub(super) reference: Unconfirmed,
    pub(super) confirmed: Option<Confirmed>,
    pub(super) observed_at: SystemTime,
}

redacted!(AccountSnapshot);

impl AccountSnapshot {
    /// How this observation was obtained, including any contact discrepancy.
    #[must_use]
    pub const fn origin(&self) -> AccountOrigin {
        self.origin
    }

    /// The exact observed status, independent of the requested operation.
    #[must_use]
    pub const fn status(&self) -> &AccountStatus {
        &self.status
    }

    /// Sensitive, inert contacts in response order. An omitted member remains absent.
    #[must_use]
    pub const fn contacts(&self) -> Option<&ObservedContacts> {
        self.contacts.as_ref()
    }

    /// Whether this account advertises a usable listing reference.
    #[must_use]
    pub const fn listing(&self) -> &ListingCapability {
        &self.listing
    }

    /// The checked binding for a future refresh or protected record.
    #[must_use]
    pub const fn reference(&self) -> &Unconfirmed {
        &self.reference
    }

    /// Borrows the live, client-local confirmation if status and association permit.
    /// The active inventory role is separately required at the time of use.
    #[must_use]
    pub fn usable(&self) -> Option<&Confirmed> {
        self.confirmed
            .as_ref()
            .filter(|state| state.revocation.guard().live())
    }

    /// UTC at receipt of this attempt's response headers.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Projects this observation into a protected account record (design §10.1).
    /// Omit unusable listing metadata and all contact and credential material.
    ///
    /// # Errors
    ///
    /// Returns the same scope, route, time and storage errors as [`AccountRecord::new`].
    pub fn record(
        &self,
        version: RecordVersion,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<AccountRecord, ResumeError> {
        AccountRecord::new(
            version,
            self.reference.reference(),
            self.observed_at,
            self.status.as_str(),
            self.listing_url(),
            routing,
            limits,
        )
    }

    /// Project this observation into a separate account record for MTC orders.
    /// Keep a distinct record ID even when sharing the same current account.
    ///
    /// # Errors
    ///
    /// Returns the same scope, route, time and storage errors as [`AccountRecord::new_mtc`].
    #[cfg(feature = "mtc")]
    pub fn mtc_record(
        &self,
        version: RecordVersion,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<AccountRecord, ResumeError> {
        AccountRecord::new_mtc(
            version,
            self.reference.reference(),
            self.observed_at,
            self.status.as_str(),
            self.listing_url(),
            routing,
            limits,
        )
    }

    fn listing_url(&self) -> Option<&Target> {
        match &self.listing {
            ListingCapability::Available(target) => Some(target),
            ListingCapability::Missing | ListingCapability::Malformed => None,
        }
    }
}
