//! Borrow the existing custody and inventory adapters. No public call accepts a raw payload.

use std::fmt;

use crate::{AccountClaim, Contacts, DirectorySnapshot, EabHandle, TermsConsent};

use super::{Confirmed, ProvisionalAccountLocation};

/// One dedicated account claim and its independently provisioned signer and inventory.
///
/// Construction performs no I/O and grants no rights. Every call checks the directory,
/// operation scope, current inventory role and the public key returned by the signer.
pub struct AccountIdentity<'a, S, G> {
    pub(crate) directory: &'a DirectorySnapshot,
    pub(crate) signer: &'a S,
    pub(crate) registry: &'a G,
    pub(crate) claim: &'a AccountClaim,
    pub(super) provisional: Option<&'a ProvisionalAccountLocation>,
    pub(super) require_association: bool,
}

impl<'a, S, G> AccountIdentity<'a, S, G> {
    /// Borrows the current discovery and the original account key and claim.
    pub const fn new(
        directory: &'a DirectorySnapshot,
        signer: &'a S,
        registry: &'a G,
        claim: &'a AccountClaim,
    ) -> Self {
        Self {
            directory,
            signer,
            registry,
            claim,
            provisional: None,
            require_association: false,
        }
    }

    /// Restricts this identity to an original-key lookup. The result must match this
    /// location exactly. An absence never authorizes registration (RFC 8555 §7.3.1).
    #[must_use]
    pub const fn with_provisional(mut self, location: &'a ProvisionalAccountLocation) -> Self {
        self.provisional = Some(location);
        self
    }

    /// Withholds usable account authority until the caller can establish the external
    /// association (RFC 8555 §7.3.4). Apply this policy consistently on every worker.
    /// A lookup or a 200 response to registration alone cannot establish that association.
    #[must_use]
    pub const fn require_external_association(mut self) -> Self {
        self.require_association = true;
        self
    }
}

impl<S, G> fmt::Debug for AccountIdentity<'_, S, G> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("AccountIdentity").finish_non_exhaustive()
    }
}

/// A proposed registration. No external credential is available to a lookup or account read.
pub struct PendingAccount<'a, S, G> {
    pub(super) identity: &'a AccountIdentity<'a, S, G>,
    pub(super) external: Option<&'a EabHandle>,
}

impl<'a, S, G> PendingAccount<'a, S, G> {
    /// Requests registration under this pending key, initially without a binding credential.
    #[must_use]
    pub const fn new(identity: &'a AccountIdentity<'a, S, G>) -> Self {
        Self {
            identity,
            external: None,
        }
    }

    /// Authorizes the operation to use this provisioned, scoped credential for registration.
    /// The caller checks its current eligibility and prevents unauthorized reuse.
    #[must_use]
    pub const fn with_eab(mut self, handle: &'a EabHandle) -> Self {
        self.external = Some(handle);
        self
    }
}

impl<S, G> fmt::Debug for PendingAccount<'_, S, G> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("PendingAccount").finish_non_exhaustive()
    }
}

/// Explicit registration inputs (RFC 8555 §7.3). No agreement or contact is inferred.
#[derive(Default)]
pub struct Registration {
    pub(super) contacts: Option<Contacts>,
    pub(super) consent: Option<TermsConsent>,
}

redacted!(Registration);

impl Registration {
    /// Omits all optional fields. Published terms still require a matching approval.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            contacts: None,
            consent: None,
        }
    }

    /// Supplies registration contacts in the caller's order. An empty list means omission.
    #[must_use]
    pub fn with_contacts(mut self, contacts: Contacts) -> Self {
        self.contacts = Some(contacts);
        self
    }

    /// Uses an explicit approval from the current directory observation.
    #[must_use]
    pub fn with_consent(mut self, consent: TermsConsent) -> Self {
        self.consent = Some(consent);
        self
    }
}

/// A borrowing view of one authenticated account and its current collaborators.
///
/// Use an [unconfirmed](crate::Unconfirmed) state only to refresh the account. A
/// [confirmed](crate::Confirmed) state still needs the exact active role in the inventory.
pub struct Account<'a, S, G, State = Confirmed> {
    pub(crate) identity: &'a AccountIdentity<'a, S, G>,
    pub(crate) state: &'a State,
}

impl<'a, S, G, State> Account<'a, S, G, State> {
    /// Pairs state with the collaborators to check when the operation runs.
    pub const fn new(identity: &'a AccountIdentity<'a, S, G>, state: &'a State) -> Self {
        Self { identity, state }
    }
}

impl<S, G, State> fmt::Debug for Account<'_, S, G, State> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Account").finish_non_exhaustive()
    }
}
