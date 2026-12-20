//! RFC 8555 §7.6 and design §9.3. Only the original issuing account can sign.
//! Authenticated history, current role and a fresh dispatch decision are independent.

use std::{fmt, sync::Arc};

use zeroize::Zeroizing;

use crate::{
    AccountRole, Certainty, Crypto, Digest, DirectorySnapshot, FailureKind, Purpose, RecordId,
    Target, order::same_account,
};

use super::{AccountGuard, AccountReference, Unconfirmed};

mod operations;
mod wire;

/// Caller-authenticated history for one conventional X.509 issuance (design §§9.3 and 10.1).
///
/// This is a comparison record only. Neither an unverified download nor a shared name proves
/// which account issued the certificate. Protect the record, including its digest, in storage.
#[derive(Clone)]
pub struct IssuanceRecord {
    account: AccountReference,
    issuance: RecordId,
    digest: Digest,
}

redacted!(IssuanceRecord);

impl IssuanceRecord {
    /// Attests to an independently verified, current **classic** issuance in protected storage.
    ///
    /// Authenticate the exact provider generation, directory, account claim and URL, issuance
    /// identity, classic dialect and SHA-256 digest of the approved original primary leaf DER
    /// together before calling. Reject missing, stale or foreign history. Never substitute a
    /// deployment chain, a digest derived solely from untrusted input or a different dialect.
    /// The client cannot authenticate the caller's store. This grants no permission to send.
    #[must_use]
    pub fn from_trusted_classic(
        account: &AccountReference,
        issuance: RecordId,
        digest: Digest,
    ) -> Self {
        Self {
            account: account.clone(),
            issuance,
            digest,
        }
    }

    /// The issuing account, including its inventory, fingerprint, URL and scope.
    #[must_use]
    pub const fn account(&self) -> &AccountReference {
        &self.account
    }

    /// The caller's stable issuance identity, independent of any deployment or request.
    #[must_use]
    pub const fn issuance(&self) -> RecordId {
        self.issuance
    }

    /// SHA-256 over the approved original leaf DER, excluding the chain and PEM wrapper.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    fn matches(&self, other: &Self) -> bool {
        self.issuance == other.issuance
            && self.digest == other.digest
            && same_account(&self.account, &other.account)
    }
}

/// A valid account narrowed to the issuing-account route (RFC 8555 §7.6).
///
/// An active view becomes ineligible on retirement. A retired view is bound to the exact
/// issuance checked by [the dedicated refresh](crate::Client::read_account_for_revocation).
/// Neither view can grant ordinary account, challenge or order authority.
#[derive(Clone)]
pub struct RevocationOnly {
    reference: Unconfirmed,
    guard: AccountGuard,
    retired: Option<IssuanceRecord>,
}

redacted!(RevocationOnly);

impl RevocationOnly {
    pub(super) const fn active(reference: Unconfirmed, guard: AccountGuard) -> Self {
        Self {
            reference,
            guard,
            retired: None,
        }
    }

    pub(super) const fn guard(&self) -> &AccountGuard {
        &self.guard
    }

    /// Reborrow the authenticated account reference for a separately authorized refresh.
    /// This does not change the required inventory role.
    #[must_use]
    pub const fn as_unconfirmed(&self) -> &Unconfirmed {
        &self.reference
    }

    fn access(&self, record: &IssuanceRecord) -> Result<RevocationAccess, FailureKind> {
        if !same_account(self.reference.reference(), record.account()) {
            return Err(FailureKind::BindingMismatch);
        }
        match &self.retired {
            None => Ok(RevocationAccess::Active),
            Some(original) if original.matches(record) => Ok(RevocationAccess::Retired),
            Some(_) => Err(FailureKind::BindingMismatch),
        }
    }
}

/// The inventory role required for the lifetime of a revocation attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RevocationAccess {
    /// A narrowed, confirmed active issuer. Retirement invalidates this access.
    Active,
    /// A locally retired issuer, restricted to an explicitly approved issuance.
    Retired,
}

/// Inputs the observer must compare with the current protected decision (design §9.3).
///
/// These comparisons apply at admission, before nonce acquisition and signing, and atomically
/// with dispatch. A nonce child carries its parent's intent for comparison only. Always use
/// [the actual exchange purpose](crate::Plan::purpose) for accounting. No DER is exposed.
pub struct RevocationIntent {
    record: IssuanceRecord,
    action: Action,
}

redacted!(RevocationIntent);

enum Action {
    Refresh,
    Revoke {
        access: RevocationAccess,
        target: Target,
        reason: Option<RevocationReason>,
    },
}

impl RevocationIntent {
    /// Compare all fields against the authenticated classic issuance in the host's store.
    #[must_use]
    pub const fn record(&self) -> &IssuanceRecord {
        &self.record
    }

    /// Signed parent operation. A refresh never authorizes a revocation by itself.
    #[must_use]
    pub const fn purpose(&self) -> Purpose {
        match self.action {
            Action::Refresh => Purpose::ReadAccountForRevocation,
            Action::Revoke { .. } => Purpose::RevokeCert,
        }
    }

    /// Exact signed parent target, independent of a nonce child's URL.
    #[must_use]
    pub fn target(&self) -> &Target {
        match &self.action {
            Action::Refresh => self.record.account().url(),
            Action::Revoke { target, .. } => target,
        }
    }

    /// The sole eligible inventory role. Compare the exact account URL separately.
    #[must_use]
    pub const fn access(&self) -> RevocationAccess {
        match self.action {
            Action::Refresh => RevocationAccess::Retired,
            Action::Revoke { access, .. } => access,
        }
    }

    /// The exact reason selected for the POST. Absent for refresh and for omitted reasons.
    #[must_use]
    pub const fn reason(&self) -> Option<RevocationReason> {
        match self.action {
            Action::Refresh => None,
            Action::Revoke { reason, .. } => reason,
        }
    }

    pub(crate) const fn effect(&self) -> Certainty {
        match self.action {
            Action::Refresh => Certainty::NotApplicable,
            Action::Revoke { .. } => Certainty::Unsent,
        }
    }

    pub(crate) fn permits(&self, role: &AccountRole) -> bool {
        match (self.access(), role) {
            (RevocationAccess::Active, AccountRole::Active(url))
            | (RevocationAccess::Retired, AccountRole::Retired(url)) => {
                self.record.account().url() == url
            }
            _ => false,
        }
    }
}

/// Immutable input retained only for the signed executor. The plan sees the digest and
/// approval coordinates, never the serialized payload or caller's certificate bytes.
pub(crate) struct RevocationRequest<'a> {
    pub(crate) intent: Arc<RevocationIntent>,
    der: Option<&'a [u8]>,
    payload: Zeroizing<Vec<u8>>,
}

impl RevocationRequest<'_> {
    pub(crate) fn kid(&self) -> &Target {
        self.intent.record.account().url()
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }

    // Recheck the selected bytes on every authorization pass, including after a slot wait.
    // The client built the immutable payload from this very slice before any nonce checkout.
    pub(crate) fn check(
        &self,
        directory: &DirectorySnapshot,
        crypto: &impl Crypto,
    ) -> Result<(), FailureKind> {
        let endpoint = directory
            .data()
            .revoke_cert()
            .ok_or(FailureKind::Unsupported)?;
        match (&self.intent.action, self.der) {
            (Action::Refresh, None) if self.payload.is_empty() => Ok(()),
            (Action::Revoke { target, .. }, Some(der)) if target == endpoint => {
                let digest = crypto.sha256(der).map_err(|_| FailureKind::Crypto)?;
                if digest != self.intent.record.digest() {
                    return Err(FailureKind::BindingMismatch);
                }
                Ok(())
            }
            _ => Err(FailureKind::BindingMismatch),
        }
    }
}

/// Optional reason from RFC 5280 §5.3.1, sent as an integer under RFC 8555 §7.6.
///
/// Use `None` to omit the field. The caller must enforce which reasons apply to the leaf and
/// issuer. A server rejection never causes the client to remove or change a selected value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[repr(u8)]
pub enum RevocationReason {
    /// Explicit reason zero, distinct from omission.
    Unspecified = 0,
    /// The certificate's private key was compromised.
    KeyCompromise = 1,
    /// The certification authority was compromised.
    CaCompromise = 2,
    /// The subject's affiliation changed.
    AffiliationChanged = 3,
    /// A newer certificate superseded this one.
    Superseded = 4,
    /// The certified operation ended.
    CessationOfOperation = 5,
    /// The certificate is on hold.
    CertificateHold = 6,
    /// The subject's privilege was withdrawn.
    PrivilegeWithdrawn = 9,
    /// The attribute authority was compromised.
    AaCompromise = 10,
}

impl RevocationReason {
    /// The wire integer defined by RFC 5280 §5.3.1.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for RevocationReason {
    type Error = FailureKind;

    /// Rejects unused 7, delta-CRL removal 8 and undefined values (RFC 5280 §5.3.1).
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unspecified),
            1 => Ok(Self::KeyCompromise),
            2 => Ok(Self::CaCompromise),
            3 => Ok(Self::AffiliationChanged),
            4 => Ok(Self::Superseded),
            5 => Ok(Self::CessationOfOperation),
            6 => Ok(Self::CertificateHold),
            9 => Ok(Self::PrivilegeWithdrawn),
            10 => Ok(Self::AaCompromise),
            _ => Err(FailureKind::InvalidInput),
        }
    }
}

/// Terminal certificate status reported by the issuer (RFC 8555 §7.6).
/// Deployment and local removal decisions remain with the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RevocationOutcome {
    /// The issuer confirmed this revocation with a complete HTTP 200 response and an empty body.
    Revoked,
    /// The issuer definitively refused the request because the certificate was already revoked.
    AlreadyRevoked,
}
