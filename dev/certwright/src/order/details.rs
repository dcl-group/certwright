//! Complete order fields, kept separately from authority to use a live observation.

use std::{collections::BTreeSet, time::SystemTime};

use crate::{FailureKind, Limits, Purpose, RoutingPolicy, Target, protocol::valid_profile_name};

use super::{BindingConflict, OrderIntent};

/// Exact ACME order status (RFC 8555 §§7.1.3 and 7.1.6).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum OrderStatus {
    /// Some authorizations can still require action.
    Pending,
    /// The issuer invites a checked CSR submission.
    Ready,
    /// The issuer is processing the request. Read again under the caller's policy.
    Processing,
    /// Issued. A downloaded candidate still requires independent verification.
    Valid,
    /// Terminal failure.
    Invalid,
    /// Unrecognized status retained as untrusted text without a permitted transition.
    Unknown(String),
}

redacted!(OrderStatus);

impl OrderStatus {
    // RFC 8555 §§7.1.6 and 7.4. A delayed response must not reopen an order
    // that reached a terminal state or undo the start of issuance. A ready
    // order can still need pending authorization work after orderNotReady.
    pub(crate) fn accepts_later(&self, later: &Self) -> bool {
        match self {
            Self::Valid | Self::Invalid => self == later,
            Self::Processing => matches!(later, Self::Processing | Self::Valid | Self::Invalid),
            Self::Pending | Self::Ready | Self::Unknown(_) => true,
        }
    }

    pub(crate) fn observed(value: String) -> Self {
        match value.as_str() {
            "pending" => Self::Pending,
            "ready" => Self::Ready,
            "processing" => Self::Processing,
            "valid" => Self::Valid,
            "invalid" => Self::Invalid,
            _ => Self::Unknown(value),
        }
    }

    /// The exact spelling for a protected observation record.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Processing => "processing",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Unknown(value) => value,
        }
    }
}

/// Inert order fields from an authenticated observation or a protected record.
/// A stored status alone never authorizes a request.
#[derive(Clone, Eq, PartialEq)]
pub struct OrderDetails {
    pub(crate) status: OrderStatus,
    pub(crate) expires: Option<SystemTime>,
    pub(crate) not_before: Option<SystemTime>,
    pub(crate) not_after: Option<SystemTime>,
    pub(crate) profile: Option<String>,
    pub(crate) finalize: Target,
    pub(crate) authorizations: Vec<Target>,
    pub(crate) certificate: Option<Target>,
}

redacted!(OrderDetails);

// RFC 8555 §7.1.3 permits either field to be absent. Design §7.1 requires
// a positive interval when both appear, on the wire and in restored records.
pub(super) fn valid_interval(start: Option<SystemTime>, end: Option<SystemTime>) -> bool {
    start.zip(end).is_none_or(|(a, b)| a < b)
}

impl OrderDetails {
    /// The issuer's observation. Expiry and local policy apply separately.
    #[must_use]
    pub const fn status(&self) -> &OrderStatus {
        &self.status
    }

    /// Order expiration in this representation, distinct from certificate validity.
    /// The client retains an earlier deadline when the issuer omits this field.
    #[must_use]
    pub const fn expires(&self) -> Option<SystemTime> {
        self.expires
    }

    /// Observed lower validity bound, when present.
    #[must_use]
    pub const fn not_before(&self) -> Option<SystemTime> {
        self.not_before
    }

    /// Observed upper validity bound, when present.
    #[must_use]
    pub const fn not_after(&self) -> Option<SystemTime> {
        self.not_after
    }

    /// Exact profile echo or issuer-selected default.
    #[must_use]
    pub fn selected_profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// The exact CSR submission URL. Never submit without current ready authority.
    #[must_use]
    pub const fn finalize(&self) -> &Target {
        &self.finalize
    }

    /// Original URLs, with no assumed positional association to DNS identifiers.
    #[must_use]
    pub fn authorizations(&self) -> &[Target] {
        &self.authorizations
    }

    /// Observed certificate URL, even when local progression is prohibited.
    #[must_use]
    pub const fn certificate(&self) -> Option<&Target> {
        self.certificate.as_ref()
    }

    pub(crate) fn check(
        &self,
        intent: &OrderIntent,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<(), FailureKind> {
        self.check_fields(intent.requested_profile(), routing, limits)
    }

    pub(crate) fn check_fields(
        &self,
        requested_profile: Option<&str>,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<(), FailureKind> {
        // RFC 8555 §7.1.3. Apply the same structural checks to wire and restored resources.
        let status = self.status.as_str();
        if status.is_empty()
            || status.len() > 256
            || status.chars().any(char::is_control)
            || (matches!(self.status, OrderStatus::Pending | OrderStatus::Valid)
                && self.expires.is_none())
            || (self.status == OrderStatus::Valid && self.certificate.is_none())
            || !valid_interval(self.not_before, self.not_after)
            || self.authorizations.len() > limits.authorizations()
            || self
                .selected_profile()
                .is_some_and(|v| !valid_profile_name(v, limits))
        {
            return Err(FailureKind::InvalidResponse);
        }
        if requested_profile.is_some_and(|name| self.selected_profile() != Some(name)) {
            return Err(FailureKind::BindingMismatch);
        }
        let allow = |purpose, target| {
            routing
                .authorize(purpose, target, limits)
                .map_err(|_| FailureKind::PolicyDenied)
        };
        allow(Purpose::Finalize, &self.finalize)?;
        let mut unique = BTreeSet::new();
        for url in &self.authorizations {
            if !unique.insert(url.as_str()) {
                return Err(FailureKind::InvalidResponse);
            }
            allow(Purpose::ReadAuthorization, url)?;
        }
        if let Some(url) = self.certificate() {
            allow(Purpose::Download, url)?;
        }
        Ok(())
    }

    // RFC 8555 §7.1.3 and design §§6.1 and 7.1. URL ordering is immaterial.
    fn different_targets(&self, later: &Self) -> bool {
        self.finalize != later.finalize
            || self.authorizations.len() != later.authorizations.len()
            || self
                .authorizations
                .iter()
                .any(|target| !later.authorizations.contains(target))
    }

    // RFC 8555 §§7.1.3 and 7.1.6. Both operations started before either committed.
    // A field newly present on one side need not have existed at the other read.
    pub(super) fn concurrent_conflict(&self, other: &Self) -> bool {
        self.different_targets(other)
            || self
                .certificate()
                .zip(other.certificate())
                .is_some_and(|(a, b)| a != b)
            || self
                .not_before
                .zip(other.not_before)
                .is_some_and(|(a, b)| a != b)
            || self
                .not_after
                .zip(other.not_after)
                .is_some_and(|(a, b)| a != b)
    }

    // Concurrent evidence can narrow live authority without changing an immutable
    // field. Reconciliation may later establish a different explicit expiry.
    pub(crate) fn suspends(&self, current: Option<&super::OrderReference>) -> bool {
        matches!(self.status, OrderStatus::Unknown(_))
            || self
                .expires
                .zip(current)
                .is_some_and(|(end, prior)| prior.known_expiry.is_none_or(|old| end < old))
    }

    pub(crate) fn compare(&self, later: &Self) -> Result<(), BindingConflict> {
        if self.different_targets(later)
            || self
                .certificate
                .as_ref()
                .is_some_and(|saved| Some(saved) != later.certificate())
            || self
                .not_before
                .is_some_and(|saved| Some(saved) != later.not_before)
            || self
                .not_after
                .is_some_and(|saved| Some(saved) != later.not_after)
        {
            return Err(BindingConflict::Confirmed);
        }
        if self.profile != later.profile || !self.status.accepts_later(&later.status) {
            return Err(BindingConflict::Provisional);
        }
        Ok(())
    }
}
