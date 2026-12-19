//! An observed status grants at most the permissions of its original binding.

use std::fmt;

/// Exact account status from RFC 8555 §7.1.2 or a future issuer extension.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccountStatus {
    /// Eligible for use subject to the inventory and provider policy.
    Valid,
    /// Deactivated by the account owner.
    Deactivated,
    /// Revoked by the issuer.
    Revoked,
    /// Bounded, untrusted text with no associated permission.
    Unknown(String),
}

redacted!(AccountStatus);

impl AccountStatus {
    // RFC 8555 §§7.1.2 and 7.1.6. Compare the decoded value without normalization.
    pub(super) fn observed(value: String) -> Self {
        match value.as_str() {
            "valid" => Self::Valid,
            "deactivated" => Self::Deactivated,
            "revoked" => Self::Revoked,
            _ => Self::Unknown(value),
        }
    }

    /// The exact spelling for a protected observation record. Treat as untrusted.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Valid => "valid",
            Self::Deactivated => "deactivated",
            Self::Revoked => "revoked",
            Self::Unknown(value) => value,
        }
    }
}
