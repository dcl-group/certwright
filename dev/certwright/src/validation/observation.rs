//! Token-free journal facts and scoped in-process handles (design §§7.2 and 10.1).

use std::{
    sync::{Arc, Weak},
    time::SystemTime,
};

use zeroize::Zeroizing;

use crate::{AuthorizationRef, DnsName, ObservationId, Problem, Target};

use super::wire;

macro_rules! status {
    ($(#[$doc:meta])* $name:ident, $($(#[$attr:meta])* $case:ident => $text:literal),+ $(,)?) => {
        $(#[$doc])*
        #[derive(Clone, Eq, PartialEq)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$attr])* $case,)+
            /// Unknown spelling, preserved for explicit inspection only. Stop progression.
            Unknown(String),
        }
        redacted!($name);
        impl $name {
            pub(super) fn observed(value: String) -> Self {
                match value.as_str() {
                    $($text => Self::$case,)+
                    _ => Self::Unknown(value),
                }
            }

            /// Exact ACME spelling for a protected observation record.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$case => $text,)+
                    Self::Unknown(value) => value,
                }
            }
        }
    };
}

status!(
    /// Observed authorization state, before local expiry decisions (RFC 8555 §7.1.6).
    AuthorizationStatus,
    /// Inspect a selected DNS-01 challenge.
    Pending => "pending",
    /// Reusable only until the accompanying expiry.
    Valid => "valid",
    /// The issuer rejected authorization.
    Invalid => "invalid",
    /// The issuer reports expiration.
    Expired => "expired",
    /// The account deactivated this authorization.
    Deactivated => "deactivated",
    /// The issuer revoked this authorization.
    Revoked => "revoked",
);

status!(
    /// Observed challenge state, separate from authorization (RFC 8555 §7.1.6).
    ChallengeStatus,
    /// Requires explicit propagation approval before submission.
    Pending => "pending",
    /// Validation in progress. Keep the TXT value published.
    Processing => "processing",
    /// Wait for confirmation on the parent authorization.
    Valid => "valid",
    /// Terminal failure. Inspect the embedded problem.
    Invalid => "invalid",
);

/// One observed challenge without its token or any permission to send a request.
#[derive(Clone)]
pub struct ChallengeDetails {
    kind: String,
    url: Target,
    status: ChallengeStatus,
    validated: Option<SystemTime>,
    error: Option<Arc<Problem>>,
}

redacted!(ChallengeDetails);

impl ChallengeDetails {
    pub(super) fn observed(challenge: wire::Challenge) -> Self {
        Self {
            kind: challenge.kind,
            url: challenge.url,
            status: ChallengeStatus::observed(challenge.status),
            validated: challenge.validated,
            error: challenge.error.map(Arc::new),
        }
    }

    /// Exact challenge type. Only DNS-01 is supported for submission.
    #[must_use]
    pub fn challenge_type(&self) -> &str {
        &self.kind
    }

    /// Absolute challenge URL. A URL alone conveys no signing authority.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// Last observed status.
    #[must_use]
    pub const fn status(&self) -> &ChallengeStatus {
        &self.status
    }

    /// Issuer-supplied validation time, mandatory for valid challenges.
    #[must_use]
    pub const fn validated(&self) -> Option<SystemTime> {
        self.validated
    }

    /// A validation problem may also accompany processing (RFC 8555 erratum 5732).
    #[must_use]
    pub fn error(&self) -> Option<&Problem> {
        self.error.as_deref()
    }
}

/// Facts from one signed authorization read, suitable for a protected journal.
/// [Inspection](crate::Client::inspect_authorization) returns only these facts.
/// The name includes the wildcard marker. A [challenge error](ChallengeDetails::error)
/// can be classified with [`Problem::validation_kind`] independently of its status.
#[derive(Clone)]
pub struct AuthorizationObservation {
    pub(super) creation: ObservationId,
    pub(super) url: Target,
    pub(super) observed_by: ObservationId,
    pub(super) observed_at: SystemTime,
    pub(super) name: DnsName,
    pub(super) status: AuthorizationStatus,
    pub(super) expires: Option<SystemTime>,
    pub(super) challenges: Vec<ChallengeDetails>,
    // Position of the only unambiguous DNS-01 on a pending authorization.
    // Wire order is immutable. This index carries no permission or token.
    pub(super) pending_dns: Option<usize>,
}

redacted!(AuthorizationObservation);

impl AuthorizationObservation {
    pub(crate) fn pending_dns(&self) -> Option<&ChallengeDetails> {
        self.challenges.get(self.pending_dns?)
    }

    // RFC 8555 §7.1.6 and design §7.2. An invalid selected challenge is terminal
    // even if the issuer has not yet updated the authorization's status.
    pub(crate) fn stops_issuance(&self) -> bool {
        matches!(
            self.status,
            AuthorizationStatus::Invalid
                | AuthorizationStatus::Expired
                | AuthorizationStatus::Deactivated
                | AuthorizationStatus::Revoked
        ) || self
            .pending_dns()
            .is_some_and(|c| c.status() == &ChallengeStatus::Invalid)
    }

    // Unknown states and ambiguous or absent choices require a fresh authorization
    // (design §§3.2 and 7.2). An unselected challenge cannot prove failure.
    pub(crate) fn suspends_issuance(&self) -> bool {
        matches!(self.status, AuthorizationStatus::Unknown(_))
            || (self.status == AuthorizationStatus::Pending
                && self
                    .pending_dns()
                    .is_none_or(|c| matches!(c.status(), ChallengeStatus::Unknown(_))))
    }

    /// Original order creation, distinct from the current authorization read.
    #[must_use]
    pub const fn creation(&self) -> ObservationId {
        self.creation
    }

    /// Exact membership URL.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// Journal and attempt of the authorization representation.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.observed_by
    }

    /// UTC at receipt of the accepted head.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Validated member, including the wildcard marker when present.
    #[must_use]
    pub const fn name(&self) -> &DnsName {
        &self.name
    }

    /// Observed status, independent of local eligibility.
    #[must_use]
    pub const fn status(&self) -> &AuthorizationStatus {
        &self.status
    }

    /// Expiration from the issuer. A valid authorization always carries this field.
    #[must_use]
    pub const fn expires(&self) -> Option<SystemTime> {
        self.expires
    }

    /// All challenge observations in wire order. Their errors are inert.
    #[must_use]
    pub fn challenges(&self) -> &[ChallengeDetails] {
        &self.challenges
    }
}

/// A checked observation and, if pending, one DNS-01 selection.
#[derive(Clone)]
pub struct AuthorizationSnapshot {
    pub(super) parent: AuthorizationRef,
    pub(super) facts: Arc<AuthorizationObservation>,
    pub(super) selected: Option<ChallengeRef>,
}

redacted!(AuthorizationSnapshot);

impl AuthorizationSnapshot {
    /// Bound authorization URL and parent order.
    #[must_use]
    pub const fn reference(&self) -> &AuthorizationRef {
        &self.parent
    }

    /// Inert evidence including the identifier, expiry and all challenge results.
    #[must_use]
    pub fn observation(&self) -> &AuthorizationObservation {
        &self.facts
    }

    /// The CA status, before local time checks.
    #[must_use]
    pub fn status(&self) -> &AuthorizationStatus {
        self.facts.status()
    }

    /// The DNS-01 choice on a pending authorization, including processing or failed status.
    #[must_use]
    pub const fn challenge(&self) -> Option<&ChallengeRef> {
        self.selected.as_ref()
    }
}

/// A DNS-01 resource scoped to the exact order, authorization and literal token.
/// Reacquire from the authorization after restoration. Never persist its token.
#[derive(Clone)]
pub struct ChallengeRef {
    pub(super) parent: AuthorizationRef,
    pub(super) facts: Arc<AuthorizationObservation>,
    pub(super) details: ChallengeDetails,
    pub(super) observed_at: SystemTime,
    pub(super) token: Arc<Zeroizing<String>>,
    pub(super) authorization_epoch: Weak<()>,
    pub(super) challenge_epoch: Weak<()>,
}

redacted!(ChallengeRef);

impl ChallengeRef {
    /// Scoped parent authorization reference.
    #[must_use]
    pub const fn authorization(&self) -> &AuthorizationRef {
        &self.parent
    }

    /// Authorization representation that supplied this selection.
    #[must_use]
    pub fn authorization_observation(&self) -> &AuthorizationObservation {
        &self.facts
    }

    /// Exact DNS-01 URL.
    #[must_use]
    pub const fn url(&self) -> &Target {
        self.details.url()
    }

    /// Time of the authorization head for the initial selection or of the latest
    /// accepted direct response when this reference came from a challenge snapshot.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Most recent challenge data carried by this handle.
    #[must_use]
    pub const fn details(&self) -> &ChallengeDetails {
        &self.details
    }
}

/// Token-free evidence of a direct read or acknowledgment.
#[derive(Clone)]
pub struct ChallengeObservation {
    pub(super) authorization: ObservationId,
    pub(super) observed_by: ObservationId,
    pub(super) observed_at: SystemTime,
    pub(super) details: ChallengeDetails,
}

redacted!(ChallengeObservation);

impl ChallengeObservation {
    /// Authorization observation used for comparison.
    #[must_use]
    pub const fn authorization(&self) -> ObservationId {
        self.authorization
    }

    /// Attempt that returned this challenge.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.observed_by
    }

    /// UTC at receipt of the accepted head.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Status, validation time and any processing or failure problem.
    #[must_use]
    pub const fn details(&self) -> &ChallengeDetails {
        &self.details
    }
}

/// One checked reply to a challenge read or acknowledgment.
#[derive(Clone)]
pub struct ChallengeSnapshot {
    pub(super) reference: ChallengeRef,
    pub(super) facts: Arc<ChallengeObservation>,
}

redacted!(ChallengeSnapshot);

impl ChallengeSnapshot {
    /// Use the returned handle for subsequent direct reads.
    #[must_use]
    pub const fn reference(&self) -> &ChallengeRef {
        &self.reference
    }

    /// Inert metadata, with no token or propagation approval.
    #[must_use]
    pub fn observation(&self) -> &ChallengeObservation {
        &self.facts
    }

    /// Observed status, independent of the authorization's status.
    #[must_use]
    pub const fn status(&self) -> &ChallengeStatus {
        self.reference.details.status()
    }

    /// Embedded problem, including a failed validation attempt while processing.
    #[must_use]
    pub fn error(&self) -> Option<&Problem> {
        self.reference.details.error()
    }
}
