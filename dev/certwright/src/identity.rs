//! Static connector capabilities and the local HTTP identification policy.

use std::{error::Error, fmt};

use crate::FailureKind;

/// Observable HTTP/1 response framing guarantees.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FramingPolicy {
    /// Apply transfer coding precedence to the fields exposed by a normalizing decoder.
    NormalizedHttp1,
    /// Reject conflicting transfer and length fields even if normalization would hide them.
    RawHttp1,
}

/// Operation on a single admitted connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Method {
    /// Retrieve an unsigned representation.
    Get,
    /// Request metadata without a body.
    Head,
    /// Submit an exact request body.
    Post,
    /// Authenticate the configured peer and close the connection without HTTP.
    /// The plan's [purpose](crate::Plan::purpose) identifies the route to check.
    TlsProbe,
}

impl Method {
    /// Returns the case-sensitive HTTP spelling from RFC 9110 §9.3 or the local
    /// journal label `TLS probe`. That label is never an HTTP method.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::TlsProbe => "TLS probe",
        }
    }
}

/// Operation used to approve a route. Discovery alone grants no permission to call a URL.
/// An account read and a contact update require separate approval even at the same target.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum Purpose {
    /// Fetch the exact configured directory (RFC 8555 §7.1.1).
    Directory,
    /// Obtain a replay nonce.
    NewNonce,
    /// Register or find an account.
    NewAccount,
    /// Read a confirmed account URL with POST-as-GET (RFC 8555 sections 6.3 and 7.3).
    ReadAccount,
    /// Refresh a locally retired issuer for one approved issuance (RFC 8555 §6.3, design §9.3).
    ReadAccountForRevocation,
    /// Replace or explicitly clear contacts (RFC 8555 §7.3.2).
    UpdateContacts,
    /// Read the authenticated account's order list or its next page (RFC 8555 §7.1.2.1).
    ListOrders,
    /// Create an order (RFC 8555 §7.4).
    NewOrder,
    /// Read a located order or inspect a listed candidate (RFC 8555 §§6.3 and 7.1.3).
    ReadOrder,
    /// Read an order-bound authorization (RFC 8555 §7.5). The journal distinguishes a
    /// diagnostic [inspection](crate::Issuance::InspectAuthorization) from an active refresh.
    ReadAuthorization,
    /// Read an observed challenge without answering it (RFC 8555 §§6.3 and 7.5.1).
    ReadChallenge,
    /// Acknowledge one approved DNS-01 challenge (RFC 8555 §7.5.1).
    Acknowledge,
    /// Submit a checked CSR at the ready order's exact endpoint (RFC 8555 §7.4).
    Finalize,
    /// Download a certificate chain from a valid order (RFC 8555 §7.4.2).
    Download,
    /// Revoke a certificate through its issuing account (RFC 8555 §7.6).
    RevokeCert,
    /// Retrieve renewal information (RFC 9773 §4).
    RenewalInfo,
    /// Unsupported account key change capability.
    KeyChange,
    /// Unsupported preauthorization capability.
    NewAuthz,
}

/// Safe, finite adapter failure categories. Drop the original error at the adapter boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdapterError {
    /// The operation failed without a more specific safe category.
    Failed,
    /// The local TLS verifier rejected the ACME peer's certificate or identity.
    /// Reserve this for the connection to the requested target. A resolver or
    /// other auxiliary service has a different peer.
    TlsCertificate,
    /// An invalid response or an exceeded input allowance prevented delivery.
    InvalidResponse,
    /// A target, route, peer or capability failed a local policy check.
    PolicyDenied,
    /// The operation ran out of time.
    Deadline,
    /// Cooperative cancellation stopped work.
    Cancelled,
    /// A local credit limit blocked the attempt.
    BudgetExhausted,
}

impl AdapterError {
    /// Maps a transport failure to the operation category. A lost observer commit is always
    /// classified separately as [`FailureKind::Observer`].
    #[must_use]
    pub const fn transport_kind(self) -> FailureKind {
        match self {
            Self::Failed => FailureKind::Transport,
            Self::TlsCertificate => FailureKind::TlsCertificate,
            Self::InvalidResponse => FailureKind::InvalidResponse,
            Self::PolicyDenied => FailureKind::PolicyDenied,
            Self::Deadline => FailureKind::Deadline,
            Self::Cancelled => FailureKind::Cancelled,
            Self::BudgetExhausted => FailureKind::BudgetExhausted,
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Failed => "adapter failed",
            Self::TlsCertificate => "TLS server certificate validation failed",
            Self::InvalidResponse => "invalid response",
            Self::PolicyDenied => "adapter policy denied the operation",
            Self::Deadline => "adapter deadline exceeded",
            Self::Cancelled => "adapter operation canceled",
            Self::BudgetExhausted => "adapter budget exhausted",
        })
    }
}

impl Error for AdapterError {}

/// Adapter result without a remote or implementation-specific error source.
pub type AdapterResult<T> = Result<T, AdapterError>;

/// Invalid connector or caller identification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct IdentityError;

impl fmt::Display for IdentityError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("invalid product or version")
    }
}

impl Error for IdentityError {}

/// One public product name and version for the User-Agent field.
///
/// Never supply a credential, account identifier or machine-specific value.
#[derive(Clone, Eq, PartialEq)]
pub struct ProductVersion(String);

impl ProductVersion {
    /// Checks an ASCII `product/version` pair under the local policy for RFC 9110 §10.1.5.
    ///
    /// # Errors
    ///
    /// Fails for a missing part, more than 64 bytes or characters outside ASCII letters, digits,
    /// dot, underscore and hyphen in either part.
    pub fn new(pair: &str) -> Result<Self, IdentityError> {
        fn valid(part: &str) -> bool {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        }

        if pair.len() > 64
            || !pair
                .split_once('/')
                .is_some_and(|(p, v)| valid(p) && valid(v))
        {
            return Err(IdentityError);
        }
        Ok(Self(pair.to_owned()))
    }

    /// Returns the checked wire spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProductVersion {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ProductVersion").finish_non_exhaustive()
    }
}

/// The fixed identification sent on every exchange by one client.
#[derive(Clone, Eq, PartialEq)]
pub struct TransportIdentity(String);

impl TransportIdentity {
    /// Binds the ACME client, connector and optional caller in the order required by local policy
    /// for [RFC 8555 §6.1](https://www.rfc-editor.org/rfc/rfc8555#section-6.1).
    #[must_use]
    pub fn new(connector: ProductVersion, caller: Option<ProductVersion>) -> Self {
        let mut field = connector.0;
        field.insert_str(0, concat!("certwright/", env!("CARGO_PKG_VERSION"), " "));
        if let Some(caller) = caller {
            field.push(' ');
            field.push_str(caller.as_str());
        }
        Self(field)
    }

    /// Returns the single complete field value to send unchanged.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TransportIdentity {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("TransportIdentity")
            .finish_non_exhaustive()
    }
}
