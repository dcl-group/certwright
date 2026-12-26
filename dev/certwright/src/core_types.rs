//! Checked local identities, resource ceilings and independent outcome categories.

use std::{error::Error, fmt, sync::Arc, time::Duration};

// Keep opaque local identifiers and scheduling policy out of nested diagnostics (§12.3).
macro_rules! redacted_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    };
}

macro_rules! identifier {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Checks a local identifier. The assigning authority must enforce uniqueness.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] for the reserved all-zero placeholder.
            pub fn new(bytes: [u8; 16]) -> Result<Self, IdError> {
                if bytes == [0; 16] {
                    return Err(IdError);
                }
                Ok(Self(bytes))
            }

            /// Borrows the exact local bytes for explicit comparison or protected storage.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        redacted_debug!($name);
    };
}

// Design §§3.1 and 10.1. None of these identifiers appears on the ACME wire.
identifier!(
    ProviderId,
    "Caller identity for a provider across configuration generations."
);
identifier!(
    OperationId,
    "Stable caller identifier for one logical intent."
);
identifier!(
    JournalId,
    "Stable namespace of an observer journal, including after recovery."
);
identifier!(
    AttemptId,
    "One allocation within a journal. Pair with [`JournalId`] across stores."
);

identifier!(
    RecordId,
    "Resource identity across revisions in an authenticated resume store."
);

// Design §5.5. The registry, account and temporary pin have different lifetimes.
identifier!(
    RegistryId,
    "Stable namespace of a key inventory shared by its authorized journals."
);
identifier!(
    AccountId,
    "Local account identity retained across registration attempts and recovery."
);
identifier!(
    PinId,
    "Registry-issued witness identity for a single attempt and key-purpose binding."
);

/// A reserved local identifier was supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdError;

impl fmt::Display for IdError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("the all-zero identifier is reserved")
    }
}

impl Error for IdError {}

/// An opaque caller value. Retrieve it explicitly only for a trusted correlation sink.
#[derive(Clone, PartialEq, Eq)]
pub struct CorrelationToken(Arc<str>);

redacted_debug!(CorrelationToken);

impl CorrelationToken {
    /// Validates and copies 1–64 ASCII letters, digits or `._:-` (design §12.4).
    ///
    /// # Errors
    ///
    /// Returns [`CorrelationError`] for a disallowed byte or length.
    pub fn new(value: &str) -> Result<Self, CorrelationError> {
        if !(1..=64).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(CorrelationError);
        }
        Ok(Self(Arc::from(value)))
    }

    /// Borrows the original value, which may be sensitive even after syntax validation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Correlation input failed the local syntax or length check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CorrelationError;

impl fmt::Display for CorrelationError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("use 1–64 ASCII letters, digits or ._:- for correlation")
    }
}

impl Error for CorrelationError {}

// Local scheduling limits only. Remote Retry-After evidence follows design §4.4.
pub(crate) const MAX_INTERVAL: Duration = Duration::from_secs(u32::MAX as u64);

/// A temporary admission delay. Reconsider the intent with a fresh attempt after this interval.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Deferral(Duration);

redacted_debug!(Deferral);

impl Deferral {
    /// Checks a local delay without disclosing scheduling policy in diagnostics.
    ///
    /// # Errors
    ///
    /// Returns [`DeferralError`] for zero or more than [`u32::MAX`] seconds.
    pub fn new(delay: Duration) -> Result<Self, DeferralError> {
        if delay.is_zero() || delay > MAX_INTERVAL {
            return Err(DeferralError);
        }
        Ok(Self(delay))
    }

    /// Returns the delay for explicit use by the caller's scheduler.
    #[must_use]
    pub const fn delay(&self) -> Duration {
        self.0
    }
}

/// A local deferral lies outside the supported interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeferralError;

impl fmt::Display for DeferralError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("the deferral must be positive and at most 4294967295 seconds")
    }
}

impl Error for DeferralError {}

/// Furthest established observation for the decisive attempt (design §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// Local checks, possibly before any allocation.
    Local,
    /// The observer assigned an attempt ID.
    Allocated,
    /// The observer granted a single-use permit.
    Admitted,
    /// The signer returned a verified signature. The permit still needs to be consumed.
    Signed,
    /// The observer recorded dispatch and charged the attempt.
    Dispatched,
    /// Transport handoff allowed a request write. An [attempt](crate::AttemptSummary::http_write)
    /// can later establish that HTTP did not start without changing this stage.
    PossibleWrite,
    /// A final response head was observed, possibly with refused framing.
    Headers,
    /// The complete representation arrived within the grant.
    BodyComplete,
    /// A success representation passed the operation's validation checks. A parsed
    /// problem, including the negative answer to an account lookup, stays at [`Self::BodyComplete`].
    Validated,
    /// The connector took a TLS-only dispatch. No HTTP write is possible.
    /// See [the attempt](crate::AttemptSummary::tls) for any authenticated selection.
    TlsProbe,
}

/// Effect of the requested mutation, independent of [`Stage`] and [`FailureKind`] (design §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Certainty {
    /// A pure read has no mutation to settle.
    NotApplicable,
    /// Evidence rules out a write, including any required no-handoff settlement.
    Unsent,
    /// A possible effect remains unresolved.
    Unknown,
    /// A definitive rejection applies to this attempt.
    Rejected,
    /// Validated evidence establishes the requested effect.
    Confirmed,
}

/// A bounded reason for failure. Consult stage, effect and evidence before deciding what to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    /// A local argument or deadline domain was invalid.
    InvalidInput,
    /// A required capability is unavailable.
    Unsupported,
    /// The active policy denied the operation.
    PolicyDenied,
    /// The observer requested a delay before a fresh admission.
    Deferred(Deferral),
    /// A permit expired before dispatch.
    PermitExpired,
    /// A required budget was exhausted.
    BudgetExhausted,
    /// The requested use conflicts with the authoritative key inventory.
    KeyConflict,
    /// The key inventory or a reservation proof could not be verified.
    Registry,
    /// The account signer refused the operation or failed its identity check.
    Signer,
    /// The cryptography adapter could not complete or verify the operation.
    Crypto,
    /// Cooperative cancellation was observed.
    Cancelled,
    /// A deadline elapsed.
    Deadline,
    /// Transport failed without a usable response.
    Transport,
    /// TLS validation of the ACME server's certificate or identity failed.
    /// This category alone cannot establish that a dispatched mutation was unsent.
    TlsCertificate,
    /// Observer work failed or its acknowledgment is uncertain.
    Observer,
    /// A response violated protocol, framing or resource limits.
    InvalidResponse,
    /// An identity or binding failed validation.
    BindingMismatch,
    /// A validated ACME problem was returned.
    Acme,
    /// A rate limit was observed.
    RateLimited,
    /// The remote service is unavailable.
    Unavailable,
}

impl fmt::Display for FailureKind {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidInput => "invalid ACME input",
            Self::Unsupported => "required ACME capability unavailable",
            Self::PolicyDenied => "ACME operation denied by policy",
            Self::Deferred(_) => "ACME operation deferred",
            Self::PermitExpired => "ACME dispatch permit expired",
            Self::BudgetExhausted => "ACME operation budget exhausted",
            Self::KeyConflict => "ACME key role conflict",
            Self::Registry => "ACME key inventory check failed",
            Self::Signer => "ACME signer failed",
            Self::Crypto => "ACME cryptographic operation failed",
            Self::Cancelled => "ACME operation canceled",
            Self::Deadline => "ACME operation deadline exceeded",
            Self::Transport => "ACME transport failed",
            Self::TlsCertificate => "ACME server TLS certificate validation failed",
            Self::Observer => "ACME observation failed or is unconfirmed",
            Self::InvalidResponse => "invalid ACME response",
            Self::BindingMismatch => "ACME resource binding mismatch",
            Self::Acme => "ACME server returned a problem",
            Self::RateLimited => "ACME rate limit observed",
            Self::Unavailable => "ACME service unavailable",
        })
    }
}

impl Error for FailureKind {}

/// An invalid resource limit, timeout or HTTP allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitsError {
    /// A timeout is zero, too large or inconsistent with the exchange timeout.
    Timeout,
    /// The requested slot count is outside 1–64.
    Concurrency,
    /// A ceiling is zero or would raise an active limit.
    Ceiling,
    /// A body grant is zero or exceeds the active response limits.
    BodyGrant,
    /// The resulting byte allowance is unrepresentable.
    Overflow,
}

impl fmt::Display for LimitsError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Timeout => "use positive timeouts with connect ≤ exchange ≤ 4294967295 seconds",
            Self::Concurrency => "use 1–64 concurrent exchanges",
            Self::Ceiling => "use a positive value within the current ceiling",
            Self::BodyGrant => "use a positive grant within the response budget",
            Self::Overflow => "the byte allowance cannot be represented",
        })
    }
}

impl Error for LimitsError {}

// One declaration per §4.3 ceiling keeps the defaults, accessors and checks together.
macro_rules! define_limits {
    ($( $(#[$attr:meta])* $name:ident, $setter:ident, $max:literal, $description:literal; )+) => {
        /// Checked per-client ceilings and timeouts (design §§2.1 and 4.3).
        ///
        /// Start with [`Self::new`]. Lower each positive ceiling as needed. Concurrency is
        /// independently configurable. When several limits apply, enforce all of them.
        ///
        /// ```
        /// use std::time::Duration;
        /// use certwright::{Limits, LimitsError};
        ///
        /// let limits = Limits::new(Duration::from_secs(3), Duration::from_secs(10))?
        ///     .with_concurrency(1)?
        ///     .with_directory_body_bytes(32_768)?;
        /// assert_eq!(limits.directory_body_bytes(), 32_768);
        /// # Ok::<(), LimitsError>(())
        /// ```
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct Limits {
            connect_timeout: Duration,
            exchange_timeout: Duration,
            concurrency: usize,
            nonce_lifetime: Duration,
            $($(#[$attr])* $name: usize,)+
        }

        impl Limits {
            /// Starts with the profile ceilings and four concurrent exchanges.
            ///
            /// # Errors
            ///
            /// Returns [`LimitsError::Timeout`] unless both intervals are positive, connect is
            /// at most exchange and exchange is at most [`u32::MAX`] seconds.
            pub fn new(
                connect_timeout: Duration,
                exchange_timeout: Duration,
            ) -> Result<Self, LimitsError> {
                if connect_timeout.is_zero()
                    || connect_timeout > exchange_timeout
                    || exchange_timeout > MAX_INTERVAL
                {
                    return Err(LimitsError::Timeout);
                }
                Ok(Self {
                    connect_timeout,
                    exchange_timeout,
                    concurrency: 4,
                    // Design §§4.3 and 5.2. A local age limit is independent of the CA.
                    nonce_lifetime: Duration::from_secs(300),
                    $($(#[$attr])* $name: $max,)+
                })
            }

            $(
                $(#[$attr])*
                #[doc = concat!($description, " Defaults to ", stringify!($max), ".")]
                #[must_use]
                pub const fn $name(&self) -> usize {
                    self.$name
                }

                $(#[$attr])*
                #[doc = concat!("Sets the ceiling for [`Self::", stringify!($name), "`].")]
                ///
                /// # Errors
                ///
                /// Returns [`LimitsError::Ceiling`] for zero or an increase.
                pub fn $setter(mut self, value: usize) -> Result<Self, LimitsError> {
                    if value == 0 || value > self.$name {
                        return Err(LimitsError::Ceiling);
                    }
                    self.$name = value;
                    Ok(self)
                }
            )+
        }
    };
}

define_limits! {
    directory_url_bytes, with_directory_url_bytes, 512, "Bytes in the directory URL.";
    directory_body_bytes, with_directory_body_bytes, 65_536, "Decoded directory body bytes.";
    url_bytes, with_url_bytes, 8_192, "Bytes in other URLs, including resolved references.";
    request_body_bytes, with_request_body_bytes, 1_048_576, "Serialized request body bytes.";
    resume_bytes, with_resume_bytes, 1_048_576, "Bytes per resume document other than a complete order, independently of HTTP.";
    body_bytes, with_body_bytes, 1_048_576, "Decoded bytes in other response bodies.";
    csr_bytes, with_csr_bytes, 524_288, "Bytes of original PKCS #10 DER.";
    revocation_der_bytes, with_revocation_der_bytes, 524_288, "Bytes of original certificate DER in a revocation request (design §4.3).";
    identifiers, with_identifiers, 128, "DNS identifiers in a single requested set.";
    order_resume_bytes, with_order_resume_bytes, 1_179_648, "Bytes of a complete order record, independently of HTTP.";
    authorizations, with_authorizations, 128, "Authorization references per order.";
    challenges, with_challenges, 32, "Challenge objects per authorization, including other types.";
    token_bytes, with_token_bytes, 256, "Literal bytes in one DNS-01 challenge token.";
    orders_per_page, with_orders_per_page, 256, "Order URLs per listing page, counting duplicates.";
    listing_pages, with_listing_pages, 32, "Distinct pages in an account order search.";
    listing_candidates, with_listing_candidates, 1_024, "Distinct order candidates in an account search.";
    certificates, with_certificates, 16, "DER certificates in one response chain.";
    #[cfg(feature = "mtc")]
    certificate_properties, with_certificate_properties, 256, "Properties in one extended PEM response.";
    #[cfg(feature = "mtc")]
    trust_anchor_patterns, with_trust_anchor_patterns, 256, "Group patterns in one extended PEM response.";
    collection_bytes, with_collection_bytes, 8_388_608, "Cumulative body bytes in one certificate collection.";
    collection_paths, with_collection_paths, 16, "Distinct path targets in one certificate collection.";
    eab_id_bytes, with_eab_id_bytes, 1_024, "Decoded ASCII bytes in an external key identifier.";
    nonce_bytes, with_nonce_bytes, 512, "Bytes in a Replay-Nonce after HTTP whitespace removal.";
    partition_nonces, with_partition_nonces, 8, "Cached nonces in a single account partition.";
    cached_nonces, with_cached_nonces, 64, "Cached nonces across this client.";
    nonce_error_bytes, with_nonce_error_bytes, 65_536, "Decoded error body bytes on GET newNonce.";
    header_bytes, with_header_bytes, 65_536, "Aggregate bytes across all response heads.";
    links, with_links, 32, "Link values per response.";
    addresses, with_addresses, 32, "Combined address candidates in one resolution.";
    connect_attempts, with_connect_attempts, 4, "Distinct connection attempts per exchange.";
    informational_responses, with_informational_responses, 4, "Informational heads per exchange.";
    header_fields, with_header_fields, 256, "Field occurrences across all response heads.";
    pre_ack_read_bytes, with_pre_ack_read_bytes, 8_192, "Plaintext bytes per read before acknowledgment.";
    contacts, with_contacts, 16, "Account contact URI occurrences, including duplicates.";
    contact_bytes, with_contact_bytes, 2_048, "UTF-8 bytes per contact URI after JSON decoding.";
    profiles, with_profiles, 128, "Profiles in a directory.";
    profile_name_bytes, with_profile_name_bytes, 256, "UTF-8 bytes in a decoded profile name.";
    profile_descriptor_bytes, with_profile_descriptor_bytes, 4_096, "Bytes in a profile descriptor.";
    caa_identities, with_caa_identities, 128, "CAA identities in a directory.";
    problem_type_bytes, with_problem_type_bytes, 2_048, "Bytes in a problem type.";
    problem_title_bytes, with_problem_title_bytes, 1_024, "Bytes in a problem title.";
    problem_detail_bytes, with_problem_detail_bytes, 4_096, "Bytes in a problem detail.";
    problem_instance_bytes, with_problem_instance_bytes, 8_192, "Bytes in a problem instance.";
    subproblems, with_subproblems, 64, "Subproblems in one problem.";
    json_depth, with_json_depth, 32, "JSON container depth, counting the root as one.";
    json_values, with_json_values, 32_768, "Total JSON values in one document.";
    json_members, with_json_members, 1_024, "Members in any one JSON object.";
    json_key_bytes, with_json_key_bytes, 1_024, "Decoded bytes in a JSON key.";
    json_total_key_bytes, with_json_total_key_bytes, 131_072, "Total decoded key bytes in one document.";
}

impl Limits {
    /// Maximum time for all connection attempts together.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Maximum time for a single exchange, also subject to the operation deadline.
    #[must_use]
    pub const fn exchange_timeout(&self) -> Duration {
        self.exchange_timeout
    }

    /// Maximum nonce age from original receipt through transport handoff (design §5.2).
    /// The same limit applies to a direct acquisition, a checkout and a retry replacement.
    #[must_use]
    pub const fn nonce_lifetime(&self) -> Duration {
        self.nonce_lifetime
    }

    /// Lowers the local five-minute residence limit for unused nonces.
    ///
    /// # Errors
    ///
    /// Returns [`LimitsError::Ceiling`] on zero or an increase.
    pub fn with_nonce_lifetime(mut self, age: Duration) -> Result<Self, LimitsError> {
        if age.is_zero() || age > self.nonce_lifetime {
            return Err(LimitsError::Ceiling);
        }
        self.nonce_lifetime = age;
        Ok(self)
    }

    /// Number of exchange slots shared by one client.
    #[must_use]
    pub const fn concurrency(&self) -> usize {
        self.concurrency
    }

    /// Configures the number of concurrent exchanges independently of the resource ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`LimitsError::Concurrency`] outside the inclusive range 1–64.
    pub fn with_concurrency(mut self, slots: usize) -> Result<Self, LimitsError> {
        if !(1..=64).contains(&slots) {
            return Err(LimitsError::Concurrency);
        }
        self.concurrency = slots;
        Ok(self)
    }

    /// Total HTTP/1 plaintext credit since connection start, including framing (design §4.3).
    ///
    /// Pass `None` before acknowledgment and for bodyless responses. For a permitted body,
    /// supply the smaller of the purpose-specific limit and the dispatch grant. Keep enforcing
    /// that body cap independently. Never reset the cumulative counter when raising credit.
    ///
    /// # Errors
    ///
    /// Returns [`LimitsError::BodyGrant`] for zero or a grant exceeding both response limits,
    /// or [`LimitsError::Overflow`] on arithmetic overflow.
    pub fn plaintext_bytes(&self, body: Option<usize>) -> Result<usize, LimitsError> {
        let Some(grant) = body else {
            return Ok(self.header_bytes);
        };
        if grant == 0 || grant > self.body_bytes.max(self.directory_body_bytes) {
            return Err(LimitsError::BodyGrant);
        }
        self.header_bytes
            .checked_add(grant)
            .and_then(|total| total.checked_add(65_536))
            .ok_or(LimitsError::Overflow)
    }

    /// Total inbound TLS credit, including handshake bytes (design §4.3).
    ///
    /// Use the same body grant and accounting phases as [`Self::plaintext_bytes`].
    ///
    /// # Errors
    ///
    /// Propagates invalid grant and overflow errors from the plaintext calculation and
    /// returns [`LimitsError::Overflow`] if the TLS calculation overflows.
    pub fn tls_bytes(&self, body: Option<usize>) -> Result<usize, LimitsError> {
        self.plaintext_bytes(body)?
            .checked_mul(2)
            .and_then(|total| total.checked_add(262_144))
            .ok_or(LimitsError::Overflow)
    }
}
