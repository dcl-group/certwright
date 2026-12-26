//! Local, caller-authenticated resource projections (design §§10.1 and 12.3).
//! A record carries observations. It never grants permission to sign or send.

use std::{error::Error, fmt, time::SystemTime};

use zeroize::Zeroizing;

use crate::{AccountReference, Limits, Purpose, RecordId, RouteError, RoutingPolicy, Target};

mod decode;
mod encode;
mod issuance;
mod utc;

pub use issuance::*;

/// Compact plaintext for a caller-controlled store (design §§10.1 and 12.3).
///
/// Formatting hides the contents, including URLs and identifiers. The allocation is wiped
/// on ordinary drop. Authenticate and encrypt the bytes before persisting them. The caller
/// protects any additional copies and the storage keys.
pub struct EncodedRecord(Zeroizing<Vec<u8>>);

impl EncodedRecord {
    /// Borrows the exact, sensitive UTF-8 bytes for protected storage.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for EncodedRecord {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for EncodedRecord {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("EncodedRecord { .. }")
    }
}

// Design §10.1 defines these local storage tags and the decoded text ceiling.
const SCHEMA: u8 = 1;
const ACCOUNT: &str = "account";
const TEXT_BYTES: usize = 256;
// Design §§5.4 and 10.1. Only the version 1 canonical SPKI digest has a v1 representation.
const FINGERPRINT_VERSION: u8 = 1;
// RFC 7515 §2 and RFC 4648 §§3.5 and 5. Unpadded text for 16 and 32 octets.
const ID_CHARS: usize = 22;
const HASH_CHARS: usize = 43;

/// Exact decoding rules for an authenticated v1 resource and its parent (design §10.1).
/// Never infer a dialect from the contents of an untrusted document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RecordDialect {
    /// Conventional ACME resources.
    Classic,
    /// MTC draft 09 and Trust Anchor IDs draft 08 together.
    #[cfg(feature = "mtc")]
    Mtc09Tai08,
}

impl RecordDialect {
    /// Stable v1 storage spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            #[cfg(feature = "mtc")]
            Self::Mtc09Tai08 => "mtc-09+tai-08",
        }
    }
}

impl From<crate::Formats> for RecordDialect {
    fn from(formats: crate::Formats) -> Self {
        match formats {
            crate::Formats::PemChain | crate::Formats::LocalPebble => Self::Classic,
            #[cfg(feature = "mtc")]
            crate::Formats::MtcFlexible | crate::Formats::MtcStrict => Self::Mtc09Tai08,
        }
    }
}

/// Coordinates of one resource in the caller's authenticated store.
///
/// The caller assigns a distinct record ID, enforces increasing revisions without wrapping
/// and authenticates the current pair independently of the serialized resource.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RecordVersion {
    id: RecordId,
    revision: u64,
}

impl RecordVersion {
    /// Pairs a record ID with its revision. Zero is a valid initial revision.
    #[must_use]
    pub const fn new(id: RecordId, revision: u64) -> Self {
        Self { id, revision }
    }

    /// The stable record identity, independent of the account's inventory ID.
    #[must_use]
    pub const fn id(&self) -> RecordId {
        self.id
    }

    /// The exact unsigned revision to check against the authoritative index.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
}

impl fmt::Debug for RecordVersion {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("RecordVersion").finish_non_exhaustive()
    }
}

/// An inert observation of one classic ACME account, in the provisional v1 format.
///
/// Protect the record for confidentiality, integrity and freshness. The application owns the
/// inventory binding and any proof of external association. Contacts, terms, credentials and
/// permissions have no representation here. Recheck the signer with [`crate::Client::resume_account`]
/// and complete a separately admitted account read before using saved resources.
///
/// ```
/// use std::time::{Duration, UNIX_EPOCH};
/// use certwright::{
///     AccountClaim, AccountId, AccountRecord, AccountReference, DirectoryUrl, KeyFingerprint,
///     Limits, ProviderId, RecordId, RecordVersion, RegistryId, RoutingPolicy, Scope, Target,
/// };
///
/// // Synthetic facts that a real application would obtain from its protected inventory.
/// let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(10))?;
/// let directory = DirectoryUrl::new("https://ca.example/directory", &limits)?;
/// let scope = Scope::new(ProviderId::new([1; 16])?, 7, directory);
/// let claim = AccountClaim::new(RegistryId::new([2; 16])?, &scope,
///     AccountId::new([3; 16])?, KeyFingerprint::from_v1([4; 32]));
/// let routing = RoutingPolicy::new(scope);
/// let url = Target::parse("https://ca.example/account/5", &limits)?;
/// let trusted = AccountReference::from_trusted(&routing, &claim, &url, &limits)?;
/// let version = RecordVersion::new(RecordId::new([6; 16])?, 0);
/// let saved = AccountRecord::new(version, &trusted, UNIX_EPOCH, "valid", None, &routing, &limits)?;
/// let bytes = saved.encode()?;
///
/// // After storage, authenticate the bytes and retrieve the current version independently.
/// let restored = AccountRecord::decode(bytes.as_bytes(), version, &trusted, &routing, &limits)?;
/// assert_eq!(restored.reference().url(), &url);
/// assert!(restored.orders().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AccountRecord {
    dialect: RecordDialect,
    version: RecordVersion,
    reference: AccountReference,
    observed_at: SystemTime,
    status: Zeroizing<String>,
    orders: Option<Target>,
    encoded_len: usize,
}

impl fmt::Debug for AccountRecord {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("AccountRecord").finish_non_exhaustive()
    }
}

impl AccountRecord {
    /// Projects a complete observation using a trusted account binding (design §§6.2 and 10.1).
    ///
    /// Supply the original observation time and exact status. Omit an unavailable orders URL.
    /// Even a saved `valid` status grants no authority. This is a local check without I/O.
    ///
    /// # Errors
    ///
    /// Rejects a different scope, denied route, unsupported key identity, invalid status or
    /// UTC instant, insufficient storage, or a record exceeding the active JSON limits.
    pub fn new(
        version: RecordVersion,
        reference: &AccountReference,
        observed_at: SystemTime,
        status: &str,
        orders: Option<&Target>,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        if status.len() > TEXT_BYTES.min(limits.resume_bytes()) {
            return Err(ResumeError::LimitExceeded);
        }
        let mut owned = Zeroizing::new(String::new());
        owned
            .try_reserve_exact(status.len())
            .map_err(|_| ResumeError::Capacity)?;
        owned.push_str(status);
        Self::checked(
            version,
            reference,
            observed_at,
            owned,
            orders.cloned(),
            routing,
            limits,
            RecordDialect::Classic,
        )
    }

    /// Project a freshly validated account observation for the pinned MTC dialect.
    ///
    /// Use a separate record identity from conventional issuance, even when the
    /// confirmed account is shared. No profile or algorithm is selected by this step.
    ///
    /// # Errors
    ///
    /// Rejects any failure of [projection](Self::new) or a record exceeding the limits.
    #[cfg(feature = "mtc")]
    pub fn new_mtc(
        version: RecordVersion,
        reference: &AccountReference,
        observed_at: SystemTime,
        status: &str,
        orders: Option<&Target>,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let mut record = Self::new(
            version,
            reference,
            observed_at,
            status,
            orders,
            routing,
            limits,
        )?;
        record.dialect = RecordDialect::Mtc09Tai08;
        record.encoded_len = encode::measure(&record, limits)?;
        Ok(record)
    }

    // Both paths bound the status before copying. Move the decoder's wiping buffer directly
    // into the observation so restoration requires no second copy of the remote text.
    #[expect(
        clippy::too_many_arguments,
        reason = "check the protected dialect independently of the account fields"
    )]
    fn checked(
        version: RecordVersion,
        reference: &AccountReference,
        observed_at: SystemTime,
        status: Zeroizing<String>,
        orders: Option<Target>,
        routing: &RoutingPolicy,
        limits: &Limits,
        dialect: RecordDialect,
    ) -> Result<Self, ResumeError> {
        if reference.scope() != routing.scope()
            || reference.claim().check_scope(routing.scope()).is_err()
        {
            return Err(ResumeError::BindingMismatch);
        }
        if reference.claim().fingerprint().version() != FINGERPRINT_VERSION {
            return Err(ResumeError::Unsupported);
        }
        let authorize = |purpose, target: &Target| {
            routing
                .authorize(purpose, target, limits)
                .map_err(|error| match error {
                    RouteError::TooLong => ResumeError::LimitExceeded,
                    _ => ResumeError::PolicyDenied,
                })
        };
        authorize(Purpose::Directory, reference.scope().directory().target())?;
        authorize(Purpose::ReadAccount, reference.url())?;
        if let Some(target) = &orders {
            authorize(Purpose::ListOrders, target)?;
        }
        if status.is_empty() || status.chars().any(char::is_control) {
            return Err(ResumeError::InvalidRecord);
        }
        let mut record = Self {
            dialect,
            version,
            reference: reference.clone(),
            observed_at,
            status,
            orders,
            encoded_len: 0,
        };
        record.encoded_len = encode::measure(&record, limits)?;
        Ok(record)
    }

    /// Restores an authenticated v1 account against an independent inventory reference.
    ///
    /// Before calling, authenticate and decrypt the entire document. Obtain `expected` and
    /// `trusted` from the same authoritative transaction, checking the latest revision and
    /// its binding to the current registry and claim. These checks cannot detect a rollback
    /// of the index itself. Only `trusted` can supply external association evidence.
    ///
    /// # Errors
    ///
    /// Rejects malformed, unsupported or over-limit documents, different record coordinates,
    /// changed account bindings and targets outside the current routing policy.
    /// A complete input over the byte limit returns [`ResumeError::LimitExceeded`] before
    /// parsing. The JSON boundary reports structural and typed field failures, including
    /// individual string limits, as [`ResumeError::InvalidRecord`]. No parser text or
    /// supplied field value appears in the error.
    pub fn decode(
        bytes: &[u8],
        expected: RecordVersion,
        trusted: &AccountReference,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        decode::account(
            bytes,
            expected,
            trusted,
            routing,
            limits,
            RecordDialect::Classic,
        )
    }

    /// Restore an authenticated account projection under the original pinned MTC dialect.
    /// Authenticate and check freshness as for [classic accounts](Self::decode).
    ///
    /// # Errors
    ///
    /// Rejects a different dialect or any invalid binding, encoding or limit.
    #[cfg(feature = "mtc")]
    pub fn decode_mtc(
        bytes: &[u8],
        expected: RecordVersion,
        trusted: &AccountReference,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        decode::account(
            bytes,
            expected,
            trusted,
            routing,
            limits,
            RecordDialect::Mtc09Tai08,
        )
    }

    /// The caller-selected dialect of the stored account and its children.
    #[must_use]
    pub const fn dialect(&self) -> RecordDialect {
        self.dialect
    }

    /// Emits compact UTF-8 JSON for protected storage. The returned bytes are plaintext.
    ///
    /// The buffer is wiped on ordinary drop. Keep all copies and the caller's input private.
    ///
    /// # Errors
    ///
    /// Fails if the measured representation cannot be allocated or written exactly.
    pub fn encode(&self) -> Result<EncodedRecord, ResumeError> {
        encode::account(self).map(EncodedRecord)
    }

    /// The record coordinates checked at construction or restore.
    #[must_use]
    pub const fn version(&self) -> RecordVersion {
        self.version
    }

    /// The independently supplied reference for local signer preflight.
    #[must_use]
    pub const fn reference(&self) -> &AccountReference {
        &self.reference
    }

    /// The exact, possibly unknown account status at observation. Treat it as untrusted text.
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// The sensitive listing URL, if saved. A fresh account read must precede any use.
    #[must_use]
    pub const fn orders(&self) -> Option<&Target> {
        self.orders.as_ref()
    }

    /// The UTC observation instant, independent of any monotonic deadlines.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }
}

/// A bounded local refusal. No variant retains input bytes, URLs or a parser diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResumeError {
    /// A required field, value, JSON structure or decoding budget was invalid.
    /// Includes overlong decoded fields encountered by the JSON parser.
    InvalidRecord,
    /// The schema, resource kind, dialect or fingerprint version is unsupported.
    Unsupported,
    /// The record ID or revision differs from the caller's current pair.
    VersionMismatch,
    /// A saved coordinate or association differs from the trusted binding.
    BindingMismatch,
    /// A stored instant is invalid or cannot be represented exactly on this platform.
    InvalidTime,
    /// The current routing policy denies a target for its required purpose.
    PolicyDenied,
    /// The entire input or a locally measured projection exceeds an active limit.
    /// For an individual field rejected during parsing see [`Self::InvalidRecord`].
    LimitExceeded,
    /// The local provider could not recompute the required protected resource digest.
    Crypto,
    /// A protected buffer could not be allocated or written within its measured size.
    Capacity,
}

impl fmt::Display for ResumeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidRecord => "invalid or over-budget resume document",
            Self::Unsupported => "unsupported resume format or version",
            Self::VersionMismatch => "resume record ID or revision mismatch",
            Self::BindingMismatch => "resume resource binding mismatch",
            Self::InvalidTime => "invalid or unrepresentable UTC instant",
            Self::PolicyDenied => "resume target denied by routing policy",
            Self::LimitExceeded => "resume record exceeds an active limit",
            Self::Crypto => "resume resource digest unavailable",
            Self::Capacity => "resume buffer unavailable",
        })
    }
}

impl Error for ResumeError {}
