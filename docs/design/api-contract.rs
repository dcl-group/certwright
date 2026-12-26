//! Compile-only design for section 2, including the planned lifecycle methods.
//! See crate rustdoc and the package consumers for executable account and issuance calls.
//! Opaque stand-ins omit layout, accessors and constructors. No request can be sent here.
#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

macro_rules! opaque {
    ($($name:ident),* $(,)?) => { $(pub struct $name { _private: () })* };
}

opaque!(
    Scope,
    DirectoryUrl,
    DirectorySnapshot,
    CorrelationToken,
    Problem,
    Receipt,
    ProductVersion,
    RetryAdvice,
    BoundedRetryField,
    Limits,
    ProviderRoutes,
    AccountReference,
    ProvisionalAccountLocation,
    AccountStatus,
    ListingCapability,
    Target,
    PinEvidence,
    RejectionEvidence,
    TermsConsent,
    OperatorAction,
    RecordVersion,
    AccountRecord,
    EncodedRecord,
    Registration,
    AccountKey,
    Signature,
    PublicKey,
    EabHandle,
    ContactUpdate,
    ObservedContacts,
    OrderInput,
    OrderIntent,
    ObservationId,
    IssuanceEvidence,
    PageRequest,
    Acknowledgment,
    CheckedCsr,
    Download,
    ProvisionalOrderRecord,
    OrderRecord,
    AuthorizationRecord,
    ChallengeRecord,
    CertificateRecord,
    ListCursorRecord,
    CollectionRecord,
    PathRecord,
    RecoveredPrimary,
    RecoveredAlternate,
    OrderReference,
    OrderSnapshot,
    ListingBudget,
    ListCursor,
    OrderPage,
    ListedCandidate,
    CandidateEvidence,
    AuthorizationRef,
    AuthorizationObservation,
    AuthorizationSnapshot,
    ChallengeRef,
    ChallengeSnapshot,
    Dns01Material,
    DnsApproval,
    ReadyOrder,
    CertificateRef,
    PathRef,
    Formats,
    MtcPath,
    PollApproval,
    CollectionBudget,
    Primary,
    Alternate,
    AriIdentifier,
    Predecessor,
    EligiblePredecessor,
    RenewalInfo,
    IssuanceRecord,
    RevocationIntent,
    RevocationAccess,
    RevocationReason,
    RevocationOutcome,
    KeyFingerprint,
    ExclusionWitness,
    AccountClaim,
    Plan,
    Allocation,
    UnsentProof,
    Deferral,
    DispatchReceipt,
    HeadEvidence,
    BodyLimits,
    BodyBytes,
    Dispatched,
    Unconfirmed,
);

macro_rules! borrowed {
    ($($name:ident),* $(,)?) => {
        $(pub struct $name<'a> {
            _private: std::marker::PhantomData<&'a ()>,
        })*
    };
}

borrowed!(
    AllocationRequest,
    AdmissionRequest,
    Permit,
    DispatchRequest,
    CloseRequest,
    Observation,
    Settlement,
    CollectionSnapshot,
    CollectionOperation,
    PrimaryArtifact,
    PathRecordFields,
    PathOperation,
    PathSelection,
    PathAttempt,
    DownloadHead,
    PathReceipt,
    AlternateArtifact,
    PathSnapshot,
);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AttemptId(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OperationId(pub [u8; 16]);
pub type Digest = [u8; 32];
pub type AdapterResult<T> = Result<T, AdapterError>;
pub type Outcome<T> = Result<Observed<T>, Failure>;

/// The delay can encode sensitive scheduling policy.
impl std::fmt::Debug for Deferral {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Deferral { .. }")
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum FailureKind {
    InvalidInput,
    Unsupported,
    PolicyDenied,
    Deferred(Deferral),
    PermitExpired,
    BudgetExhausted,
    KeyConflict,
    Registry,
    Signer,
    Crypto,
    Cancelled,
    Deadline,
    Transport,
    TlsCertificate,
    Observer,
    InvalidResponse,
    BindingMismatch,
    Acme,
    RateLimited,
    Unavailable,
}

/// Certainty of a resource conflict is distinct from certainty of a remote effect.
#[derive(Debug)]
#[non_exhaustive]
pub enum BindingConflict {
    Provisional,
    Confirmed,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Stage {
    Local,
    Allocated,
    Admitted,
    Signed,
    Dispatched,
    PossibleWrite,
    Headers,
    BodyComplete,
    Validated,
    TlsProbe,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Certainty {
    NotApplicable,
    Unsent,
    Unknown,
    Rejected,
    Confirmed,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum AdapterError {
    Failed,
    TlsCertificate,
    InvalidResponse,
    PolicyDenied,
    Deadline,
    Cancelled,
    BudgetExhausted,
}

/// The last variant is a local journal label. It cannot appear on the HTTP wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Method {
    Get,
    Head,
    Post,
    TlsProbe,
}

/// Route roles include discovery-only endpoints. The operation set is narrower.
#[derive(Debug)]
#[non_exhaustive]
pub enum Purpose {
    Directory,
    NewNonce,
    NewAccount,
    ReadAccount,
    ReadAccountForRevocation,
    UpdateContacts,
    ListOrders,
    NewOrder,
    ReadOrder,
    ReadAuthorization,
    ReadChallenge,
    Acknowledge,
    Finalize,
    Download,
    RevokeCert,
    RenewalInfo,
    KeyChange,
    NewAuthz,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Rejection {
    BadNonce,
    UserActionRequired,
    OrderNotReady,
    BadCsr,
    AlreadyRevoked,
    BadRevocationReason,
    AlreadyReplaced,
    MalformedOrder,
    InvalidProfile,
}

#[non_exhaustive]
pub enum RetryHandoff {
    Admitted(AttemptId),
    Closed,
}

/// Plan::issuance exposes the signed action. Nonce children share the applicable listing
/// or download grant through Plan::listing and Plan::download, without submission authority.
#[non_exhaustive]
pub enum Issuance {
    Create(OrderInput),
    ListOrders(PageRequest),
    InspectOrder(ListedCandidate),
    ReadOrder(OrderReference),
    ReadAuthorization(AuthorizationRef),
    InspectAuthorization(AuthorizationRef),
    ReadChallenge(Arc<ChallengeRef>),
    Acknowledge(Acknowledgment),
    Download(Download),
    Finalize {
        order: ReadyOrder,
        csr: Arc<CheckedCsr>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpWrite {
    NotStarted,
    Possible,
}

#[non_exhaustive]
pub struct AttemptSummary {
    pub id: AttemptId,
    pub parent: Option<AttemptId>,
    pub retry_of: Option<AttemptId>,
    pub method: Method,
    pub purpose: Purpose,
    pub pin: Option<PinEvidence>,
    pub stage: Stage,
    http_write: HttpWrite,
    pub tls: Option<NegotiatedTls>,
    pub status: Option<u16>,
    pub metadata: Option<Receipt>,
    pub problem: Option<Arc<Problem>>,
    pub effect: Certainty,
    pub rejection: Option<RejectionEvidence>,
    pub finalize_retry: FinalizeRetry,
    pub retry_handoff: Option<RetryHandoff>,
    pub account_status: Option<Arc<AccountStatus>>,
    pub issuance: IssuanceEvidence,
    pub operator_action: Option<OperatorAction>,
    pub headers_recorded: bool,
    pub body_limit_recorded: bool,
    pub settled: bool,
    pub body_grant: Option<usize>,
    pub body_bytes: Option<usize>,
}

impl AttemptSummary {
    pub const fn http_write(&self) -> HttpWrite {
        self.http_write
    }
}

pub struct Evidence {
    pub operation: OperationId,
    /// Present once an attempt has been allocated.
    pub journal: Option<JournalId>,
    /// Retain the conflict even when an observer error takes precedence.
    pub binding_conflict: Option<BindingConflict>,
    pub correlation: CorrelationToken,
    pub cancellation_requested: bool,
    pub decisive: Option<AttemptId>,
    pub attempts: Vec<AttemptSummary>,
    /// Evidence for original-key lookup only. Never accepted by read_account.
    pub provisional_account: Option<ProvisionalAccountLocation>,
    pub provisional_order: Option<OrderReference>,
}

pub struct Failure {
    pub kind: FailureKind,
    pub stage: Stage,
    pub effect: Certainty,
    pub problem: Option<Arc<Problem>>,
    pub evidence: Box<Evidence>,
}

// Omit the caller's data, raw source, remote problem and sensitive references.
impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self.kind {
            FailureKind::Cancelled => "ACME operation canceled",
            FailureKind::Deadline => "ACME operation deadline exceeded",
            FailureKind::RateLimited => "ACME rate limit observed",
            _ => "ACME operation failed",
        };
        out.write_str(message)
    }
}

impl std::fmt::Debug for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, out)
    }
}

impl std::error::Error for Failure {}

#[derive(Debug)]
#[non_exhaustive]
pub enum AccountOrigin {
    Lookup,
    Created,
    Existing,
    Read,
    Updated,
    /// The observation is complete. Its status and the attempted change are separate facts.
    UpdateUnconfirmed(ContactDiscrepancy),
}

#[derive(Debug)]
#[non_exhaustive]
pub enum ContactDiscrepancy {
    Missing,
    Different,
}

/// An issuing-account binding that permits revocation only, subject to fresh checks.
pub struct RevocationOnly {
    read_reference: Unconfirmed,
}

impl RevocationOnly {
    pub fn as_unconfirmed(&self) -> &Unconfirmed {
        &self.read_reference
    }
}

pub struct Confirmed {
    revocation: RevocationOnly,
}

impl Confirmed {
    /// Borrow the reference for an authenticated account refresh.
    pub fn as_unconfirmed(&self) -> &Unconfirmed {
        self.revocation.as_unconfirmed()
    }

    /// Narrow active authority. Retirement invalidates all previously active views.
    pub fn as_revocation_only(&self) -> &RevocationOnly {
        &self.revocation
    }
}

/// Only a settled parent with the required matching 400 problem establishes absence.
#[non_exhaustive]
pub enum AccountLookup {
    Found(Box<AccountSnapshot>),
    Absent,
}

impl std::fmt::Debug for AccountLookup {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Found(_) => "Found",
            Self::Absent => "Absent",
        })
    }
}

/// Information available through accessors. Live confirmation is rechecked on use.
pub struct AccountSnapshot {
    pub origin: AccountOrigin,
    pub status: AccountStatus,
    /// Exactly the observed contacts. None and a present empty list are distinct.
    pub contacts: Option<ObservedContacts>,
    pub observed_at: SystemTime,
    pub listing: ListingCapability,
    pub reference: Unconfirmed,
    pub usable: Option<Confirmed>,
}

pub struct Observed<T> {
    pub value: T,
    pub evidence: Evidence,
}

/// Opaque per-client deadline. No cross-domain ordering or serialization.
#[derive(Clone)]
pub struct Deadline {
    domain: Arc<()>,
    at: Duration,
}

#[non_exhaustive]
#[derive(Debug, PartialEq, Eq)]
pub enum DeadlineError {
    ZeroInterval,
    Overflow,
    ForeignDomain,
    Expired,
}

impl DeadlineError {
    /// Constructor errors do not themselves allocate an operation or attempt.
    pub fn failure_kind(&self) -> FailureKind {
        match self {
            Self::ZeroInterval | Self::Overflow | Self::ForeignDomain => FailureKind::InvalidInput,
            Self::Expired => FailureKind::Deadline,
        }
    }
}

pub trait Clock: Send + Sync {
    fn utc(&self) -> SystemTime;
    /// Elapsed time since this clock's fixed origin.
    fn now(&self) -> Duration;
    fn sleep_until(&self, at: Duration) -> impl Future<Output = ()> + Send;
}

pub trait CancelSignal: Send + Sync {
    fn is_cancelled(&self) -> bool;
    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()>;
}

pub struct OperationContext<'a> {
    pub scope: &'a Scope,
    pub operation: OperationId,
    pub correlation: &'a CorrelationToken,
    pub deadline: Deadline,
    pub cancellation: &'a dyn CancelSignal,
    /// Operation credit remains subject to any listing and collection budgets.
    pub attempt_limit: u32,
    pub commit_timeout: Duration,
}

pub trait Signer: Send + Sync {
    fn public(&self) -> AdapterResult<&AccountKey>;
    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send;
}

pub trait Crypto: Send + Sync {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest>;
    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()>;
    fn verify_es256(
        &self,
        key: &AccountKey,
        input: &[u8],
        signature: &Signature,
    ) -> AdapterResult<()>;
    fn hs256(
        &self,
        key: &EabHandle,
        input: &[u8],
    ) -> impl Future<Output = AdapterResult<[u8; 32]>> + Send;
}

/// Stable identities of the two stores. Local attempt numbers alone need not be unique.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct JournalId(pub [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RegistryId(pub [u8; 16]);

/// Each finalize admission and dispatch compares these facts with the shared order record.
#[non_exhaustive]
pub struct Finalization {
    pub account: Target,
    pub order: Target,
    pub revision: u64,
    pub target: Target,
    pub csr_digest: Digest,
    pub leaf_fingerprint: KeyFingerprint,
    /// Only for a reserved badNonce handoff in this same journal and operation.
    pub retry_of: Option<AttemptId>,
}

#[non_exhaustive]
pub enum PinPurpose {
    Register(Target),
    Finalize(Finalization),
}

/// The registry is selected before allocation. The journal binds the exact intent to its ID.
#[non_exhaustive]
pub struct PinIntent {
    pub registry: RegistryId,
    pub scope: Scope,
    pub operation: OperationId,
    pub claim: AccountClaim,
    pub purpose: PinPurpose,
}

#[non_exhaustive]
pub struct PinBinding {
    pub journal: JournalId,
    pub attempt: AttemptId,
    pub intent: PinIntent,
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ReleaseKind {
    Fenced,
    Settled,
}

/// Only the wrapper projects this proof from a verified acknowledgment for this binding.
pub struct ReleaseProof {
    kind: ReleaseKind,
    binding: PinBinding,
}

impl ReleaseProof {
    pub fn binding(&self) -> &PinBinding {
        &self.binding
    }

    pub fn kind(&self) -> ReleaseKind {
        self.kind
    }
}

/// Read-only result for an existing account role in this inventory.
#[non_exhaustive]
pub enum AccountRole {
    /// A known imported account key without a trusted URL. Lookup only.
    UnlocatedExisting,
    Pending,
    Active(Target),
    Retired(Target),
}

impl std::fmt::Debug for AccountRole {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::UnlocatedExisting => "UnlocatedExisting",
            Self::Pending => "Pending",
            Self::Active(_) => "Active",
            Self::Retired(_) => "Retired",
        })
    }
}

/// An authoritative negative check differs from an unavailable or inconsistent inventory.
#[derive(Debug)]
#[non_exhaustive]
pub enum RegistryError {
    KeyConflict,
    Unavailable,
    InvalidBinding,
}

impl RegistryError {
    pub fn failure_kind(&self) -> FailureKind {
        match self {
            Self::KeyConflict => FailureKind::KeyConflict,
            Self::Unavailable | Self::InvalidBinding => FailureKind::Registry,
        }
    }
}

pub type RegistryResult<T> = Result<T, RegistryError>;

/// Deferral occurs before admission. No permit exists to retain.
#[non_exhaustive]
pub enum PinReservation {
    Pinned(ExclusionWitness),
    Deferred(Deferral),
}

pub trait Registry: Send + Sync {
    fn namespace(&self) -> RegistryId;
    /// Read an existing claim. Missing, foreign, leaf and purged bindings never qualify.
    /// This operation cannot enroll a key, pin it or authorize a registration.
    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send;
    /// For registration only. Identical active bindings on a pending claim return the same witness.
    /// After durable badNonce rejection and release, a fresh attempt for the same pending
    /// claim gets a new pin. This witness cannot substitute for admission or consent.
    /// Report KeyConflict for an imported, confirmed, retired, purged, foreign or leaf binding.
    /// A competing live owner yields Deferred. An unavailable inventory is a registry failure.
    fn reserve_account_key(
        &self,
        claim: &AccountClaim,
        binding: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send;
    /// Each attempt pins the exact CSR. No account role is compatible.
    fn pin_csr_exclusion(
        &self,
        binding: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send;
    fn revalidate_pin(
        &self,
        witness: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send;
    /// A fenced proof closes this binding even before a delayed reserve arrives.
    /// Repeating the matching release cannot fail solely because the binding is already closed.
    fn release_pin(
        &self,
        binding: &PinBinding,
        proof: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send;
}

#[non_exhaustive]
pub enum Admission<'a> {
    Grant(Permit<'a>),
    Deny,
    BudgetExhausted,
    Expired,
    Defer(Deferral),
}

#[derive(Debug)]
#[non_exhaustive]
pub enum BudgetStatus {
    Available,
    Exhausted,
    Deferred(Deferral),
    Stale,
    Denied,
}

#[non_exhaustive]
pub enum Dispatch {
    Recorded(DispatchReceipt),
    Unsent(FailureKind, UnsentProof),
    /// The transaction fences this attempt before issuing the proof.
    Deferred(Deferral, UnsentProof),
}

#[non_exhaustive]
pub enum ObservationKind {
    Headers,
    FramingRefused,
    BodyLimit,
    Rejected(Rejection),
    Quarantine(ObservationId),
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Durability {
    Volatile,
    Durable,
}

/// Only settlement of a definitively rejected finalize POST may reserve a retry.
#[derive(Debug)]
#[non_exhaustive]
pub enum FinalizeRetry {
    NoReservation,
    Reserve,
}

#[non_exhaustive]
pub enum AttemptOrigin {
    Initial,
    NonceFor(AttemptId),
    RetryOf(AttemptId),
}

pub trait Observer: Send + Sync {
    fn namespace(&self) -> JournalId;
    fn durability(&self) -> Durability {
        Durability::Volatile
    }
    /// Opt in only with authoritative resource fences, quarantine and cumulative counters.
    fn supports_issuance(&self) -> bool {
        false
    }
    /// Opt in with authenticated history and authorization at every debit, including children.
    fn supports_revocation(&self) -> bool {
        false
    }
    /// Check the current decision before nonce acquisition, signing and dispatch.
    fn check_revocation(&self, _plan: &Plan) -> impl Future<Output = AdapterResult<bool>> + Send {
        std::future::ready(Ok(false))
    }
    /// Cancellable inquiry for an admitted shared grant. Dispatch alone can spend credit.
    fn check_budget(
        &self,
        _plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        std::future::ready(Ok(BudgetStatus::Denied))
    }
    /// Close an unconsumed reservation. Never fence its admitted successor.
    fn close_finalization_retry(
        &self,
        _predecessor: &PinBinding,
    ) -> impl Future<Output = AdapterResult<()>> + Send {
        std::future::ready(Err(AdapterError::PolicyDenied))
    }
    /// Persist the exact request.allocated(id).binding() before acknowledging.
    /// Each nonce attempt has its own ID, a link to the parent and no pin.
    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send;
    /// Atomically claim the ready order revision on finalize.
    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send;
    /// Consume the permit and check the matching witness, ownership and current revision.
    /// A nonce child spends its own debit without changing the parent's ownership.
    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send;
    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send;
    /// On headers, suspend conflicting order and challenge bindings in this transaction.
    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send;
    /// Apply settlement.finalize_retry() and settlement.body_charge() in the commit.
    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send;
}

#[derive(Debug)]
#[non_exhaustive]
pub enum FramingPolicy {
    NormalizedHttp1,
    RawHttp1,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsPolicy {
    #[default]
    PreferHybrid,
    RequireHybrid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsGroup(u16);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedTls {
    pub version: TlsVersion,
    pub group: TlsGroup,
}

pub struct Head<B> {
    pub framing: FramingPolicy,
    /// Other validated fields, excluding Retry-After and Date.
    pub evidence: HeadEvidence,
    pub retry: RetryEvidence,
    pub body: Option<B>,
}

/// Preserve multiplicity without allocating a list or interpreting any clock.
#[non_exhaustive]
pub enum RetryField {
    Missing,
    Multiple,
    One(BoundedRetryField),
}

#[non_exhaustive]
pub enum RetryEvidence {
    /// The decoder requires field values to be discarded.
    Unavailable,
    Fields {
        retry_after: RetryField,
        date: RetryField,
    },
}

/// No reference, nonce, arbitrary header map or response stream crosses this boundary.
pub struct RefusedHead {
    pub framing: FramingPolicy,
    pub status: u16,
    pub retry: RetryEvidence,
}

/// Only the wrapper resolves evidence against its clock and sends this to the observer.
#[non_exhaustive]
pub struct RefusalReceipt {
    pub framing: FramingPolicy,
    pub tls: Option<NegotiatedTls>,
    pub status: u16,
    pub observed_at: SystemTime,
    pub advice: RetryAdvice,
}

/// Opaque to the adapter. An error from start means there was no reliable final head.
pub struct Received<B> {
    _result: Result<Head<B>, RefusedHead>,
}

pub trait Transport: Send + Sync {
    type Body: Send;
    fn framing_policy(&self) -> FramingPolicy;
    fn tls_policy(&self) -> TlsPolicy {
        TlsPolicy::PreferHybrid
    }
    fn supports(&self, routing: &RoutingPolicy) -> bool;
    fn preflight(&self) -> AdapterResult<()> {
        Ok(())
    }
    fn start(
        &self,
        request: Dispatched,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send;
    fn read(
        &self,
        body: Self::Body,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send;
}

/// One immutable routing configuration for one exact provider, generation and directory.
pub struct RoutingPolicy {
    pub scope: Scope,
    pub tls: TlsPolicy,
    pub routes: ProviderRoutes,
}

/// Checked product/version pairs. The wrapper supplies the library's own identifier.
pub struct TransportIdentity {
    pub connector: ProductVersion,
    pub caller: Option<ProductVersion>,
}

/// Field names illustrate construction. Implementations keep state private.
pub struct Client<T: Transport, O: Observer, C: Clock, K = ()> {
    pub transport: T,
    pub observer: O,
    clock: C,
    clock_domain: Arc<()>,
    pub identity: TransportIdentity,
    pub crypto: K,
    pub limits: Limits,
    pub routing: RoutingPolicy,
}

impl<T: Transport, O: Observer, C: Clock> Client<T, O, C> {
    /// Each policy input has already passed its checked constructor.
    pub fn new(
        transport: T,
        observer: O,
        clock: C,
        limits: Limits,
        routing: RoutingPolicy,
        identity: TransportIdentity,
    ) -> Self {
        Self {
            transport,
            observer,
            clock,
            clock_domain: Arc::new(()),
            identity,
            crypto: (),
            limits,
            routing,
        }
    }

    /// One consuming attachment retains the original clock and journal.
    pub fn with_crypto<K: Crypto>(self, crypto: K) -> Client<T, O, C, K> {
        Client {
            transport: self.transport,
            observer: self.observer,
            clock: self.clock,
            clock_domain: self.clock_domain,
            identity: self.identity,
            crypto,
            limits: self.limits,
            routing: self.routing,
        }
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Send + Sync> Client<T, O, C, K> {
    /// Reject a zero interval or arithmetic overflow. The clock cannot be replaced in place.
    pub fn deadline_after(&self, timeout: Duration) -> Result<Deadline, DeadlineError> {
        if timeout.is_zero() {
            return Err(DeadlineError::ZeroInterval);
        }
        let at = self
            .clock
            .now()
            .checked_add(timeout)
            .ok_or(DeadlineError::Overflow)?;
        Ok(Deadline {
            domain: Arc::clone(&self.clock_domain),
            at,
        })
    }

    /// Check domain identity before comparing ticks, including on the first operation poll.
    pub fn remaining(&self, deadline: &Deadline) -> Result<Duration, DeadlineError> {
        if !Arc::ptr_eq(&self.clock_domain, &deadline.domain) {
            return Err(DeadlineError::ForeignDomain);
        }
        deadline
            .at
            .checked_sub(self.clock.now())
            .filter(|left| !left.is_zero())
            .ok_or(DeadlineError::Expired)
    }
}

pub struct Account<'a, S: Signer, R: Registry, State = Confirmed> {
    pub identity: &'a AccountIdentity<'a, S, R>,
    pub state: &'a State,
}

/// An account lookup needs the inventory and stable claim, with no EAB or consent input.
pub struct AccountIdentity<'a, S: Signer, R: Registry> {
    pub directory: &'a DirectorySnapshot,
    pub signer: &'a S,
    pub registry: &'a R,
    pub claim: &'a AccountClaim,
    /// When present, only original-key lookup is permitted.
    pub provisional: Option<&'a ProvisionalAccountLocation>,
    pub require_external_association: bool,
}

/// The key is already in caller custody. Registration obtains a fresh attempt pin.
pub struct PendingAccount<'a, S: Signer, R: Registry> {
    pub identity: &'a AccountIdentity<'a, S, R>,
    pub eab: Option<&'a EabHandle>,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum AriInputError {
    TooLarge,
    InvalidCertificate,
    InvalidAuthorityKeyIdentifier,
    InvalidSerial,
}

/// Signature of the pure AriIdentifier::from_leaf_der constructor.
/// This function type is only a notation for the design appendix.
pub type FromLeafDer = fn(leaf_der: &[u8]) -> Result<Option<AriIdentifier>, AriInputError>;

/// These signatures stand for inherent Client methods. This trait exists only for type checking.
pub trait Operations {
    /// Available with HTTPS. One authenticated connection, no HTTP or credential use.
    fn probe_tls(
        &self,
        op: &OperationContext<'_>,
        purpose: Purpose,
        target: &Target,
    ) -> impl Future<Output = Outcome<NegotiatedTls>> + Send;
    fn directory(
        &self,
        op: &OperationContext<'_>,
        url: &DirectoryUrl,
    ) -> impl Future<Output = Outcome<DirectorySnapshot>> + Send;
    /// Check the existing role before touching the signer. Never create a role on a miss.
    fn lookup_account(
        &self,
        op: &OperationContext<'_>,
        identity: &AccountIdentity<'_, impl Signer, impl Registry>,
    ) -> impl Future<Output = Outcome<AccountLookup>> + Send;
    fn register_account(
        &self,
        op: &OperationContext<'_>,
        pending: &PendingAccount<'_, impl Signer, impl Registry>,
        input: Registration,
    ) -> impl Future<Output = Outcome<AccountSnapshot>> + Send;
    /// Local confirmation after a new observation. Never submits agreement or retries.
    fn confirm_operator_action(
        &self,
        action: &OperatorAction,
        consent: &TermsConsent,
    ) -> Result<(), FailureKind>;
    fn resume_account(
        &self,
        op: &OperationContext<'_>,
        signer: &impl Signer,
        saved: &AccountReference,
    ) -> Outcome<Unconfirmed>;
    fn read_account(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry, Unconfirmed>,
    ) -> impl Future<Output = Outcome<AccountSnapshot>> + Send;
    /// Revocation-only refresh for a retired issuing account. No general confirmation.
    fn read_account_for_revocation(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry, Unconfirmed>,
        issuance: &IssuanceRecord,
    ) -> impl Future<Output = Outcome<RevocationOnly>> + Send;
    fn update_contacts(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        update: ContactUpdate,
    ) -> impl Future<Output = Outcome<AccountSnapshot>> + Send;
    fn new_order(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        input: OrderInput,
    ) -> impl Future<Output = Outcome<OrderSnapshot>> + Send;
    fn read_order(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        order: &OrderReference,
    ) -> impl Future<Output = Outcome<OrderSnapshot>> + Send;
    fn list_orders(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        cursor: Option<&ListCursor>,
        budget: &ListingBudget,
    ) -> impl Future<Output = Outcome<OrderPage>> + Send;
    fn inspect_order(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        candidate: &ListedCandidate,
        budget: &ListingBudget,
    ) -> impl Future<Output = Outcome<CandidateEvidence>> + Send;
    fn read_authorization(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        authorization: &AuthorizationRef,
    ) -> impl Future<Output = Outcome<AuthorizationSnapshot>> + Send;
    fn inspect_authorization(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        authorization: &AuthorizationRef,
    ) -> impl Future<Output = Outcome<AuthorizationObservation>> + Send;
    fn dns01(
        &self,
        op: &OperationContext<'_>,
        account_key: &AccountKey,
        order: &OrderSnapshot,
        authorization: &AuthorizationSnapshot,
    ) -> Outcome<Dns01Material>;
    /// Consume approval for the observed challenge, exact owner, literal token and TXT string.
    fn acknowledge(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        approval: DnsApproval,
    ) -> impl Future<Output = Outcome<ChallengeSnapshot>> + Send;
    fn read_challenge(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        challenge: &ChallengeRef,
    ) -> impl Future<Output = Outcome<ChallengeSnapshot>> + Send;
    fn finalize_csr(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        order: &ReadyOrder,
        csr_der: &[u8],
    ) -> impl Future<Output = Outcome<OrderSnapshot>> + Send;
    fn download(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        certificate: &CertificateRef,
        formats: &Formats,
        budget: &CollectionBudget,
    ) -> impl Future<Output = Outcome<Primary>> + Send;
    /// Local revalidation of the original collection against fresh account and order reads.
    fn resume_paths(
        &self,
        account: &AccountSnapshot,
        certificate: &CertificateRef,
        collection: &CollectionRecord,
    ) -> Result<Vec<PathRef>, FailureKind>;
    /// One explicitly selected ordinary alternate under the primary's grant.
    fn download_alternate(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        path: &PathRef,
        formats: &Formats,
        budget: &CollectionBudget,
    ) -> impl Future<Output = Outcome<Alternate>> + Send;
    /// With the mtc feature, one visit under the original grant and format policy.
    fn download_mtc_path(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry>,
        path: &PathRef,
        poll: Option<&PollApproval>,
    ) -> impl Future<Output = Outcome<MtcPath>> + Send;
    /// One unsigned check. The application schedules future checks and renewal.
    fn renewal_info(
        &self,
        op: &OperationContext<'_>,
        directory: &DirectorySnapshot,
        predecessor: &EligiblePredecessor,
    ) -> impl Future<Output = Outcome<RenewalInfo>> + Send;
    /// Revoke the original leaf using its issuing account.
    fn revoke(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, impl Signer, impl Registry, RevocationOnly>,
        issuance: &IssuanceRecord,
        der: &[u8],
        reason: Option<RevocationReason>,
    ) -> impl Future<Output = Outcome<RevocationOutcome>> + Send;
}

/// Illustrative caller actions. None grants automatic permission to send another request.
#[non_exhaustive]
pub enum Creation {
    Save(Observed<OrderSnapshot>),
    Quarantine(Failure),
    ReconcileLocation(Failure),
    InvestigateMissingLocation(Failure),
    Stop(Failure),
}

/// The caller saves all evidence before any separately admitted reconciliation.
pub async fn classify_creation(
    client: &impl Operations,
    op: &OperationContext<'_>,
    account: &Account<'_, impl Signer, impl Registry>,
    input: OrderInput,
) -> Creation {
    creation_action(client.new_order(op, account, input).await)
}

fn creation_action(result: Outcome<OrderSnapshot>) -> Creation {
    match result {
        Ok(order) => Creation::Save(order),
        Err(failure)
            if matches!(
                failure.evidence.binding_conflict,
                Some(BindingConflict::Confirmed)
            ) =>
        {
            Creation::Quarantine(failure)
        }
        Err(failure) if matches!(failure.kind, FailureKind::Observer) => Creation::Stop(failure),
        Err(failure)
            if matches!(failure.kind, FailureKind::BindingMismatch)
                && failure.evidence.binding_conflict.is_none() =>
        {
            Creation::Stop(failure)
        }
        Err(failure)
            if matches!(failure.effect, Certainty::Unknown)
                && failure.evidence.decisive.is_some_and(|id| {
                    failure
                        .evidence
                        .attempts
                        .iter()
                        .any(|a| a.id == id && matches!(a.purpose, Purpose::NewOrder))
                }) =>
        {
            if failure.evidence.provisional_order.is_some() {
                Creation::ReconcileLocation(failure)
            } else {
                Creation::InvestigateMissingLocation(failure)
            }
        }
        Err(other) => Creation::Stop(other),
    }
}
