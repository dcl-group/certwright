//! Adapter boundary for a single delivery, its head and a separately authorized body.

use std::{
    fmt,
    future::Future,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use crate::{
    AdapterError, AdapterResult, CancelSignal, Client, Clock, Deadline, DispatchReceipt,
    FailureKind, FramingPolicy, Limits, Method, NegotiatedTls, Observer, OperationContext, Purpose,
    RoutingPolicy, Target, TlsPolicy, nonce::Freshness, protocol,
};

use self::fields::{Framing, Refusal};
#[cfg(feature = "https")]
pub(crate) use fields::transient;
use zeroize::Zeroizing;

mod either;
mod fields;
mod receipt;

pub use either::{EitherBody, EitherTransport};
pub(crate) use fields::{ResponseFields, RetryEvidence, RetryField, bodyless};
pub use receipt::{Receipt, ReceiptMetadata, RefusalReceipt};

// The token stays inside the private transport module. Only the bundled connector
// and the fixed selector can implement either hook. A user adapter might send HTTP
// before forwarding, so it can neither attest to an early stop nor run a TLS probe.
#[cfg(feature = "https")]
#[derive(Debug)]
pub struct HttpWriteProbe(());

#[cfg(feature = "https")]
pub(crate) fn bundled_https(transport: &impl Transport) -> bool {
    transport.__certwright_tracks_http_write(HttpWriteProbe(()))
}

#[cfg(feature = "https")]
pub(crate) async fn probe_tls(
    transport: &impl Transport,
    request: Dispatched<'_>,
) -> AdapterResult<()> {
    transport
        .__certwright_probe_tls(HttpWriteProbe(()), request)
        .await
}

/// One trusted, non-replaying HTTP adapter. Each dispatch permits at most one exchange.
///
/// Enforce the supplied route, explicit trust, exact request target, original Host, User-Agent
/// and `Accept-Encoding: identity`. Send [`Dispatched::accept`] when supplied. Reject
/// redirects, proxies, upgrades and automatic decoding.
/// Limit all wire reads, including informational heads, read-ahead and TLS handshakes. Never
/// forward a response. Do not retain a running driver, socket or task when a future is dropped.
///
/// To choose between two adapters with different body types, use [`EitherTransport`].
pub trait Transport: Send + Sync {
    /// Suspended message and connection. Dropping this value must close the exchange.
    type Body: Send;

    #[cfg(feature = "https")]
    #[doc(hidden)]
    fn __certwright_tracks_http_write(&self, _: HttpWriteProbe) -> bool {
        false
    }

    #[cfg(feature = "https")]
    #[doc(hidden)]
    fn __certwright_probe_tls(
        &self,
        _: HttpWriteProbe,
        _: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<()>> + Send {
        std::future::ready(Err(AdapterError::PolicyDenied))
    }

    /// Declares the stable decoder policy before admission.
    fn framing_policy(&self) -> FramingPolicy;

    /// Declares the policy enforced before writing HTTP. Wrappers must forward this call.
    /// The default preserves compatibility with existing adapters. Only declare
    /// [`TlsPolicy::RequireHybrid`] when offering exclusively the required combination
    /// and calling [`Dispatched::record_tls`] after authentication and before any HTTP write.
    fn tls_policy(&self) -> TlsPolicy {
        TlsPolicy::PreferHybrid
    }

    /// Checks the exact immutable configuration, including its scope and trust, without I/O.
    fn supports(&self, routing: &RoutingPolicy) -> bool;

    /// Checks local execution prerequisites before allocation and again before handoff.
    ///
    /// Run synchronously without I/O, credit consumption or other side effects. An adapter
    /// wrapping another transport must forward its preflight. The default adds no requirements.
    ///
    /// # Errors
    ///
    /// Return a bounded error when local execution cannot begin in this context.
    fn preflight(&self) -> AdapterResult<()> {
        Ok(())
    }

    /// Sends the single request and returns a final head with a suspended body.
    ///
    /// The first DNS or network operation belongs here. Check [`Dispatched::check`] after
    /// resolution, after TLS and before the first write. Do not poll or decode application
    /// body bytes. Dropping this future must stop all work immediately.
    ///
    /// # Errors
    ///
    /// Return a bounded error when no reliable final head is available. If a final status is
    /// reliable, use [`Dispatched::respond`], [`Dispatched::refuse_local`] or
    /// [`Dispatched::refuse`] instead.
    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send;

    /// Resumes the body only after the observer's acknowledgment. Check every frame before
    /// extending storage, consume the whole message and return [`BodyLimits::finish`].
    /// Bound work in each poll. Yield to the wrapper between network turns so it can recheck
    /// cancellation and the deadline. Dropping this future must release the stream and driver.
    ///
    /// # Errors
    ///
    /// Reject excess input, trailers, framing errors, truncation and unauthenticated EOF on a
    /// close-delimited message. No partial body can authorize a protocol decision.
    fn read(
        &self,
        body: Self::Body,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send;
}

trait ExchangeCheck: Sync {
    fn utc(&self) -> SystemTime;
    fn checked_now(
        &self,
        deadline: &Deadline,
        cancel: &dyn CancelSignal,
    ) -> Result<Duration, FailureKind>;
    fn preflight(&self) -> Result<(), FailureKind>;

    fn check_policy(&self) -> AdapterResult<()> {
        self.preflight().map_err(|_| AdapterError::PolicyDenied)
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Send + Sync> ExchangeCheck for Client<T, O, C, K> {
    fn utc(&self) -> SystemTime {
        self.time.clock().utc()
    }

    fn checked_now(
        &self,
        deadline: &Deadline,
        cancel: &dyn CancelSignal,
    ) -> Result<Duration, FailureKind> {
        self.time.checked_now(deadline, cancel)
    }

    fn preflight(&self) -> Result<(), FailureKind> {
        self.check_transport()
    }
}

/// A non-replayable request. Only the client can create one after a recorded dispatch.
///
/// ```compile_fail
/// use certwright::Dispatched;
/// fn forge<'a>() -> Dispatched<'a> { Dispatched {} }
/// ```
///
/// ```compile_fail
/// use certwright::Dispatched;
/// fn reuse(request: Dispatched<'_>) {
///     let _first = request.refuse::<()>(429);
///     let _second = request.refuse::<()>(429);
/// }
/// ```
pub struct Dispatched<'a> {
    binding: Arc<Binding>,
    payload: &'a [u8],
    user_agent: &'a str,
    limits: &'a Limits,
    routing: &'a RoutingPolicy,
    client: &'a dyn ExchangeCheck,
    receipt: DispatchReceipt,
    cancel: &'a dyn CancelSignal,
    deadline: &'a Deadline,
}

struct Binding {
    target: Target,
    tls: OnceLock<NegotiatedTls>,
    duplicate_tls: AtomicBool,
    #[cfg(feature = "https")]
    http_write_possible: AtomicBool,
    accept: Option<&'static str>,
    #[cfg(feature = "mtc")]
    not_before: Option<SystemTime>,
    policy: FramingPolicy,
    purpose: Purpose,
    method: Method,
    body_limit: usize,
    expires: Option<SystemTime>,
}

impl fmt::Debug for Dispatched<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Dispatched")
            .field("method", &self.method())
            .field("purpose", &self.purpose())
            .finish_non_exhaustive()
    }
}

impl Dispatched<'_> {
    // Irreversible, including when a later poll is cancelled or the first write fails.
    #[cfg(feature = "https")]
    pub(crate) fn begin_http(&self) {
        self.binding
            .http_write_possible
            .store(true, Ordering::Release);
    }

    /// Returns the admitted method.
    #[must_use]
    pub fn method(&self) -> Method {
        self.binding.method
    }

    /// Returns the admitted resource class.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.binding.purpose
    }

    /// Exact Accept field for a certificate download (RFC 8555 §7.4.2) or an
    /// unauthenticated renewal check (RFC 9773 §4.1). Omit it on nonce requests.
    #[must_use]
    pub fn accept(&self) -> Option<&'static str> {
        self.binding.accept
    }

    /// Borrows the exact approved destination, including wire authority and origin-form.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.binding.target
    }

    /// Borrows the governing time and resource limits.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        self.limits
    }

    /// Borrows the provider's immutable routing policy.
    #[must_use]
    pub fn routing(&self) -> &RoutingPolicy {
        self.routing
    }

    /// Records this connection's negotiated version and group after authentication.
    /// Call once before writing any HTTP bytes. Reporting is mandatory under
    /// [`TlsPolicy::RequireHybrid`]. Continue to check [`Self::check`] before sending.
    ///
    /// # Errors
    ///
    /// Stop the connection on a policy mismatch or a second report. Never reconnect
    /// with a weaker policy. The first observation stays with this attempt.
    pub fn record_tls(&self, tls: NegotiatedTls) -> AdapterResult<()> {
        if self.binding.tls.set(tls).is_err() {
            self.binding.duplicate_tls.store(true, Ordering::Release);
            return Err(AdapterError::PolicyDenied);
        }
        self.routing.tls_policy().check(Some(tls))
    }

    /// Returns the complete User-Agent header value, without the field name.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        self.user_agent
    }

    /// Borrows exact request bytes. A directory GET has no request body.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.payload
    }

    /// Returns the response byte allowance recorded for this attempt.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.binding.body_limit
    }

    /// Checks authorization to continue work during a transport poll.
    ///
    /// # Errors
    ///
    /// Stop immediately on cancellation, a mismatched clock domain or a superseded
    /// directory binding or poll approval. Enforce both the monotonic deadline and any UTC
    /// resource expiry.
    /// Registration, profiled or replacement order creation,
    /// [local Pebble downloads](crate::Formats::LocalPebble) and their nonce children
    /// require the original published observation, including metadata. An identical
    /// endpoint map in a new publication still withdraws that authority. Other operations
    /// can use an unchanged map if their remaining prerequisites hold.
    pub fn check(&self) -> AdapterResult<()> {
        let refusal = |kind| match kind {
            FailureKind::Cancelled => AdapterError::Cancelled,
            FailureKind::Deadline => AdapterError::Deadline,
            _ => AdapterError::PolicyDenied,
        };
        self.receipt.check_endpoints().map_err(refusal)?;
        self.client.preflight().map_err(refusal)?;
        self.check_limits(None).map_err(refusal)
    }

    pub(crate) fn check_limits(&self, input_nonce: Option<Freshness>) -> Result<(), FailureKind> {
        // Keep the original cap and share one tick with nonce freshness.
        // A stop or clock callback can overlap a UTC change or withdrawal.
        self.check_window()?;
        let now = self.client.checked_now(self.deadline, self.cancel)?;
        self.check_window()?;
        if let Some(validity) = input_nonce {
            validity.check(now)?;
        }
        // The order guard also carries the live poll decision. A longer wait
        // chosen during the callbacks above must stop this transfer.
        self.receipt.check_endpoints()
    }

    fn check_window(&self) -> Result<(), FailureKind> {
        // Design §4.1. UTC can jump independently of the original monotonic cap.
        if let Some(end) = self.binding.expires {
            let utc = self.client.utc();
            // RFC 9773 §4.3. An approved predecessor can also be withdrawn.
            if let Some(approval) = self.receipt.predecessor() {
                approval.check(utc)?;
            }
            if utc >= end {
                return Err(FailureKind::Deadline);
            }
            // MTC draft 09 §9.1. A backward clock jump cannot advance the scheduled visit.
            #[cfg(feature = "mtc")]
            if self.binding.not_before.is_some_and(|floor| utc < floor) {
                return Err(FailureKind::PolicyDenied);
            }
        }
        Ok(())
    }

    /// Binds the effective URL, reliable HTTP status, **every** exposed final field occurrence
    /// and suspended stream to this handoff. Preserve duplicate fields individually. The decoder
    /// remains responsible for validating informational heads, versions and cumulative input.
    ///
    /// A refusal drops the stream here. Keep ownership of any accepted head, including a
    /// bodyless response, until the observer completes. A framing violation can still produce
    /// a hold. Supply no body bytes to the application before [`Transport::read`].
    ///
    /// # Errors
    ///
    /// Rejects a changed target, invalid status, invalid field syntax or excess input.
    pub fn respond<'f, B>(
        self,
        effective: &Target,
        status: u16,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
        body: B,
    ) -> AdapterResult<Received<B>> {
        if effective != self.target() {
            return Err(AdapterError::PolicyDenied);
        }
        self.client.check_policy()?;
        check_status(status)?;
        let (fields, mut retry) = ResponseFields::project(fields, self.limits)?;
        let head = match fields.framing(self.method(), status) {
            Err(why) => {
                if matches!(why, Refusal::DiscardFields) {
                    retry = RetryEvidence::Unavailable;
                }
                None
            }
            Ok(framing) => {
                // The debit belongs to the request. A problem response can only narrow the
                // application grant, including a fixed length known before any body read.
                let cap = if status >= 400 {
                    self.body_limit().min(self.limits.body_bytes())
                } else {
                    self.body_limit()
                };
                let limits = match framing {
                    Framing::Fixed(len) if len <= cap => Some(BodyLimits::new(cap, Some(len))),
                    Framing::Stream if cap != 0 => Some(BodyLimits::new(cap, None)),
                    _ => None,
                };
                // Owning an accepted stream is independent of permission to read it.
                Some(Head {
                    fields,
                    body,
                    limits,
                })
            }
        };
        Ok(Received {
            binding: self.binding,
            status,
            retry,
            head,
        })
    }

    /// Rejects a complete head under an additional local rule and retains safe delay advice.
    ///
    /// Supply every field occurrence exposed by the decoder. Never deliver a body or link.
    /// When the protocol requires a discard, use [`Self::refuse`] instead.
    ///
    /// # Errors
    ///
    /// Fails for a changed policy, invalid status, invalid field syntax or excess input.
    pub fn refuse_local<'f, B>(
        self,
        status: u16,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
    ) -> AdapterResult<Received<B>> {
        let method = self.method();
        let limits = self.limits;
        let mut rejected = self.refuse(status)?;
        let (fields, retry) = ResponseFields::project(fields, limits)?;
        // A stricter local rule must never override a mandatory discard (RFC 9112 §6.3).
        if !matches!(fields.framing(method, status), Err(Refusal::DiscardFields)) {
            rejected.retry = retry;
        }
        Ok(rejected)
    }

    /// Reports a trustworthy final status when the decoder forbids using any fields. This
    /// discards all field values. Use [`Self::refuse_local`] for a stricter local restriction
    /// on a complete head so independently valid delay advice survives.
    ///
    /// # Errors
    ///
    /// Fails for changed connector policy or a non-final or out-of-range status.
    pub fn refuse<B>(self, status: u16) -> AdapterResult<Received<B>> {
        self.client.check_policy()?;
        check_status(status)?;
        Ok(Received {
            binding: self.binding,
            status,
            retry: RetryEvidence::Unavailable,
            head: None,
        })
    }
}

// RFC 9110 §15. Interim responses and protocol upgrades never become final receipts.
fn check_status(status: u16) -> AdapterResult<()> {
    if (200..=599).contains(&status) {
        Ok(())
    } else {
        Err(AdapterError::InvalidResponse)
    }
}

struct Head<B> {
    fields: ResponseFields,
    body: B,
    limits: Option<BodyLimits>,
}

/// A final response bound to one dispatch, including possible framing refusal.
///
/// Only the client can open it. Construct through [`Dispatched::respond`] or
/// [`Dispatched::refuse`] and return it without resuming network I/O.
pub struct Received<B> {
    binding: Arc<Binding>,
    status: u16,
    retry: RetryEvidence,
    head: Option<Head<B>>,
}

impl<B> fmt::Debug for Received<B> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Received")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Single-use permission to read one accepted response after its header commit.
#[derive(Debug)]
pub struct BodyLimits {
    key: Arc<()>,
    cap: usize,
    length: Option<usize>,
}

impl BodyLimits {
    fn new(cap: usize, length: Option<usize>) -> Self {
        Self {
            key: Arc::new(()),
            cap,
            length,
        }
    }

    /// Maximum application data in bytes. Enforce it on each frame before storage.
    /// This can be lower than the original dispatch allowance for an error response.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.cap
    }

    /// Returns the fixed length when present and valid.
    #[must_use]
    pub fn declared_length(&self) -> Option<usize> {
        self.length
    }

    /// Binds the bytes to this grant only after observing the actual end of the message.
    ///
    /// # Errors
    ///
    /// Rejects data over the ceiling or inconsistent with a declared length.
    pub fn finish(self, bytes: Vec<u8>) -> AdapterResult<BodyBytes> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() > self.cap || self.length.is_some_and(|len| len != bytes.len()) {
            return Err(AdapterError::InvalidResponse);
        }
        Ok(BodyBytes {
            key: self.key,
            bytes,
        })
    }

    pub(crate) fn key(&self) -> BodyKey {
        BodyKey(Arc::clone(&self.key))
    }
}

/// The complete, bounded application data for one response.
pub struct BodyBytes {
    key: Arc<()>,
    bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for BodyBytes {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("BodyBytes").finish_non_exhaustive()
    }
}

pub(crate) struct BodyKey(Arc<()>);

impl BodyKey {
    pub(crate) fn open(self, body: BodyBytes) -> AdapterResult<Zeroizing<Vec<u8>>> {
        if !Arc::ptr_eq(&self.0, &body.key) {
            return Err(AdapterError::InvalidResponse);
        }
        Ok(body.bytes)
    }
}

pub(crate) struct RequestSpec<'a> {
    pub(crate) method: Method,
    pub(crate) purpose: Purpose,
    pub(crate) target: &'a Target,
    pub(crate) payload: &'a [u8],
    pub(crate) body_limit: usize,
}

pub(crate) struct ResponseKey(Arc<Binding>);

pub(crate) fn prepare<'a, T: Transport, O: Observer, C: Clock, K: Send + Sync>(
    client: &'a Client<T, O, C, K>,
    op: &'a OperationContext<'_>,
    deadline: &'a Deadline,
    plan: &crate::Plan,
    payload: &'a [u8],
    receipt: DispatchReceipt,
) -> (Dispatched<'a>, ResponseKey) {
    let binding = Arc::new(Binding {
        target: plan.target().clone(),
        tls: OnceLock::new(),
        duplicate_tls: AtomicBool::new(false),
        // A custom transport may send HTTP before forwarding this same request. Only
        // the selected built-in connector owns the complete pre-HTTP interval.
        #[cfg(feature = "https")]
        http_write_possible: AtomicBool::new(!bundled_https(&client.transport)),
        // RFC 8555 §7.4.2, MTC draft 09 §9.2 and RFC 9773 §4.1. A nonce child
        // carries the collection grant but never the parent's Accept field.
        accept: match plan.purpose() {
            Purpose::Download => plan.download().map(|request| request.formats().accept()),
            Purpose::RenewalInfo => Some("application/json"),
            _ => None,
        },
        policy: client.framing,
        purpose: plan.purpose(),
        method: plan.method(),
        body_limit: receipt.body_limit(),
        expires: plan.expires_at(),
        #[cfg(feature = "mtc")]
        not_before: plan
            .download()
            .and_then(crate::Download::poll)
            .map(crate::PollApproval::not_before),
    });
    let request = Dispatched {
        binding: Arc::clone(&binding),
        payload,
        user_agent: client.identity.user_agent(),
        limits: &client.limits,
        routing: &client.routing,
        client,
        receipt,
        cancel: op.cancellation,
        deadline,
    };
    (request, ResponseKey(binding))
}

pub(crate) enum Opened<B> {
    Head(
        ReceiptMetadata,
        B,
        Option<BodyLimits>,
        Option<crate::nonce::Nonce>,
    ),
    FramingRefused(RefusalReceipt),
}

impl ResponseKey {
    #[cfg(feature = "https")]
    pub(crate) fn stopped_before_http(&self) -> bool {
        !self.0.http_write_possible.load(Ordering::Acquire)
    }

    pub(crate) fn tls(&self) -> Option<NegotiatedTls> {
        self.0.tls.get().copied()
    }

    pub(crate) fn open<B>(
        self,
        received: Received<B>,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> AdapterResult<Opened<B>> {
        if !Arc::ptr_eq(&self.0, &received.binding) {
            return Err(AdapterError::InvalidResponse);
        }
        if self.0.duplicate_tls.load(Ordering::Acquire) {
            return Err(AdapterError::PolicyDenied);
        }
        let tls = self.tls();
        routing.tls_policy().check(tls)?;
        let status = received.status;
        let framing = self.0.policy;
        let advice = protocol::retry(&received.retry, observed_at);
        let Some(head) = received.head else {
            return Ok(Opened::FramingRefused(RefusalReceipt::new(
                framing,
                tls,
                status,
                observed_at,
                advice,
            )));
        };
        let target = &self.0.target;
        let info = protocol::inspect(&head.fields, target, routing, limits, self.0.purpose);
        // RFC 8555 §§6.5.1 and 7.2. Only a trusted final head can supply this transient value.
        let no_store = crate::nonce::no_store(head.fields.values("cache-control"));
        let (nonce_status, nonce) = crate::nonce::from_fields(head.fields.into_nonces(), limits);
        let metadata = ReceiptMetadata::new(
            framing,
            status,
            observed_at,
            advice,
            routing.scope().clone(),
            target.clone(),
            info,
        )
        .with_tls(tls)
        .with_nonce(nonce_status, no_store);
        Ok(Opened::Head(metadata, head.body, head.limits, nonce))
    }
}

#[cfg(test)]
mod tests;
