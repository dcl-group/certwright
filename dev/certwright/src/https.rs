//! Direct, single-exchange HTTPS with caller-owned resolution and trust (design §§4.2–4.5).

use std::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io,
    pin::pin,
    sync::Arc,
    task::Poll,
};

use hyper::header;
use rustls::{
    ClientConfig, Error as TlsError, RootCertStore,
    client::Resumption,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName},
    version::{TLS12, TLS13},
};
use tokio::{
    net::TcpStream,
    runtime::Handle,
    time::{Instant, sleep_until},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Dispatched, FramingPolicy, Received,
    Resolver, RoutingPolicy, Transport,
};

use self::input::{Input, Metered};

mod clock;
mod driver;
mod input;

pub use clock::TokioClock;
pub use driver::HttpsBody;

// RFC 7301 §§3.1 and 6. Only HTTP/1.1 is supported by this connector.
const HTTP11: &[u8] = b"http/1.1";

/// A local HTTPS configuration error. No certificate bytes or dependency errors are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpsError {
    /// At least one explicit trust anchor is required.
    EmptyRoots,
    /// A supplied certificate could not be used as a trust anchor.
    InvalidRoot,
    /// The selected cryptographic provider does not support the required TLS versions.
    TlsConfiguration,
}

impl fmt::Display for HttpsError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::EmptyRoots => "supply at least one HTTPS trust root",
            Self::InvalidRoot => "invalid HTTPS trust root",
            Self::TlsConfiguration => "unsupported TLS configuration",
        })
    }
}

impl Error for HttpsError {}

/// One direct HTTP/1.1 connection per dispatch using explicit trust and address policy.
/// The server must select `http/1.1` through ALPN on TLS 1.2 or 1.3.
/// A failed server certificate or identity check stops the attempt with
/// [`AdapterError::TlsCertificate`]. Exhausting the TCP candidates or losing the connection
/// during TLS returns [`AdapterError::Failed`]. Cancellation and deadline checks take precedence.
///
/// Poll the operation on a live Tokio runtime with both I/O and time enabled throughout.
/// A missing runtime fails closed. A runtime with a disabled driver can panic in Tokio.
/// The resolver must obey the bounded lookup and cancellation contract of [`Resolver`].
///
/// This connector uses [`FramingPolicy::NormalizedHttp1`]. Hyper removes Content-Length in
/// the presence of Transfer-Encoding. A policy requiring raw field checks fails preflight.
/// There is no pooling, redirection, proxy discovery, automatic decoding or replay.
///
/// After handoff, dropping the operation immediately drops its resolver or socket and driver.
/// A possible write still requires reconciliation through the caller's observer.
pub struct HttpsTransport<R: Resolver> {
    routing: RoutingPolicy,
    resolver: R,
    tls: TlsConnector,
}

impl<R: Resolver> fmt::Debug for HttpsTransport<R> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("HttpsTransport").finish_non_exhaustive()
    }
}

impl<R: Resolver> HttpsTransport<R> {
    /// Binds the resolver and complete set of DER trust roots to one immutable routing policy.
    /// For prepared trust anchors, use [`Self::with_root_store`].
    ///
    /// Supply only caller-approved trust roots. Import extracts the anchor fields without
    /// establishing trust in the certificate (RFC 5280 §6.1.1).
    /// Supply the same policy to [`crate::Client::new`]. Change the scope generation when
    /// changing trust or routing. No runtime, operating system roots or global provider are
    /// installed. The client sends its configured [`crate::TransportIdentity`] unchanged.
    ///
    /// # Errors
    ///
    /// Fails for an empty set, any failed anchor import or an unsupported TLS configuration.
    pub fn new(policy: RoutingPolicy, resolver: R, roots: &[&[u8]]) -> Result<Self, HttpsError> {
        let mut trust = RootCertStore::empty();
        for &der in roots {
            trust
                .add(CertificateDer::from(der))
                .map_err(|_| HttpsError::InvalidRoot)?;
        }
        Self::with_root_store(policy, resolver, trust)
    }

    /// Uses a caller-prepared [`rustls::RootCertStore`] as the complete set of HTTPS trust roots.
    ///
    /// The caller selects and validates the anchors. This constructor checks that the store
    /// is nonempty and passes its subjects, public keys and name constraints unchanged to rustls.
    /// It uses the same fixed TLS settings as [`Self::new`] and adds no system roots.
    ///
    /// Supply the same policy to [`crate::Client::new`]. When trust or routing changes, advance
    /// the scope generation and construct a new connector and client.
    ///
    /// With a compatible rustls 0.23 dependency, a caller can supply approved anchors directly.
    ///
    /// ```
    /// use certwright::{HttpsError, HttpsTransport, Resolver, RoutingPolicy};
    /// use rustls::{RootCertStore, pki_types::TrustAnchor};
    ///
    /// fn connector<R: Resolver>(
    ///     policy: RoutingPolicy,
    ///     resolver: R,
    ///     approved: Vec<TrustAnchor<'static>>,
    /// ) -> Result<HttpsTransport<R>, HttpsError> {
    ///     HttpsTransport::with_root_store(policy, resolver, RootCertStore { roots: approved })
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`HttpsError::EmptyRoots`] for an empty store or [`HttpsError::TlsConfiguration`]
    /// for an unsupported TLS configuration.
    pub fn with_root_store(
        policy: RoutingPolicy,
        resolver: R,
        store: RootCertStore,
    ) -> Result<Self, HttpsError> {
        if store.is_empty() {
            return Err(HttpsError::EmptyRoots);
        }
        // RFC 8555 §6.1 and RFC 9325 §§3.1 and 3.10. Use a fresh, authenticated handshake.
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&TLS13, &TLS12])
                .map_err(|_| HttpsError::TlsConfiguration)?
                .with_root_certificates(store)
                .with_no_client_auth();
        config.alpn_protocols = vec![HTTP11.to_vec()];
        config.enable_early_data = false;
        config.resumption = Resumption::disabled();
        Ok(Self {
            routing: policy,
            resolver,
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    async fn connect(
        &self,
        request: &Dispatched<'_>,
        input: &Arc<Input>,
        deadline: Instant,
    ) -> AdapterResult<TlsStream<Metered<TcpStream>>> {
        // A timer wake can be delayed. Recheck the same absolute deadline before every step.
        let check = || {
            request.check()?;
            if Instant::now() >= deadline {
                return Err(AdapterError::Deadline);
            }
            Ok(())
        };
        let target = request.target();
        let name = ServerName::try_from(target.host())
            .map_err(|_| AdapterError::PolicyDenied)?
            .to_owned();
        check()?;
        let resolution = self
            .routing
            .resolve(request.purpose(), target, request.limits(), &self.resolver)
            .await;
        check()?;
        let mut addresses = resolution?;
        // Only a failed TCP connect can advance this plan. Successful connection consumes it.
        let socket = loop {
            let address = addresses.next_address().ok_or(AdapterError::Failed)?;
            check()?;
            let result = TcpStream::connect(address).await;
            check()?;
            if let Ok(stream) = result {
                break stream;
            }
        };
        addresses.verify_peer(socket.peer_addr().map_err(|_| AdapterError::PolicyDenied)?)?;
        check()?;
        let handshake = self.tls.connect(name, input.socket(socket)).await;
        check()?;
        let stream = handshake.map_err(|error| handshake_error(&error))?;
        if stream.get_ref().1.alpn_protocol() != Some(HTTP11) {
            return Err(AdapterError::PolicyDenied);
        }
        Ok(stream)
    }
}

// tokio-rustls wraps rustls packet processing errors directly in io::Error. Only a
// local verifier failure establishes a certificate error, including RFC 9525 §6.6.
fn handshake_error(error: &io::Error) -> AdapterError {
    match error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<TlsError>())
    {
        Some(TlsError::InvalidCertificate(_)) => AdapterError::TlsCertificate,
        _ => AdapterError::Failed,
    }
}

// Tokio's timeout_at polls its work first. Once this shorter connection deadline expires,
// even a ready resolver, TCP socket or TLS handshake must receive no further poll.
async fn connect_before<T>(
    deadline: Instant,
    work: impl Future<Output = AdapterResult<T>>,
) -> AdapterResult<T> {
    let mut timer = pin!(sleep_until(deadline));
    let mut work = pin!(work);
    poll_fn(|cx| {
        if Instant::now() >= deadline || timer.as_mut().poll(cx).is_ready() {
            Poll::Ready(Err(AdapterError::Deadline))
        } else {
            work.as_mut().poll(cx)
        }
    })
    .await
}

impl<R: Resolver> Transport for HttpsTransport<R> {
    type Body = HttpsBody;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        routing == &self.routing && routing.required_framing() == self.framing_policy()
    }

    fn preflight(&self) -> AdapterResult<()> {
        // A missing runtime is locally knowable before allocating any attempt. The caller
        // still supplies a live runtime with I/O and time enabled throughout the operation.
        Handle::try_current()
            .map(|_| ())
            .map_err(|_| AdapterError::Failed)
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        request.check()?;
        if !self.supports(request.routing()) {
            return Err(AdapterError::PolicyDenied);
        }
        self.preflight()?;
        let target = request.target().clone();
        let mut wire = driver::request(
            request.method(),
            &target,
            request.user_agent(),
            request.payload(),
            request.limits(),
        )?;
        if let Some(accept) = request.accept() {
            // RFC 9110 §12.5.1. Bind the only supported representation to this POST.
            wire.headers_mut()
                .insert(header::ACCEPT, header::HeaderValue::from_static(accept));
        }
        let input = Input::new(request.limits(), request.body_limit())?;
        let deadline = Instant::now()
            .checked_add(request.limits().connect_timeout())
            .ok_or(AdapterError::Deadline)?;
        let stream = connect_before(deadline, self.connect(&request, &input, deadline)).await?;
        let response = driver::send(stream, input, wire, || request.check()).await?;
        let (head, body) = response.into_parts();
        let status = head.status.as_u16();
        // Preserve each occurrence the decoder actually exposes. Only the common projection
        // decides which field evidence survives refusal and whether a body can be granted.
        let fields = head.headers.iter().map(|(k, v)| (k.as_str(), v.as_bytes()));
        match head.version {
            hyper::Version::HTTP_11 => request.respond(&target, status, fields, body),
            // RFC 9112 §2.3 permits a downgrade, which fails our local profile. Under
            // §6.1, HTTP/1.0 with Transfer-Encoding has faulty framing. Discard its fields.
            hyper::Version::HTTP_10
                if !head.headers.contains_key(hyper::header::TRANSFER_ENCODING) =>
            {
                request.refuse_local(status, fields)
            }
            _ => request.refuse(status),
        }
    }

    async fn read(&self, body: Self::Body, limits: BodyLimits) -> AdapterResult<BodyBytes> {
        self.preflight()?;
        let bytes = body
            .collect(limits.max_bytes(), limits.declared_length())
            .await?;
        limits.finish(bytes)
    }
}

#[cfg(test)]
mod tests;
