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
    ClientConfig, Error as TlsError, NamedGroup, ProtocolVersion, RootCertStore,
    client::Resumption,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName},
    version::{TLS12, TLS13},
};
use tokio::{
    io::AsyncWriteExt as _,
    net::TcpStream,
    runtime::Handle,
    time::{Instant, sleep_until},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Dispatched, FramingPolicy, NegotiatedTls,
    Received, Resolver, RoutingPolicy, TlsGroup, TlsPolicy, TlsVersion, Transport,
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
    /// The selected provider cannot satisfy the required TLS versions or groups.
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
/// The server must select `http/1.1` through ALPN. By default the connector prefers
/// X25519MLKEM768 and allows TLS 1.2 and 1.3. Set [`RoutingPolicy::with_tls_policy`]
/// to [`TlsPolicy::RequireHybrid`] to require TLS 1.3 with X25519MLKEM768 on every
/// connection. See [`crate::AttemptSummary::tls`] for the actual selection.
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

struct Connected {
    stream: TlsStream<Metered<TcpStream>>,
    input: Arc<Input>,
    deadline: Instant,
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
    /// It applies the same TLS policy as [`Self::new`] and adds no system roots.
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
        let config = tls_config(policy.tls_policy(), aws_lc_rs::default_provider(), store)?;
        Ok(Self {
            routing: policy,
            resolver,
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    fn check_dispatch(&self, request: &Dispatched<'_>) -> AdapterResult<()> {
        request.check()?;
        if !self.supports(request.routing()) {
            return Err(AdapterError::PolicyDenied);
        }
        self.preflight()
    }

    // Both operations use the same metered, authenticated, single-use connection.
    // Only the HTTP path can construct a message or transfer the stream to Hyper.
    async fn open(&self, request: &Dispatched<'_>) -> AdapterResult<Connected> {
        let input = Input::new(request.limits(), request.body_limit())?;
        let deadline = Instant::now()
            .checked_add(request.limits().connect_timeout())
            .ok_or(AdapterError::Deadline)?;
        let stream = connect_before(deadline, self.connect(request, &input, deadline)).await?;
        // A ready connector poll can outlive either deadline or overlap a stop.
        check_connection(deadline, request.check())?;
        Ok(Connected {
            stream,
            input,
            deadline,
        })
    }

    async fn connect(
        &self,
        request: &Dispatched<'_>,
        input: &Arc<Input>,
        deadline: Instant,
    ) -> AdapterResult<TlsStream<Metered<TcpStream>>> {
        // A timer wake can be delayed. Recheck the same absolute deadline before every step.
        let check = || check_connection(deadline, request.check());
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
        // Bind the authenticated selection even if cancellation or the ALPN check
        // stops this connection. The HTTP driver starts only after all checks pass.
        let stream = match handshake {
            Ok(stream) => stream,
            Err(error) => {
                check()?;
                return Err(handshake_error(&error));
            }
        };
        let report = negotiated(stream.get_ref().1).and_then(|tls| request.record_tls(tls));
        check()?;
        report?;
        if stream.get_ref().1.alpn_protocol() != Some(HTTP11) {
            return Err(AdapterError::PolicyDenied);
        }
        Ok(stream)
    }
}

fn tls_config(
    policy: TlsPolicy,
    mut provider: rustls::crypto::CryptoProvider,
    store: RootCertStore,
) -> Result<ClientConfig, HttpsError> {
    // RFC 8555 §6.1 and RFC 9325 §§3.1 and 3.10. Use a fresh, authenticated handshake.
    // RFC 8446 §§4.2.1, 4.2.7–8 and RFC 10024 §7.1. Filter the provider's own
    // list so a build that excludes the hybrid group cannot silently enable it.
    let versions: &[_] = match policy {
        TlsPolicy::PreferHybrid => {
            provider
                .kx_groups
                .sort_by_key(|group| group.name() != NamedGroup::X25519MLKEM768);
            &[&TLS13, &TLS12]
        }
        TlsPolicy::RequireHybrid => {
            provider
                .kx_groups
                .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
            if provider.kx_groups.is_empty() {
                return Err(HttpsError::TlsConfiguration);
            }
            &[&TLS13]
        }
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|_| HttpsError::TlsConfiguration)?
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = vec![HTTP11.to_vec()];
    config.enable_early_data = false;
    config.resumption = Resumption::disabled();
    Ok(config)
}

fn negotiated(connection: &rustls::ClientConnection) -> AdapterResult<NegotiatedTls> {
    let version = match connection.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
        Some(ProtocolVersion::TLSv1_2) => TlsVersion::Tls12,
        _ => return Err(AdapterError::PolicyDenied),
    };
    let group = connection
        .negotiated_key_exchange_group()
        .ok_or(AdapterError::PolicyDenied)?;
    Ok(NegotiatedTls::new(
        version,
        TlsGroup::from_iana_id(group.name().into()),
    ))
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

// Sample the shorter connection deadline after the host's authorization callbacks.
fn check_connection(deadline: Instant, authorization: AdapterResult<()>) -> AdapterResult<()> {
    authorization?;
    if Instant::now() >= deadline {
        return Err(AdapterError::Deadline);
    }
    Ok(())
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

    fn __certwright_tracks_http_write(&self, _: crate::transport::HttpWriteProbe) -> bool {
        true
    }

    async fn __certwright_probe_tls(
        &self,
        _: crate::transport::HttpWriteProbe,
        request: Dispatched<'_>,
    ) -> AdapterResult<()> {
        self.check_dispatch(&request)?;
        if request.method() != crate::Method::TlsProbe {
            return Err(AdapterError::PolicyDenied);
        }
        let Connected {
            mut stream,
            deadline,
            ..
        } = self.open(&request).await?;
        // RFC 8446 §6.1 and RFC 5246 §7.2.1. Send close_notify within the original
        // setup budget. Never wait for application bytes or a reciprocal close.
        let result = connect_before(deadline, async {
            stream.shutdown().await.map_err(|_| AdapterError::Failed)
        })
        .await;
        check_connection(deadline, request.check())?;
        result
    }

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn tls_policy(&self) -> TlsPolicy {
        self.routing.tls_policy()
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
        self.check_dispatch(&request)?;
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
        let Connected { stream, input, .. } = self.open(&request).await?;
        // Only this driver can write the request. Close the proof window before
        // giving it either the authenticated connection or the HTTP message.
        request.begin_http();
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
