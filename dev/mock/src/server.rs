//! A single joined worker owns the listener, TLS identity, and active exchange.

mod control;
mod identity;
mod nonce;
mod request;
mod signed;
mod step;

use std::{
    error, fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use tokio::{
    io::{self, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    runtime,
    sync::oneshot,
    time,
};
use tokio_rustls::TlsAcceptor;

use control::Control;
pub use control::{Event, Journal, Outcome};
use identity::TlsProfile;
pub use identity::{Alpn, TlsGroup, TlsVersion};
use nonce::Nonces;
pub use step::{Barrier, Step};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TIMEOUT: Duration = Duration::from_secs(60);
// Local test limits, independent of any client policy. Include TLS negotiation and
// record overhead even for peers that send no HTTP plaintext.
const MAX_INBOUND_TLS: u64 = 4 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 128;

/// Safe controller failures. Dependency diagnostics and wire values are discarded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MockError {
    /// The listener, runtime, or worker could not start.
    Startup,
    /// Generation or validation of the test identity failed.
    Identity,
    /// The step, barrier, connection number, or timeout is invalid.
    Invalid,
    /// A size or count bound was exceeded, or a buffer could not be reserved.
    Limit,
    /// The requested pause is absent, already released, or no longer reachable.
    NotPaused,
    /// The controller's wait expired. The step retains its own deadline.
    Timeout,
    /// The listener is closed.
    Stopped,
    /// The listener failed or the worker could not be joined.
    Worker,
}

impl fmt::Display for MockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Startup => "could not start the loopback worker",
            Self::Identity => "could not prepare the test TLS identity",
            Self::Invalid => "invalid mock controller input",
            Self::Limit => "mock resource limit reached",
            Self::NotPaused => "no matching mock pause",
            Self::Timeout => "mock controller wait expired",
            Self::Stopped => "mock listener stopped",
            Self::Worker => "mock worker failed",
        })
    }
}

impl error::Error for MockError {}

/// A synchronous controller for an isolated, single-worker TLS peer.
///
/// Each accepted connection takes the next queued step, even on TLS failure.
/// Queue before connecting. The worker serves one request per connection and
/// closes the listener after 128 connections. A new instance gets a fresh root,
/// script, and journal. No runtime, certificate installation, or DNS is required
/// from the controller. Use only synthetic inputs.
///
/// Keep the controller in the parent when killing a client subprocess. Run
/// blocking waits on a different thread from the client driving the exchange.
/// [Shutdown](Self::shutdown) and drop interrupt even a paused exchange and join
/// the worker. They cannot retract an effect or bytes already sent.
///
/// ```
/// use certwright_mock::{Barrier, MockServer, Step};
///
/// let server = MockServer::start()?;
/// let step = Step::new(
///     "GET", &server.authority(), "/dir?x=%2f&x=2",
///     b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"{}",
/// )?.pause_at(Barrier::AfterHead)?;
/// let id = server.enqueue(step)?;
/// assert_eq!(id, 1);
/// assert_eq!(server.shutdown()?.requests, 0);
/// # Ok::<(), certwright_mock::MockError>(())
/// ```
pub struct MockServer {
    address: SocketAddr,
    root: Vec<u8>,
    control: Arc<Control>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<Result<(), MockError>>>,
}

impl fmt::Debug for MockServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockServer").finish_non_exhaustive()
    }
}

impl MockServer {
    /// Bind an ephemeral IPv4 loopback port and allow TLS 1.2 and 1.3.
    ///
    /// # Errors
    ///
    /// Returns the same startup failures as [`Self::start_with`].
    pub fn start() -> Result<Self, MockError> {
        Self::start_with(TlsVersion::Both)
    }

    /// Start with a fresh identity and the specified TLS versions.
    ///
    /// # Errors
    ///
    /// Fails if worker startup, listener setup, allocation, or identity generation fails.
    pub fn start_with(version: TlsVersion) -> Result<Self, MockError> {
        Self::start_with_alpn(version, Alpn::Http11)
    }

    /// Require TLS 1.3 and exactly one key exchange group on IPv4 loopback.
    ///
    /// Choose [`TlsGroup::X25519MlKem768`] or [`TlsGroup::X25519`]. The peer offers
    /// HTTP/1.1 and disables resumption. Inspect [`Event::group`] after the handshake.
    ///
    /// # Errors
    ///
    /// Returns [`MockError::Invalid`] for an observation-only [`TlsGroup::Other`],
    /// or the same startup failures as [`Self::start_with`].
    pub fn start_with_group(group: TlsGroup) -> Result<Self, MockError> {
        if matches!(group, TlsGroup::Other { .. }) {
            return Err(MockError::Invalid);
        }
        Self::launch(TlsVersion::Tls13, TlsProfile::Group(group), Alpn::Http11)
    }

    /// Start with an explicit ALPN profile to check negotiation before any HTTP request.
    ///
    /// # Errors
    ///
    /// Returns the same startup failures as [`Self::start_with`].
    pub fn start_with_alpn(version: TlsVersion, alpn: Alpn) -> Result<Self, MockError> {
        Self::launch(version, TlsProfile::Standard, alpn)
    }

    /// Exercise handshake accounting with a valid intermediate larger than 32 KiB.
    ///
    /// The intermediate carries an inert, noncritical example extension. The fresh root
    /// remains the only trust anchor. The client must charge all TLS records before HTTP.
    ///
    /// # Errors
    ///
    /// Returns the same startup failures as [`Self::start_with`].
    pub fn start_with_large_chain(version: TlsVersion) -> Result<Self, MockError> {
        Self::launch(version, TlsProfile::LargeChain, Alpn::Http11)
    }

    /// Bind only the IPv6 loopback address. The fresh certificate covers `localhost` and `::1`.
    ///
    /// # Errors
    ///
    /// Returns the same startup failures as [`Self::start_with`], including unavailable IPv6.
    pub fn start_ipv6(version: TlsVersion) -> Result<Self, MockError> {
        Self::launch(version, TlsProfile::Ipv6, Alpn::Http11)
    }

    /// Allow session resumption for a controlled comparison with one-shot clients.
    ///
    /// All other profiles disable resumption. This server keeps at most eight sessions
    /// in memory, advertises two TLS 1.3 tickets and never enables early data.
    ///
    /// # Errors
    ///
    /// Returns the same startup failures as [`Self::start_with`].
    pub fn start_with_resumption(version: TlsVersion) -> Result<Self, MockError> {
        Self::launch(version, TlsProfile::Resumable, Alpn::Http11)
    }

    fn launch(version: TlsVersion, profile: TlsProfile, alpn: Alpn) -> Result<Self, MockError> {
        let control = Arc::new(Control::new()?);
        let shared = Arc::clone(&control);
        let (ready, started) = mpsc::sync_channel(1);
        let (stop, stopped) = oneshot::channel();
        let worker = thread::Builder::new()
            .name("mock-loopback".into())
            .spawn(move || {
                let result = run(version, profile, alpn, &shared, ready, stopped);
                shared.close();
                result
            })
            .map_err(|_| MockError::Startup)?;
        let Ok((address, root)) = started.recv_timeout(DEFAULT_TIMEOUT) else {
            drop(stop);
            worker.join().map_err(|_| MockError::Worker)??;
            return Err(MockError::Startup);
        };
        Ok(Self {
            address,
            root,
            control,
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    /// The numeric socket address to supply to the test connector.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.address
    }

    /// The DNS authority for Host, including the ephemeral port.
    #[must_use]
    pub fn authority(&self) -> String {
        format!("localhost:{}", self.address.port())
    }

    /// The HTTPS origin with the DNS authority and no trailing slash.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("https://{}", self.authority())
    }

    /// The public DER trust anchor for this instance alone.
    ///
    /// The leaf covers `localhost` and the bound loopback IP (`127.0.0.1` or `::1`).
    /// Pin the connection to [`Self::addr`] and supply only this root for a positive trust test.
    #[must_use]
    pub fn root_der(&self) -> &[u8] {
        &self.root
    }

    /// Queue a single-use step, returning its one-based connection number.
    ///
    /// # Errors
    ///
    /// Fails after shutdown or if the 128-connection or cumulative 16 MiB
    /// script budget would be exceeded. Consuming a step never refunds its cost.
    pub fn enqueue(&self, step: Step) -> Result<usize, MockError> {
        self.control.enqueue(step)
    }

    /// Snapshot the ordered journal, including any active exchange.
    #[must_use]
    pub fn journal(&self) -> Journal {
        self.control.snapshot()
    }

    /// Block until the worker reaches the specified pause.
    ///
    /// # Errors
    ///
    /// Fails for an invalid ID, a zero wait or one over 60 seconds, an expired
    /// wait, or a completed or stopped exchange. Timeout does not release a pause.
    pub fn wait_paused(&self, id: usize, at: Barrier, wait: Duration) -> Result<(), MockError> {
        let event = self.control.wait(id, wait, |e| e.paused == Some(at))?;
        if event.paused == Some(at) {
            Ok(())
        } else {
            Err(MockError::NotPaused)
        }
    }

    /// Resume exactly one matching, currently paused exchange.
    ///
    /// # Errors
    ///
    /// Fails if the exchange is not paused at this point. Releases cannot be banked.
    pub fn release(&self, id: usize, at: Barrier) -> Result<(), MockError> {
        self.control.release(id, at)
    }

    /// Block for a terminal event, including a failed or unscripted connection.
    ///
    /// # Errors
    ///
    /// Fails for an invalid ID, a zero wait or one over 60 seconds, an expired
    /// wait, or shutdown before the connection was accepted.
    pub fn wait_done(&self, id: usize, wait: Duration) -> Result<Event, MockError> {
        self.control.wait(id, wait, |_| false)
    }

    /// Waits for at least `minimum` HTTP request bytes or a terminal event.
    ///
    /// Inspect [`Event::request_bytes`] even on success. A connection can end early.
    /// This does not release a pause or grant permission for an effect.
    ///
    /// # Errors
    ///
    /// Fails for a zero minimum, invalid ID, zero wait, wait over 60 seconds,
    /// expired wait or stopped worker without a matching event.
    pub fn wait_request_bytes(
        &self,
        id: usize,
        minimum: usize,
        wait: Duration,
    ) -> Result<Event, MockError> {
        if minimum == 0 {
            return Err(MockError::Invalid);
        }
        self.control.wait(id, wait, |e| e.request_bytes >= minimum)
    }

    /// Interrupt the listener and active connection, join, and return final counts.
    ///
    /// # Errors
    ///
    /// Reports an accept or worker failure. Individual exchanges have their own
    /// [`Outcome`] in the journal.
    pub fn shutdown(mut self) -> Result<Journal, MockError> {
        self.join()?;
        Ok(self.journal())
    }

    fn join(&mut self) -> Result<(), MockError> {
        // Closing the sole sender wakes both accept and an in-flight exchange.
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| MockError::Worker)??;
        }
        Ok(())
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

fn run(
    version: TlsVersion,
    profile: TlsProfile,
    alpn: Alpn,
    control: &Control,
    ready: mpsc::SyncSender<(SocketAddr, Vec<u8>)>,
    mut stopped: oneshot::Receiver<()>,
) -> Result<(), MockError> {
    let (acceptor, root) = identity::generate(version, profile, alpn)?;
    let runtime = runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| MockError::Startup)?;
    runtime.block_on(async move {
        let loopback = if matches!(profile, TlsProfile::Ipv6) {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let listener = TcpListener::bind((loopback, 0))
            .await
            .map_err(|_| MockError::Startup)?;
        #[cfg(test)]
        let listener = {
            let listener = Arc::new(listener);
            control
                .listener
                .set(Arc::downgrade(&listener))
                .map_err(|_| MockError::Startup)?;
            listener
        };
        let address = listener.local_addr().map_err(|_| MockError::Startup)?;
        ready
            .send((address, root))
            .map_err(|_| MockError::Startup)?;
        drop(ready);
        // Only this serial worker can issue or consume a nonce. Shutdown drops
        // the entire ledger independently of any journal snapshots.
        let mut nonces = Nonces::default();
        for id in 1..=MAX_CONNECTIONS {
            let (socket, peer) = tokio::select! {
                biased;
                _ = &mut stopped => break,
                result = listener.accept() => result.map_err(|_| MockError::Worker)?,
            };
            if !peer.ip().is_loopback() {
                return Err(MockError::Worker);
            }
            let mut step = control.begin(id);
            let limit = step.as_ref().map_or(DEFAULT_TIMEOUT, |s| s.timeout);
            // One deadline for all reads, writes, and barriers. Dropping this
            // future also drops the socket. There is no detached connection task.
            let outcome = tokio::select! {
                biased;
                _ = &mut stopped => Outcome::Stopped,
                () = time::sleep(limit) => Outcome::TimedOut,
                result = exchange(socket, &acceptor, control, step.as_mut(), &mut nonces) => {
                    result.err().unwrap_or(Outcome::Complete)
                }
            };
            control.finish(outcome);
            if outcome == Outcome::Stopped {
                break;
            }
        }
        Ok(())
    })
}

async fn exchange(
    mut socket: TcpStream,
    acceptor: &TlsAcceptor,
    control: &Control,
    mut step: Option<&mut Step>,
    nonces: &mut Nonces,
) -> Result<(), Outcome> {
    if let Some(step) = step.as_deref() {
        control.checkpoint(step, Barrier::BeforeHandshake).await?;
    }
    let (reader, writer) = socket.split();
    let limited = io::join(reader.take(MAX_INBOUND_TLS), writer);
    let mut tls = acceptor
        .accept(limited)
        .await
        .map_err(|_| Outcome::TlsFailed)?;
    let session = tls.get_ref().1;
    control.update(|e| {
        e.tls = identity::negotiated(session.protocol_version());
        e.group = session
            .negotiated_key_exchange_group()
            .map(|group| TlsGroup::observed(group.name()));
        e.sni_present = session.server_name().is_some();
        e.resumed = session
            .handshake_kind()
            .map(|kind| kind == rustls::HandshakeKind::Resumed);
    });
    if session.alpn_protocol() == Some(b"h2") {
        return Err(Outcome::UnsupportedProtocol);
    }
    if let Some(step) = step.as_deref() {
        if !step.matches_sni(session.server_name()) {
            return Err(Outcome::Mismatch);
        }
        control.checkpoint(step, Barrier::BeforeRequest).await?;
    }
    let matched = request::read(&mut tls, control, step.as_deref_mut(), nonces).await?;
    control.update(|e| e.request = true);
    let step = step.ok_or(Outcome::Exhausted)?;
    if !matched {
        return Err(Outcome::Mismatch);
    }
    let permission = control.checkpoint(step, Barrier::BeforeEffect);
    if step.pauses_at(Barrier::BeforeEffect) {
        request::guard_boundary(&mut tls, control, permission).await?;
    } else {
        permission.await?;
    }
    control.update(|e| e.effect = step.effect);
    control.checkpoint(step, Barrier::AfterEffect).await?;
    respond(&mut tls, control, step, nonces).await?;
    match step.end {
        step::End::Notify => {
            // TLS close_notify for TLS 1.2 (RFC 5246 §7.2.1) or 1.3 (RFC 8446 §6.1).
            tls.shutdown().await.map_err(|_| Outcome::Disconnected)
        }
        step::End::Abrupt => Err(Outcome::Abrupt),
        step::End::AwaitClient | step::End::NotifyThenWait => {
            if matches!(step.end, step::End::NotifyThenWait) {
                // RFC 5246 §7.2.1 and RFC 8446 §6.1. Alert without a TCP half-close.
                tls.get_mut().1.send_close_notify();
                tls.flush().await.map_err(|_| Outcome::Disconnected)?;
            }
            let result = tls.read(&mut [0]).await;
            // A synthetic EOF from the input limiter is not evidence of peer closure.
            if tls.get_ref().0.reader().limit() == 0 {
                return Err(Outcome::ResourceLimit);
            }
            Err(client_end(result))
        }
    }
}

fn client_end(result: io::Result<usize>) -> Outcome {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};

    match result {
        Ok(0) => Outcome::ClientClosed,
        Ok(_) => Outcome::InvalidRequest,
        Err(e)
            if matches!(
                e.kind(),
                UnexpectedEof | ConnectionAborted | ConnectionReset | BrokenPipe
            ) =>
        {
            Outcome::ClientClosed
        }
        Err(_) => Outcome::Disconnected,
    }
}

async fn respond(
    tls: &mut (impl AsyncWrite + Unpin),
    control: &Control,
    step: &mut Step,
    nonces: &mut Nonces,
) -> Result<(), Outcome> {
    let mut issue = step.issue.take();
    let mut written = 0_usize;
    for (end, point) in step.writes() {
        let bytes = step
            .response
            .get(written..end)
            .ok_or(Outcome::InvalidScript)?;
        for chunk in bytes.chunks(step.fragment_size) {
            tls.write_all(chunk)
                .await
                .map_err(|_| Outcome::Disconnected)?;
            tls.flush().await.map_err(|_| Outcome::Disconnected)?;
            written = written
                .checked_add(chunk.len())
                .ok_or(Outcome::InvalidScript)?;
            control.update(|event| {
                event.response_bytes = written;
                event.body_bytes = written.saturating_sub(step.head_len);
            });
            if written >= step.head_len
                && let Some(nonce) = issue.take()
            {
                nonces.issue(nonce)?;
            }
        }
        if let Some(at) = point {
            control.checkpoint(step, at).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{MockError, MockServer};

    #[test]
    fn shutdown_and_drop_release_the_original_listener_and_worker() -> Result<(), MockError> {
        // A new listener may already own the ephemeral port when a reconnect is attempted.
        // Observe the actual listener object and the last worker-owned control reference.
        for explicit in [true, false] {
            let server = MockServer::start()?;
            let listener = server.control.listener.get().unwrap().clone();
            let control = Arc::downgrade(&server.control);
            assert!(listener.upgrade().is_some());
            if explicit {
                server.shutdown()?;
            } else {
                drop(server);
            }
            assert!(listener.upgrade().is_none());
            assert!(control.upgrade().is_none());
        }
        Ok(())
    }
}
