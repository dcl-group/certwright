//! Real, partially delivered responses. Keep the runtime alive while the peer checks for EOF.

use std::{
    collections::VecDeque,
    future::poll_fn,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};

use certwright::{
    AdapterResult, BodyBytes, BodyLimits, CancelSignal, Client, CorrelationToken, Dispatched,
    FailureKind, FramingPolicy, HttpWrite, HttpsBody, HttpsTransport, JournalId, NeverCancel,
    OperationContext, OperationId, ProductVersion, Received, RoutingPolicy, TokioClock, Transport,
    TransportIdentity, VolatileObserver,
};
use certwright_mock::{Barrier, MockServer, Outcome, TlsVersion};
use tokio::{runtime::Builder, task, time};

use super::{LOOPBACK, Pinned, TIMEOUT, connection, data, fixed, limits, routes, script};

#[derive(Default)]
pub(super) struct Signal {
    stop: AtomicBool,
    waiter: Mutex<Option<Waker>>,
}

impl Signal {
    pub(super) fn stop(&self) {
        self.stop.store(true, SeqCst);
        let waiter = self.waiter.lock().unwrap().take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

impl CancelSignal for Signal {
    fn is_cancelled(&self) -> bool {
        self.stop.load(SeqCst)
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        *self.waiter.lock().unwrap() = Some(cx.waker().clone());
        if self.is_cancelled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

struct ReadProbe {
    transport: HttpsTransport<Pinned>,
    reading: Arc<AtomicBool>,
}

pub(super) fn forwarding(transport: HttpsTransport<Pinned>) -> impl Transport {
    ReadProbe {
        transport,
        reading: Arc::default(),
    }
}

impl Transport for ReadProbe {
    type Body = HttpsBody;

    fn framing_policy(&self) -> FramingPolicy {
        self.transport.framing_policy()
    }

    fn tls_policy(&self) -> certwright::TlsPolicy {
        self.transport.tls_policy()
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        self.transport.supports(routing)
    }

    fn preflight(&self) -> AdapterResult<()> {
        self.transport.preflight()
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        self.transport.start(request).await
    }

    async fn read(&self, body: Self::Body, grant: BodyLimits) -> AdapterResult<BodyBytes> {
        assert!(!self.reading.swap(true, SeqCst));
        self.transport.read(body, grant).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    HardDrop,
    Signal,
    Deadline,
}

fn enqueue(peer: &MockServer, body: bool) -> (usize, Barrier) {
    // Loopback controls delivery. Only the client can end the wait for the missing suffix.
    let (head, suffix, at) = if body {
        (
            b"HTTP/1.1 429 Busy\r\nRetry-After: 120\r\nContent-Type: application/problem+json\r\nContent-Length: 42\r\n\r\n".as_slice(),
            b"{".as_slice(),
            Barrier::AfterBody(1),
        )
    } else {
        (
            b"HTTP/1.1 200 OK\r\n".as_slice(),
            b"".as_slice(),
            Barrier::AfterHead,
        )
    };
    let reply = script(peer, head, suffix)
        .pause_at(at)
        .unwrap()
        .await_client_close();
    let id = peer.enqueue(reply).unwrap();
    (id, at)
}

fn probed(
    peer: &MockServer,
) -> (
    Client<ReadProbe, VolatileObserver, TokioClock>,
    Pinned,
    Arc<AtomicBool>,
) {
    let resolver = Pinned::new(vec![LOOPBACK]);
    let policy = routes(&peer.origin(), &limits());
    let reading = Arc::new(AtomicBool::new(false));
    let connector = ReadProbe {
        transport: HttpsTransport::new(policy.clone(), resolver.clone(), &[peer.root_der()])
            .unwrap(),
        reading: Arc::clone(&reading),
    };
    (client(connector, policy), resolver, reading)
}

pub(super) fn client<T: Transport>(
    connector: T,
    policy: RoutingPolicy,
) -> Client<T, VolatileObserver, TokioClock> {
    client_with_limits(connector, policy, limits())
}

pub(super) fn client_with_limits<T: Transport>(
    connector: T,
    policy: RoutingPolicy,
    limits: certwright::Limits,
) -> Client<T, VolatileObserver, TokioClock> {
    let observer = VolatileObserver::new(JournalId::new([2; 16]).unwrap(), policy.scope().clone());
    Client::new(
        connector,
        observer,
        TokioClock::new(),
        limits,
        policy,
        TransportIdentity::new(
            ProductVersion::new("hyper/1.13.1").unwrap(),
            Some(ProductVersion::new("socket-tests/1").unwrap()),
        ),
    )
}

async fn check_stop(peer: &Arc<MockServer>, body: bool, stop: Stop) {
    let (id, at) = enqueue(peer, body);
    let observed = Arc::clone(peer);
    let mut paused = task::spawn_blocking(move || observed.wait_paused(id, at, TIMEOUT));
    let (client, resolver, reading) = probed(peer);
    let signal = Signal::default();
    let budget = if stop == Stop::Deadline {
        Duration::from_secs(2)
    } else {
        TIMEOUT
    };
    let operation = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([1; 16]).unwrap(),
        correlation: &CorrelationToken::new("stop").unwrap(),
        deadline: client.deadline_after(budget).unwrap(),
        cancellation: &signal,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let directory = client.scope().directory();
    {
        let mut call = Box::pin(client.directory(&operation, directory));
        let mut reached = false;
        poll_fn(|cx| {
            assert!(call.as_mut().poll(cx).is_pending());
            if !reached {
                let Poll::Ready(result) = Pin::new(&mut paused).poll(cx) else {
                    return Poll::Pending;
                };
                result.unwrap().unwrap();
                reached = true;
            }
            if reading.load(SeqCst) == body {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        if stop != Stop::HardDrop {
            let expected = if stop == Stop::Signal {
                signal.stop();
                FailureKind::Cancelled
            } else {
                FailureKind::Deadline
            };
            let failure = call.await.unwrap_err();
            assert_eq!(failure.kind, expected);
            assert_eq!(
                failure.evidence.cancellation_requested,
                stop == Stop::Signal
            );
            let attempt = failure.evidence.decisive_attempt().unwrap();
            assert!(attempt.handed_off() && attempt.settled);
            assert_eq!(attempt.http_write(), HttpWrite::Possible);
            assert!(attempt.tls.is_some());
            assert_eq!(attempt.headers_recorded, body);
            assert_eq!(attempt.status, body.then_some(429));
            assert!(attempt.body_bytes.is_none());
        }
    }
    peer.release(id, at).unwrap();
    let observed = Arc::clone(peer);
    let event = task::spawn_blocking(move || observed.wait_done(id, TIMEOUT))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.outcome, Outcome::ClientClosed);
    assert_eq!(event.body_bytes, usize::from(body));
    assert!(client.cached_directory().unwrap().is_none());

    // A hard drop needs reconciliation, a lost head blocks, and an observed hold survives.
    let next = OperationContext {
        operation: OperationId::new([2; 16]).unwrap(),
        cancellation: &NeverCancel,
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        ..operation
    };
    let error = client.directory(&next, directory).await.unwrap_err();
    if body && stop != Stop::HardDrop {
        assert!(matches!(error.kind, FailureKind::Deferred(_)));
    } else {
        assert_eq!(error.kind, FailureKind::PolicyDenied);
    }
    assert_eq!(resolver.calls.load(SeqCst), 1);
    assert_eq!(peer.journal().requests, id);
}

#[test]
fn incomplete_replies_lose_their_socket_without_another_dispatch() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = Arc::new(MockServer::start_with(version).unwrap());
        for body in [false, true] {
            for mode in [Stop::Signal, Stop::HardDrop] {
                rt.block_on(async {
                    time::timeout(TIMEOUT, check_stop(&peer, body, mode))
                        .await
                        .unwrap();
                });
            }
        }
        let journal = Arc::try_unwrap(peer).unwrap().shutdown().unwrap();
        assert_eq!((journal.connections, journal.requests), (4, 4));
    }
}

#[test]
fn slow_body_expires_without_extending_the_exchange_or_losing_the_hold() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let peer = Arc::new(MockServer::start().unwrap());
    rt.block_on(async {
        time::timeout(TIMEOUT, check_stop(&peer, true, Stop::Deadline))
            .await
            .unwrap();
    });
    assert_eq!(
        Arc::try_unwrap(peer).unwrap().shutdown().unwrap().requests,
        1
    );
}

#[test]
fn canceling_a_pending_handshake_preserves_the_debit() {
    let peer = MockServer::start().unwrap();
    let at = Barrier::BeforeHandshake;
    let id = peer
        .enqueue(script(&peer, b"", b"").pause_at(at).unwrap())
        .unwrap();
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let (client, resolver, reading) = probed(&peer);
    let signal = Signal::default();
    let operation = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([1; 16]).unwrap(),
        correlation: &CorrelationToken::new("stop").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &signal,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let directory = client.scope().directory();
    let failure = thread::scope(|scope| {
        scope.spawn(|| {
            peer.wait_paused(id, at, TIMEOUT).unwrap();
            signal.stop();
        });
        runtime
            .block_on(client.directory(&operation, directory))
            .unwrap_err()
    });
    connection::check_failure(&failure, FailureKind::Cancelled, HttpWrite::Possible);
    assert!(failure.evidence.attempts[0].tls.is_none());
    peer.release(id, at).unwrap();
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert_eq!(event.outcome, Outcome::TlsFailed);
    assert_eq!(event.request_bytes, 0);
    assert!(!reading.load(SeqCst));
    assert_eq!(resolver.calls.load(SeqCst), 1);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (1, 0));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    Signal,
    HardDrop,
    Tls,
    Handoff,
    Driver,
}

impl Cut {
    fn authenticated(self) -> bool {
        matches!(self, Self::Tls | Self::Handoff | Self::Driver)
    }

    fn permits_read(self) -> bool {
        matches!(self, Self::Signal | Self::Tls | Self::Handoff)
    }
}

// The server can accept TCP before the client observes connect completion.
// Trace the single-address connector's own checks from the synchronous lookup.
#[derive(Debug, PartialEq, Eq)]
enum Guard {
    Resolved,
    BeforeConnect,
    Connected,
    PeerChecked,
    At(Cut),
}

struct HandshakeSignal {
    inner: Signal,
    wrapper: AtomicBool,
    lookups: Arc<AtomicUsize>,
    guards: Mutex<VecDeque<Guard>>,
    stop: Cut,
}

impl HandshakeSignal {
    fn new(resolver: &Pinned, stop: Cut) -> Self {
        Self {
            inner: Signal::default(),
            wrapper: AtomicBool::new(false),
            lookups: Arc::clone(&resolver.calls),
            guards: Mutex::new(
                [
                    Guard::Resolved,
                    Guard::BeforeConnect,
                    Guard::Connected,
                    Guard::PeerChecked,
                    Guard::At(Cut::Tls),
                    Guard::At(Cut::Handoff),
                    Guard::At(Cut::Driver),
                ]
                .into(),
            ),
            stop,
        }
    }

    fn waiting_for_tls(&self) -> bool {
        match self.guards.lock().unwrap().front() {
            Some(Guard::At(Cut::Tls)) => true,
            Some(Guard::At(_)) | None => panic!("a guard ran ahead of the paused handshake"),
            Some(_) => false,
        }
    }
}

impl CancelSignal for HandshakeSignal {
    fn is_cancelled(&self) -> bool {
        // Skip the enclosing operation check after each waker registration.
        if !self.wrapper.swap(false, SeqCst)
            && self.lookups.load(SeqCst) == 1
            && self.guards.lock().unwrap().pop_front() == Some(Guard::At(self.stop))
        {
            self.inner.stop();
        }
        self.inner.is_cancelled()
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.wrapper.store(true, SeqCst);
        self.inner.poll_cancelled(cx)
    }
}

#[test]
fn only_a_settled_pre_http_stop_allows_a_fresh_directory_read() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for stop in [
        Cut::Signal,
        Cut::HardDrop,
        Cut::Tls,
        Cut::Handoff,
        Cut::Driver,
    ] {
        check_handshake_stop(&runtime, stop);
    }
}

fn check_handshake_stop(runtime: &tokio::runtime::Runtime, stop: Cut) {
    let peer = Arc::new(MockServer::start().unwrap());
    let at = Barrier::BeforeHandshake;
    let id = peer
        .enqueue(script(&peer, b"", b"").pause_at(at).unwrap())
        .unwrap();
    let policy = routes(&peer.origin(), &limits());
    let resolver = Pinned::new(vec![LOOPBACK]);
    let connector =
        HttpsTransport::new(policy.clone(), resolver.clone(), &[peer.root_der()]).unwrap();
    let client = client(connector, policy);
    let signal = HandshakeSignal::new(&resolver, stop);
    let directory = client.scope().directory();
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([1; 16]).unwrap(),
        correlation: &CorrelationToken::new("handshake").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &signal,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    runtime.block_on(async {
        let observed = Arc::clone(&peer);
        let mut paused = task::spawn_blocking(move || observed.wait_paused(id, at, TIMEOUT));
        let mut call = Box::pin(client.directory(&op, directory));
        poll_fn(|cx| {
            assert!(call.as_mut().poll(cx).is_pending());
            // Wait for the client and the peer independently. Until both are
            // ready the TLS handshake cannot complete.
            if !signal.waiting_for_tls() {
                return Poll::Pending;
            }
            Pin::new(&mut paused).poll(cx)
        })
        .await
        .unwrap()
        .unwrap();
        let expected = match stop {
            Cut::HardDrop => return,
            Cut::Tls | Cut::Handoff | Cut::Driver => {
                peer.release(id, at).unwrap();
                if stop == Cut::Driver {
                    HttpWrite::Possible
                } else {
                    HttpWrite::NotStarted
                }
            }
            Cut::Signal => {
                signal.inner.stop();
                HttpWrite::NotStarted
            }
        };
        let failure = call.await.unwrap_err();
        connection::check_failure(&failure, FailureKind::Cancelled, expected);
        let row = &failure.evidence.attempts[0];
        assert_eq!(row.tls.is_some(), stop.authenticated());
    });
    if !stop.authenticated() {
        peer.release(id, at).unwrap();
    }
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert_eq!(event.request_bytes, 0);
    assert_eq!(
        event.outcome,
        if stop.authenticated() {
            Outcome::Disconnected
        } else {
            Outcome::TlsFailed
        }
    );
    assert_eq!(peer.journal().connections, 1);
    let next = OperationContext {
        operation: OperationId::new([2; 16]).unwrap(),
        cancellation: &NeverCancel,
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        ..op
    };
    if stop.permits_read() {
        let body = data(&peer);
        peer.enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
            .unwrap();
        let response = runtime
            .block_on(client.directory(&next, directory))
            .unwrap();
        assert_eq!(
            response.evidence.attempts[0].http_write(),
            HttpWrite::Possible
        );
        assert_eq!(resolver.calls.load(SeqCst), 2);
    } else {
        let failure = runtime
            .block_on(client.directory(&next, directory))
            .unwrap_err();
        assert_eq!(failure.kind, FailureKind::PolicyDenied);
        assert_eq!(resolver.calls.load(SeqCst), 1);
    }
    let journal = Arc::try_unwrap(peer).unwrap().shutdown().unwrap();
    assert_eq!(journal.requests, usize::from(stop.permits_read()));
}

#[test]
fn a_local_stop_never_hands_the_target_to_the_resolver() {
    let peer = MockServer::start().unwrap();
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (client, resolver, reading) = probed(&peer);
        let signal = Signal::default();
        signal.stop();
        let operation = OperationContext {
            scope: client.scope(),
            operation: OperationId::new([1; 16]).unwrap(),
            correlation: &CorrelationToken::new("stop").unwrap(),
            deadline: client.deadline_after(TIMEOUT).unwrap(),
            cancellation: &signal,
            attempt_limit: 1,
            commit_timeout: Duration::from_secs(1),
        };
        let failure = client
            .directory(&operation, client.scope().directory())
            .await
            .unwrap_err();
        assert_eq!(failure.kind, FailureKind::Cancelled);
        assert!(failure.evidence.cancellation_requested);
        assert!(failure.evidence.attempts.is_empty());
        assert_eq!(resolver.calls.load(SeqCst), 0);
        assert!(!reading.load(SeqCst));
    });
    let wire = peer.shutdown().unwrap();
    assert_eq!((wire.connections, wire.requests, wire.effects), (0, 0, 0));
}
