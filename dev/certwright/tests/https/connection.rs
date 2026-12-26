//! Classify connection failures independently of the dispatch debit and handoff.

use std::{
    error::Error as _,
    future::{pending, poll_fn},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::Poll,
    thread,
    time::Duration,
};

use certwright::{
    AdapterResult, Certainty, CorrelationToken, Failure, FailureKind, HttpWrite, HttpsTransport,
    Limits, Method, NeverCancel, OperationContext, OperationId, Purpose, ResolvedAddresses,
    Resolver, Stage,
};
use certwright_mock::{Barrier, MockServer, Outcome};
use tokio::{io::AsyncReadExt, net::TcpListener, runtime::Builder, time::timeout};

use super::{LOOPBACK, Pinned, TIMEOUT, cancellation, limits, prepared, routes, run, script};

pub(super) fn check_failure(failure: &Failure, kind: FailureKind, write: HttpWrite) {
    assert_eq!(
        (failure.kind, failure.stage, failure.effect),
        (kind, Stage::PossibleWrite, Certainty::NotApplicable)
    );
    assert!(failure.source().is_none() && failure.problem.is_none());
    assert_eq!(failure.to_string(), kind.to_string());
    assert_eq!(
        format!("{failure:?}"),
        format!("Failure {{ kind: {kind:?}, stage: PossibleWrite, effect: NotApplicable, .. }}")
    );
    let evidence = &failure.evidence;
    assert_eq!(
        evidence.cancellation_requested,
        kind == FailureKind::Cancelled
    );
    let [row] = &evidence.attempts[..] else {
        panic!("expected exactly one directory attempt")
    };
    assert_eq!(evidence.decisive, Some(row.id));
    assert_eq!(row.http_write(), write);
    assert_eq!((row.method, row.purpose), (Method::Get, Purpose::Directory));
    assert_eq!((row.stage, row.effect), (failure.stage, failure.effect));
    assert!(row.dispatched() && row.handed_off() && row.settled);
    assert_eq!(row.body_grant, Some(limits().directory_body_bytes()));
    assert!(!row.headers_recorded && row.status.is_none() && row.metadata.is_none());
    assert!(row.body_bytes.is_none() && row.problem.is_none() && row.retry_of.is_none());
}

struct Waiting(Arc<AtomicUsize>);

struct Lookup<'a>(&'a AtomicUsize);

impl Drop for Lookup<'_> {
    fn drop(&mut self) {
        assert_eq!(self.0.fetch_add(1, SeqCst), 1);
    }
}

impl Resolver for Waiting {
    async fn resolve(&self, host: &str, _: &Limits) -> AdapterResult<ResolvedAddresses> {
        assert_eq!(host, "localhost");
        assert_eq!(self.0.fetch_add(1, SeqCst), 0);
        let _owned_lookup = Lookup(&self.0);
        pending().await
    }
}

fn short_connect() -> Limits {
    Limits::new(Duration::from_secs(2), TIMEOUT).unwrap()
}

#[test]
fn the_connection_deadline_drops_the_lookup_without_a_socket() {
    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &short_connect());
    let count = Arc::new(AtomicUsize::new(0));
    let resolver = Waiting(Arc::clone(&count));
    let transport = HttpsTransport::new(policy.clone(), resolver, &[peer.root_der()]).unwrap();
    let error = run(transport, policy, short_connect()).unwrap_err();
    check_failure(&error, FailureKind::Deadline, HttpWrite::NotStarted);
    assert_eq!(count.load(SeqCst), 2);
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}

#[test]
fn a_tls_probe_applies_the_connection_deadline_to_its_only_lookup() {
    let peer = MockServer::start().unwrap();
    let limits = Limits::new(Duration::from_secs(1), TIMEOUT).unwrap();
    let route = routes(&peer.origin(), &limits);
    let count = Arc::new(AtomicUsize::new(0));
    let adapter = HttpsTransport::new(
        route.clone(),
        Waiting(Arc::clone(&count)),
        &[peer.root_der()],
    )
    .unwrap();
    let client = cancellation::client_with_limits(adapter, route, limits);
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([1; 16]).unwrap(),
        correlation: &CorrelationToken::new("probe").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 2,
        commit_timeout: Duration::from_secs(1),
    };
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let failure = rt
        .block_on(client.probe_tls(&op, Purpose::Directory, client.scope().directory().target()))
        .unwrap_err();
    assert_eq!(failure.kind, FailureKind::Deadline);
    assert!(client.remaining(&op.deadline).is_ok());
    assert_eq!(failure.evidence.attempts.len(), 1);
    let row = failure.evidence.decisive_attempt().unwrap();
    assert!(row.settled && row.handed_off() && row.tls.is_none());
    assert_eq!(row.http_write(), HttpWrite::NotStarted);
    assert_eq!(count.load(SeqCst), 2);
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}

#[test]
fn dropping_a_tls_probe_releases_the_lookup_but_keeps_the_unsettled_debit() {
    let peer = MockServer::start().unwrap();
    let route = routes(&peer.origin(), &limits());
    let count = Arc::new(AtomicUsize::new(0));
    let resolver = Waiting(Arc::clone(&count));
    let adapter = HttpsTransport::new(route.clone(), resolver, &[peer.root_der()]).unwrap();
    let client = cancellation::client(adapter, route);
    let token = CorrelationToken::new("probe").unwrap();
    let op = |id| OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: &token,
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let directory = client.scope().directory();
        let first = op(1);
        let mut task = Box::pin(client.probe_tls(&first, Purpose::Directory, directory.target()));
        poll_fn(|cx| {
            assert!(task.as_mut().poll(cx).is_pending());
            if count.load(SeqCst) == 1 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        drop(task);
        assert_eq!(count.load(SeqCst), 2);
        let stopped = client.directory(&op(2), directory).await.unwrap_err();
        assert_eq!(stopped.kind, FailureKind::PolicyDenied);
        assert!(!stopped.evidence.decisive_attempt().unwrap().dispatched());
    });
    assert_eq!(count.load(SeqCst), 2);
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}

#[test]
fn an_unresponsive_handshake_never_reaches_http() {
    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &short_connect());
    let resolver = Pinned::new(vec![LOOPBACK]);
    let at = Barrier::BeforeHandshake;
    let id = peer
        .enqueue(script(&peer, b"", b"").pause_at(at).unwrap())
        .unwrap();
    let transport =
        HttpsTransport::new(policy.clone(), resolver.clone(), &[peer.root_der()]).unwrap();
    let error = run(transport, policy, short_connect()).unwrap_err();
    check_failure(&error, FailureKind::Deadline, HttpWrite::NotStarted);
    peer.wait_paused(id, at, TIMEOUT).unwrap();
    peer.release(id, at).unwrap();
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert_eq!(event.outcome, Outcome::TlsFailed);
    assert_eq!(event.request_bytes, 0);
    assert_eq!(resolver.calls.load(SeqCst), 1);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (1, 0));
}

#[test]
fn a_dropped_handshake_is_a_transport_failure() {
    let issuer = MockServer::start().unwrap();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let listener = rt.block_on(TcpListener::bind((LOOPBACK, 0))).unwrap();
    let origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let policy = routes(&origin, &limits());
    let resolver = Pinned::new(vec![LOOPBACK]);
    let transport = HttpsTransport::with_root_store(
        policy.clone(),
        resolver.clone(),
        prepared(issuer.root_der()),
    )
    .unwrap();
    let error = thread::scope(|scope| {
        let client = scope.spawn(|| run(transport, policy, limits()));
        rt.block_on(async {
            timeout(TIMEOUT, async {
                let (mut socket, peer) = listener.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                // RFC 8446 §§4 and 5.1. Drop only after the handshake record header and
                // ClientHello type arrive, so a failed TCP connect cannot satisfy this test.
                let mut prefix = [0; 6];
                socket.read_exact(&mut prefix).await.unwrap();
                assert!(matches!(prefix, [22, _, _, _, _, 1]));
            })
            .await
            .unwrap();
        });
        client.join().unwrap().unwrap_err()
    });
    check_failure(&error, FailureKind::Transport, HttpWrite::NotStarted);
    assert_eq!(resolver.calls.load(SeqCst), 1);
    assert_eq!(issuer.shutdown().unwrap().connections, 0);
}

// A resolver can have its own TLS peer. No connection to the ACME server has started.
#[test]
fn a_resolver_certificate_error_is_not_an_acme_peer_rejection() {
    struct Offline;
    impl Resolver for Offline {
        fn resolve(
            &self,
            _: &str,
            _: &Limits,
        ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
            std::future::ready(Err(certwright::AdapterError::TlsCertificate))
        }
    }
    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &limits());
    for connector in [
        HttpsTransport::new(policy.clone(), Offline, &[peer.root_der()]).unwrap(),
        HttpsTransport::with_root_store(policy.clone(), Offline, prepared(peer.root_der()))
            .unwrap(),
    ] {
        let failure = run(connector, policy.clone(), limits()).unwrap_err();
        check_failure(&failure, FailureKind::Transport, HttpWrite::NotStarted);
    }
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}
