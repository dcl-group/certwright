//! Classify connection failures independently of the dispatch debit and handoff.

use std::{
    error::Error as _,
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::Duration,
};

use certwright::{
    AdapterResult, Certainty, Failure, FailureKind, HttpWrite, HttpsTransport, Limits, Method,
    Purpose, ResolvedAddresses, Resolver, Stage,
};
use certwright_mock::{Barrier, MockServer, Outcome};
use tokio::{io::AsyncReadExt, net::TcpListener, runtime::Builder, time::timeout};

use super::{LOOPBACK, Pinned, TIMEOUT, limits, prepared, routes, run, script};

pub(super) fn check_failure(failure: &Failure, kind: FailureKind) {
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
    check_failure(&error, FailureKind::Deadline);
    assert_eq!(
        error.evidence.attempts[0].http_write(),
        HttpWrite::NotStarted
    );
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
    check_failure(&error, FailureKind::Deadline);
    assert_eq!(
        error.evidence.attempts[0].http_write(),
        HttpWrite::NotStarted
    );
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
    check_failure(&error, FailureKind::Transport);
    assert_eq!(
        error.evidence.attempts[0].http_write(),
        HttpWrite::NotStarted
    );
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
        check_failure(&failure, FailureKind::Transport);
        assert_eq!(
            failure.evidence.attempts[0].http_write(),
            HttpWrite::NotStarted
        );
    }
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}
