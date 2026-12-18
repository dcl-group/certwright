//! A connection deadline covers resolution and TLS even before a request can be written.

use std::{
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use certwright::{AdapterResult, FailureKind, HttpsTransport, Limits, ResolvedAddresses, Resolver};
use certwright_mock::{Barrier, MockServer, Outcome};

use super::{LOOPBACK, Pinned, TIMEOUT, routes, run, script};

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
    assert_eq!(error.kind, FailureKind::Deadline);
    let attempt = error.evidence.decisive_attempt().unwrap();
    assert!(attempt.dispatched() && attempt.handed_off() && attempt.settled);
    assert!(!attempt.headers_recorded && attempt.status.is_none());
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
    assert_eq!(error.kind, FailureKind::Deadline);
    let attempt = error.evidence.decisive_attempt().unwrap();
    assert!(attempt.dispatched() && attempt.handed_off() && attempt.settled);
    assert!(!attempt.headers_recorded && attempt.status.is_none());
    peer.wait_paused(id, at, TIMEOUT).unwrap();
    peer.release(id, at).unwrap();
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert_eq!(event.outcome, Outcome::TlsFailed);
    assert_eq!(event.request_bytes, 0);
    assert_eq!(resolver.calls.load(SeqCst), 1);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (1, 0));
}
