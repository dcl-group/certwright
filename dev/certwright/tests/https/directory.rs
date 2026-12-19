//! Public discovery and refresh behavior through the bundled connector and the loopback mock.

use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Poll, Waker},
    time::Duration,
};

use certwright::{
    AdapterResult, BodyBytes, BodyLimits, Client, CorrelationToken, DirectorySnapshot, Dispatched,
    FailureKind, FramingPolicy, HttpsBody, HttpsTransport, JournalId, Limits, NeverCancel,
    OperationContext, OperationId, Outcome, ProductVersion, Received, RoutingPolicy, Stage,
    TokioClock, Transport, TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, TlsVersion};
use tokio::runtime::Builder;

use super::{AGENT, LOOPBACK, Pinned, TIMEOUT, data, fixed, limits, routes, script};

#[derive(Default)]
struct Reads {
    grants: Mutex<Vec<usize>>,
    hold_first: AtomicBool,
    waiter: Mutex<Option<Waker>>,
}

struct Probe {
    inner: HttpsTransport<Pinned>,
    reads: Arc<Reads>,
}

impl Transport for Probe {
    type Body = HttpsBody;

    fn framing_policy(&self) -> FramingPolicy {
        self.inner.framing_policy()
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        self.inner.supports(routing)
    }

    fn preflight(&self) -> AdapterResult<()> {
        self.inner.preflight()
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        self.inner.start(request).await
    }

    async fn read(&self, body: Self::Body, grant: BodyLimits) -> AdapterResult<BodyBytes> {
        let first = {
            let mut grants = self.reads.grants.lock().unwrap();
            grants.push(grant.max_bytes());
            grants.len() == 1
        };
        let result = self.inner.read(body, grant).await?;
        // Delay delivery to the consumer only after the actual TLS exchange is complete.
        if first {
            poll_fn(|cx| {
                let mut waiter = self.reads.waiter.lock().unwrap();
                if self.reads.hold_first.load(SeqCst) {
                    *waiter = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }
        Ok(result)
    }
}

struct Fixture {
    client: Client<Probe, VolatileObserver, TokioClock>,
    reads: Arc<Reads>,
    pinned: Pinned,
}

impl Fixture {
    fn new(peer: &MockServer, limits: Limits) -> Self {
        let mut policy = routes(&peer.origin(), &limits);
        let target = policy.scope().directory().target().clone();
        for purpose in [
            certwright::Purpose::RevokeCert,
            certwright::Purpose::RenewalInfo,
        ] {
            policy = policy.with_address(purpose, &target, LOOPBACK).unwrap();
        }
        let pinned = Pinned::new(vec![LOOPBACK]);
        let inner =
            HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
        let observer =
            VolatileObserver::new(JournalId::new([2; 16]).unwrap(), policy.scope().clone());
        let identity = TransportIdentity::new(
            ProductVersion::new("hyper/1.13.1").unwrap(),
            Some(ProductVersion::new("socket-tests/1").unwrap()),
        );
        assert_eq!(identity.user_agent(), AGENT);
        let reads = Arc::new(Reads::default());
        let client = Client::new(
            Probe {
                inner,
                reads: Arc::clone(&reads),
            },
            observer,
            TokioClock::new(),
            limits,
            policy,
            identity,
        );
        Self {
            client,
            reads,
            pinned,
        }
    }

    async fn fetch(&self, n: u8) -> Outcome<DirectorySnapshot> {
        let op = OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([n; 16]).unwrap(),
            correlation: &CorrelationToken::new("refresh").unwrap(),
            deadline: self.client.deadline_after(TIMEOUT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 1,
            commit_timeout: Duration::from_secs(1),
        };
        self.client
            .directory(&op, self.client.scope().directory())
            .await
    }
}

fn queue(peer: &MockServer, body: &[u8]) -> usize {
    peer.enqueue(script(peer, fixed(body.len()).as_bytes(), body))
        .unwrap()
}

#[test]
fn discovery_revisions_validation_and_metadata_match_the_injected_transport() {
    // RFC 8555 §7.1.1 and the profile extension. A failed refresh never changes the cache.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version).unwrap();
        let o = peer.origin();
        let f = Fixture::new(&peer, limits().with_profile_name_bytes(4).unwrap());
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        let base = String::from_utf8(data(&peer)).unwrap();
        let extra = format!(
            r#""newAuthz":"{o}/unsupported","keyChange":"{o}/change","future":1.25,"meta":{{"profiles":{{"test":"legacy"}},"externalAccountRequired":true,"website":"http://info.example","termsOfService":"https://info.example/terms","unknown":true}}"#
        );
        let body = format!("{},{}{}", base.strip_suffix('}').unwrap(), extra, '}');
        for (n, doc, expected) in [
            (1, body.clone(), Some(1)),
            (2, body.replace("legacy", "changed"), Some(1)),
            (3, body.replace("test", "large"), None),
            (
                4,
                body.replace(r#""future":1.25"#, r#""future":1,"f\u0075ture":2"#),
                None,
            ),
            (5, body.replace("newAccount", "missing"), None),
            (6, body.replace("/order", "/other"), Some(2)),
            (7, base.clone(), Some(3)),
        ] {
            let id = queue(&peer, doc.as_bytes());
            let prior = f.client.cached_directory().unwrap();
            let result = rt.block_on(f.fetch(n));
            assert!(peer.wait_done(id, TIMEOUT).unwrap().request);
            let current = f.client.cached_directory().unwrap().unwrap();
            if let Some(revision) = expected {
                let obs = result.unwrap();
                assert_eq!(obs.value.endpoint_revision(), revision);
                assert!(std::ptr::eq(obs.value.data(), current.data()));
                if n == 7 {
                    assert!(current.data().missing_key_change());
                } else {
                    let info = current.data();
                    assert!(info.external_account_required());
                    assert!(info.unsupported_new_authz().is_some());
                    assert!(info.unsupported_key_change().is_some());
                    assert_eq!(info.profiles()[0].name(), "test");
                    assert!(info.profiles()[0].is_legacy());
                    assert_eq!(info.unknown_capabilities(), ["future"]);
                    assert_eq!(info.unknown_metadata(), ["unknown"]);
                    assert_eq!(info.website().unwrap().display_url(), None);
                    assert_eq!(
                        info.terms_of_service().unwrap().display_url(),
                        Some("https://info.example/terms")
                    );
                }
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind, FailureKind::InvalidResponse);
                assert_eq!(error.stage, Stage::BodyComplete);
                assert!(std::ptr::eq(prior.unwrap().data(), current.data()));
            }
        }
        assert_eq!(f.pinned.calls.load(SeqCst), 7);
        let journal = peer.shutdown().unwrap();
        assert_eq!((journal.requests, journal.connections), (7, 7));
    }
}

#[test]
fn a_superseded_tls_refresh_never_replaces_a_newer_success() {
    let peer = MockServer::start().unwrap();
    let f = Fixture::new(&peer, limits().with_concurrency(2).unwrap());
    f.reads.hold_first.store(true, SeqCst);
    let base = String::from_utf8(data(&peer)).unwrap();
    queue(&peer, base.replace("/order", "/old").as_bytes());
    queue(&peer, base.as_bytes());
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut slow = pin!(f.fetch(1));
        poll_fn(|cx| {
            assert!(slow.as_mut().poll(cx).is_pending());
            if f.reads.waiter.lock().unwrap().is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let fresh = f.fetch(2).await.unwrap();
        f.reads.hold_first.store(false, SeqCst);
        let waiter = f.reads.waiter.lock().unwrap().take().unwrap();
        waiter.wake();
        let stale = slow.await.unwrap_err();
        assert_eq!(stale.kind, FailureKind::PolicyDenied);
        assert!(stale.evidence.decisive_attempt().unwrap().settled);
        let current = f.client.cached_directory().unwrap().unwrap();
        assert!(std::ptr::eq(current.data(), fresh.value.data()));
        assert_eq!(current.endpoint_revision(), 1);
    });
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.requests, journal.connections), (2, 2));
}

#[test]
fn error_caps_apply_before_application_reads_and_preserve_holds() {
    let peer = MockServer::start().unwrap();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let config = limits().with_body_bytes(16).unwrap();
    for status in [429, 503] {
        for (len, streamed) in [(16, false), (17, false), (16, true), (17, true)] {
            let f = Fixture::new(&peer, config.clone());
            let prefix = format!(
                "HTTP/1.1 {status} Busy\r\nContent-Type: application/problem+json\r\nRetry-After: 120\r\n"
            );
            let body = format!(r#"{{"type":"urn:x"}}{}"#, if len == 16 { "" } else { " " });
            let (head, wire) = if streamed {
                (
                    format!("{prefix}Transfer-Encoding: chunked\r\n\r\n"),
                    format!("{len:x}\r\n{body}\r\n0\r\n\r\n"),
                )
            } else {
                (format!("{prefix}Content-Length: {len}\r\n\r\n"), body)
            };
            let id = peer
                .enqueue(script(&peer, head.as_bytes(), wire.as_bytes()))
                .unwrap();
            let error = rt.block_on(f.fetch(1)).unwrap_err();
            assert!(peer.wait_done(id, TIMEOUT).unwrap().request);
            let attempt = error.evidence.decisive_attempt().unwrap();
            assert!(attempt.headers_recorded && attempt.settled);
            assert_eq!(attempt.body_bytes, (len == 16).then_some(16));
            assert_eq!(error.problem.is_some(), len == 16);
            let expected = if streamed || len == 16 {
                &[16][..]
            } else {
                &[][..]
            };
            assert_eq!(f.reads.grants.lock().unwrap().as_slice(), expected);
            let later = rt.block_on(f.fetch(2)).unwrap_err();
            assert!(matches!(later.kind, FailureKind::Deferred(_)));
            assert_eq!(f.pinned.calls.load(SeqCst), 1);
        }
    }
    let f = Fixture::new(&peer, config);
    let body = data(&peer);
    queue(&peer, &body);
    assert!(rt.block_on(f.fetch(1)).is_ok());
    assert_eq!(*f.reads.grants.lock().unwrap(), [65_536]);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.requests, journal.connections), (9, 9));
}

#[test]
fn rejected_framing_and_excess_lengths_retain_only_observable_holds() {
    // RFC 9110 §§7.6.1, 7.8, 8.6 and RFC 9112 §§6.1, 6.3. The independent mock
    // writes the exact fields. The probe counts actual calls to Transport::read.
    use certwright::Receipt;

    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version).unwrap();
        let mut cases = 0;
        for status in [429, 503] {
            for (field, refused) in [
                ("Connection: close, Upgrade", true),
                ("Upgrade: h2c", true),
                ("Trailer: X-Later", true),
                ("Transfer-Encoding: gzip", true),
                ("Content-Length: 2, 2", true),
                ("Content-Length: 65537", false),
            ] {
                let f = Fixture::new(&peer, limits());
                let head = format!(
                    "HTTP/1.1 {status} Busy\r\nContent-Type: application/problem+json\r\nRetry-After: 120\r\n{field}\r\n\r\n"
                );
                let id = peer.enqueue(script(&peer, head.as_bytes(), b"{}")).unwrap();
                let error = rt.block_on(f.fetch(1)).unwrap_err();
                let event = peer.wait_done(id, TIMEOUT).unwrap();
                assert!(event.request && !event.effect);
                assert_eq!(
                    error.kind,
                    FailureKind::InvalidResponse,
                    "{version:?} {field}"
                );
                let attempt = error.evidence.decisive_attempt().unwrap();
                assert!(
                    attempt.headers_recorded && attempt.settled,
                    "{version:?} {field}"
                );
                assert!(attempt.body_bytes.is_none() && error.problem.is_none());
                let receipt = attempt.metadata.as_ref().unwrap();
                assert_eq!(receipt.status(), status);
                assert_eq!(
                    matches!(receipt, Receipt::FramingRefused(_)),
                    refused,
                    "{field}"
                );
                assert_eq!(
                    receipt.advice().delay(),
                    Some(Duration::from_secs(120)),
                    "{field}"
                );
                assert!(f.reads.grants.lock().unwrap().is_empty());
                let later = rt.block_on(f.fetch(2)).unwrap_err();
                assert!(matches!(later.kind, FailureKind::Deferred(_)));
                assert_eq!(f.pinned.calls.load(SeqCst), 1);
                cases += 1;
            }
        }
        let journal = peer.shutdown().unwrap();
        assert_eq!(
            (journal.requests, journal.connections, journal.effects),
            (cases, cases, 0)
        );
    }
}

#[test]
fn optional_endpoint_refreshes_and_escaped_profile_limits() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version).unwrap();
        let f = Fixture::new(&peer, limits());
        let cases = super::directory_cases::cases(&peer.origin());
        for case in &cases {
            let id = queue(&peer, &case.body);
            let result = rt.block_on(f.fetch(case.id));
            assert!(peer.wait_done(id, TIMEOUT).unwrap().request);
            case.check(result, &f.client.cached_directory().unwrap().unwrap());
        }
        let journal = peer.shutdown().unwrap();
        assert_eq!(
            (journal.requests, journal.connections),
            (cases.len(), cases.len())
        );
        assert_eq!(f.pinned.calls.load(SeqCst), cases.len());
    }
}

#[test]
fn two_calls_on_one_client_use_fresh_handshakes_even_when_resumption_is_offered() {
    // RFC 5246 §7.3 and RFC 8446 §4.6.1. The mock's independent positive
    // control resumes with the same server configuration and a client session cache.
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with_resumption(version).unwrap();
        let f = Fixture::new(&peer, limits());
        for operation in [1, 2] {
            let id = queue(&peer, &data(&peer));
            let directory = rt.block_on(f.fetch(operation)).unwrap().value;
            assert_eq!(directory.endpoint_revision(), 1);
            let event = peer.wait_done(id, TIMEOUT).unwrap();
            assert_eq!(event.resumed, Some(false));
            assert_eq!(event.tls, Some(version));
            assert!(event.sni_present && event.request);
        }
        let journal = peer.shutdown().unwrap();
        assert_eq!(
            (journal.requests, journal.connections, journal.effects),
            (2, 2, 0)
        );
        assert_eq!(f.pinned.calls.load(SeqCst), 2);
    }
}
