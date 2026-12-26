//! Exercise the public client over real, single-use TLS connections to a separate decoder.
#![cfg(test)]
#![cfg(feature = "https")]

use std::{
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use certwright::{
    AdapterResult, Certainty, Client, CorrelationToken, DirectorySnapshot, DirectoryUrl,
    FailureKind, FramingPolicy, HttpWrite, HttpsError, HttpsTransport, JournalId, Limits,
    NeverCancel, OperationContext, OperationId, Outcome, ProductVersion, ProviderId, Purpose,
    Receipt, ResolvedAddresses, Resolver, RetryStatus, RoutingPolicy, Scope, TokioClock,
    TransportIdentity, VolatileObserver,
};
use certwright_mock::{Alpn, MockServer, Outcome as PeerOutcome, Step, TlsVersion};
use rustls::{RootCertStore, pki_types::CertificateDer};
use tokio::{net::TcpSocket, runtime::Builder};

#[path = "https/cancellation.rs"]
mod cancellation;
#[path = "https/connection.rs"]
mod connection;
#[path = "https/directory.rs"]
mod directory;
#[path = "support/directory_cases.rs"]
mod directory_cases;
#[path = "https/registration.rs"]
mod registration;
#[path = "https/suspension.rs"]
mod suspension;
#[path = "https/tls.rs"]
mod tls;

const TIMEOUT: Duration = Duration::from_secs(8);
const TARGET: &str = "/directory?x=%2F&x=%2f&y=";
const AGENT: &str = concat!(
    "certwright/",
    env!("CARGO_PKG_VERSION"),
    " hyper/1.13.1 socket-tests/1"
);
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[derive(Clone)]
struct Pinned {
    calls: Arc<AtomicUsize>,
    answers: Vec<IpAddr>,
}

impl Pinned {
    fn new(answers: Vec<IpAddr>) -> Self {
        Self {
            calls: Arc::default(),
            answers,
        }
    }
}

impl Resolver for Pinned {
    fn resolve(
        &self,
        _: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        self.calls.fetch_add(1, SeqCst);
        std::future::ready(ResolvedAddresses::complete(
            self.answers.iter().copied(),
            limits,
        ))
    }
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(4), TIMEOUT)
        .unwrap()
        .with_concurrency(1)
        .unwrap()
}

fn routes(origin: &str, limits: &Limits) -> RoutingPolicy {
    routes_at(origin, limits, LOOPBACK)
}

fn routes_at(origin: &str, limits: &Limits, address: IpAddr) -> RoutingPolicy {
    let directory = DirectoryUrl::new(&format!("{origin}{TARGET}"), limits).unwrap();
    routes_for(ProviderId::new([1; 16]).unwrap(), &directory, address)
}

fn routes_for(provider: ProviderId, directory: &DirectoryUrl, address: IpAddr) -> RoutingPolicy {
    let scope = Scope::new(provider, 1, directory.clone());
    let mut policy = RoutingPolicy::new(scope);
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::NewOrder,
    ] {
        policy = policy
            .with_address(purpose, directory.target(), address)
            .unwrap();
    }
    policy
}

fn script(peer: &MockServer, head: &[u8], body: &[u8]) -> Step {
    Step::new("GET", &peer.authority(), TARGET, head, body)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
        .expect_header("accept-encoding", b"identity")
        .unwrap()
        .expect_header("user-agent", AGENT.as_bytes())
        .unwrap()
        .expect_body(b"")
        .unwrap()
}

fn data(peer: &MockServer) -> Vec<u8> {
    let o = peer.origin();
    format!(r#"{{"newOrder":"{o}/order","newNonce":"{o}/nonce","newAccount":"{o}/account"}}"#)
        .into_bytes()
}

fn fixed(length: usize) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n")
}

fn run(
    connector: impl certwright::Transport,
    policy: RoutingPolicy,
    limits: Limits,
) -> Outcome<DirectorySnapshot> {
    let observer = VolatileObserver::new(JournalId::new([2; 16]).unwrap(), policy.scope().clone());
    run_observed(connector, policy, limits, observer)
}

fn run_observed(
    connector: impl certwright::Transport,
    policy: RoutingPolicy,
    limits: Limits,
    observer: impl certwright::Observer,
) -> Outcome<DirectorySnapshot> {
    let timeout = limits.exchange_timeout();
    let identity = TransportIdentity::new(
        ProductVersion::new("hyper/1.13.1").unwrap(),
        Some(ProductVersion::new("socket-tests/1").unwrap()),
    );
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        let client = Client::new(
            connector,
            observer,
            TokioClock::new(),
            limits,
            policy,
            identity,
        );
        let op = OperationContext {
            scope: client.scope(),
            operation: OperationId::new([3; 16]).unwrap(),
            correlation: &CorrelationToken::new("offline").unwrap(),
            deadline: client.deadline_after(timeout).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 1,
            commit_timeout: Duration::from_secs(1),
        };
        client.directory(&op, client.scope().directory()).await
    })
}

fn exchange(peer: &MockServer, step: Step, limits: Limits) -> Outcome<DirectorySnapshot> {
    let id = peer.enqueue(step).unwrap();
    let policy = routes(&peer.origin(), &limits);
    let pinned = Pinned::new(vec![LOOPBACK]);
    let connector =
        HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
    let result = run(connector, policy, limits);
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert!(event.request, "{event:?}");
    assert_eq!(pinned.calls.load(SeqCst), 1);
    assert_eq!(peer.journal().connections, id);
    assert_eq!(peer.journal().requests, id);
    let evidence = match &result {
        Ok(obs) => &obs.evidence,
        Err(fail) => &*fail.evidence,
    };
    assert_eq!(evidence.attempts.len(), 1);
    let attempt = evidence.decisive_attempt().unwrap();
    tls::compare(&event, attempt);
    assert_eq!(attempt.effect, Certainty::NotApplicable);
    assert!(attempt.dispatched() && attempt.handed_off() && attempt.settled);
    assert_eq!(attempt.http_write(), HttpWrite::Possible);
    result
}

#[test]
fn literal_targets_skip_dns_and_sni_and_dns_authorities_keep_their_spelling() {
    // RFC 6066 §3 excludes IP literals from SNI. RFC 9112 §3.2 and design §4.2
    // require the original authority in Host, including case, brackets and port.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for name in ["127.0.0.1", "[::1]", "LoCaLhOsT"] {
            let peer = if name == "[::1]" {
                MockServer::start_ipv6(version).unwrap()
            } else {
                MockServer::start_with(version).unwrap()
            };
            let dns = name == "LoCaLhOsT";
            let authority = format!("{name}:{}", peer.addr().port());
            let origin = format!("https://{authority}");
            let config = limits();
            let policy = routes_at(&origin, &config, peer.addr().ip());
            let pinned = Pinned::new(vec![peer.addr().ip()]);
            let connector =
                HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
            let body = format!(
                r#"{{"newOrder":"{origin}/order","newNonce":"{origin}/nonce","newAccount":"{origin}/account"}}"#
            );
            let step = Step::new(
                "GET",
                &authority,
                TARGET,
                fixed(body.len()).as_bytes(),
                body.as_bytes(),
            )
            .unwrap();
            let step = if dns {
                step.expect_sni("localhost").unwrap()
            } else {
                step
            };
            let id = peer.enqueue(step).unwrap();
            let value = run(connector, policy, config).unwrap().value;
            let event = peer.wait_done(id, TIMEOUT).unwrap();
            assert!(event.request && !event.effect);
            assert_eq!(event.sni_present, dns);
            assert_eq!(event.tls, Some(version));
            assert_eq!(event.resumed, Some(false));
            assert_eq!(pinned.calls.load(SeqCst), usize::from(dns));
            assert_eq!(value.data().new_order().as_str(), format!("{origin}/order"));
            assert_eq!(peer.shutdown().unwrap().connections, 1);
        }
    }
}

#[test]
fn one_request_per_socket_on_both_tls_versions() {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version).unwrap();
        let body = data(&peer);
        for size in [1, 7, 16_384] {
            let step = script(&peer, fixed(body.len()).as_bytes(), &body)
                .fragment_size(size)
                .unwrap();
            let obs = exchange(&peer, step, limits()).unwrap();
            assert!(obs.value.data().missing_key_change());
            assert_eq!(
                obs.value.data().new_order().as_str(),
                format!("{}/order", peer.origin())
            );
            let attempt = obs.evidence.decisive_attempt().unwrap();
            assert_eq!(
                (attempt.status, attempt.body_bytes, attempt.headers_recorded),
                (Some(200), Some(body.len()), true)
            );
            assert_eq!(
                attempt.metadata.as_ref().unwrap().framing(),
                FramingPolicy::NormalizedHttp1
            );
        }
        let journal = peer.shutdown().unwrap();
        assert_eq!(
            (journal.connections, journal.requests, journal.effects),
            (3, 3, 0)
        );
        assert!(journal.events.iter().all(|e| e.tls == Some(version)));
    }
}

#[test]
fn raw_policy_and_unsupported_scope_stop_before_resolution() {
    let peer = MockServer::start().unwrap();
    let pinned = Pinned::new(vec![LOOPBACK]);
    let policy = routes(&peer.origin(), &limits());
    let raw = policy
        .clone()
        .with_required_framing(FramingPolicy::RawHttp1);
    let transport = HttpsTransport::new(raw.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
    let error = run(transport, raw, limits()).unwrap_err();
    assert_eq!(error.kind, FailureKind::Unsupported);
    assert!(error.evidence.attempts.is_empty());
    let other = routes("https://different.example", &limits());
    let transport = HttpsTransport::new(other, pinned.clone(), &[peer.root_der()]).unwrap();
    let error = run(transport, policy, limits()).unwrap_err();
    assert_eq!(error.kind, FailureKind::Unsupported);
    assert!(error.evidence.attempts.is_empty());
    assert_eq!(pinned.calls.load(SeqCst), 0);
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}

#[test]
fn mixed_answers_and_truncated_candidate_sets_make_no_connection() {
    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &limits());
    let admin = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    for answers in [vec![LOOPBACK, admin], vec![LOOPBACK; 33], vec![]] {
        let pinned = Pinned::new(answers);
        let transport =
            HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
        let error = run(transport, policy.clone(), limits()).unwrap_err();
        let attempt = error.evidence.decisive_attempt().unwrap();
        assert!(attempt.dispatched());
        assert_eq!(attempt.http_write(), HttpWrite::NotStarted);
        assert_eq!(pinned.calls.load(SeqCst), 1);
        assert_eq!(peer.journal().connections, 0);
    }
}

// Reserve both loopback addresses on one ephemeral port. The fallback test must never
// accidentally connect to an unrelated service on the other address family.
fn paired_loopbacks<T>(bind: impl Fn(SocketAddr) -> io::Result<T>) -> (MockServer, T) {
    for _ in 0..16 {
        let peer = MockServer::start().unwrap();
        let other = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), peer.addr().port());
        match bind(other) {
            Ok(ipv6) => return (peer, ipv6),
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            Err(error) => panic!("cannot reserve IPv6 loopback: {error}"),
        }
    }
    panic!("cannot reserve both loopback addresses on one port");
}

#[test]
fn missing_roots_and_invalid_der_fail_before_resolution() {
    let peer = MockServer::start().unwrap();
    let pinned = Pinned::new(vec![LOOPBACK]);
    let policy = routes(&peer.origin(), &limits());
    assert_eq!(
        HttpsTransport::with_root_store(policy.clone(), pinned.clone(), RootCertStore::empty())
            .unwrap_err(),
        HttpsError::EmptyRoots
    );
    for (roots, expected) in [
        (vec![], HttpsError::EmptyRoots),
        (vec![b"bad DER".as_slice()], HttpsError::InvalidRoot),
        (vec![peer.root_der(), b"bad DER"], HttpsError::InvalidRoot),
    ] {
        assert_eq!(
            HttpsTransport::new(policy.clone(), pinned.clone(), &roots).unwrap_err(),
            expected
        );
    }
    assert_eq!(pinned.calls.load(SeqCst), 0);
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}

fn prepared(root: &[u8]) -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(root)).unwrap();
    store
}

// RFC 5280 §6.1.1. The caller supplies the anchors. A matching subject without a
// usable public key cannot validate the server or cause an HTTP request.
#[test]
fn an_unusable_prepared_key_cannot_authorize_the_peer() {
    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &limits());
    let mut store = prepared(peer.root_der());
    store.roots[0].subject_public_key_info = b"".as_slice().into();
    let connector =
        HttpsTransport::with_root_store(policy.clone(), Pinned::new(vec![LOOPBACK]), store)
            .unwrap();
    let id = peer.enqueue(script(&peer, b"", b"")).unwrap();
    let error = run(connector, policy, limits()).unwrap_err();
    connection::check_failure(&error, FailureKind::TlsCertificate, HttpWrite::NotStarted);
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert_eq!(event.outcome, PeerOutcome::TlsFailed);
    assert_eq!(event.request_bytes, 0);
    assert_eq!(peer.shutdown().unwrap().requests, 0);
}

#[test]
fn prepared_anchors_retain_their_name_constraints() {
    // RFC 5280 §§4.2.1.10 and 6.2. The anchor contains the value of NameConstraints.
    // Permit [0] or exclude [1] the same dNSName under the same issuer and public key.
    let peer = MockServer::start().unwrap();
    let body = data(&peer);
    let pinned = Pinned::new(vec![LOOPBACK]);
    for (constraint, allowed) in [
        (b"\xa0\x0d\x30\x0b\x82\x09localhost", true),
        (b"\xa1\x0d\x30\x0b\x82\x09localhost", false),
    ] {
        let mut store = prepared(peer.root_der());
        store.roots[0].name_constraints = Some(constraint.as_slice().into());
        let policy = routes(&peer.origin(), &limits());
        let connector =
            HttpsTransport::with_root_store(policy.clone(), pinned.clone(), store).unwrap();
        assert_eq!(format!("{connector:?}"), "HttpsTransport { .. }");
        let id = peer
            .enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
            .unwrap();
        let result = run(connector, policy, limits());
        let event = peer.wait_done(id, TIMEOUT).unwrap();
        if allowed {
            let success = result.unwrap();
            assert_eq!(
                success.evidence.decisive_attempt().unwrap().status,
                Some(200)
            );
            assert!(event.request && event.resumed == Some(false));
        } else {
            connection::check_failure(
                &result.unwrap_err(),
                FailureKind::TlsCertificate,
                HttpWrite::NotStarted,
            );
            assert_eq!(event.outcome, PeerOutcome::TlsFailed);
            assert_eq!(event.request_bytes, 0);
        }
    }
    assert_eq!(pinned.calls.load(SeqCst), 2);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (2, 1));
}

#[test]
fn trust_and_hostname_failures_never_advance_to_another_candidate() {
    let (peer, unused) = paired_loopbacks(TcpListener::bind);
    unused.set_nonblocking(true).unwrap();
    let other = MockServer::start().unwrap();
    let pinned = Pinned::new(vec![LOOPBACK, IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    let policy = routes(&peer.origin(), &limits());
    let foreign_host = format!("https://wrong.example:{}", peer.addr().port());
    let wrong = routes(&foreign_host, &limits());
    for (route, root) in [(policy, other.root_der()), (wrong, peer.root_der())] {
        let target = route.scope().directory().target().clone();
        let route = route
            .with_address(Purpose::Directory, &target, IpAddr::V6(Ipv6Addr::LOCALHOST))
            .unwrap();
        for connector in [
            HttpsTransport::new(route.clone(), pinned.clone(), &[root]).unwrap(),
            HttpsTransport::with_root_store(route.clone(), pinned.clone(), prepared(root)).unwrap(),
        ] {
            let id = peer.enqueue(script(&peer, b"", b"")).unwrap();
            let error = run(connector, route.clone(), limits()).unwrap_err();
            connection::check_failure(&error, FailureKind::TlsCertificate, HttpWrite::NotStarted);
            let event = peer.wait_done(id, TIMEOUT).unwrap();
            assert_eq!(event.outcome, PeerOutcome::TlsFailed);
            assert!(event.tls.is_none());
            assert_eq!(event.request_bytes, 0);
            assert!(!event.request);
        }
    }
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (4, 0));
    assert_eq!(pinned.calls.load(SeqCst), 4);
    assert_eq!(unused.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

fn with_refused_ipv6(
    rt: &tokio::runtime::Runtime,
) -> (MockServer, (tokio::net::TcpStream, TcpListener)) {
    // A merely bound TCP socket can silently drop SYNs on macOS. Reserve the port as
    // the source of an established loopback connection so new connections get a refusal.
    paired_loopbacks(|addr| {
        let socket = TcpSocket::new_v6()?;
        socket.bind(addr)?;
        let sink = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
        let source = rt.block_on(async {
            tokio::time::timeout(TIMEOUT, socket.connect(sink.local_addr()?)).await?
        })?;
        Ok((source, sink))
    })
}

#[test]
fn a_tcp_failure_can_advance_within_the_original_resolution() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let (peer, _reserved) = with_refused_ipv6(&rt);
    let ipv6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let pinned = Pinned::new(vec![ipv6, LOOPBACK]);
    let policy = routes(&peer.origin(), &limits());
    let target = policy.scope().directory().target().clone();
    let policy = policy
        .with_address(Purpose::Directory, &target, ipv6)
        .unwrap();
    // With no fallback candidate, the refused connection consumes one dispatch.
    let refused = Pinned::new(vec![ipv6]);
    let transport =
        HttpsTransport::with_root_store(policy.clone(), refused.clone(), prepared(peer.root_der()))
            .unwrap();
    let failure = run(transport, policy.clone(), limits()).unwrap_err();
    connection::check_failure(&failure, FailureKind::Transport, HttpWrite::NotStarted);
    assert_eq!(refused.calls.load(SeqCst), 1);
    assert_eq!(peer.journal().connections, 0);

    let body = data(&peer);
    let id = peer
        .enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
        .unwrap();
    let transport =
        HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
    run(transport, policy, limits()).unwrap();
    assert!(peer.wait_done(id, TIMEOUT).unwrap().request);
    assert_eq!(pinned.calls.load(SeqCst), 1);
    assert_eq!(peer.shutdown().unwrap().requests, 1);
}

#[test]
fn aggregate_head_ceiling_counts_interim_replies_and_all_delimiters() {
    let peer = MockServer::start().unwrap();
    let body = data(&peer);
    for cap in [300_usize, 65_536] {
        let limits = limits().with_header_bytes(cap).unwrap();
        for n in [
            cap.checked_sub(1).unwrap(),
            cap,
            cap.checked_add(1).unwrap(),
        ] {
            let interim = "HTTP/1.1 103 Early Hints\r\nX-Test: ok\r\n\r\n";
            let head = fixed(body.len());
            let prefix = format!("{interim}{}X-Fill: ", head.strip_suffix("\r\n").unwrap());
            let pad = n.checked_sub(prefix.len()).unwrap().checked_sub(4).unwrap();
            let raw = format!("{prefix}{}\r\n\r\n", "a".repeat(pad));
            assert_eq!(raw.len(), n);
            let result = exchange(&peer, script(&peer, raw.as_bytes(), &body), limits.clone());
            assert_eq!(
                result.is_ok(),
                n <= cap,
                "head {n}, cap {cap}, result {result:?}"
            );
            if let Err(failure) = result {
                assert!(
                    failure
                        .evidence
                        .decisive_attempt()
                        .unwrap()
                        .metadata
                        .is_none()
                );
            }
        }
    }
}

#[test]
fn coalesced_interim_responses_never_reset_head_or_field_credit() {
    let peer = MockServer::start().unwrap();
    let body = data(&peer);
    for n in [3_usize, 4, 5] {
        let hint = "HTTP/1.1 103 Early Hints\r\nRetry-After: 300\r\n\r\n".repeat(n);
        let raw = hint + &fixed(body.len());
        let reply = exchange(&peer, script(&peer, raw.as_bytes(), &body), limits());
        assert_eq!(reply.is_ok(), n <= 4);
        match reply {
            Ok(obs) => assert_eq!(
                obs.evidence
                    .decisive_attempt()
                    .unwrap()
                    .metadata
                    .as_ref()
                    .unwrap()
                    .advice()
                    .status(),
                RetryStatus::Missing
            ),
            Err(failure) => assert!(
                failure
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .metadata
                    .is_none()
            ),
        }
    }
    for n in [255_usize, 256, 257] {
        // Count one interim field and two final application fields alongside the padding.
        let mut raw = String::from("HTTP/1.1 100 Continue\r\nX: one\r\n\r\n");
        let head = fixed(body.len());
        raw.push_str(head.strip_suffix("\r\n").unwrap());
        raw.push_str(&"X: a\r\n".repeat(n.checked_sub(3).unwrap()));
        raw.push_str("\r\n");
        let result = exchange(&peer, script(&peer, raw.as_bytes(), &body), limits());
        assert_eq!(result.is_ok(), n <= 256, "fields {n}, result {result:?}");
    }
    for bad in [
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n",
        "HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n",
    ] {
        let raw = format!("{bad}{}", fixed(body.len()));
        let failure = exchange(&peer, script(&peer, raw.as_bytes(), &body), limits()).unwrap_err();
        assert!(
            failure
                .evidence
                .decisive_attempt()
                .unwrap()
                .metadata
                .is_none()
        );
    }
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut result = format!("{:x}\r\n", body.len()).into_bytes();
    result.extend_from_slice(body);
    result.extend_from_slice(b"\r\n0\r\n\r\n");
    result
}

#[test]
fn normalized_chunked_profile_follows_the_one_decoder_in_both_field_orders() {
    let peer = MockServer::start().unwrap();
    let body = data(&peer);
    let framed = chunked(&body);
    for fields in [
        "Transfer-Encoding: chunked\r\n",
        "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 1\r\n",
    ] {
        let raw = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{fields}\r\n");
        let obs = exchange(&peer, script(&peer, raw.as_bytes(), &framed), limits()).unwrap();
        let attempt = obs.evidence.decisive_attempt().unwrap();
        assert_eq!(attempt.body_bytes, Some(body.len()));
        assert_eq!(
            attempt.metadata.as_ref().unwrap().framing(),
            FramingPolicy::NormalizedHttp1
        );
    }
    let raw = fixed(body.len()).replace("\r\n", "\n");
    exchange(&peer, script(&peer, raw.as_bytes(), &body), limits()).unwrap();
}

#[test]
fn refused_heads_preserve_status_and_retry_but_decoder_errors_cannot_invent_them() {
    let peer = MockServer::start().unwrap();
    for status in [429, 503] {
        let head = format!("HTTP/1.1 {status} Busy\r\nRetry-After: 17\r\nLocation: /evil\r\n");
        let refused = format!("{head}Content-Length: 2\r\nContent-Length: 2\r\n\r\n");
        let failure =
            exchange(&peer, script(&peer, refused.as_bytes(), b"ab"), limits()).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.headers_recorded && attempt.settled);
        assert!(attempt.body_bytes.is_none());
        let Some(Receipt::FramingRefused(receipt)) = &attempt.metadata else {
            panic!("missing refusal receipt");
        };
        assert_eq!(receipt.status(), status);
        assert_eq!(receipt.advice().delay(), Some(Duration::from_secs(17)));
        let broken = format!("{head}Content-Length: 2\r\nContent-Length: 3\r\n\r\n");
        let failure =
            exchange(&peer, script(&peer, broken.as_bytes(), b"ab"), limits()).unwrap_err();
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.status.is_none() && attempt.metadata.is_none());
    }
    let failure = exchange(
        &peer,
        script(&peer, b"HTTP/1.1 xxx Busy\r\n\r\n", b""),
        limits(),
    )
    .unwrap_err();
    assert!(
        failure
            .evidence
            .decisive_attempt()
            .unwrap()
            .metadata
            .is_none()
    );
}

#[test]
fn truncation_trailers_and_unsupported_codings_cannot_publish_a_snapshot() {
    let peer = MockServer::start().unwrap();
    let body = data(&peer);
    let framed = chunked(&body);
    let mut trailed = framed.strip_suffix(b"\r\n").unwrap().to_vec();
    trailed.extend_from_slice(b"X: y\r\n\r\n");
    for (fields, raw) in [
        ("Transfer-Encoding: chunked\r\n", trailed.as_slice()),
        ("Transfer-Encoding: chunked\r\nTrailer: X\r\n", &framed),
        ("Transfer-Encoding: gzip, chunked\r\n", &framed),
        (
            "Transfer-Encoding: chunked\r\n",
            framed.strip_suffix(b"0\r\n\r\n").unwrap(),
        ),
        ("Content-Encoding: gzip\r\n", &body),
        (
            "Content-Encoding: identity\r\nContent-Encoding: identity\r\n",
            &body,
        ),
    ] {
        let head = format!("HTTP/1.1 200 OK\r\n{fields}Content-Type: application/json\r\n\r\n");
        assert!(exchange(&peer, script(&peer, head.as_bytes(), raw), limits()).is_err());
    }
    let long = fixed(body.len().checked_add(1).unwrap());
    assert!(exchange(&peer, script(&peer, long.as_bytes(), &body), limits()).is_err());
    let close = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    exchange(&peer, script(&peer, close, &body), limits()).unwrap();
    assert!(exchange(&peer, script(&peer, close, &body).abrupt(), limits()).is_err());
}

#[test]
fn body_limit_applies_to_declared_and_streamed_data() {
    let peer = MockServer::start().unwrap();
    for n in [65_535_usize, 65_536, 65_537] {
        let mut body = data(&peer);
        body.resize(n, b' ');
        let result = exchange(&peer, script(&peer, fixed(n).as_bytes(), &body), limits());
        assert_eq!(result.is_ok(), n <= 65_536, "declared body {n}, {result:?}");
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
        let result = exchange(&peer, script(&peer, head, &chunked(&body)), limits());
        assert_eq!(result.is_ok(), n <= 65_536, "chunked body {n}, {result:?}");
    }
    let body = data(&peer);
    let cap = body.len().checked_sub(1).unwrap();
    let result = exchange(
        &peer,
        script(&peer, fixed(body.len()).as_bytes(), &body),
        limits().with_directory_body_bytes(cap).unwrap(),
    );
    assert!(result.is_err());
}

#[test]
fn handshake_and_record_fragmentation_spend_the_same_cumulative_credit() {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with_large_chain(version).unwrap();
        let body = data(&peer);
        exchange(
            &peer,
            script(&peer, fixed(body.len()).as_bytes(), &body),
            limits(),
        )
        .unwrap();

        // One byte per authenticated record spends the pre-head TLS allowance while
        // plaintext is well below its cap. No reliable status reaches the observer.
        let prefix = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\nContent-Type: application/json\r\n\r\n",
            "a".repeat(24_576)
        );
        let fragmented = script(&peer, prefix.as_bytes(), &body)
            .fragment_size(1)
            .unwrap();
        let failure = exchange(&peer, fragmented, limits()).unwrap_err();
        assert_ne!(failure.kind, FailureKind::Deadline);
        assert!(
            failure
                .evidence
                .decisive_attempt()
                .unwrap()
                .metadata
                .is_none()
        );

        // The post-acknowledgment limit includes the certificate flight and the head.
        let mut padded = body;
        padded.resize(36_000, b' ');
        let fragmented = script(&peer, fixed(padded.len()).as_bytes(), &padded)
            .fragment_size(1)
            .unwrap();
        let failure = exchange(&peer, fragmented, limits()).unwrap_err();
        assert_ne!(failure.kind, FailureKind::Deadline);
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.headers_recorded && attempt.body_bytes.is_none());
    }
}

#[test]
fn bodyless_replies_and_redirects_do_not_produce_another_exchange() {
    let peer = MockServer::start().unwrap();
    for (status, field, refused) in [
        (204, "", false),
        (204, "Content-Length: 0\r\n", true),
        (204, "Transfer-Encoding: chunked\r\n", true),
        (304, "Content-Length: 1000000000\r\n", false),
        (304, "Transfer-Encoding: chunked\r\n", false),
        (302, "Location: /redirect\r\nContent-Length: 0\r\n", false),
        (
            307,
            "Location: https://unrelated.invalid/\r\nContent-Length: 0\r\n",
            false,
        ),
    ] {
        let head = format!("HTTP/1.1 {status} Status\r\n{field}\r\n");
        let failure = exchange(&peer, script(&peer, head.as_bytes(), b""), limits()).unwrap_err();
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(attempt.status, Some(status));
        assert_eq!(
            matches!(&attempt.metadata, Some(Receipt::FramingRefused(_))),
            refused
        );
        assert!(attempt.headers_recorded);
        let empty = !refused && matches!(status, 204 | 304);
        assert_eq!(attempt.body_bytes, empty.then_some(0));
    }
    assert_eq!(peer.shutdown().unwrap().requests, 7);
}

#[test]
fn serialized_bytes_limit_tiny_chunks_independently_of_decoded_bytes() {
    let peer = MockServer::start().unwrap();
    let mut body = data(&peer);
    body.resize(40_000, b' ');
    let head =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n";
    let mut raw = Vec::new();
    for byte in body {
        raw.extend_from_slice(b"1\r\n");
        raw.push(byte);
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"0\r\n\r\n");
    // Leave room for 40,000 tiny chunks on a contended debug build. The slow-body
    // case checks expiry independently. Only the framing error satisfies this test.
    let config = Limits::new(Duration::from_secs(4), Duration::from_secs(30))
        .unwrap()
        .with_concurrency(1)
        .unwrap();
    let credit = config.plaintext_bytes(Some(65_536)).unwrap();
    assert_eq!(credit, 196_608);
    assert!(raw.len() > credit);
    // Flush on exact divisors of the credit. An early peer timeout or short
    // response must not serve as proof of the client's input ceiling.
    let step = script(&peer, head, &raw)
        .fragment_size(8192)
        .unwrap()
        .timeout(config.exchange_timeout())
        .unwrap();
    let failure = exchange(&peer, step, config).unwrap_err();
    let event = peer.wait_done(1, TIMEOUT).unwrap();
    assert!(matches!(
        event.outcome,
        PeerOutcome::Complete | PeerOutcome::Disconnected
    ));
    assert!(event.response_bytes >= credit);
    assert_eq!(failure.kind, FailureKind::InvalidResponse);
    let attempt = failure.evidence.decisive_attempt().unwrap();
    assert!(attempt.headers_recorded && attempt.body_bytes.is_none());
}

#[test]
fn a_close_delimited_body_requires_an_authenticated_tls_end() {
    // RFC 9112 §§6.3 and 9.8. An authenticated TLS end completes this
    // representation, even though the peer does not send a TCP FIN first.
    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n";
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version).unwrap();
        let body = data(&peer);
        let step = script(&peer, head, &body).notify_then_await_client_close();
        let result = exchange(&peer, step, limits()).unwrap();
        assert_eq!(
            result.evidence.decisive_attempt().unwrap().body_bytes,
            Some(body.len())
        );
        // Same complete representation. Losing the alert must prevent acceptance
        // even when the status, headers and every application byte arrived.
        let failed = exchange(&peer, script(&peer, head, &body).abrupt(), limits()).unwrap_err();
        assert_eq!(failed.kind, FailureKind::InvalidResponse);
        let attempt = failed.evidence.decisive_attempt().unwrap();
        assert!(attempt.headers_recorded && attempt.settled);
        assert_eq!(attempt.status, Some(200));
        assert!(matches!(attempt.metadata, Some(Receipt::Headers(_))));
        assert_eq!(attempt.body_bytes, None);
        let journal = peer.shutdown().unwrap();
        assert_eq!((journal.requests, journal.connections), (2, 2));
        assert_eq!(journal.events[0].outcome, PeerOutcome::ClientClosed);
        assert_eq!(journal.events[1].outcome, PeerOutcome::Abrupt);
        for event in &journal.events {
            assert_eq!(event.tls, Some(version));
            assert_eq!(event.response_bytes, head.len() + body.len());
            assert_eq!(event.body_bytes, body.len());
        }
    }
}

#[test]
fn ninety_nine_percent_of_a_problem_still_requires_a_header_hold() {
    let peer = MockServer::start().unwrap();
    for status in [429, 503] {
        let head = format!(
            "HTTP/1.1 {status} Busy\r\nRetry-After: 30\r\nContent-Type: application/problem+json\r\nContent-Length: 100\r\n\r\n"
        );
        let step = script(&peer, head.as_bytes(), &[b' '; 99]).abrupt();
        let failure = exchange(&peer, step, limits()).unwrap_err();
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.headers_recorded && attempt.settled);
        assert!(failure.problem.is_none() && attempt.body_bytes.is_none());
        let Some(Receipt::Headers(receipt)) = &attempt.metadata else {
            panic!("missing accepted head")
        };
        assert_eq!(receipt.status(), status);
        assert_eq!(receipt.advice().delay(), Some(Duration::from_secs(30)));
    }
}

#[test]
fn explicit_http11_selection_is_required_before_writing_a_request() {
    // RFC 7301 §3.2. A missing selection and no common protocol are distinct outcomes.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for alpn in [Alpn::Absent, Alpn::Http2Only] {
            let peer = MockServer::start_with_alpn(version, alpn).unwrap();
            let id = peer.enqueue(script(&peer, b"", b"")).unwrap();
            let policy = routes(&peer.origin(), &limits());
            let pinned = Pinned::new(vec![LOOPBACK]);
            let connector =
                HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
            let error = run(connector, policy, limits()).unwrap_err();
            let attempt = error.evidence.decisive_attempt().unwrap();
            assert!(attempt.handed_off() && attempt.settled && attempt.status.is_none());
            // A successful handshake with no ALPN choice also stops before HTTP.
            assert_eq!(attempt.http_write(), HttpWrite::NotStarted);
            let event = peer.wait_done(id, TIMEOUT).unwrap();
            tls::compare(&event, attempt);
            assert_eq!(event.request_bytes, 0);
            assert!(!event.request);
            if alpn == Alpn::Http2Only {
                assert_eq!(error.kind, FailureKind::Transport);
                assert_eq!(event.outcome, PeerOutcome::TlsFailed);
                assert!(event.tls.is_none());
            } else {
                assert_eq!(error.kind, FailureKind::PolicyDenied);
                assert_eq!(event.outcome, PeerOutcome::Disconnected);
                assert_eq!(event.tls, Some(version));
            }
            assert_eq!(pinned.calls.load(SeqCst), 1);
            let journal = peer.shutdown().unwrap();
            assert_eq!((journal.connections, journal.requests), (1, 0));
        }
    }
}

#[test]
fn http10_status_keeps_independent_advice_only_with_usable_framing() {
    // RFC 9112 §2.3 permits a version downgrade. Section 6.1 makes HTTP/1.0 TE faulty.
    let peer = MockServer::start().unwrap();
    for status in [429, 503] {
        let start = format!("HTTP/1.0 {status} Busy\r\nRetry-After: 17\r\nLocation: /private\r\n");
        let fields = format!("{start}Content-Length: 42\r\n\r\n");
        let failure = exchange(&peer, script(&peer, fields.as_bytes(), b""), limits()).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.headers_recorded && attempt.settled && attempt.body_bytes.is_none());
        let Some(Receipt::FramingRefused(receipt)) = &attempt.metadata else {
            panic!("expected a version refusal");
        };
        assert_eq!(receipt.status(), status);
        assert_eq!(receipt.advice().delay(), Some(Duration::from_secs(17)));
        assert!(!format!("{receipt:?}").contains("/private"));

        let fields = format!("{start}Transfer-Encoding: chunked\r\n\r\n");
        let failure = exchange(&peer, script(&peer, fields.as_bytes(), b""), limits()).unwrap_err();
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.body_bytes.is_none());
        // A decoder may discard the entire response before returning a head.
        if let Some(head) = &attempt.metadata {
            assert!(matches!(head, Receipt::FramingRefused(_)));
            assert_eq!(head.advice().status(), RetryStatus::Unavailable);
        }
    }
}

#[test]
fn an_absent_runtime_does_not_spend_an_intent_or_disable_the_observer() {
    struct Frozen;

    impl certwright::Clock for Frozen {
        fn utc(&self) -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH
        }

        fn now(&self) -> Duration {
            Duration::ZERO
        }

        async fn sleep_until(&self, _: Duration) {
            std::future::pending::<()>().await;
        }
    }

    retry_inside_runtime(Frozen);
    retry_inside_runtime(TokioClock::new());
}

fn retry_inside_runtime(clock: impl certwright::Clock) {
    use certwright::Stage;
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &limits());
    let pinned = Pinned::new(vec![LOOPBACK]);
    let connector =
        HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()]).unwrap();
    let observer = VolatileObserver::new(JournalId::new([2; 16]).unwrap(), policy.scope().clone());
    let identity = TransportIdentity::new(
        ProductVersion::new("hyper/1.13.1").unwrap(),
        Some(ProductVersion::new("socket-tests/1").unwrap()),
    );
    let client = Client::new(connector, observer, clock, limits(), policy, identity);
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([3; 16]).unwrap(),
        correlation: &CorrelationToken::new("preflight").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let fetch = || client.directory(&op, client.scope().directory());
    let Poll::Ready(Err(error)) = pin!(fetch()).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("missing runtime must fail before any wait");
    };
    assert_eq!(
        (error.kind, error.stage),
        (FailureKind::Transport, Stage::Local)
    );
    assert!(error.evidence.attempts.is_empty());
    assert_eq!(pinned.calls.load(SeqCst), 0);
    assert_eq!(peer.journal().connections, 0);

    let body = data(&peer);
    let id = peer
        .enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
        .unwrap();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let success = rt.block_on(fetch()).unwrap();
    assert_eq!(success.evidence.attempts.len(), 1);
    assert!(peer.wait_done(id, TIMEOUT).unwrap().request);
    assert_eq!(pinned.calls.load(SeqCst), 1);
    assert_eq!(peer.shutdown().unwrap().requests, 1);
}
