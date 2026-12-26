//! Both trust constructors must apply the same connection policy before HTTP.

use certwright::{
    AdapterError, AttemptSummary, BodyBytes, BodyLimits, Dispatched, EitherTransport, HttpWrite,
    NegotiatedTls, ProviderId, Received, TlsGroup, TlsPolicy, TlsVersion as Version, Transport,
};
use certwright_mock::{Event, TlsGroup as Group};

use super::{
    AdapterResult, FailureKind, FramingPolicy, HttpsTransport, LOOPBACK, MockServer, PeerOutcome,
    Pinned, RoutingPolicy, SeqCst, TIMEOUT, TlsVersion, cancellation, connection, data, fixed,
    limits, prepared, routes, routes_for, run, script, suspension,
};

#[path = "probe.rs"]
mod probe;

const HYBRID: NegotiatedTls = NegotiatedTls::new(Version::Tls13, TlsGroup::X25519MLKEM768);

#[test]
fn only_the_exact_configuration_names_select_a_policy() {
    for mode in [TlsPolicy::PreferHybrid, TlsPolicy::RequireHybrid] {
        assert_eq!(mode.as_str().parse::<TlsPolicy>(), Ok(mode));
    }
    for typo in [
        "",
        "require",
        "RequireHybrid",
        "prefer-hybrid",
        "require_hybrid ",
    ] {
        assert_eq!(typo.parse::<TlsPolicy>(), Err(FailureKind::InvalidInput));
    }
}

pub(super) fn compare(event: &Event, attempt: &AttemptSummary) {
    let expected = event.tls.map(|version| {
        let version = match version {
            TlsVersion::Tls12 => Version::Tls12,
            TlsVersion::Tls13 => Version::Tls13,
            _ => panic!("missing negotiated version"),
        };
        NegotiatedTls::new(
            version,
            TlsGroup::from_iana_id(event.group.unwrap().iana_id()),
        )
    });
    assert_eq!(attempt.tls, expected);
    if let Some(head) = &attempt.metadata {
        assert_eq!(head.tls(), expected);
    }
}

fn connector(
    peer: &MockServer,
    policy: &RoutingPolicy,
    store: bool,
    pinned: &Pinned,
) -> HttpsTransport<Pinned> {
    if store {
        HttpsTransport::with_root_store(policy.clone(), pinned.clone(), prepared(peer.root_der()))
    } else {
        HttpsTransport::new(policy.clone(), pinned.clone(), &[peer.root_der()])
    }
    .unwrap()
}

#[test]
fn preference_allows_compatible_peers_and_reports_the_actual_selection() {
    for (peer, expected) in [
        (MockServer::start().unwrap(), HYBRID),
        (
            MockServer::start_with_group(Group::X25519).unwrap(),
            NegotiatedTls::new(Version::Tls13, TlsGroup::X25519),
        ),
    ] {
        let body = data(&peer);
        let policy = routes(&peer.origin(), &limits());
        assert_eq!(policy.tls_policy(), TlsPolicy::PreferHybrid);
        for store in [false, true] {
            let id = peer
                .enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
                .unwrap();
            let adapter = connector(&peer, &policy, store, &Pinned::new(vec![LOOPBACK]));
            let result = run(adapter, policy.clone(), limits()).unwrap();
            let row = result.evidence.decisive_attempt().unwrap();
            compare(&peer.wait_done(id, TIMEOUT).unwrap(), row);
            assert_eq!(row.tls, Some(expected));
        }
        assert_eq!(peer.shutdown().unwrap().connections, 2);
    }
}

fn strict_refusal(
    peer: &MockServer,
    policy: &RoutingPolicy,
    adapter: impl Transport,
    write: HttpWrite,
) {
    let id = peer.enqueue(script(peer, b"", b"")).unwrap();
    let failure = suspension::missing_head(adapter, policy, FailureKind::Transport, write, None);
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    assert_eq!(event.outcome, PeerOutcome::TlsFailed);
    assert_eq!((event.request_bytes, event.request), (0, false));
    assert!(event.tls.is_none() && event.group.is_none());
    compare(&event, failure.evidence.decisive_attempt().unwrap());
    assert_eq!(peer.journal().connections, id);
}

#[test]
fn required_hybrid_stops_incompatible_peers_before_http_without_reconnecting() {
    for peer in [
        MockServer::start_with(TlsVersion::Tls12).unwrap(),
        MockServer::start_with_group(Group::X25519).unwrap(),
    ] {
        let policy = routes(&peer.origin(), &limits()).with_tls_policy(TlsPolicy::RequireHybrid);
        for store in [false, true] {
            let pinned = Pinned::new(vec![LOOPBACK]);
            let adapter = connector(&peer, &policy, store, &pinned);
            strict_refusal(&peer, &policy, adapter, HttpWrite::NotStarted);
            assert_eq!(pinned.calls.load(SeqCst), 1);
        }
        assert_eq!(peer.shutdown().unwrap().requests, 0);
    }
}

#[test]
fn http_write_evidence_follows_the_selected_adapter_and_provider() {
    let peer = MockServer::start_with_group(Group::X25519).unwrap();
    let strict = routes(&peer.origin(), &limits()).with_tls_policy(TlsPolicy::RequireHybrid);
    let pinned = Pinned::new(vec![LOOPBACK]);
    // Both branches reach the same connector. Only the bundled branch can prove no HTTP write.
    for left in [true, false] {
        for write in [HttpWrite::NotStarted, HttpWrite::Possible] {
            let adapter = connector(&peer, &strict, false, &pinned);
            let selected = if write == HttpWrite::Possible {
                EitherTransport::left(cancellation::forwarding(adapter))
            } else {
                EitherTransport::right(adapter)
            };
            let nested = if left {
                EitherTransport::left(selected)
            } else {
                EitherTransport::right(selected)
            };
            strict_refusal(&peer, &strict, nested, write);
        }
    }
    assert_eq!(peer.journal().requests, 0);

    // Same directory, peer and root. This is a separate provider, never a fallback.
    let compatible = routes_for(
        ProviderId::new([2; 16]).unwrap(),
        strict.scope().directory(),
        LOOPBACK,
    );
    assert_ne!(compatible.scope().provider(), strict.scope().provider());
    let tls = NegotiatedTls::new(Version::Tls13, TlsGroup::X25519);
    let body = data(&peer);
    let id = peer
        .enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
        .unwrap();
    let adapter = connector(&peer, &compatible, false, &pinned);
    let result = run(adapter, compatible.clone(), limits()).unwrap();
    let row = result.evidence.decisive_attempt().unwrap();
    compare(&peer.wait_done(id, TIMEOUT).unwrap(), row);
    assert_eq!(
        (row.http_write(), row.tls),
        (HttpWrite::Possible, Some(tls))
    );

    let id = peer.enqueue(script(&peer, b"", b"").abrupt()).unwrap();
    let adapter = connector(&peer, &compatible, false, &pinned);
    let failure = suspension::missing_head(
        adapter,
        &compatible,
        FailureKind::InvalidResponse,
        HttpWrite::Possible,
        Some(tls),
    );
    let event = peer.wait_done(id, TIMEOUT).unwrap();
    compare(&event, failure.evidence.decisive_attempt().unwrap());
    assert_eq!(event.outcome, PeerOutcome::Abrupt);
    assert!(event.request && event.request_bytes > 0 && event.response_bytes == 0);
    assert_eq!(pinned.calls.load(SeqCst), 6);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (6, 2));
}

#[test]
fn strict_policy_is_immutable_across_both_transport_branches() {
    type Both = EitherTransport<HttpsTransport<Pinned>, HttpsTransport<Pinned>>;
    let peer = MockServer::start_with_group(Group::X25519MlKem768).unwrap();
    let body = data(&peer);
    let default = routes(&peer.origin(), &limits());
    let strict = default.clone().with_tls_policy(TlsPolicy::RequireHybrid);
    for store in [false, true] {
        let pinned = Pinned::new(vec![LOOPBACK]);
        let wrong = connector(&peer, &default, store, &pinned);
        let failure = run(wrong, strict.clone(), limits()).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Unsupported);
        assert!(failure.evidence.attempts.is_empty());
        assert_eq!(pinned.calls.load(SeqCst), 0);

        let id = peer
            .enqueue(script(&peer, fixed(body.len()).as_bytes(), &body))
            .unwrap();
        let adapter = connector(&peer, &strict, store, &pinned);
        let both = if store {
            Both::right(adapter)
        } else {
            Both::left(adapter)
        };
        let result = run(both, strict.clone(), limits()).unwrap();
        let row = result.evidence.decisive_attempt().unwrap();
        compare(&peer.wait_done(id, TIMEOUT).unwrap(), row);
        assert_eq!(row.tls, Some(HYBRID));
        assert_eq!(pinned.calls.load(SeqCst), 1);
    }
    assert_eq!(peer.shutdown().unwrap().connections, 2);
}

#[test]
fn requiring_hybrid_keeps_anchor_and_address_checks() {
    let peer = MockServer::start_with_group(Group::X25519MlKem768).unwrap();
    let other = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &limits()).with_tls_policy(TlsPolicy::RequireHybrid);
    for store in [false, true] {
        let wrong = Pinned::new(vec![super::Ipv6Addr::LOCALHOST.into()]);
        let adapter = connector(&peer, &policy, store, &wrong);
        let denied = run(adapter, policy.clone(), limits()).unwrap_err();
        connection::check_failure(&denied, FailureKind::PolicyDenied, HttpWrite::NotStarted);
        assert!(denied.evidence.attempts[0].tls.is_none());

        let id = peer.enqueue(script(&peer, b"", b"")).unwrap();
        let adapter = connector(&other, &policy, store, &Pinned::new(vec![LOOPBACK]));
        let failure = run(adapter, policy.clone(), limits()).unwrap_err();
        connection::check_failure(&failure, FailureKind::TlsCertificate, HttpWrite::NotStarted);
        let event = peer.wait_done(id, TIMEOUT).unwrap();
        assert_eq!(event.request_bytes, 0);
        assert!(failure.evidence.attempts[0].tls.is_none());
    }
    assert_eq!(peer.shutdown().unwrap().connections, 2);
    assert_eq!(other.shutdown().unwrap().connections, 0);
}

// A custom adapter is trusted to enforce the policy before writing. A missing or
// inconsistent report must still prevent acceptance of a head under RequireHybrid.
struct Reporter(Option<NegotiatedTls>);

impl Transport for Reporter {
    type Body = ();
    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }
    fn tls_policy(&self) -> TlsPolicy {
        TlsPolicy::RequireHybrid
    }
    fn supports(&self, _: &RoutingPolicy) -> bool {
        true
    }
    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<()>>> + Send {
        if let Some(tls) = self.0 {
            let second = if tls == HYBRID {
                request.record_tls(tls).unwrap();
                NegotiatedTls::new(Version::Tls13, TlsGroup::X25519)
            } else {
                assert_eq!(request.record_tls(tls), Err(AdapterError::PolicyDenied));
                HYBRID
            };
            assert_eq!(request.record_tls(second), Err(AdapterError::PolicyDenied));
        }
        std::future::ready(request.refuse(503))
    }
    fn read(&self, (): (), _: BodyLimits) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        std::future::ready(Err(AdapterError::InvalidResponse))
    }
}

#[test]
fn strict_custom_adapters_must_report_the_exact_pair_once() {
    let strict = routes("https://localhost", &limits()).with_tls_policy(TlsPolicy::RequireHybrid);
    for reported in [
        None,
        Some(HYBRID),
        Some(NegotiatedTls::new(Version::Tls13, TlsGroup::X25519)),
        Some(NegotiatedTls::new(Version::Tls12, HYBRID.group())),
        Some(NegotiatedTls::new(
            Version::Tls13,
            TlsGroup::from_iana_id(0xfefe),
        )),
    ] {
        let failure = run(Reporter(reported), strict.clone(), limits()).unwrap_err();
        connection::check_failure(&failure, FailureKind::PolicyDenied, HttpWrite::Possible);
        assert_eq!(failure.evidence.attempts[0].tls, reported);
    }
}
