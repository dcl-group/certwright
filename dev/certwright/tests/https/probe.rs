//! A probe spends one dispatch and closes the authenticated connection before HTTP.

use std::{sync::atomic::Ordering::SeqCst, thread, time::Duration};

use certwright::{
    CancelSignal, Certainty, CorrelationToken, EitherTransport, FailureKind, HttpWrite, Method,
    NegotiatedTls, NeverCancel, OperationContext, OperationId, Outcome, Purpose, RoutingPolicy,
    Stage, Target, TlsGroup, TlsPolicy, TlsVersion, Transport,
};
use certwright_mock::{Alpn, Barrier, MockServer, Outcome as PeerOutcome, TlsGroup as Group};
use tokio::runtime::Builder;

use super::{HYBRID, compare, connector};
use crate::{
    LOOPBACK, Pinned, TIMEOUT, TlsVersion as PeerVersion, cancellation, limits, routes, script,
};

#[path = "probe_journal.rs"]
mod journal;

fn probe(
    adapter: impl Transport,
    policy: &RoutingPolicy,
    purpose: Purpose,
    target: &Target,
    cancellation: &dyn CancelSignal,
) -> Outcome<NegotiatedTls> {
    fn requires_send(_: &impl Send) {}

    let client = cancellation::client(adapter, policy.clone());
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([1; 16]).unwrap(),
        correlation: &CorrelationToken::new("probe").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation,
        // A spare credit must not cause a fallback, even after a failed handshake.
        attempt_limit: 2,
        commit_timeout: Duration::from_secs(1),
    };
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let task = client.probe_tls(&op, purpose, target);
    requires_send(&task);
    let result = rt.block_on(task);
    assert!(client.cached_directory().unwrap().is_none());
    result
}

fn check_connection(
    peer: MockServer,
    resolver: &Pinned,
    dns: bool,
    purpose: Purpose,
    result: &Outcome<NegotiatedTls>,
) {
    let evidence = match result {
        Ok(observed) => &observed.evidence,
        Err(failure) => {
            assert_eq!(failure.stage, Stage::TlsProbe);
            assert_eq!(failure.effect, Certainty::NotApplicable);
            &*failure.evidence
        }
    };
    assert_eq!(evidence.attempts.len(), 1);
    let row = evidence.decisive_attempt().unwrap();
    assert_eq!((row.method, row.purpose), (Method::TlsProbe, purpose));
    assert_eq!(
        (row.stage, row.effect),
        (Stage::TlsProbe, Certainty::NotApplicable)
    );
    assert!(row.dispatched() && row.handed_off() && row.settled);
    assert_eq!(row.http_write(), HttpWrite::NotStarted);
    assert_eq!(row.body_grant, Some(0));
    assert_eq!(row.body_bytes, None);
    assert!(!row.headers_recorded && row.status.is_none() && row.metadata.is_none());
    assert!(row.parent.is_none() && row.retry_of.is_none() && row.pin.is_none());
    if let Ok(observed) = result {
        assert_eq!(row.tls, Some(observed.value));
    }

    let event = peer.wait_done(1, TIMEOUT).unwrap();
    compare(&event, row);
    if event.tls.is_some() {
        assert_eq!(event.sni_present, dns);
    }
    if result.is_ok() {
        assert_eq!(event.close_notify_before_request, Some(true));
    }
    let expected = if event.tls.is_some() {
        PeerOutcome::Disconnected
    } else {
        PeerOutcome::TlsFailed
    };
    assert_eq!(event.outcome, expected);
    assert_eq!(resolver.calls.load(SeqCst), usize::from(dns));
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (1, 0));
    assert_eq!((journal.request_bytes, journal.response_bytes), (0, 0));
}

fn directory(
    peer: MockServer,
    mode: TlsPolicy,
    issuer: Option<&MockServer>,
) -> Outcome<NegotiatedTls> {
    let policy = routes(&peer.origin(), &limits()).with_tls_policy(mode);
    let resolver = Pinned::new(vec![LOOPBACK]);
    let adapter = connector(issuer.unwrap_or(&peer), &policy, false, &resolver);
    peer.enqueue(script(&peer, b"", b"")).unwrap();
    let result = probe(
        adapter,
        &policy,
        Purpose::Directory,
        policy.scope().directory().target(),
        &NeverCancel,
    );
    check_connection(peer, &resolver, true, Purpose::Directory, &result);
    result
}

#[test]
fn literal_peers_skip_resolution_and_sni() {
    // RFC 6066 §3 excludes IP literals from the SNI HostName.
    for version in [PeerVersion::Tls12, PeerVersion::Tls13] {
        for peer in [
            MockServer::start_with(version).unwrap(),
            MockServer::start_ipv6(version).unwrap(),
        ] {
            let authority = peer.addr().to_string();
            let origin = format!("https://{authority}");
            let policy = crate::routes_at(&origin, &limits(), peer.addr().ip());
            let resolver = Pinned::new(Vec::new());
            let adapter = connector(&peer, &policy, false, &resolver);
            peer.enqueue(
                certwright_mock::Step::new("GET", &authority, crate::TARGET, b"", b"").unwrap(),
            )
            .unwrap();
            let result = probe(
                adapter,
                &policy,
                Purpose::Directory,
                policy.scope().directory().target(),
                &NeverCancel,
            );
            check_connection(peer, &resolver, false, Purpose::Directory, &result);
            result.unwrap();
        }
    }
}

#[test]
fn each_policy_reports_the_actual_handshake_without_http_or_reconnect() {
    for mode in [TlsPolicy::PreferHybrid, TlsPolicy::RequireHybrid] {
        let hybrid = MockServer::start_with_group(Group::X25519MlKem768).unwrap();
        assert_eq!(directory(hybrid, mode, None).unwrap().value, HYBRID);
        for (peer, version) in [
            (
                MockServer::start_with_group(Group::X25519).unwrap(),
                TlsVersion::Tls13,
            ),
            (
                MockServer::start_with(PeerVersion::Tls12).unwrap(),
                TlsVersion::Tls12,
            ),
        ] {
            let result = directory(peer, mode, None);
            if mode == TlsPolicy::RequireHybrid {
                let failure = result.unwrap_err();
                assert_eq!(failure.kind, FailureKind::Transport);
                assert!(failure.evidence.decisive_attempt().unwrap().tls.is_none());
            } else {
                let tls = result.unwrap().value;
                assert_eq!(tls.version(), version);
                if version == TlsVersion::Tls13 {
                    assert_eq!(tls.group(), TlsGroup::X25519);
                }
            }
        }
    }
}

#[test]
fn missing_alpn_retains_the_authenticated_pair_but_untrusted_peers_do_not() {
    // RFC 7301 §3.2 and design §4.2. Authentication precedes the local ALPN check.
    let mode = TlsPolicy::RequireHybrid;
    let silent = MockServer::start_with_alpn(PeerVersion::Tls13, Alpn::Absent).unwrap();
    let denied = directory(silent, mode, None).unwrap_err();
    assert_eq!(denied.kind, FailureKind::PolicyDenied);
    assert_eq!(
        denied.evidence.decisive_attempt().unwrap().tls,
        Some(HYBRID)
    );

    let other = MockServer::start().unwrap();
    let rejected = directory(MockServer::start().unwrap(), mode, Some(&other)).unwrap_err();
    assert_eq!(rejected.kind, FailureKind::TlsCertificate);
    assert!(rejected.evidence.decisive_attempt().unwrap().tls.is_none());
    assert_eq!(other.shutdown().unwrap().connections, 0);
}

#[test]
fn only_the_selected_https_adapter_can_probe_the_approved_ari_route() {
    for left in [false, true] {
        check_ari_route(left);
    }
}

fn check_ari_route(left: bool) {
    let directory = MockServer::start().unwrap();
    let ari = MockServer::start_with_group(Group::X25519).unwrap();
    let target = Target::parse(&format!("{}/renewal", ari.origin()), &limits()).unwrap();
    let policy = routes(&directory.origin(), &limits())
        .with_origin(Purpose::RenewalInfo, &target)
        .unwrap()
        .with_address(Purpose::RenewalInfo, &target, LOOPBACK)
        .unwrap();
    let resolver = Pinned::new(vec![LOOPBACK]);
    ari.enqueue(script(&ari, b"", b"")).unwrap();
    for suffix in ["?", "?x=1"] {
        let query = Target::parse(&format!("{}{suffix}", target.as_str()), &limits()).unwrap();
        assert_eq!(
            policy.authorize(Purpose::RenewalInfo, &query, &limits()),
            Err(certwright::RouteError::InvalidUrl)
        );
        let denied = probe(
            connector(&ari, &policy, true, &resolver),
            &policy,
            Purpose::RenewalInfo,
            &query,
            &NeverCancel,
        )
        .unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::PolicyDenied, Stage::Local)
        );
        assert!(denied.evidence.attempts.is_empty());
        assert_eq!(resolver.calls.load(SeqCst), 0);
    }
    let run = |custom, purpose| {
        let https = connector(&ari, &policy, true, &resolver);
        let selected = if custom {
            EitherTransport::left(cancellation::forwarding(https))
        } else {
            EitherTransport::right(https)
        };
        let nested = if left {
            EitherTransport::left(selected)
        } else {
            EitherTransport::right(selected)
        };
        probe(nested, &policy, purpose, &target, &NeverCancel)
    };
    for (custom, purpose, kind) in [
        (false, Purpose::NewAccount, FailureKind::PolicyDenied),
        (true, Purpose::RenewalInfo, FailureKind::Unsupported),
    ] {
        let denied = run(custom, purpose).unwrap_err();
        assert_eq!((denied.kind, denied.stage), (kind, Stage::Local));
        assert!(denied.evidence.attempts.is_empty());
        assert_eq!(resolver.calls.load(SeqCst), 0);
        assert_eq!(ari.journal().connections, 0);
    }
    let result = run(false, Purpose::RenewalInfo);
    check_connection(ari, &resolver, true, Purpose::RenewalInfo, &result);
    assert_eq!(result.unwrap().value.group(), TlsGroup::X25519);
    assert_eq!(directory.shutdown().unwrap().connections, 0);
}

#[test]
fn a_refused_tcp_candidate_allows_one_tls_connection_on_the_same_lookup() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let (peer, _reserved) = crate::with_refused_ipv6(&runtime);
    let ipv6 = std::net::Ipv6Addr::LOCALHOST.into();
    let resolver = Pinned::new(vec![ipv6, LOOPBACK]);
    let policy = routes(&peer.origin(), &limits()).with_tls_policy(TlsPolicy::RequireHybrid);
    let target = policy.scope().directory().target().clone();
    let policy = policy
        .with_address(Purpose::Directory, &target, ipv6)
        .unwrap();
    let adapter = connector(&peer, &policy, false, &resolver);
    peer.enqueue(script(&peer, b"", b"")).unwrap();
    let result = probe(adapter, &policy, Purpose::Directory, &target, &NeverCancel);
    check_connection(peer, &resolver, true, Purpose::Directory, &result);
    assert_eq!(result.unwrap().value, HYBRID);
}

#[test]
fn local_checks_and_every_resolved_address_still_govern_the_probe() {
    let peer = MockServer::start().unwrap();
    let route = routes(&peer.origin(), &limits());
    let resolver = Pinned::new(vec![LOOPBACK, std::net::Ipv6Addr::LOCALHOST.into()]);
    let check = |purpose, target: &Target| {
        let adapter = connector(&peer, &route, false, &resolver);
        probe(adapter, &route, purpose, target, &NeverCancel).unwrap_err()
    };
    let wrong = Target::parse(&format!("{}/another", peer.origin()), &limits()).unwrap();
    let directory = route.scope().directory().target();
    for (purpose, target, expected) in [
        (Purpose::Directory, &wrong, FailureKind::PolicyDenied),
        (Purpose::KeyChange, directory, FailureKind::Unsupported),
        (Purpose::NewAuthz, directory, FailureKind::Unsupported),
    ] {
        let failure = check(purpose, target);
        assert_eq!((failure.kind, failure.stage), (expected, Stage::Local));
        assert!(failure.evidence.attempts.is_empty());
        assert_eq!(resolver.calls.load(SeqCst), 0);
    }
    let failure = check(Purpose::Directory, directory);
    assert_eq!(failure.kind, FailureKind::PolicyDenied);
    let row = failure.evidence.decisive_attempt().unwrap();
    assert_eq!((row.stage, row.tls), (Stage::TlsProbe, None));
    assert!(row.settled);
    assert_eq!(resolver.calls.load(SeqCst), 1);
    assert_eq!(peer.shutdown().unwrap().connections, 0);
}

#[test]
fn cancellation_during_the_handshake_settles_without_http() {
    let peer = MockServer::start().unwrap();
    let policy = routes(&peer.origin(), &limits());
    let resolver = Pinned::new(vec![LOOPBACK]);
    let adapter = connector(&peer, &policy, false, &resolver);
    let at = Barrier::BeforeHandshake;
    let id = peer
        .enqueue(script(&peer, b"", b"").pause_at(at).unwrap())
        .unwrap();
    let signal = cancellation::Signal::default();
    let result = thread::scope(|scope| {
        scope.spawn(|| {
            peer.wait_paused(id, at, TIMEOUT).unwrap();
            signal.stop();
        });
        probe(
            adapter,
            &policy,
            Purpose::Directory,
            policy.scope().directory().target(),
            &signal,
        )
    });
    peer.release(id, at).unwrap();
    check_connection(peer, &resolver, true, Purpose::Directory, &result);
    let failure = result.unwrap_err();
    assert_eq!(failure.kind, FailureKind::Cancelled);
    assert!(failure.evidence.cancellation_requested);
    assert!(failure.evidence.decisive_attempt().unwrap().tls.is_none());
}
