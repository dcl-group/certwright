//! Design §§4.3, 6.1 and 6.3. The publication owns the guard even if receipts survive.

use std::{
    future::pending,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime},
};

use crate::{
    AdapterResult, BodyBytes, BodyLimits, Client, Clock, DirectorySnapshot, DirectoryUrl,
    Dispatched, FailureKind, FramingPolicy, JournalId, Limits, ProductVersion, ProviderId, Purpose,
    Received, RoutingPolicy, Scope, Target, Transport, TransportIdentity, VolatileObserver,
};

use super::{FIXTURE_REFERENCE, FIXTURE_TEXT, TermsConsent, valid_profile_name};

const SECOND: Duration = Duration::from_secs(1);
const TERMS: &str = "https://terms.example/current?version=%2f";

struct Offline;

impl Clock for Offline {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    async fn sleep_until(&self, at: Duration) {
        if !at.is_zero() {
            pending::<()>().await;
        }
    }
}

impl Transport for Offline {
    type Body = ();

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn supports(&self, _: &RoutingPolicy) -> bool {
        false
    }

    async fn start(&self, _: Dispatched<'_>) -> AdapterResult<Received<()>> {
        panic!("unexpected transport start");
    }

    async fn read(&self, (): (), _: BodyLimits) -> AdapterResult<BodyBytes> {
        panic!("unexpected body read");
    }
}

type TestClient = Client<Offline, VolatileObserver, Offline>;

fn client(directory: &str, account: &str, provider: u8, generation: u64) -> TestClient {
    let limits = Limits::new(SECOND, SECOND).unwrap();
    let url = DirectoryUrl::new(&format!("https://{directory}/d"), &limits).unwrap();
    let scope = Scope::new(ProviderId::new([provider; 16]).unwrap(), generation, url);
    let registration = Target::parse(&format!("https://{account}/a"), &limits).unwrap();
    let mut routing = RoutingPolicy::new(scope.clone());
    // Pin even the synthetic non-loopback names to prove that a pin alone is insufficient.
    for (purpose, target) in [
        (Purpose::Directory, scope.directory().target()),
        (Purpose::NewNonce, scope.directory().target()),
        (Purpose::NewOrder, scope.directory().target()),
        (Purpose::NewAccount, &registration),
    ] {
        let address = target
            .host()
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        routing = routing
            .with_origin(purpose, target)
            .unwrap()
            .with_address(purpose, target, address)
            .unwrap();
    }
    Client::new(
        Offline,
        VolatileObserver::new(JournalId::new([2; 16]).unwrap(), scope),
        Offline,
        limits,
        routing,
        TransportIdentity::new(ProductVersion::new("offline/1").unwrap(), None),
    )
}

// RFC 8555 §7.1.1 and ACME Profiles draft 03 §3. Only test inputs reach this helper.
fn publish(client: &TestClient, account: &str, terms: Option<&str>) -> DirectorySnapshot {
    let authority = client.scope().directory().target().authority();
    let metadata = terms.map_or_else(String::new, |url| format!(r#""termsOfService":"{url}","#));
    let data = format!(
        r#"{{"newNonce":"https://{authority}/n","newAccount":"https://{account}/a",
            "newOrder":"https://{authority}/o","meta":{{{metadata}"profiles":{{"p":"legacy"}}}}}}"#
    );
    client.install_fixture(data.as_bytes()).unwrap()
}

#[test]
fn profile_names_use_decoded_bytes_and_exclude_exactly_unicode_controls() {
    let limits = Limits::new(SECOND, SECOND).unwrap();
    for code in 0..=0xff {
        let c = char::from(code);
        assert_eq!(
            valid_profile_name(&c.to_string(), &limits),
            !matches!(code, 0..=31 | 127..=159)
        );
    }
    assert!(!valid_profile_name("", &limits));
    assert!(valid_profile_name(" \u{200b}\u{2028} ", &limits));
    let prefix = "é".repeat(127);
    for (suffix, ok) in [("a", true), ("ab", true), ("abc", false)] {
        assert_eq!(
            valid_profile_name(&format!("{prefix}{suffix}"), &limits),
            ok
        );
    }
}

#[test]
fn matching_urls_revisions_and_times_never_rebind_receipts() {
    let source = client("ca.example", "ca.example", 1, 1);
    let first = publish(&source, "ca.example", Some(TERMS));
    let consent = TermsConsent::approve(&first, TERMS, Some("trusted")).unwrap();
    let selection = first.select_profile("p", source.limits()).unwrap();
    let cached = source.cached_directory().unwrap().unwrap();
    consent.check(&cached).unwrap();
    selection.check(&cached, source.limits()).unwrap();
    for (host, provider, generation) in [
        ("ca.example", 1, 1),
        ("ca.example", 2, 1),
        ("ca.example", 1, 2),
        ("other.example", 1, 1),
    ] {
        let other = client(host, "ca.example", provider, generation);
        let foreign = publish(&other, "ca.example", Some(TERMS));
        assert_eq!(first.observed_at(), foreign.observed_at());
        assert_eq!(first.endpoint_revision(), foreign.endpoint_revision());
        assert_eq!(consent.check(&foreign), Err(FailureKind::BindingMismatch));
        assert_eq!(
            selection.check(&foreign, other.limits()),
            Err(FailureKind::BindingMismatch)
        );
    }
    for publication in [
        Some(TERMS),
        None,
        Some("https://terms.example/new"),
        Some(TERMS),
    ] {
        let current = publish(&source, "ca.example", publication);
        assert!(first.guard(false).live());
        assert_eq!(consent.check(&current), Err(FailureKind::BindingMismatch));
        assert_eq!(consent.check(&first), Err(FailureKind::BindingMismatch));
        assert_eq!(
            selection.check(&first, source.limits()),
            Err(FailureKind::BindingMismatch)
        );
        assert_eq!(
            TermsConsent::approve(&first, TERMS, None).unwrap_err(),
            FailureKind::BindingMismatch
        );
    }
}

#[test]
fn the_local_exception_checks_both_hosts_and_the_actual_publication() {
    // Pebble v2.10.3, wfe/wfe.go ToSURL. The public test checks the independent fixture.
    let approve = |snapshot: &DirectorySnapshot| {
        TermsConsent::approve_local_fixture(snapshot, FIXTURE_REFERENCE, FIXTURE_TEXT, None)
    };
    for (host, account, eligible) in [
        ("localhost", "127.0.0.1", true),
        ("127.0.0.2", "[::1]", true),
        ("[::1]", "LOCALHOST", true),
        ("test.localhost", "[::ffff:127.0.0.1]", true),
        ("ca.example", "localhost", false),
        ("localhost", "ca.example", false),
        ("localhost.example", "127.0.0.1", false),
        ("127.0.0.1", "10.0.0.1", false),
        ("[::ffff:10.0.0.1]", "localhost", false),
    ] {
        let owner = client(host, account, 1, 1);
        let snapshot = publish(&owner, account, Some(FIXTURE_REFERENCE));
        if !eligible {
            assert_eq!(approve(&snapshot).unwrap_err(), FailureKind::PolicyDenied);
            continue;
        }
        let receipt = approve(&snapshot).unwrap();
        receipt.check(&snapshot).unwrap();
        assert!(receipt.is_local_fixture());
        assert_eq!(receipt.revision(), None);
        for terms in [Some(TERMS), None, Some("data:text/plain,arbitrary")] {
            let fresh = publish(&owner, account, terms);
            assert_eq!(approve(&fresh).unwrap_err(), FailureKind::BindingMismatch);
            assert_eq!(receipt.check(&fresh), Err(FailureKind::BindingMismatch));
            assert_eq!(
                approve(&snapshot).unwrap_err(),
                FailureKind::BindingMismatch
            );
        }
    }
}

#[test]
fn the_pebble_chain_exception_requires_pinned_local_routes_on_the_original_origin() {
    // Design §8.1. The fixture's terms and name are both necessary, neither is sufficient.
    for (host, terms, eligible) in [
        ("localhost", Some(FIXTURE_REFERENCE), true),
        ("127.0.0.1", Some(FIXTURE_REFERENCE), true),
        ("localhost", Some(TERMS), false),
        ("localhost", None, false),
        ("ca.example", Some(FIXTURE_REFERENCE), false),
    ] {
        let c = client(host, host, 1, 1);
        let snapshot = publish(&c, host, terms);
        let target = Target::parse(&format!("https://{host}/cert"), c.limits()).unwrap();
        let other = Target::parse(&format!("https://{host}:8443/cert"), c.limits()).unwrap();
        let check =
            |policy: &RoutingPolicy, url| policy.check_fixture_download(&snapshot, url, c.limits());
        assert_eq!(check(&c.routing, &target), Err(FailureKind::PolicyDenied));
        let pins = c
            .routing
            .clone()
            .with_address(Purpose::Download, &target, Ipv4Addr::LOCALHOST.into())
            .unwrap()
            .with_origin(Purpose::Download, &other)
            .unwrap()
            .with_address(Purpose::Download, &other, Ipv4Addr::LOCALHOST.into())
            .unwrap();
        assert_eq!(check(&pins, &target).is_ok(), eligible);
        assert_eq!(check(&pins, &other), Err(FailureKind::PolicyDenied));
    }
}
