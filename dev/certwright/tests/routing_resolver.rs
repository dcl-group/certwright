//! Offline caller-side resolver, policy and peer checks for design §§4.2–4.3 and 12.2.
#![cfg(test)]

use std::{
    cell::Cell,
    future::{Future, pending, ready},
    iter,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};

use certwright::{
    AdapterError, AdapterResult, ApprovedAddresses, DirectoryUrl, Limits, ProviderId, Purpose,
    ResolvedAddresses, Resolver, RouteError, RoutingPolicy, Scope, Target,
};

// Synthetic address data only. No sockets or system lookups.
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOCAL6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const CA: &str = "https://Ca.example:8443/dir";

fn v4(last: u8) -> IpAddr {
    IpAddr::from([11, 22, 33, last])
}

fn v6(last: u16) -> IpAddr {
    IpAddr::from([0x2400, 0x1234, 0, 0, 0, 0, 0, last])
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(7)).unwrap()
}

fn policy(raw: &str) -> RoutingPolicy {
    let url = DirectoryUrl::new(raw, &limits()).unwrap();
    RoutingPolicy::new(Scope::new(ProviderId::new([2; 16]).unwrap(), 4, url))
}

fn directory(policy: &RoutingPolicy) -> &Target {
    policy.scope().directory().target()
}

fn poll_ready<F: Future + Send>(work: F) -> F::Output {
    let Poll::Ready(result) = pin!(work).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("unexpected pending synthetic lookup")
    };
    result
}

fn resolve(
    policy: &RoutingPolicy,
    limits: &Limits,
    resolver: &impl Resolver,
) -> AdapterResult<ApprovedAddresses> {
    poll_ready(policy.resolve(Purpose::Directory, directory(policy), limits, resolver))
}

struct Lookup {
    expected: &'static str,
    answers: Vec<IpAddr>,
    calls: AtomicUsize,
}

impl Lookup {
    fn new(expected: &'static str, answers: impl Into<Vec<IpAddr>>) -> Self {
        Self {
            expected,
            answers: answers.into(),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Resolver for Lookup {
    fn resolve(
        &self,
        host: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(host, self.expected);
        ready(ResolvedAddresses::complete(
            self.answers.iter().copied(),
            limits,
        ))
    }
}

#[test]
fn localhost_needs_an_exact_pin_for_each_purpose_and_port() {
    // RFC 6761 §6.3 and the explicit exception policy in design §4.2.
    let original = policy("https://LocalHost:9443/dir");
    let dir = directory(&original);
    let lookup = Lookup::new("LocalHost", [LOCAL]);
    assert_eq!(
        resolve(&original, &limits(), &lookup).unwrap_err(),
        AdapterError::PolicyDenied
    );
    assert_eq!(lookup.calls(), 0);
    assert!(
        original
            .clone()
            .with_address(Purpose::Directory, dir, v4(3))
            .is_err()
    );
    let pinned = original
        .clone()
        .with_address(Purpose::Directory, dir, LOCAL)
        .unwrap();
    assert_ne!(pinned, original);
    let endpoint = dir.resolve("/nonce", &limits()).unwrap();
    assert_eq!(
        pinned.authorize(Purpose::NewNonce, &endpoint, &limits()),
        Err(RouteError::AddressDenied)
    );
    let nonce = pinned
        .clone()
        .with_address(Purpose::NewNonce, &endpoint, LOCAL)
        .unwrap();
    assert_ne!(nonce, pinned);
    assert!(
        nonce
            .authorize(Purpose::NewNonce, &endpoint, &limits())
            .is_ok()
    );
    assert!(
        nonce
            .authorize(Purpose::NewAccount, &endpoint, &limits())
            .is_err()
    );
    let wrong = dir.resolve("//LocalHost:9444/dir", &limits()).unwrap();
    assert!(poll_ready(pinned.resolve(Purpose::Directory, &wrong, &limits(), &lookup)).is_err());
    assert_eq!(lookup.calls(), 0);
    let mut approved = resolve(&pinned, &limits(), &lookup).unwrap();
    let expected = SocketAddr::new(LOCAL, 9443);
    assert_eq!(approved.next_address(), Some(expected));
    assert_eq!(approved.verify_peer(expected), Ok(()));
    assert_eq!(lookup.calls(), 1);
    for substituted in [LOCAL6, v4(7), IpAddr::from([127, 0, 0, 2])] {
        let changed = Lookup::new("LocalHost", [LOCAL, substituted]);
        assert_eq!(
            resolve(&pinned, &limits(), &changed).unwrap_err(),
            AdapterError::PolicyDenied
        );
    }
    let subdomain = policy("https://s.LocalHost/");
    assert!(resolve(&subdomain, &limits(), &lookup).is_err());
    assert_eq!(lookup.calls(), 1);
}

#[test]
fn literal_approval_applies_before_dispatch_and_never_resolves() {
    // RFC 4291 §2.5.5.2, RFC 6052 §2.1, RFC 8215 §3 and design §4.2.
    let lookup = Lookup::new("unused", [v4(1)]);
    for host in [
        "127.0.0.1",
        "192.168.10.1",
        "169.254.169.254",
        "192.0.0.9",
        "198.51.100.4",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:a00:1]",
        "[64:ff9b::a00:1]",
        "[64:ff9b:1::1]",
        "[2001:db8::1]",
        "[2002:7f00:1::]",
        "[3fff::1]",
    ] {
        let blocked = policy(&format!("https://{host}/dir"));
        let dir = directory(&blocked);
        assert_eq!(
            blocked.authorize(Purpose::Directory, dir, &limits()),
            Err(RouteError::AddressDenied)
        );
        assert_eq!(
            resolve(&blocked, &limits(), &lookup).unwrap_err(),
            AdapterError::PolicyDenied
        );
        assert!(
            blocked
                .clone()
                .with_address(Purpose::Directory, dir, v4(1))
                .is_err()
        );
    }
    for (host, canonical) in [
        ("11.22.33.1", v4(1)),
        ("[::ffff:11.22.33.1]", v4(1)),
        ("[2400:1234::1]", v6(1)),
    ] {
        let direct = policy(&format!("https://{host}/dir"));
        let mut planned = resolve(&direct, &limits(), &lookup).unwrap();
        let socket = SocketAddr::new(canonical, 443);
        assert_eq!(planned.next_address(), Some(socket));
        assert!(planned.verify_peer(socket).is_ok());
    }
    let local = policy("https://[::ffff:127.0.0.1]:10443/dir");
    let explicit = local
        .clone()
        .with_address(Purpose::Directory, directory(&local), LOCAL)
        .unwrap();
    let mut planned = resolve(&explicit, &limits(), &lookup).unwrap();
    assert_eq!(planned.next_address(), Some(SocketAddr::new(LOCAL, 10_443)));
    assert!(planned.next_address().is_none());
    assert_eq!(lookup.calls(), 0);
}

#[test]
fn mixed_answers_block_the_entire_set_even_beyond_the_attempt_limit() {
    // Design §§4.2–4.3. Never select a candidate before checking the last answer.
    let policy = policy(CA);
    for forbidden in [
        "10.0.0.1",
        "127.0.0.1",
        "::ffff:192.168.0.1",
        "64:ff9b::b16:2101",
        "64:ff9b:1::7",
        "2001::1",
        "2002::1",
        "fe80::1",
        "ff02::1",
    ] {
        let last = forbidden.parse::<IpAddr>().unwrap();
        let lookup = Lookup::new("Ca.example", [v6(1), v4(2), v4(3), v6(4), last]);
        assert_eq!(
            resolve(&policy, &limits(), &lookup).unwrap_err(),
            AdapterError::PolicyDenied
        );
        assert_eq!(lookup.calls(), 1);
    }
    let pinned = policy
        .clone()
        .with_address(Purpose::Directory, directory(&policy), v4(1))
        .unwrap();
    let alternate = Lookup::new("Ca.example", [v4(1), v4(2)]);
    assert!(resolve(&pinned, &limits(), &alternate).is_err());
    let both = pinned
        .with_address(Purpose::Directory, directory(&policy), v4(2))
        .unwrap();
    assert!(resolve(&both, &limits(), &alternate).is_ok());
    assert_eq!(alternate.calls(), 2);
}

#[test]
fn count_before_deduplication_and_recheck_the_active_limit() {
    // Independent combined answer and connect bounds from design §4.3.
    let policy = policy(CA);
    for count in [0, 1, 31, 32, 33] {
        let lookup = Lookup::new("Ca.example", vec![v4(1); count]);
        let result = resolve(&policy, &limits(), &lookup);
        assert_eq!(lookup.calls(), 1);
        if (1..=32).contains(&count) {
            let mut candidates = result.unwrap();
            assert_eq!(
                candidates.next_address(),
                Some(SocketAddr::new(v4(1), 8443))
            );
            assert_eq!(candidates.next_address(), None);
        } else {
            assert_eq!(result.unwrap_err(), AdapterError::PolicyDenied);
        }
    }
    let visited = Cell::new(0usize);
    let hostile = iter::repeat_n(v4(1), usize::MAX)
        .inspect(|_| visited.set(visited.get().checked_add(1).unwrap()));
    assert!(ResolvedAddresses::complete(hostile, &limits()).is_err());
    assert_eq!(visited.get(), 33);
    let one = limits().with_addresses(1).unwrap();
    assert!(resolve(&policy, &one, &WiderAnswer).is_err());
    assert!(resolve(&policy, &limits(), &WiderAnswer).is_ok());
}

struct WiderAnswer;

impl Resolver for WiderAnswer {
    fn resolve(
        &self,
        _: &str,
        _: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        ready(ResolvedAddresses::complete([v4(1), v6(1)], &limits()))
    }
}

#[test]
fn interleave_distinct_pinned_sockets_and_stop_after_four_connects() {
    // RFC 8305 §4 with the serial fallback and limits in design §§4.2–4.3.
    let policy = policy(CA);
    let mapped = "::ffff:11.22.33.1".parse::<IpAddr>().unwrap();
    for (answers, expected) in [
        (
            vec![v6(1), v6(2), v6(3), v4(1), v4(2)],
            vec![v6(1), v4(1), v6(2), v4(2)],
        ),
        (
            vec![mapped, v4(1), v4(2), v6(3), v6(3)],
            vec![v4(1), v6(3), v4(2)],
        ),
        (
            vec![v6(1), v6(2), v6(3), v6(4), v6(5)],
            vec![v6(1), v6(2), v6(3), v6(4)],
        ),
        (
            vec![v4(1), v6(2), v6(3), v6(4)],
            vec![v4(1), v6(2), v6(3), v6(4)],
        ),
    ] {
        let resolver = Lookup::new("Ca.example", answers);
        let mut plan = resolve(&policy, &limits(), &resolver).unwrap();
        for expected_ip in expected {
            assert_eq!(
                plan.next_address(),
                Some(SocketAddr::new(expected_ip, 8443))
            );
        }
        assert_eq!(plan.next_address(), None);
        assert_eq!(plan.next_address(), None);
        assert_eq!(resolver.calls(), 1);
    }

    let resolver = Lookup::new("Ca.example", [v6(1), v6(2), v4(3)]);
    let short = limits().with_connect_attempts(1).unwrap();
    let mut plan = resolve(&policy, &short, &resolver).unwrap();
    assert_eq!(plan.next_address(), Some(SocketAddr::new(v6(1), 8443)));
    assert_eq!(plan.next_address(), None);
    let mut retry = resolve(&policy, &limits(), &resolver).unwrap();
    assert_eq!(retry.next_address(), Some(SocketAddr::new(v6(1), 8443)));
    // Simulate one failed IPv6 TCP connect. The approved IPv4 attempt succeeds before TLS.
    let ipv4 = SocketAddr::new(v4(3), 8443);
    assert_eq!(retry.next_address(), Some(ipv4));
    assert!(retry.verify_peer(ipv4).is_ok());
    assert_eq!(resolver.calls(), 2);
}

#[test]
fn only_the_selected_peer_can_finish_the_plan() {
    // Design §4.2. A different approved address or a port change is still a substitution.
    let policy = policy(CA);
    let lookup = Lookup::new("Ca.example", [v4(1), v6(1)]);
    let fresh = || resolve(&policy, &limits(), &lookup).unwrap();
    let selected = SocketAddr::new(v4(1), 8443);
    assert!(fresh().verify_peer(selected).is_err());
    let mapped = "::ffff:11.22.33.1".parse::<Ipv6Addr>().unwrap();
    for other in [
        SocketAddr::new(v6(1), 8443),
        SocketAddr::new(v4(1), 443),
        SocketAddr::new(LOCAL, 8443),
        SocketAddr::V6(SocketAddrV6::new(mapped, 8443, 0, 3)),
    ] {
        let mut plan = fresh();
        assert_eq!(plan.next_address(), Some(selected));
        assert_eq!(plan.verify_peer(other), Err(AdapterError::PolicyDenied));
    }
    let mut plan = fresh();
    assert_eq!(plan.next_address(), Some(selected));
    assert!(
        plan.verify_peer(SocketAddr::new(mapped.into(), 8443))
            .is_ok()
    );
    let mut advanced = fresh();
    assert_eq!(advanced.next_address(), Some(selected));
    assert!(advanced.next_address().is_some());
    assert!(advanced.verify_peer(selected).is_err());
    let mut exhausted = fresh();
    while exhausted.next_address().is_some() {}
    assert!(exhausted.verify_peer(SocketAddr::new(v6(1), 8443)).is_err());
}

struct Changing(AtomicUsize);

impl Resolver for Changing {
    fn resolve(
        &self,
        _: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        let ip = if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
            v4(1)
        } else {
            LOCAL
        };
        ready(ResolvedAddresses::complete([ip], limits))
    }
}

#[test]
fn the_next_attempt_rechecks_dns_without_rebinding_the_first() {
    // Design §§4.2 and 12.2. A plan must not query again while checking its socket.
    let policy = policy(CA);
    let resolver = Changing(AtomicUsize::new(0));
    let mut first = resolve(&policy, &limits(), &resolver).unwrap();
    let expected = SocketAddr::new(v4(1), 8443);
    assert_eq!(first.next_address(), Some(expected));
    assert_eq!(
        resolve(&policy, &limits(), &resolver).unwrap_err(),
        AdapterError::PolicyDenied
    );
    assert_eq!(first.verify_peer(expected), Ok(()));
    assert_eq!(resolver.0.load(Ordering::Relaxed), 2);
}

struct Failure(AdapterError);

impl Resolver for Failure {
    fn resolve(
        &self,
        _: &str,
        _: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        // A resolver unable to finish the second family must discard even usable first answers.
        ready(Err(self.0))
    }
}

struct Waiting {
    started: AtomicUsize,
    dropped: AtomicUsize,
}

struct OnDrop<'a>(&'a AtomicUsize);

impl Drop for OnDrop<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Resolver for Waiting {
    async fn resolve(&self, _: &str, _: &Limits) -> AdapterResult<ResolvedAddresses> {
        self.started.fetch_add(1, Ordering::Relaxed);
        let _owned_lookup = OnDrop(&self.dropped);
        pending().await
    }
}

#[test]
fn lookup_failure_or_drop_never_leaves_a_partial_plan() {
    // Design §§2.4 and 4.2. No executor, timer or detached task is needed.
    let policy = policy(CA);
    // The lookup service and the eventual ACME peer have distinct identities.
    assert_eq!(
        resolve(&policy, &limits(), &Failure(AdapterError::TlsCertificate)).unwrap_err(),
        AdapterError::Failed
    );
    for error in [
        AdapterError::PolicyDenied,
        AdapterError::Deadline,
        AdapterError::Cancelled,
        AdapterError::Failed,
    ] {
        assert_eq!(
            resolve(&policy, &limits(), &Failure(error)).unwrap_err(),
            error
        );
    }
    let lookup = Waiting {
        started: AtomicUsize::new(0),
        dropped: AtomicUsize::new(0),
    };
    let limits = limits();
    let work = || policy.resolve(Purpose::Directory, directory(&policy), &limits, &lookup);
    drop(work());
    assert_eq!(lookup.started.load(Ordering::Relaxed), 0);
    {
        let mut future = pin!(work());
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert_eq!(lookup.started.load(Ordering::Relaxed), 1);
        assert_eq!(lookup.dropped.load(Ordering::Relaxed), 0);
    }
    assert_eq!(lookup.dropped.load(Ordering::Relaxed), 1);
}

#[test]
fn ordinary_and_pretty_debug_hide_answers_and_selected_socket() {
    // Design §12.3.
    let answers = ResolvedAddresses::complete([v4(1)], &limits()).unwrap();
    let mut plan = resolve(&policy(CA), &limits(), &Lookup::new("Ca.example", [v4(1)])).unwrap();
    assert!(plan.next_address().is_some());
    let output = format!("{answers:?} {answers:#?} {plan:?} {plan:#?}");
    for marker in ["11.22.33.1", "8443", "Ca.example"] {
        assert!(!output.contains(marker));
    }
}
