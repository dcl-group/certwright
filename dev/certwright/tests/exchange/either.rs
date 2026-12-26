//! Public transport composition across the dispatch and observation boundaries (design §4.1).

use std::{
    cell::Cell,
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Client, Dispatched, EitherTransport,
    FailureKind, FramingPolicy, Limits, ProductVersion, Receipt, Received, RetryStatus,
    RoutingPolicy, Stage, Transport, TransportIdentity, VolatileObserver,
};

use super::{
    DIRECTORY, Frozen, Journal, Lost, Pause, RATE, Reply, SECOND, Script, Wire, deferred, drive,
    fetch, journal, poll, redacted, scope,
};

const GRANT: usize = 512;

struct Fixture {
    script: Script,
    storage: VolatileObserver,
    drops: AtomicUsize,
}

impl Fixture {
    fn new() -> Self {
        Self {
            script: Script::default(),
            storage: VolatileObserver::new(journal(), scope()),
            drops: AtomicUsize::new(0),
        }
    }

    fn client<T: Transport>(&self, transport: T, lost: Lost) -> Client<T, Journal<'_>, Frozen<'_>> {
        Client::new(
            transport,
            Journal {
                storage: &self.storage,
                lost,
            },
            Frozen(&self.script),
            Limits::new(SECOND, SECOND)
                .unwrap()
                .with_directory_body_bytes(GRANT)
                .unwrap()
                .with_body_bytes(RATE.len())
                .unwrap(),
            RoutingPolicy::new(scope()),
            TransportIdentity::new(ProductVersion::new("memory/1").unwrap(), None),
        )
    }

    fn right(&self, mode: Mode) -> EitherTransport<Wire<'_>, Probe<'_>> {
        EitherTransport::right(Probe(self, mode))
    }

    fn accepted(&self, left: bool) -> EitherTransport<Wire<'_>, Probe<'_>> {
        if left {
            self.script.push(Reply::OK);
            EitherTransport::left(Wire(&self.script))
        } else {
            self.right(Mode::Fixed)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Fixed,
    Problem,
    NoRuntime,
    LocalRefusal,
    Discard,
    Bodyless,
    Oversized,
    PendingStart,
    PendingRead,
}

struct Probe<'a>(&'a Fixture, Mode);

// The transport is Sync. Its borrowed, single-use body only needs to be Send.
struct Owner<'a> {
    drops: &'a AtomicUsize,
    bytes: Cell<&'static [u8]>,
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        self.drops.fetch_add(1, SeqCst);
    }
}

impl<'a> Transport for Probe<'a> {
    type Body = Owner<'a>;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        routing == &RoutingPolicy::new(scope())
    }

    fn preflight(&self) -> AdapterResult<()> {
        if self.1 == Mode::NoRuntime {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        self.0.script.starts.fetch_add(1, SeqCst);
        request.check()?;
        assert_eq!(request.body_limit(), GRANT);
        let target = request.target().clone();
        // RFC 8555 §§6.6 and 7.1.1. The error body has a smaller cap than the directory.
        let (status, media, bytes) = if self.1 == Mode::Problem {
            (403, "application/problem+json", RATE)
        } else {
            (200, "application/json", DIRECTORY)
        };
        let owner = Owner {
            drops: &self.0.drops,
            bytes: Cell::new(bytes),
        };
        // RFC 9110 §§10.2.3 and 15.6.4, RFC 9112 §6.3 and design §4.5.
        match self.1 {
            Mode::LocalRefusal => {
                return request.refuse_local(503, [("Retry-After", b"19".as_slice())]);
            }
            Mode::Discard => return request.refuse(503),
            Mode::Bodyless => return request.respond(&target, 204, [], owner),
            Mode::PendingStart => self.0.script.pause().await,
            _ => {}
        }
        // RFC 8555 §7.1.1 and RFC 9110 §8.6. The declared length may suppress the grant.
        let length = if self.1 == Mode::Oversized {
            "513".to_owned()
        } else {
            bytes.len().to_string()
        };
        let fields = [
            ("Content-Type", media.as_bytes()),
            ("Content-Length", length.as_bytes()),
        ];
        request.respond(&target, status, fields, owner)
    }

    fn read(
        &self,
        owner: Self::Body,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        // Count invocation even if the returned future is never polled.
        self.0.script.reads.fetch_add(1, SeqCst);
        async move {
            let cap = if self.1 == Mode::Problem {
                RATE.len()
            } else {
                GRANT
            };
            assert_eq!(limits.max_bytes(), cap);
            assert_eq!(limits.declared_length(), Some(owner.bytes.get().len()));
            if self.1 == Mode::PendingRead {
                self.0.script.pause().await;
            }
            limits.finish(owner.bytes.take().to_vec())
        }
    }
}

#[test]
fn both_body_types_keep_one_dispatch_and_the_selected_policy() {
    for left in [true, false] {
        let f = Fixture::new();
        let transport = f.accepted(left);
        redacted(&transport);
        let policy = if left {
            FramingPolicy::RawHttp1
        } else {
            FramingPolicy::NormalizedHttp1
        };
        assert_eq!(transport.framing_policy(), policy);
        let raw = RoutingPolicy::new(scope()).with_required_framing(FramingPolicy::RawHttp1);
        assert_eq!(transport.supports(&raw), left);
        let client = f.client(transport, Lost::DelayedHeaders);
        let mut work = pin!(fetch(&client, 1));
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.script.counts(), (1, 0));
        assert_eq!(f.drops.load(SeqCst), 0);
        let result = drive(work).unwrap();
        assert_eq!(result.evidence.attempts.len(), 1);
        let a = result.evidence.decisive_attempt().unwrap();
        assert!(a.dispatched() && a.handed_off() && a.headers_recorded && a.settled);
        assert_eq!(a.metadata.as_ref().unwrap().framing(), policy);
        assert_eq!(
            (a.body_grant, a.body_bytes),
            (Some(GRANT), Some(DIRECTORY.len()))
        );
        assert_eq!(f.script.counts(), (1, 1));
        assert_eq!(f.drops.load(SeqCst), usize::from(!left));
    }
}

#[test]
fn a_scope_only_adapter_cannot_opt_in_to_required_hybrid_by_accident() {
    let f = Fixture::new();
    let transport = f.accepted(true);
    let strict = RoutingPolicy::new(scope()).with_tls_policy(certwright::TlsPolicy::RequireHybrid);
    // This existing adapter only compares scopes and implements no TLS reporting.
    assert!(transport.supports(&strict));
    assert_eq!(transport.tls_policy(), certwright::TlsPolicy::PreferHybrid);
    let client = Client::new(
        transport,
        Journal {
            storage: &f.storage,
            lost: Lost::None,
        },
        Frozen(&f.script),
        Limits::new(SECOND, SECOND).unwrap(),
        strict,
        TransportIdentity::new(ProductVersion::new("memory/1").unwrap(), None),
    );
    let failure = drive(fetch(&client, 1)).unwrap_err();
    assert_eq!(
        (failure.kind, failure.stage),
        (FailureKind::Unsupported, Stage::Local)
    );
    assert!(failure.evidence.attempts.is_empty());
    assert_eq!(f.script.counts(), (0, 0));
}

#[test]
fn either_preflight_can_stop_before_allocation() {
    fn check(f: &Fixture, transport: impl Transport) {
        assert_eq!(transport.preflight(), Err(AdapterError::Failed));
        let client = f.client(transport, Lost::None);
        let failure = drive(fetch(&client, 1)).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage),
            (FailureKind::Transport, Stage::Local)
        );
        assert!(failure.evidence.attempts.is_empty());
        assert_eq!(f.script.counts(), (0, 0));
    }
    let f = Fixture::new();
    check(&f, f.right(Mode::NoRuntime));
    check(
        &f,
        EitherTransport::<_, Wire<'_>>::left(Probe(&f, Mode::NoRuntime)),
    );
}

#[test]
fn read_uses_the_narrowed_problem_limit_or_no_grant_at_all() {
    // Design §§4.3 and 4.5. Settlement keeps the dispatch grant even if no read is possible.
    for (mode, kind, bytes, reads) in [
        (Mode::Problem, FailureKind::RateLimited, Some(RATE.len()), 1),
        (Mode::Bodyless, FailureKind::InvalidResponse, Some(0), 0),
        (Mode::Oversized, FailureKind::InvalidResponse, None, 0),
    ] {
        let f = Fixture::new();
        let client = f.client(f.right(mode), Lost::None);
        let failure = drive(fetch(&client, 1)).unwrap_err();
        assert_eq!(failure.kind, kind);
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.headers_recorded && a.settled);
        assert_eq!((a.body_grant, a.body_bytes), (Some(GRANT), bytes));
        assert_eq!(a.body_limit_recorded, mode == Mode::Problem);
        assert_eq!(f.script.counts(), (1, reads));
        assert_eq!(f.drops.load(SeqCst), 1);
    }
}

#[test]
fn a_refusal_keeps_only_the_permitted_evidence_and_never_grants_a_read() {
    // Design §§4.4–4.5. Even the reduced receipt must install the original 503 hold.
    for mode in [Mode::LocalRefusal, Mode::Discard] {
        let f = Fixture::new();
        let client = f.client(f.right(mode), Lost::None);
        let failure = drive(fetch(&client, 1)).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.headers_recorded && a.settled);
        assert_eq!(a.body_bytes, None);
        let Some(Receipt::FramingRefused(head)) = &a.metadata else {
            panic!("expected a refusal");
        };
        assert_eq!(head.status(), 503);
        assert_eq!(head.framing(), FramingPolicy::NormalizedHttp1);
        assert_eq!(head.observed_at(), SystemTime::UNIX_EPOCH);
        let expected = if mode == Mode::LocalRefusal {
            assert_eq!(head.advice().delay(), Some(Duration::from_secs(19)));
            deferred(19)
        } else {
            assert_eq!(head.advice().status(), RetryStatus::Unavailable);
            FailureKind::PolicyDenied
        };
        assert_eq!(drive(fetch(&client, 2)).unwrap_err().kind, expected);
        assert_eq!(f.script.counts(), (1, 0));
        assert_eq!(f.drops.load(SeqCst), 1);
    }
}

#[test]
fn a_lost_header_acknowledgment_drops_the_body_and_blocks_later_work() {
    for left in [true, false] {
        let f = Fixture::new();
        let client = f.client(f.accepted(left), Lost::Headers);
        let failure = drive(fetch(&client, 1)).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage),
            (FailureKind::Observer, Stage::Headers)
        );
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.handed_off() && !a.headers_recorded && a.settled);
        assert_eq!(a.body_bytes, None);
        assert_eq!(
            drive(fetch(&client, 2)).unwrap_err().kind,
            FailureKind::PolicyDenied
        );
        assert_eq!(f.script.counts(), (1, 0));
        assert_eq!(f.drops.load(SeqCst), usize::from(!left));
    }
}

#[test]
fn hard_drop_releases_the_suspended_owner_at_each_wait_and_preserves_the_debit() {
    for (mode, lost, reads) in [
        (Mode::PendingStart, Lost::None, 0),
        (Mode::Fixed, Lost::DelayedHeaders, 0),
        (Mode::Bodyless, Lost::DelayedHeaders, 0),
        (Mode::Oversized, Lost::DelayedHeaders, 0),
        (Mode::PendingRead, Lost::None, 1),
    ] {
        let f = Fixture::new();
        let client = f.client(f.right(mode), lost);
        let mut work = Box::pin(fetch(&client, 1));
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.script.counts(), (1, reads));
        assert_eq!(f.drops.load(SeqCst), 0);
        drop(work);
        assert_eq!(f.drops.load(SeqCst), 1);
        assert_eq!(
            drive(fetch(&client, 2)).unwrap_err().kind,
            FailureKind::PolicyDenied
        );
        assert_eq!(f.script.counts(), (1, reads));
    }
}

#[test]
fn start_and_read_failures_are_final_for_the_dispatch() {
    for read in [false, true] {
        let f = Fixture::new();
        if read {
            f.script.push(Reply {
                pause: Pause::LostBody,
                ..Reply::OK
            });
        }
        let transport = EitherTransport::<_, Probe<'_>>::left(Wire(&f.script));
        let client = f.client(transport, Lost::None);
        let failure = drive(fetch(&client, 1)).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Transport);
        assert_eq!(failure.evidence.attempts.len(), 1);
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.handed_off() && a.settled);
        assert_eq!(a.headers_recorded, read);
        assert_eq!(f.script.counts(), (1, usize::from(read)));
    }
}

#[cfg(feature = "https")]
#[test]
fn a_local_adapter_and_the_https_connector_share_one_client_type() {
    use std::future::ready;

    use certwright::{
        DirectoryUrl, HttpsTransport, Purpose, ResolvedAddresses, Resolver, Scope, TokioClock,
    };
    use certwright_mock::{MockServer, Step};
    use tokio::runtime::Builder;

    struct NoLookup;

    impl Resolver for NoLookup {
        fn resolve(
            &self,
            _: &str,
            _: &Limits,
        ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
            ready(Err(AdapterError::PolicyDenied))
        }
    }

    // RFC 8555 §7.1.1 and RFC 9112 §6.3. Only the pinned loopback literal is reachable.
    let peer = MockServer::start().unwrap();
    let authority = peer.addr().to_string();
    let origin = format!("https://{authority}");
    let body =
        format!(r#"{{"newOrder":"{origin}/o","newNonce":"{origin}/n","newAccount":"{origin}/a"}}"#);
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let step = Step::new("GET", &authority, "/dir", head.as_bytes(), body.as_bytes()).unwrap();
    let id = peer.enqueue(step).unwrap();
    let timeout = Duration::from_secs(8);
    let limits = Limits::new(Duration::from_secs(4), timeout).unwrap();
    let url = DirectoryUrl::new(&format!("{origin}/dir"), &limits).unwrap();
    let mut policy = RoutingPolicy::new(Scope::new(scope().provider(), 10, url.clone()));
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::NewOrder,
    ] {
        policy = policy
            .with_address(purpose, url.target(), peer.addr().ip())
            .unwrap();
    }
    let connector = HttpsTransport::new(policy.clone(), NoLookup, &[peer.root_der()]).unwrap();
    let https = EitherTransport::right(connector);
    let script = Script::default();
    script.push(Reply::OK);
    let local = EitherTransport::left(Wire(&script));
    assert_eq!(local.preflight(), Ok(()));
    assert_eq!(https.preflight(), Err(AdapterError::Failed));

    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for (transport, routing, product) in [
        (local, RoutingPolicy::new(scope()), "memory/1"),
        (https, policy, "hyper/1.13.1"),
    ] {
        let client = Client::new(
            transport,
            VolatileObserver::new(journal(), routing.scope().clone()),
            TokioClock::new(),
            limits.clone(),
            routing,
            TransportIdentity::new(ProductVersion::new(product).unwrap(), None),
        );
        let result = runtime.block_on(fetch(&client, 1)).unwrap();
        assert_eq!(result.evidence.attempts.len(), 1);
        let a = result.evidence.decisive_attempt().unwrap();
        assert!(a.handed_off() && a.headers_recorded && a.settled);
    }
    assert_eq!(script.counts(), (1, 1));
    assert!(peer.wait_done(id, timeout).unwrap().request);
    let log = peer.shutdown().unwrap();
    assert_eq!((log.connections, log.requests), (1, 1));
}
