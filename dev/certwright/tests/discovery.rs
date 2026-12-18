//! An external consumer. This fake has no OS runtime, resolver, credentials or retry path.
#![cfg(test)]

use std::{
    collections::VecDeque,
    error::Error,
    future::{pending, poll_fn, ready},
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Certainty, Client, Clock, CorrelationToken,
    DirectorySnapshot, DirectoryUrl, Dispatched, FailureKind, FramingPolicy, JournalId, Limits,
    Method, NeverCancel, OperationContext, OperationId, Outcome, ProductVersion, ProviderId,
    Purpose, Receipt, Received, RoutingPolicy, Scope, Stage, Transport, TransportIdentity,
    VolatileObserver,
};

#[path = "support/directory_cases.rs"]
mod directory_cases;

const SECOND: Duration = Duration::from_secs(1);
const MARKER: &str = "private-MARKER";
const URL: &str = "https://Ca.Example:443/directory?x=%2f&x=%2F&private-MARKER";
const AGENT: &str = concat!("certwright/", env!("CARGO_PKG_VERSION"), " test/1");

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    async fn sleep_until(&self, at: Duration) {
        if at != Duration::ZERO {
            pending::<()>().await;
        }
    }
}

struct Message {
    status: u16,
    media: &'static [u8],
    body: Vec<u8>,
    held: bool,
}

impl Message {
    fn directory(path: &str) -> Self {
        Self {
            status: 200,
            media: b"application/json",
            body: format!(
                r#"{{"newOrder":"https://ca.example/{path}","newAccount":"https://ca.example/a","newNonce":"https://ca.example/n","meta":{{"profiles":{{"{MARKER}":"legacy"}}}}}}"#
            ).into_bytes(),
            held: false,
        }
    }
}

#[derive(Default)]
struct Script {
    queue: Mutex<VecDeque<Message>>,
    starts: AtomicUsize,
    reads: AtomicUsize,
    released: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Script {
    fn push(&self, message: Message) {
        self.queue.lock().unwrap().push_back(message);
    }

    fn release(&self) {
        self.released.store(true, SeqCst);
        let waker = self.waker.lock().unwrap().take().unwrap();
        waker.wake();
    }

    fn counts(&self) -> (usize, usize) {
        (self.starts.load(SeqCst), self.reads.load(SeqCst))
    }
}

struct Connector(Arc<Script>, RoutingPolicy);

impl Connector {
    fn response(&self, request: Dispatched<'_>) -> AdapterResult<Received<Message>> {
        request.check()?;
        self.0.starts.fetch_add(1, SeqCst);
        assert_eq!(request.method(), Method::Get);
        assert_eq!(request.purpose(), Purpose::Directory);
        assert_eq!(request.payload(), b"");
        assert_eq!(request.user_agent(), AGENT);
        let target = request.target().clone();
        assert_eq!(target.as_str(), URL);
        assert_eq!(target.authority(), "Ca.Example:443");
        assert_eq!(
            target.origin_form(),
            "/directory?x=%2f&x=%2F&private-MARKER"
        );
        assert!(!format!("{request:#?}").contains(MARKER));
        let m = self
            .0
            .queue
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(AdapterError::Failed)?;
        let length = m.body.len().to_string();
        let reply = request.respond(
            &target,
            m.status,
            [
                ("content-type", m.media),
                ("content-length", length.as_bytes()),
                ("Location", b"https://unrelated.example/private-MARKER"),
            ],
            m,
        )?;
        assert!(!format!("{reply:?}").contains(MARKER));
        Ok(reply)
    }
}

impl Transport for Connector {
    type Body = Message;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        *policy == self.1
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        ready(self.response(request))
    }

    async fn read(&self, body: Self::Body, grant: BodyLimits) -> AdapterResult<BodyBytes> {
        self.0.reads.fetch_add(1, SeqCst);
        if body.held {
            poll_fn(|cx| {
                let mut slot = self.0.waker.lock().unwrap();
                if self.0.released.load(SeqCst) {
                    Poll::Ready(())
                } else {
                    *slot = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;
        }
        assert!(body.body.len() <= grant.max_bytes());
        assert_eq!(grant.declared_length(), Some(body.body.len()));
        let result = grant.finish(body.body)?;
        assert!(!format!("{result:?}").contains(MARKER));
        Ok(result)
    }
}

type TestClient = Client<Connector, VolatileObserver, FixedClock>;

struct Fixture {
    client: TestClient,
    script: Arc<Script>,
    correlation: CorrelationToken,
}

impl Fixture {
    fn new(framing: FramingPolicy) -> Self {
        Self::with_scope(framing, 1, 1)
    }

    fn with_scope(framing: FramingPolicy, provider: u8, generation: u64) -> Self {
        let limits = Limits::new(SECOND, SECOND).unwrap();
        let directory = DirectoryUrl::new(URL, &limits).unwrap();
        let scope = Scope::new(
            ProviderId::new([provider; 16]).unwrap(),
            generation,
            directory,
        );
        let routing = RoutingPolicy::new(scope.clone()).with_required_framing(framing);
        let script = Arc::new(Script::default());
        let client = Client::new(
            Connector(Arc::clone(&script), routing.clone()),
            VolatileObserver::new(JournalId::new([2; 16]).unwrap(), scope),
            FixedClock,
            limits,
            routing,
            TransportIdentity::new(ProductVersion::new("test/1").unwrap(), None),
        );
        Self {
            client,
            script,
            correlation: CorrelationToken::new(MARKER).unwrap(),
        }
    }

    fn op(&self, n: u8) -> OperationContext<'_> {
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([n; 16]).unwrap(),
            correlation: &self.correlation,
            deadline: self.client.deadline_after(SECOND).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 1,
            commit_timeout: SECOND,
        }
    }

    async fn fetch(&self, n: u8) -> Outcome<DirectorySnapshot> {
        self.client
            .directory(&self.op(n), self.client.scope().directory())
            .await
    }
}

fn drive<F: Future + Send>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("a synchronous script unexpectedly blocked"),
    }
}

#[test]
fn refresh_revisions_follow_exact_endpoint_changes_and_ignore_metadata() {
    let f = Fixture::new(FramingPolicy::NormalizedHttp1);
    assert!(f.client.cached_directory().unwrap().is_none());
    for (n, path, revision) in [(1, "A", 1), (2, "A", 1), (3, "B", 2), (4, "A", 3)] {
        let mut message = Message::directory(path);
        if n == 2 {
            let text = String::from_utf8(message.body)
                .unwrap()
                .replace("legacy", "changed");
            message.body = text.into_bytes();
        }
        f.script.push(message);
        let observed = drive(f.fetch(n)).unwrap();
        assert_eq!(observed.value.endpoint_revision(), revision);
        assert_eq!(observed.value.scope(), f.client.scope());
        assert_eq!(observed.value.observed_at(), SystemTime::UNIX_EPOCH);
        assert_eq!(observed.evidence.correlation.as_str(), MARKER);
        assert_eq!(observed.evidence.attempts.len(), 1);
        let attempt = observed.evidence.decisive_attempt().unwrap();
        assert_eq!(attempt.status, Some(200));
        assert_eq!(attempt.stage, Stage::Validated);
        assert_eq!(attempt.effect, Certainty::NotApplicable);
        assert!(
            attempt.dispatched()
                && attempt.handed_off()
                && attempt.headers_recorded
                && attempt.settled
        );
        assert!(
            !format!(
                "{observed:?} {:?} {:?} {:?}",
                observed.value,
                observed.value.data(),
                f.client
            )
            .contains(MARKER)
        );
    }
    assert_eq!(f.script.counts(), (4, 4));
}

#[test]
fn stale_completion_cannot_replace_a_newer_success() {
    let f = Fixture::new(FramingPolicy::NormalizedHttp1);
    let mut first = Message::directory("old");
    first.held = true;
    f.script.push(first);
    f.script.push(Message::directory("new"));
    let mut slow = pin!(f.fetch(1));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(slow.as_mut().poll(&mut cx).is_pending());
    assert_eq!(f.script.counts(), (1, 1));
    let fresh = drive(f.fetch(2)).unwrap();
    f.script.release();
    let stale = drive(slow).unwrap_err();
    assert_eq!(stale.kind, FailureKind::PolicyDenied);
    assert!(stale.evidence.decisive_attempt().unwrap().settled);
    let cached = f.client.cached_directory().unwrap().unwrap();
    assert_eq!(cached.endpoint_revision(), 1);
    assert!(std::ptr::eq(cached.data(), fresh.value.data()));
    assert_eq!(f.script.counts(), (2, 2));
}

#[test]
fn local_errors_and_foreign_deadlines_do_not_allocate_or_start() {
    let f = Fixture::new(FramingPolicy::NormalizedHttp1);
    let other = Fixture::new(FramingPolicy::NormalizedHttp1);
    let url = f.client.scope().directory();
    let mut op = f.op(1);
    op.deadline = other.client.deadline_after(SECOND).unwrap();
    let mut zero = f.op(2);
    zero.attempt_limit = 0;
    let mut timeout = f.op(3);
    timeout.commit_timeout = Duration::ZERO;
    let different = Scope::new(f.client.scope().provider(), 2, url.clone());
    let mut wrong = f.op(4);
    wrong.scope = &different;
    for (ctx, kind) in [
        (op, FailureKind::InvalidInput),
        (zero, FailureKind::InvalidInput),
        (timeout, FailureKind::InvalidInput),
        (wrong, FailureKind::BindingMismatch),
    ] {
        let failure = drive(f.client.directory(&ctx, url)).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (kind, Stage::Local, Certainty::NotApplicable)
        );
        assert_eq!(failure.evidence.journal, None);
        assert!(failure.evidence.attempts.is_empty());
        assert!(failure.source().is_none());
        assert!(!format!("{failure} {failure:?} {:?} {ctx:?}", failure.evidence).contains(MARKER));
    }
    assert_eq!(f.script.counts(), (0, 0));
    let raw = Fixture::new(FramingPolicy::RawHttp1);
    assert_eq!(
        drive(raw.fetch(1)).unwrap_err().kind,
        FailureKind::Unsupported
    );
    assert_eq!(raw.script.counts(), (0, 0));
}

#[test]
fn oversized_and_invalid_bodies_preserve_the_last_snapshot() {
    let f = Fixture::new(FramingPolicy::NormalizedHttp1);
    for (n, bytes) in [(1, 65_535), (2, 65_536), (3, 65_537)] {
        let mut message = Message::directory("trusted");
        message.body.resize(bytes, b' ');
        f.script.push(message);
        let result = drive(f.fetch(n));
        if n == 3 {
            assert_eq!(result.unwrap_err().kind, FailureKind::InvalidResponse);
        } else {
            assert_eq!(
                result
                    .unwrap()
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .body_bytes,
                Some(bytes)
            );
        }
    }
    let previous = f.client.cached_directory().unwrap().unwrap();
    let mut message = Message::directory("foreign");
    message.body.push(b'}');
    f.script.push(message);
    assert_eq!(
        drive(f.fetch(4)).unwrap_err().kind,
        FailureKind::InvalidResponse
    );
    let current = f.client.cached_directory().unwrap().unwrap();
    assert!(std::ptr::eq(previous.data(), current.data()));
    assert_eq!(f.script.counts(), (4, 3));
}

#[test]
fn a_problem_cannot_leak_or_start_a_follow_up() {
    let f = Fixture::new(FramingPolicy::NormalizedHttp1);
    f.script.push(Message {
        status: 403, media: b"application/problem+json",
        body: br#"{"type":"urn:private-MARKER","detail":"private-MARKER","instance":"https://other.example/private-MARKER"}"#.to_vec(),
        held: false,
    });
    let failure = drive(f.fetch(1)).unwrap_err();
    assert_eq!(failure.kind, FailureKind::Acme);
    assert!(failure.problem.is_some());
    assert_eq!(failure.to_string(), failure.kind.to_string());
    assert!(failure.kind.source().is_none());
    assert!(failure.source().is_none());
    assert!(
        !format!(
            "{failure} {failure:#?} {:#?} {:#?}",
            failure.evidence, failure.problem
        )
        .contains(MARKER)
    );
    assert_eq!(f.script.counts(), (1, 1));
}

// Misbehaving adapters may race two callers. A response must never open under the wrong handoff.
#[derive(Default)]
struct Crossed {
    head: Mutex<Option<Received<Vec<u8>>>>,
    bytes: Mutex<Option<BodyBytes>>,
}

struct Substitution {
    routing: RoutingPolicy,
    shared: Arc<Crossed>,
    swap_head: bool,
}

impl Transport for Substitution {
    type Body = Vec<u8>;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::NormalizedHttp1
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        &self.routing == routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        let target = request.target().clone();
        let reply = request.respond(
            &target,
            200,
            [("Content-Type", b"application/json".as_slice())],
            Message::directory("swapped").body,
        );
        ready(reply.and_then(|head| {
            if self.swap_head {
                self.shared
                    .head
                    .lock()
                    .unwrap()
                    .replace(head)
                    .ok_or(AdapterError::Failed)
            } else {
                Ok(head)
            }
        }))
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        ready(grant.finish(body).and_then(|bytes| {
            if self.swap_head {
                Ok(bytes)
            } else {
                self.shared
                    .bytes
                    .lock()
                    .unwrap()
                    .replace(bytes)
                    .ok_or(AdapterError::Failed)
            }
        }))
    }
}

#[test]
fn matching_scope_and_ledger_numbers_cannot_authorize_foreign_reply_objects() {
    let limits = Limits::new(SECOND, SECOND).unwrap();
    let url = DirectoryUrl::new(URL, &limits).unwrap();
    let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 7, url);
    let policy = RoutingPolicy::new(scope.clone());
    for swap_head in [true, false] {
        let shared = Arc::new(Crossed::default());
        for (n, kind) in [
            (1, FailureKind::Transport),
            (2, FailureKind::InvalidResponse),
        ] {
            let client = Client::new(
                Substitution {
                    routing: policy.clone(),
                    shared: Arc::clone(&shared),
                    swap_head,
                },
                VolatileObserver::new(JournalId::new([n; 16]).unwrap(), scope.clone()),
                FixedClock,
                limits.clone(),
                policy.clone(),
                TransportIdentity::new(ProductVersion::new("test/1").unwrap(), None),
            );
            let op = OperationContext {
                scope: &scope,
                operation: OperationId::new([n; 16]).unwrap(),
                correlation: &CorrelationToken::new(MARKER).unwrap(),
                deadline: client.deadline_after(SECOND).unwrap(),
                cancellation: &NeverCancel,
                attempt_limit: 1,
                commit_timeout: SECOND,
            };
            let failure = drive(client.directory(&op, scope.directory())).unwrap_err();
            assert_eq!(failure.kind, kind);
            let attempt = failure.evidence.decisive_attempt().unwrap();
            assert_eq!(attempt.headers_recorded, !swap_head);
            assert!(attempt.settled && attempt.body_bytes.is_none());
            assert!(client.cached_directory().unwrap().is_none());
        }
    }
}

#[test]
fn failed_bodies_keep_accepted_heads_attributable_at_a_shared_url() {
    let mut heads = Vec::new();
    for (provider, generation) in [(1, 1), (2, 1), (1, 2)] {
        let f = Fixture::with_scope(FramingPolicy::NormalizedHttp1, provider, generation);
        f.script.push(Message {
            body: b"{}".to_vec(),
            ..Message::directory("order")
        });
        let failure = drive(f.fetch(1)).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        assert_eq!(failure.stage, Stage::BodyComplete);
        let attempt = failure.evidence.decisive_attempt().unwrap();
        let Some(Receipt::Headers(head)) = &attempt.metadata else {
            panic!("expected an accepted head");
        };
        assert_eq!(head.target().as_str(), URL);
        assert_eq!(head.scope(), f.client.scope());
        assert!(!format!("{failure:#?} {head:?} {:?}", head.scope()).contains(MARKER));
        heads.push(head.clone());
    }
    for (i, head) in heads.iter().enumerate() {
        for other in heads.iter().skip(i + 1) {
            assert_ne!(other.scope(), head.scope());
        }
    }
}

#[test]
fn optional_endpoint_refreshes_and_escaped_profile_limits() {
    let f = Fixture::new(FramingPolicy::NormalizedHttp1);
    let cases = directory_cases::cases("https://ca.example");
    for case in &cases {
        f.script.push(Message {
            body: case.body.clone(),
            ..Message::directory("o")
        });
        let result = drive(f.fetch(case.id));
        case.check(result, &f.client.cached_directory().unwrap().unwrap());
    }
    assert_eq!(f.script.counts(), (cases.len(), cases.len()));
}
