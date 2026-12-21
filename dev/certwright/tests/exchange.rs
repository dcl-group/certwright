//! Public journal adapter and one-slot tests. Synthetic discoveries use RFC 8555 §§6.6 and 7.1.1.
//! Status holds follow RFC 6585 §4, RFC 9110 §§10.2.3 and 15.6.4 and design §4.4.
#![cfg(test)]

use std::{
    collections::VecDeque,
    future::{pending, poll_fn, ready},
    pin::{Pin, pin},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    AttemptId, BodyBytes, BodyLimits, Certainty, Client, Clock, CloseRequest, CorrelationToken,
    Deferral, DirectorySnapshot, DirectoryUrl, Dispatch, DispatchRequest, Dispatched, FailureKind,
    FramingPolicy, JournalId, Limits, NeverCancel, Observation, ObservationKind, Observer,
    OperationContext, OperationId, Outcome, ProductVersion, ProviderId, Receipt, Received,
    RoutingPolicy, Scope, Settlement, Stage, Transport, TransportIdentity, UnsentProof,
    VolatileObserver,
};

#[path = "exchange/either.rs"]
mod either;

const SECOND: Duration = Duration::from_secs(1);
const MARKER: &str = "private-marker";
const DIRECTORY: &[u8] = br#"{
    "newNonce":"https://ca.example/n","newAccount":"https://ca.example/a",
    "newOrder":"https://ca.example/o"
}"#;
const RATE: &[u8] =
    br#"{"type":"urn:ietf:params:acme:error:rateLimited","detail":"private-marker"}"#;

fn scope() -> Scope {
    let limits = Limits::new(SECOND, SECOND).unwrap();
    let url = DirectoryUrl::new("https://ca.example/dir?private-marker", &limits).unwrap();
    Scope::new(ProviderId::new([1; 16]).unwrap(), 9, url)
}

fn journal() -> JournalId {
    JournalId::new([2; 16]).unwrap()
}

fn deferred(seconds: u64) -> FailureKind {
    FailureKind::Deferred(Deferral::new(Duration::from_secs(seconds)).unwrap())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Pause {
    None,
    Head,
    Body,
    LostBody,
}

#[derive(Clone, Copy)]
struct Reply {
    pause: Pause,
    status: u16,
    retry: Option<&'static [u8]>,
    body: &'static [u8],
    length: Option<&'static [u8]>,
    repeated: bool,
}

impl Reply {
    const OK: Self = Self {
        pause: Pause::None,
        status: 200,
        retry: None,
        body: DIRECTORY,
        length: None,
        repeated: false,
    };

    fn limit(status: u16, retry: Option<&'static [u8]>) -> Self {
        Self {
            status,
            retry,
            body: RATE,
            ..Self::OK
        }
    }
}

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<Reply>>,
    starts: AtomicUsize,
    reads: AtomicUsize,
    released: AtomicBool,
    waiter: Mutex<Option<Waker>>,
    now: AtomicU64,
    utc: AtomicU64,
}

impl Script {
    fn push(&self, reply: Reply) {
        self.replies.lock().unwrap().push_back(reply);
    }

    async fn pause(&self) {
        poll_fn(|cx| {
            let mut slot = self.waiter.lock().unwrap();
            if self.released.load(SeqCst) {
                Poll::Ready(())
            } else {
                *slot = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }

    fn release(&self) {
        self.released.store(true, SeqCst);
        let waiter = self.waiter.lock().unwrap().take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    fn counts(&self) -> (usize, usize) {
        (self.starts.load(SeqCst), self.reads.load(SeqCst))
    }
}

struct Frozen<'a>(&'a Script);

impl Clock for Frozen<'_> {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(self.0.utc.load(SeqCst)))
            .unwrap()
    }

    fn now(&self) -> Duration {
        Duration::from_secs(self.0.now.load(SeqCst))
    }

    // These tests change the frozen clock only between completed calls.
    async fn sleep_until(&self, at: Duration) {
        if at > self.now() {
            pending::<()>().await;
        }
    }
}

struct Wire<'a>(&'a Script);

impl Transport for Wire<'_> {
    type Body = Reply;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        routing.scope() == &scope()
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Reply>> {
        request.check()?;
        self.0.starts.fetch_add(1, SeqCst);
        let reply = self
            .0
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(AdapterError::Failed)?;
        if reply.pause == Pause::Head {
            self.0.pause().await;
        }
        let media = if reply.status == 200 {
            b"application/json".as_slice()
        } else {
            b"application/problem+json"
        };
        let mut fields = vec![("Content-Type", media)];
        if let Some(value) = reply.retry {
            fields.push(("Retry-After", value));
        }
        if let Some(value) = reply.length {
            fields.push(("Content-Length", value));
            if reply.repeated {
                fields.push(("Content-Length", value));
            }
        }
        let target = request.target().clone();
        request.respond(&target, reply.status, fields, reply)
    }

    async fn read(&self, body: Reply, limits: BodyLimits) -> AdapterResult<BodyBytes> {
        self.0.reads.fetch_add(1, SeqCst);
        if body.pause == Pause::Body {
            self.0.pause().await;
        } else if body.pause == Pause::LostBody {
            return Err(AdapterError::Failed);
        }
        limits.finish(body.body.to_vec())
    }
}

type TestClient<'a, O> = Client<Wire<'a>, O, Frozen<'a>>;

fn client<O: Observer>(script: &Script, observer: O, slots: usize) -> TestClient<'_, O> {
    let limits = Limits::new(SECOND, SECOND)
        .unwrap()
        .with_concurrency(slots)
        .unwrap();
    Client::new(
        Wire(script),
        observer,
        Frozen(script),
        limits,
        RoutingPolicy::new(scope()),
        TransportIdentity::new(ProductVersion::new("memory/1").unwrap(), None),
    )
}

fn volatile(script: &Script, slots: usize) -> TestClient<'_, VolatileObserver> {
    client(script, VolatileObserver::new(journal(), scope()), slots)
}

async fn fetch<T: Transport, O: Observer, C: Clock, K: Send + Sync>(
    client: &Client<T, O, C, K>,
    id: u128,
) -> Outcome<DirectorySnapshot> {
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new(id.to_be_bytes()).unwrap(),
        correlation: &CorrelationToken::new(MARKER).unwrap(),
        deadline: client
            .deadline_after(client.limits().exchange_timeout())
            .unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: SECOND,
    };
    client.directory(&op, client.scope().directory()).await
}

fn poll<F: Future + Send>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn drive<F: Future + Send>(future: F) -> F::Output {
    let Poll::Ready(result) = poll(pin!(future)) else {
        panic!("unexpected wait");
    };
    result
}

#[test]
#[cfg(feature = "aws-lc-rs")]
fn attaching_a_provider_preserves_deadlines_directory_and_debits() {
    use certwright::{AwsLcCrypto, Crypto as _};

    let script = Script::default();
    let client = volatile(&script, 1);
    let deadline = client.deadline_after(SECOND).unwrap();
    script.push(Reply::OK);
    let first = drive(fetch(&client, 1)).unwrap().value;
    let client = client.with_crypto(AwsLcCrypto);
    assert_eq!(client.remaining(&deadline).unwrap(), SECOND);
    assert_eq!(client.limits().concurrency(), 1);
    assert!(client.crypto().sha256(b"local").is_ok());
    let saved = client.cached_directory().unwrap().unwrap();
    assert_eq!(saved.endpoint_revision(), first.endpoint_revision());
    assert_eq!(saved.scope(), first.scope());
    let duplicate = drive(fetch(&client, 1)).unwrap_err();
    assert_eq!(duplicate.kind, FailureKind::PolicyDenied);
    script.push(Reply::OK);
    assert!(drive(fetch(&client, 2)).is_ok());
    assert_eq!(script.starts.load(SeqCst), 2);
}

#[test]
fn the_volatile_journal_rejects_reuse_foreign_scopes_and_history_exhaustion() {
    let script = Script::default();
    let f = volatile(&script, 1);
    let mut previous = None;
    for id in 1_u128..=1_024 {
        script.push(Reply::OK);
        let result = drive(fetch(&f, id)).unwrap();
        assert_eq!(result.evidence.journal, Some(journal()));
        let attempt = result.evidence.decisive_attempt().unwrap();
        assert_ne!(Some(attempt.id), previous);
        assert!(attempt.dispatched() && attempt.settled);
        previous = Some(attempt.id);
        if id == 1 {
            let failure = drive(fetch(&f, id)).unwrap_err();
            assert_eq!(failure.kind, FailureKind::PolicyDenied);
            assert!(failure.evidence.attempts.is_empty());
        }
    }
    let failure = drive(fetch(&f, 1_025)).unwrap_err();
    assert_eq!(failure.kind, FailureKind::BudgetExhausted);
    assert!(failure.evidence.attempts.is_empty());

    let old = Scope::new(scope().provider(), 8, scope().directory().clone());
    let other = client(&script, VolatileObserver::new(journal(), old), 1);
    let failure = drive(fetch(&other, 1)).unwrap_err();
    assert_eq!(failure.kind, FailureKind::PolicyDenied);
    assert!(failure.evidence.attempts.is_empty());
    assert_eq!(script.counts(), (1_024, 1_024));
}

#[test]
fn failed_problem_reads_block_later_intents_but_complete_invalid_json_does_not() {
    // RFC 8555 §6.6 and design §10.2. Separate incomplete reads, a refused grant and
    // invalid JSON delivered in full. An interrupted success cannot conceal a problem.
    for (status, pause, length, reads, block) in [
        (403, Pause::LostBody, None, 1, true),
        (403, Pause::None, Some(b"20".as_slice()), 1, true),
        (403, Pause::None, Some(b"65537"), 0, false),
        (403, Pause::None, None, 1, false),
        (200, Pause::LostBody, None, 1, false),
    ] {
        let script = Script::default();
        script.push(Reply {
            status,
            pause,
            length,
            body: b"{",
            ..Reply::OK
        });
        script.push(Reply::OK);
        let f = volatile(&script, 1);
        let failure = drive(fetch(&f, 1)).unwrap_err();
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.headers_recorded && a.settled && !a.body_limit_recorded);
        assert!(failure.problem.is_none());
        assert_eq!(script.counts(), (1, reads));
        let next = drive(fetch(&f, 2));
        if block {
            assert_eq!(next.unwrap_err().kind, FailureKind::PolicyDenied);
            assert_eq!(script.counts(), (1, reads));
        } else {
            next.unwrap();
            assert_eq!(script.counts(), (2, reads + 1));
        }
    }
}

#[test]
fn reversed_holds_use_the_maximum_monotonic_deadline_independent_of_wall_clock_changes() {
    for (first, second) in [(b"11", b"30"), (b"30", b"11")] {
        let script = Script::default();
        script.push(Reply {
            pause: Pause::Head,
            ..Reply::limit(429, Some(first))
        });
        script.push(Reply::limit(503, Some(second)));
        script.push(Reply::OK);
        let f = volatile(&script, 2);
        let mut slow = pin!(fetch(&f, 1));
        assert!(poll(slow.as_mut()).is_pending());
        assert_eq!(
            drive(fetch(&f, 2)).unwrap_err().kind,
            FailureKind::RateLimited
        );
        script.release();
        assert_eq!(drive(slow).unwrap_err().kind, FailureKind::RateLimited);
        assert_eq!(script.counts(), (2, 2));
        script.utc.store(1_000_000, SeqCst);
        assert_eq!(drive(fetch(&f, 3)).unwrap_err().kind, deferred(30));
        script.now.store(29, SeqCst);
        assert_eq!(drive(fetch(&f, 4)).unwrap_err().kind, deferred(1));
        assert_eq!(script.counts(), (2, 2));
        script.now.store(30, SeqCst);
        script.utc.store(0, SeqCst);
        let next = drive(fetch(&f, 5)).unwrap();
        assert_eq!(next.value.endpoint_revision(), 1);
        assert_eq!(script.counts(), (3, 3));
    }
}

#[test]
fn one_slot_revalidates_a_queued_permit_after_a_body_or_header_hold() {
    for reply in [
        Reply::limit(403, Some(b"20")),
        Reply {
            length: Some(b"4096"),
            ..Reply::limit(429, Some(b"20"))
        },
        Reply {
            repeated: true,
            length: Some(b"2"),
            ..Reply::limit(503, Some(b"20"))
        },
    ] {
        let script = Script::default();
        script.push(Reply {
            pause: Pause::Head,
            ..reply
        });
        script.push(Reply::OK);
        let f = volatile(&script, 1);
        let mut first = pin!(fetch(&f, 1));
        let mut queued = pin!(fetch(&f, 2));
        assert!(poll(first.as_mut()).is_pending());
        assert!(poll(queued.as_mut()).is_pending());
        assert_eq!(script.counts(), (1, 0));
        script.release();
        let observed = drive(first).unwrap_err();
        let a = observed.evidence.decisive_attempt().unwrap();
        assert!(a.headers_recorded && a.settled);
        assert_eq!(a.body_limit_recorded, reply.status == 403);
        assert_eq!(
            matches!(a.metadata, Some(Receipt::FramingRefused(_))),
            reply.repeated
        );
        let denied = drive(queued).unwrap_err();
        assert_eq!((denied.kind, denied.stage), (deferred(20), Stage::Admitted));
        let b = denied.evidence.decisive_attempt().unwrap();
        assert_ne!(a.id, b.id);
        assert!(!b.dispatched() && !b.handed_off() && !b.settled);
        assert_eq!(script.counts(), (1, usize::from(!reply.repeated)));
        script.now.store(20, SeqCst);
        let fresh = drive(fetch(&f, 3)).unwrap();
        assert_ne!(fresh.evidence.decisive, Some(b.id));
        assert_eq!(script.starts.load(SeqCst), 2);
    }
}

#[test]
fn absent_invalid_or_overflowed_advice_blocks_instead_of_granting_a_zero_delay() {
    for advice in [None, Some(b"-1".as_slice()), Some(b"18446744073709551616")] {
        for status in [403, 429, 503] {
            let script = Script::default();
            script.push(Reply::limit(status, advice));
            let f = volatile(&script, 1);
            let failure = drive(fetch(&f, 1)).unwrap_err();
            assert_eq!(failure.kind, FailureKind::RateLimited);
            script.now.store(1_000_000, SeqCst);
            let next = drive(fetch(&f, 2)).unwrap_err();
            assert_eq!(
                (next.kind, next.stage),
                (FailureKind::PolicyDenied, Stage::Allocated)
            );
            assert_eq!(script.counts(), (1, 1));
        }
    }
    let script = Script::default();
    script.push(Reply::limit(429, Some(b"0")));
    script.push(Reply::OK);
    let f = volatile(&script, 1);
    assert_eq!(
        drive(fetch(&f, 1)).unwrap_err().kind,
        FailureKind::RateLimited
    );
    assert!(drive(fetch(&f, 2)).is_ok());
    assert_eq!(script.counts(), (2, 2));
}

#[test]
fn dropping_an_active_dispatch_blocks_an_already_admitted_waiter_and_later_intents() {
    for pause in [Pause::Head, Pause::Body] {
        let script = Script::default();
        script.push(Reply { pause, ..Reply::OK });
        let f = volatile(&script, 1);
        let mut abandoned = Box::pin(fetch(&f, 1));
        let mut waiting = pin!(fetch(&f, 2));
        assert!(poll(abandoned.as_mut()).is_pending());
        assert!(poll(waiting.as_mut()).is_pending());
        drop(abandoned);
        let failure = drive(waiting).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage),
            (FailureKind::PolicyDenied, Stage::Admitted)
        );
        assert_eq!(failure.effect, Certainty::NotApplicable);
        let later = drive(fetch(&f, 3)).unwrap_err();
        assert_eq!(
            (later.kind, later.stage),
            (FailureKind::PolicyDenied, Stage::Allocated)
        );
        assert_eq!(script.counts(), (1, usize::from(pause == Pause::Body)));
    }
}

#[test]
fn dropping_a_queued_permit_cannot_steal_a_slot_or_start_transport_later() {
    let script = Script::default();
    script.push(Reply {
        pause: Pause::Body,
        ..Reply::OK
    });
    script.push(Reply::OK);
    let f = volatile(&script, 1);
    let mut active = pin!(fetch(&f, 1));
    let mut stopped = Box::pin(fetch(&f, 2));
    let mut waiting = pin!(fetch(&f, 3));
    assert!(poll(active.as_mut()).is_pending());
    assert!(poll(stopped.as_mut()).is_pending());
    assert!(poll(waiting.as_mut()).is_pending());
    drop(stopped);
    script.release();
    let first = drive(active).unwrap();
    let next = drive(waiting).unwrap();
    assert_ne!(first.evidence.decisive, next.evidence.decisive);
    assert_eq!(
        drive(fetch(&f, 2)).unwrap_err().kind,
        FailureKind::PolicyDenied
    );
    assert_eq!(script.counts(), (2, 2));
}

// A deliberately incorrect adapter holds on to a reply and substitutes it into the next call.
// Every visible field can match. Only a fresh per-call identity distinguishes the requests.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Swap {
    Allocation,
    Receipt,
    DispatchProof,
    CloseProof,
    ProofReason,
}

struct Crossed<'a> {
    swap: Swap,
    allocation: Mutex<Option<Allocation>>,
    dispatch: Mutex<Option<Dispatch>>,
    proof: Mutex<Option<UnsentProof>>,
    callbacks: &'a AtomicUsize,
}

fn exchange_reply<T>(cell: &Mutex<Option<T>>, current: T) -> AdapterResult<T> {
    cell.lock()
        .unwrap()
        .replace(current)
        .ok_or(AdapterError::Failed)
}

fn redacted(value: &impl std::fmt::Debug) {
    assert!(!format!("{value:?} {value:#?}").contains(MARKER));
}

impl Observer for Crossed<'_> {
    fn namespace(&self) -> JournalId {
        journal()
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        redacted(&request);
        let allocation = request.allocated(AttemptId::new([1; 16]).unwrap());
        redacted(&allocation);
        ready(if self.swap == Swap::Allocation {
            exchange_reply(&self.allocation, allocation)
        } else {
            Ok(allocation)
        })
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        redacted(&request);
        redacted(request.plan());
        assert_eq!(request.plan().scope(), &scope());
        assert_eq!(request.plan().target(), scope().directory().target());
        assert_eq!(request.plan().correlation().as_str(), MARKER);
        let decision = if self.swap == Swap::CloseProof {
            Admission::Deny
        } else {
            request.grant()
        };
        redacted(&decision);
        ready(Ok(decision))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        redacted(&request);
        let response = match self.swap {
            Swap::Receipt => request.record(1_024),
            Swap::DispatchProof => request.deny(),
            Swap::ProofReason => {
                let Dispatch::Unsent(_, proof) = request.exhausted() else {
                    panic!("expected fence");
                };
                return ready(Ok(Dispatch::Unsent(FailureKind::PolicyDenied, proof)));
            }
            _ => panic!("dispatch after invalid allocation or admission"),
        };
        redacted(&response);
        ready(exchange_reply(&self.dispatch, response))
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        redacted(&request);
        assert!(self.swap == Swap::CloseProof);
        assert_eq!(request.reason(), FailureKind::PolicyDenied);
        let proof = request.closed();
        redacted(&proof);
        ready(exchange_reply(&self.proof, proof))
    }

    fn observe(&self, _: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        self.callbacks.fetch_add(1, SeqCst);
        ready(Err(AdapterError::Failed))
    }

    fn settle(&self, _: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        self.callbacks.fetch_add(1, SeqCst);
        ready(Err(AdapterError::Failed))
    }
}

#[test]
fn matching_ids_do_not_authorize_a_foreign_allocation_receipt_or_fence() {
    for swap in [
        Swap::Allocation,
        Swap::Receipt,
        Swap::DispatchProof,
        Swap::CloseProof,
        Swap::ProofReason,
    ] {
        let script = Script::default();
        let callbacks = AtomicUsize::new(0);
        let store = Crossed {
            swap,
            allocation: Mutex::default(),
            dispatch: Mutex::default(),
            proof: Mutex::default(),
            callbacks: &callbacks,
        };
        let f = client(&script, store, 1);
        for _ in 0..2 {
            let failure = drive(fetch(&f, 1)).unwrap_err();
            assert_eq!(failure.kind, FailureKind::Observer);
            assert_eq!(failure.effect, Certainty::NotApplicable);
            assert_eq!(
                failure.stage,
                match swap {
                    Swap::Allocation => Stage::Local,
                    Swap::CloseProof => Stage::Allocated,
                    _ => Stage::Admitted,
                }
            );
            assert!(
                failure
                    .evidence
                    .attempts
                    .iter()
                    .all(|a| !a.dispatched() && !a.settled)
            );
            assert!(f.cached_directory().unwrap().is_none());
        }
        assert_eq!(script.counts(), (0, 0));
        assert_eq!(callbacks.load(SeqCst), 0);
    }
}

// A contended volatile debit yields and requests another poll. Require an actual
// wakeup and preserve the time bound even if another worker keeps making progress.
fn drive_contended<F: Future + Send>(future: F) -> F::Output {
    struct Resume(SyncSender<()>);

    impl Wake for Resume {
        fn wake(self: Arc<Self>) {
            let _queued = self.0.try_send(());
        }
    }

    let (wake, ready) = sync_channel(1);
    let waker = Waker::from(Arc::new(Resume(wake)));
    let mut future = pin!(future);
    let start = std::time::Instant::now();
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        let remaining = Duration::from_secs(10)
            .checked_sub(start.elapsed())
            .unwrap();
        ready.recv_timeout(remaining).unwrap();
    }
}

#[test]
fn concurrent_callers_with_one_operation_id_share_one_debit() {
    let script = Script::default();
    script.push(Reply::OK);
    let f = volatile(&script, 4);
    let barrier = Barrier::new(8);
    let results = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    drive_contended(fetch(&f, 1))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for failure in results.into_iter().filter_map(Result::err) {
        assert_eq!(failure.kind, FailureKind::PolicyDenied);
        assert!(failure.evidence.attempts.is_empty());
    }
    assert_eq!(script.counts(), (1, 1));
}

// Exercise delegation through the public trait. The adapter can lose a reply after recording
// a fact, or fail before writing settlement. The next operation must encounter the fence.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Lost {
    None,
    Dispatch,
    Headers,
    DelayedHeaders,
    BodyLimit,
    Settlement,
}

struct Journal<'a> {
    storage: &'a VolatileObserver,
    lost: Lost,
}

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        self.storage.namespace()
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        self.storage.allocate(request)
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        self.storage.admit(request)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let response = self.storage.dispatch(request).await?;
        if self.lost == Lost::Dispatch {
            return Err(AdapterError::Failed);
        }
        Ok(response)
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        self.storage.close_unsent(request)
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        redacted(&event);
        let kind = event.kind();
        self.storage.observe(event).await?;
        if self.lost == Lost::DelayedHeaders && kind == ObservationKind::Headers {
            // Return the acknowledgment on the next poll, after the test checks ownership.
            let mut delayed = false;
            poll_fn(|cx| {
                if delayed {
                    return Poll::Ready(());
                }
                delayed = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
        }
        if matches!(
            (self.lost, kind),
            (Lost::Headers, ObservationKind::Headers)
                | (Lost::BodyLimit, ObservationKind::BodyLimit)
        ) {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        redacted(&settlement);
        if self.lost == Lost::Settlement {
            return Err(AdapterError::Failed);
        }
        self.storage.settle(settlement).await
    }
}

#[test]
fn uncertain_commits_block_later_work_and_never_publish_the_discovery() {
    for lost in [
        Lost::Dispatch,
        Lost::Headers,
        Lost::BodyLimit,
        Lost::Settlement,
    ] {
        let script = Script::default();
        script.push(if lost == Lost::BodyLimit {
            Reply::limit(403, Some(b"0"))
        } else {
            Reply::OK
        });
        let storage = VolatileObserver::new(journal(), scope());
        let f = client(
            &script,
            Journal {
                storage: &storage,
                lost,
            },
            1,
        );
        let failure = drive(fetch(&f, 1)).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::Observer, Certainty::NotApplicable)
        );
        let a = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(a.dispatched(), lost != Lost::Dispatch);
        assert_eq!(a.handed_off(), lost != Lost::Dispatch);
        assert_eq!(
            a.headers_recorded,
            matches!(lost, Lost::BodyLimit | Lost::Settlement)
        );
        assert_eq!(a.settled, matches!(lost, Lost::Headers | Lost::BodyLimit));
        assert!(!a.body_limit_recorded);
        assert!(f.cached_directory().unwrap().is_none());
        let blocked = drive(fetch(&f, 2)).unwrap_err();
        assert_eq!(
            (blocked.kind, blocked.stage),
            (FailureKind::PolicyDenied, Stage::Allocated)
        );
        assert_eq!(
            script.counts(),
            (
                usize::from(lost != Lost::Dispatch),
                usize::from(matches!(lost, Lost::BodyLimit | Lost::Settlement)),
            )
        );
    }
}

#[test]
fn forwarding_a_volatile_journal_cannot_mix_identical_ticks_from_different_clients() {
    let script = Script::default();
    let storage = VolatileObserver::new(journal(), scope());
    let first = client(
        &script,
        Journal {
            storage: &storage,
            lost: Lost::None,
        },
        1,
    );
    let other = client(
        &script,
        Journal {
            storage: &storage,
            lost: Lost::None,
        },
        1,
    );
    script.push(Reply::limit(429, Some(b"12")));
    assert_eq!(
        drive(fetch(&first, 1)).unwrap_err().kind,
        FailureKind::RateLimited
    );
    let failure = drive(fetch(&other, 2)).unwrap_err();
    assert_eq!(
        (failure.kind, failure.stage),
        (FailureKind::Observer, Stage::Allocated)
    );
    assert_eq!(drive(fetch(&first, 3)).unwrap_err().kind, deferred(12));
    assert_eq!(script.counts(), (1, 1));
}

// Force the queued worker to decide inside the active worker's slot destructor, before the
// outer operation future releases its plan. The timeout bounds test failure, never ordering.
struct ImmediateWake {
    run: SyncSender<()>,
    finished: Mutex<Receiver<()>>,
}

impl Wake for ImmediateWake {
    fn wake(self: Arc<Self>) {
        self.run.send(()).unwrap();
        self.finished
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
    }
}

#[test]
fn an_immediately_woken_worker_sees_the_abandoned_debit_during_drop() {
    let script = Script::default();
    script.push(Reply {
        pause: Pause::Body,
        ..Reply::OK
    });
    script.push(Reply::OK);
    let f = volatile(&script, 1);
    let mut active = Box::pin(fetch(&f, 1));
    let mut queued = Box::pin(fetch(&f, 2));
    assert!(poll(active.as_mut()).is_pending());
    let (run, awakened) = sync_channel(1);
    let (done, finished) = sync_channel(1);
    let waker = Waker::from(Arc::new(ImmediateWake {
        run,
        finished: Mutex::new(finished),
    }));
    assert!(
        queued
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let failure = thread::scope(|scope| {
        let waiter = scope.spawn(move || {
            awakened.recv_timeout(Duration::from_secs(10)).unwrap();
            let result = drive(queued);
            done.send(()).unwrap();
            result
        });
        drop(active);
        waiter.join().unwrap().unwrap_err()
    });
    assert_eq!(
        (failure.kind, failure.stage),
        (FailureKind::PolicyDenied, Stage::Admitted)
    );
    assert_eq!(script.counts(), (1, 1));
}

#[test]
fn stopping_as_a_problem_becomes_ready_fences_an_unobserved_hold() {
    struct Stop<'a>(&'a AtomicBool);

    impl certwright::CancelSignal for Stop<'_> {
        fn is_cancelled(&self) -> bool {
            self.0.load(SeqCst)
        }

        // The script's shared release wakes the body and cancellation together.
        fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
            if self.is_cancelled() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    for cancel in [false, true] {
        for status in [200, 403, 429, 503] {
            let script = Script::default();
            let reply = if status == 200 {
                Reply::OK
            } else {
                Reply::limit(status, Some(b"20"))
            };
            script.push(Reply {
                pause: Pause::Body,
                ..reply
            });
            script.push(Reply::OK);
            let f = volatile(&script, 1);
            let stopped = AtomicBool::new(false);
            let op = OperationContext {
                scope: f.scope(),
                operation: OperationId::new([1; 16]).unwrap(),
                correlation: &CorrelationToken::new(MARKER).unwrap(),
                deadline: f.deadline_after(SECOND).unwrap(),
                cancellation: &Stop(&stopped),
                attempt_limit: 1,
                commit_timeout: SECOND,
            };
            let mut work = pin!(f.directory(&op, f.scope().directory()));
            assert!(poll(work.as_mut()).is_pending());
            assert_eq!(script.counts(), (1, 1));
            if cancel {
                stopped.store(true, SeqCst);
            } else {
                script.now.store(1, SeqCst);
            }
            script.release();
            let err = drive(work).unwrap_err();
            assert_eq!(
                err.kind,
                if cancel {
                    FailureKind::Cancelled
                } else {
                    FailureKind::Deadline
                }
            );
            let attempt = err.evidence.decisive_attempt().unwrap();
            assert!(attempt.headers_recorded && attempt.settled);
            assert!(!attempt.body_limit_recorded);
            assert_eq!(attempt.body_bytes, None);
            assert!(err.problem.is_none());
            let next = drive(fetch(&f, 2));
            match status {
                200 => {
                    assert!(next.is_ok());
                    assert_eq!(script.counts(), (2, 2));
                }
                403 => {
                    assert_eq!(next.unwrap_err().kind, FailureKind::PolicyDenied);
                    assert_eq!(script.counts(), (1, 1));
                }
                _ => {
                    assert_eq!(
                        next.unwrap_err().kind,
                        deferred(if cancel { 20 } else { 19 })
                    );
                    assert_eq!(script.counts(), (1, 1));
                }
            }
        }
    }
}
