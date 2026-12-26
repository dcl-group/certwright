//! Deterministic exchange barriers from design §§4.1, 4.4, 10.2 and 15.2.
//! The private POST is only an opaque possible write. It never uses a signer or a socket.

use std::{
    collections::HashMap,
    future::poll_fn,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use crate::{
    AdapterError, AdapterResult, AttemptId, BodyBytes, BodyLimits, CancelSignal, Certainty, Client,
    Clock, CorrelationToken, Deferral, DirectoryUrl, Dispatched, FailureKind, FramingPolicy,
    JournalId, Limits, Method, OperationContext, OperationId, Outcome, ProductVersion, ProviderId,
    Purpose, Receipt, Received, RoutingPolicy, Scope, Stage, Transport, TransportIdentity,
    transport::RequestSpec,
};

use super::{
    Admission, AdmissionRequest, Allocation, AllocationRequest, CloseRequest, Conditions, Dispatch,
    DispatchRequest, Observation, ObservationKind, Observer, Plan, Settlement, UnsentProof,
    execute,
};

mod auxiliary;
mod cuts;
mod reservations;
mod responses;
mod signing;

const SECOND: Duration = Duration::from_secs(1);
const COMMIT: Duration = Duration::from_secs(5);
const EXCHANGE: Duration = Duration::from_secs(20);
const OPERATION: Duration = Duration::from_secs(40);
const SECRET: &str = "private-marker";
// RFC 8555 §7.1.1. These exact local URLs form one executable endpoint revision.
const ENDPOINTS: &[u8] = br#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account",
    "newOrder":"https://ca.example/order"
}"#;
const TARGET: &str = "https://ca.example/directory?x=%2f&x=%2F&private-marker";
const OPAQUE: &[u8] = b"private-marker-opaque-input";
const COMPLETE: &[u8] = br#"{"test":true}"#;
// RFC 8555 §§6.6 and 6.7. The synthetic 403 must operate independently of header holds.
const RATE: &[u8] =
    br#"{"type":"urn:ietf:params:acme:error:rateLimited","status":403,"detail":"private-marker"}"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Transaction {
    Allocate,
    Admit,
    Dispatch,
    Close,
    Headers,
    Refusal,
    BodyLimit,
    Rejected,
    Settle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Before(Transaction),
    Committed(Transaction),
    Acknowledged(Transaction),
    Debit,
    Fence,
    Start,
    #[cfg(feature = "https")]
    TlsShutdown,
    Write,
    Head,
    Body,
    Delivered,
    DriverDropped,
    Hold,
    NoHandoff,
}

#[derive(Clone, Copy, Debug, Default)]
enum Policy {
    #[default]
    Grant,
    ExpireAfter(Duration),
    Deny,
    Defer,
    DeferDispatch,
    Exhausted,
    Allowance(usize),
    #[cfg(feature = "https")]
    TlsProbe,
}

#[derive(Clone, Copy)]
struct Reply {
    status: u16,
    fields: &'static [(&'static str, &'static [u8])],
    bytes: &'static [u8],
    refuse: bool,
}

impl Reply {
    const OK: Self = Self {
        status: 200,
        fields: &[("content-type", b"application/json")],
        bytes: COMPLETE,
        refuse: false,
    };

    const PROBLEM: Self = Self {
        status: 403,
        fields: &[
            ("content-type", b"application/problem+json"),
            ("retry-after", b"17"),
        ],
        bytes: RATE,
        refuse: false,
    };

    const REFUSED: Self = Self {
        status: 503,
        refuse: true,
        ..Self::OK
    };
}

impl Default for Reply {
    fn default() -> Self {
        Self::OK
    }
}

#[derive(Default)]
struct Script {
    policy: Policy,
    reply: Reply,
    pause: Option<Event>,
    fail: Option<Event>,
    stop: Option<Event>,
    timeout: Option<Duration>,
    error_limit: Option<usize>,
    allocation_refusal: Option<AdapterError>,
    delivery_time: Option<Duration>,
    stricter_adapter: bool,
    pause_commits: bool,
}

type ClockAction = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Control {
    next_sample: Mutex<Option<ClockAction>>,
    script: Script,
    trace: Mutex<Vec<Event>>,
    gate: Mutex<Option<Waker>>,
    open: AtomicBool,
    stopped: AtomicBool,
    signal: Mutex<Option<Waker>>,
    seconds: AtomicU64,
    utc_reads: AtomicUsize,
    next_alarm: AtomicUsize,
    alarms: Mutex<HashMap<usize, (Duration, Waker)>>,
    stale: AtomicBool,
    unsupported: AtomicBool,
    grant: AtomicUsize,
    settlement: Mutex<Option<(Stage, Certainty, Option<FailureKind>)>>,
}

impl Control {
    fn trace(&self) -> Vec<Event> {
        self.trace.lock().unwrap().clone()
    }

    fn count(&self, event: Event) -> usize {
        self.trace
            .lock()
            .unwrap()
            .iter()
            .filter(|e| **e == event)
            .count()
    }

    fn mark(&self, event: Event) {
        self.trace.lock().unwrap().push(event);
    }

    async fn at(&self, event: Event) -> AdapterResult<()> {
        self.mark(event);
        let pause_commit = self.script.pause_commits && matches!(event, Event::Before(_));
        if pause_commit {
            self.open.store(false, SeqCst);
        }
        if pause_commit || self.script.pause == Some(event) {
            self.wait_for_release().await;
        }
        if self.script.stop == Some(event) {
            self.cancel();
        }
        if self.script.fail == Some(event) {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }

    async fn commit(&self, tx: Transaction) -> AdapterResult<()> {
        self.at(Event::Committed(tx)).await?;
        self.mark(Event::Acknowledged(tx));
        Ok(())
    }

    async fn wait_for_release(&self) {
        poll_fn(|cx| {
            let mut gate = self.gate.lock().unwrap();
            if self.open.load(SeqCst) {
                Poll::Ready(())
            } else {
                *gate = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }

    fn release(&self) {
        self.open.store(true, SeqCst);
        let waiter = self.gate.lock().unwrap().take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    fn cancel(&self) {
        self.stopped.store(true, SeqCst);
        let waiter = self.signal.lock().unwrap().take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    fn advance_to(&self, at: Duration) {
        assert!(self.seconds.swap(at.as_secs(), SeqCst) <= at.as_secs());
        let due: Vec<_> = self
            .alarms
            .lock()
            .unwrap()
            .extract_if(|_, (time, _)| *time <= at)
            .collect();
        for (_, (_, waker)) in due {
            waker.wake();
        }
    }
}

impl CancelSignal for Control {
    fn is_cancelled(&self) -> bool {
        self.stopped.load(SeqCst)
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut slot = self.signal.lock().unwrap();
        if self.is_cancelled() {
            return Poll::Ready(());
        }
        *slot = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct Timer<'a> {
    control: &'a Control,
    id: usize,
    at: Duration,
}

impl Future for Timer<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut alarms = self.control.alarms.lock().unwrap();
        if Duration::from_secs(self.control.seconds.load(SeqCst)) >= self.at {
            return Poll::Ready(());
        }
        alarms.insert(self.id, (self.at, cx.waker().clone()));
        Poll::Pending
    }
}

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        self.control.alarms.lock().unwrap().remove(&self.id);
    }
}

struct ManualClock(Arc<Control>);

impl Clock for ManualClock {
    fn utc(&self) -> SystemTime {
        self.0.utc_reads.fetch_add(1, SeqCst);
        SystemTime::UNIX_EPOCH.checked_add(self.now()).unwrap()
    }

    fn now(&self) -> Duration {
        let action = self.0.next_sample.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
        Duration::from_secs(self.0.seconds.load(SeqCst))
    }

    fn sleep_until(&self, at: Duration) -> impl Future<Output = ()> + Send {
        Timer {
            control: &self.0,
            id: self.0.next_alarm.fetch_add(1, SeqCst),
            at,
        }
    }
}

struct Store(Arc<Control>);

fn delay() -> Deferral {
    Deferral::new(Duration::from_secs(13)).unwrap()
}

fn check_plan(plan: &Plan) {
    assert_eq!(plan.attempt(), AttemptId::new([2; 16]).unwrap());
    assert_eq!(plan.operation(), OperationId::new([3; 16]).unwrap());
    assert_eq!(plan.journal(), JournalId::new([1; 16]).unwrap());
    assert_eq!(plan.scope().generation(), 7);
    assert_eq!(plan.correlation().as_str(), SECRET);
    assert_eq!(plan.target().as_str(), TARGET);
    assert_eq!(plan.attempt_limit(), 1);
    assert!(!format!("{plan:#?}").contains(SECRET));
}

impl Observer for Store {
    fn namespace(&self) -> JournalId {
        JournalId::new([1; 16]).unwrap()
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        self.0.at(Event::Before(Transaction::Allocate)).await?;
        assert_eq!(request.journal(), self.namespace());
        assert_eq!(request.scope().generation(), 7);
        assert_eq!(request.attempt_limit(), 1);
        assert_eq!(request.operation(), OperationId::new([3; 16]).unwrap());
        assert_eq!(self.0.count(Event::Before(Transaction::Allocate)), 1);
        if let Some(reason) = self.0.script.allocation_refusal {
            return Err(reason);
        }
        let allocation = request.allocated(AttemptId::new([2; 16]).unwrap());
        self.0.commit(Transaction::Allocate).await?;
        Ok(allocation)
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        self.0.at(Event::Before(Transaction::Admit)).await?;
        check_plan(request.plan());
        let decision = match self.0.script.policy {
            Policy::Deny => Admission::Deny,
            Policy::Defer => Admission::Defer(delay()),
            Policy::ExpireAfter(lifetime) => request.grant_for(lifetime)?,
            _ => request.grant(),
        };
        self.0.commit(Transaction::Admit).await?;
        Ok(decision)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        self.0.at(Event::Before(Transaction::Dispatch)).await?;
        check_plan(request.plan());
        assert_eq!(self.0.count(Event::Acknowledged(Transaction::Admit)), 1);
        assert_eq!(self.0.count(Event::Debit), 0);
        let allowance = request.plan().body_limit();
        let decision = match self.0.script.policy {
            _ if self.0.stale.load(SeqCst) => request.deny(),
            Policy::DeferDispatch => request.defer(delay()),
            Policy::Exhausted => request.exhausted(),
            Policy::Allowance(cap) => request.record(cap),
            _ => request.record(allowance),
        };
        if let Dispatch::Recorded(receipt) = &decision {
            self.0.grant.store(receipt.body_limit(), SeqCst);
            self.0.mark(Event::Debit);
        } else {
            self.0.mark(Event::Fence);
        }
        self.0.commit(Transaction::Dispatch).await?;
        Ok(decision)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.0.at(Event::Before(Transaction::Close)).await?;
        check_plan(request.plan());
        assert_eq!(self.0.count(Event::Before(Transaction::Dispatch)), 0);
        self.0.mark(Event::Fence);
        self.0.commit(Transaction::Close).await?;
        Ok(request.closed())
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        check_plan(event.plan());
        let head = event.receipt();
        let tx = match (event.kind(), head) {
            (ObservationKind::Headers, Receipt::Headers(_)) => Transaction::Headers,
            (ObservationKind::FramingRefused, Receipt::FramingRefused(_)) => Transaction::Refusal,
            (ObservationKind::BodyLimit, Receipt::Headers(_)) => Transaction::BodyLimit,
            (ObservationKind::Rejected(crate::Rejection::BadNonce), Receipt::Headers(_)) => {
                assert_eq!(head.status(), 400);
                assert_eq!(self.0.count(Event::Before(Transaction::Settle)), 0);
                Transaction::Rejected
            }
            _ => panic!("event and receipt disagree"),
        };
        assert_eq!(head.status(), self.0.script.reply.status);
        assert_eq!(self.0.utc_reads.load(SeqCst), 1);
        assert_eq!(
            self.0.count(Event::Body),
            usize::from(matches!(tx, Transaction::BodyLimit | Transaction::Rejected))
        );
        self.0.at(Event::Before(tx)).await?;
        if matches!(head.status(), 429 | 503) || tx == Transaction::BodyLimit {
            self.0.mark(Event::Hold);
        }
        self.0.commit(tx).await
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        check_plan(settlement.plan());
        let summary = settlement.attempt();
        if summary.method == Method::TlsProbe {
            assert_eq!(settlement.body_charge(), 0);
            assert!(!settlement.may_have_lost_hold());
        }
        assert_eq!(summary.id, settlement.plan().attempt());
        assert!(summary.dispatched() && !summary.settled);
        assert_eq!(settlement.body_limit(), self.0.grant.load(SeqCst));
        assert_eq!(self.0.count(Event::Debit), 1);
        assert_eq!(
            self.0.count(Event::Start),
            usize::from(summary.handed_off())
        );
        assert_eq!(
            self.0.count(Event::DriverDropped),
            self.0.count(Event::Start)
        );
        assert_eq!(self.0.count(Event::Before(Transaction::Settle)), 0);
        self.0.at(Event::Before(Transaction::Settle)).await?;
        if !summary.handed_off() {
            self.0.mark(Event::NoHandoff);
        }
        *self.0.settlement.lock().unwrap() =
            Some((summary.stage, summary.effect, settlement.failure()));
        self.0.commit(Transaction::Settle).await
    }
}

struct Peer(Arc<Control>);
struct Driver(Arc<Control>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.mark(Event::DriverDropped);
    }
}

impl Transport for Peer {
    type Body = Driver;

    // Internal test double for the interval between a recorded TLS selection
    // and delivery. A public adapter cannot implement these private hooks.
    #[cfg(feature = "https")]
    fn __certwright_tracks_http_write(&self, _: crate::transport::HttpWriteProbe) -> bool {
        matches!(self.0.script.policy, Policy::TlsProbe)
    }

    #[cfg(feature = "https")]
    async fn __certwright_probe_tls(
        &self,
        _: crate::transport::HttpWriteProbe,
        request: Dispatched<'_>,
    ) -> AdapterResult<()> {
        assert_eq!(request.method(), Method::TlsProbe);
        assert_eq!(self.0.count(Event::Debit), 1);
        let _driver = Driver(Arc::clone(&self.0));
        self.0.at(Event::Start).await?;
        request.check()?;
        request.record_tls(crate::NegotiatedTls::new(
            crate::TlsVersion::Tls13,
            crate::TlsGroup::X25519MLKEM768,
        ))?;
        self.0.at(Event::TlsShutdown).await
    }

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, _: &RoutingPolicy) -> bool {
        !self.0.unsupported.load(SeqCst)
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Driver>> {
        let driver = Driver(Arc::clone(&self.0));
        assert_eq!(self.0.count(Event::Acknowledged(Transaction::Dispatch)), 1);
        assert_eq!(self.0.count(Event::Debit), 1);
        assert_eq!(self.0.count(Event::Start), 0);
        assert_eq!(self.0.grant.load(SeqCst), request.body_limit());
        assert_eq!(
            request.payload(),
            if request.method() == Method::Post {
                OPAQUE
            } else {
                &[]
            }
        );
        self.0.at(Event::Start).await?;
        request.check()?;
        self.0.at(Event::Write).await?;
        let target = request.target().clone();
        let reply = self.0.script.reply;
        let head = if self.0.script.stricter_adapter {
            drop(driver);
            request.refuse_local(reply.status, reply.fields.iter().copied())?
        } else if reply.refuse {
            drop(driver);
            request.refuse(reply.status)?
        } else {
            request.respond(&target, reply.status, reply.fields.iter().copied(), driver)?
        };
        self.0.at(Event::Head).await?;
        Ok(head)
    }

    fn read(
        &self,
        driver: Driver,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        // Count invocation, even if a buggy wrapper were to construct an unpolled read future.
        assert_eq!(self.0.count(Event::Acknowledged(Transaction::Headers)), 1);
        assert_eq!(self.0.count(Event::Body), 0);
        let granted = self.0.grant.load(SeqCst);
        let expected = if self.0.script.reply.status >= 400 {
            self.0
                .script
                .error_limit
                .map_or(granted, |cap| cap.min(granted))
        } else {
            granted
        };
        assert_eq!(limits.max_bytes(), expected);
        self.0.mark(Event::Body);
        async move {
            self.0.at(Event::Delivered).await?;
            if let Some(at) = self.0.script.delivery_time {
                self.0.advance_to(at);
            }
            drop(driver);
            limits.finish(self.0.script.reply.bytes.to_vec())
        }
    }
}

struct Fixture {
    client: Client<Peer, Store, ManualClock>,
    control: Arc<Control>,
    correlation: CorrelationToken,
}

impl Fixture {
    fn new(script: Script) -> Self {
        let control = Arc::new(Control {
            script,
            ..Control::default()
        });
        let limits = Limits::new(SECOND, EXCHANGE)
            .unwrap()
            .with_concurrency(1)
            .unwrap();
        let limits = match control.script.error_limit {
            Some(cap) => limits.with_body_bytes(cap).unwrap(),
            None => limits,
        };
        let url = DirectoryUrl::new(TARGET, &limits).unwrap();
        let scope = Scope::new(ProviderId::new([4; 16]).unwrap(), 7, url);
        let client = Client::new(
            Peer(Arc::clone(&control)),
            Store(Arc::clone(&control)),
            ManualClock(Arc::clone(&control)),
            limits,
            RoutingPolicy::new(scope),
            TransportIdentity::new(ProductVersion::new("memory/1").unwrap(), None),
        );
        Self {
            client,
            control,
            correlation: CorrelationToken::new(SECRET).unwrap(),
        }
    }

    fn operation(&self) -> OperationContext<'_> {
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([3; 16]).unwrap(),
            correlation: &self.correlation,
            deadline: self
                .client
                .deadline_after(self.control.script.timeout.unwrap_or(OPERATION))
                .unwrap(),
            cancellation: self.control.as_ref(),
            attempt_limit: 1,
            commit_timeout: COMMIT,
        }
    }

    async fn run(&self, method: Method) -> Outcome<()> {
        let op = self.operation();
        let (purpose, payload, body_limit, effect) = match method {
            Method::TlsProbe => panic!("expected an HTTP method"),
            Method::Post => (Purpose::NewOrder, OPAQUE, 1_048_576, Certainty::Unsent),
            Method::Head => (Purpose::NewNonce, &[][..], 0, Certainty::NotApplicable),
            Method::Get => (
                Purpose::Directory,
                &[][..],
                65_536,
                Certainty::NotApplicable,
            ),
        };
        let spec = RequestSpec {
            purpose,
            method,
            target: op.scope.directory().target(),
            payload,
            body_limit,
        };
        execute(
            &self.client,
            &op,
            spec,
            Conditions::default(),
            effect,
            |bytes| {
                if bytes == COMPLETE {
                    Ok(())
                } else {
                    Err(FailureKind::InvalidResponse)
                }
            },
        )
        .await
    }

    fn idle(&self) {
        assert!(self.control.alarms.lock().unwrap().is_empty());
        assert_eq!(
            self.control.count(Event::Start),
            self.control.count(Event::DriverDropped)
        );
        drop(drive(self.client.slots.acquire()).unwrap());
    }
}

#[test]
fn parent_admission_leaves_the_only_slot_available_for_nonce_discovery() {
    let fixture = Fixture::new(Script::default());
    let op = fixture.operation();
    let spec = RequestSpec {
        purpose: Purpose::NewOrder,
        method: Method::Post,
        target: op.scope.directory().target(),
        payload: &[],
        body_limit: 1_048_576,
    };
    let parent = drive(super::Exchange::allocate(
        &fixture.client,
        &op,
        &spec,
        super::Conditions::default(),
    ))
    .unwrap();
    let mut attempt = super::Attempt::new(&parent.plan, Certainty::Unsent);
    let _permit = drive(parent.admit(&mut attempt.summary)).unwrap();
    assert_eq!(attempt.summary.stage, Stage::Admitted);
    fixture.idle();
    assert_eq!(
        drive(parent.close(&mut attempt, FailureKind::Signer)),
        FailureKind::Signer
    );
    assert_eq!(fixture.control.count(Event::Fence), 1);
    assert_eq!(fixture.control.count(Event::Debit), 0);
    assert_eq!(fixture.control.count(Event::Start), 0);
}

fn poll<F: Future + Send>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn drive<F: Future + Send>(future: F) -> F::Output {
    let Poll::Ready(value) = poll(pin!(future)) else {
        panic!("unexpected wait");
    };
    value
}
