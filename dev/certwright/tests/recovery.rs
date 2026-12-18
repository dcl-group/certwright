//! Kill a real client at deterministic boundaries and reopen its test journal in a fresh process.
//!
//! The parent and fresh worker compare every committed byte with an independent fixture prefix.
//! This is a serial, synchronous event projection for tests. A production store must authenticate
//! and fence every writer, handle partial records and provide nonblocking commits.
#![cfg(test)]
#![cfg(feature = "https")]

use std::{
    env,
    fs::{self, File, OpenOptions},
    future::{pending, ready},
    io::{self, BufRead, Read, Write},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    AttemptId, BodyBytes, BodyLimits, Certainty, Client, Clock, CloseRequest, CorrelationToken,
    Deferral, DirectoryUrl, Dispatch, DispatchRequest, Dispatched, FailureKind, FramingPolicy,
    HttpsTransport, JournalId, Limits, NeverCancel, Observation, ObservationKind, Observer,
    OperationContext, OperationId, ProductVersion, ProviderId, Purpose, Received,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Settlement, Stage, TokioClock, Transport,
    TransportIdentity, UnsentProof,
};
use certwright_mock::{MockServer, Step};
use tokio::runtime::Builder;

const WAIT: Duration = Duration::from_secs(15);
const LOG: &str = "events";
const MODE: &str = "CERTWRIGHT_RECOVERY_CHILD";
const PORT: &str = "CERTWRIGHT_RECOVERY_PORT";
const RESUME: &str = "CERTWRIGHT_RECOVERY_REOPEN";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// Only these public facts cross the process boundary. "D" is one debit. "H" is a committed
// header. "L" commits a body rate limit. "S" settles. UTC 1120 is 120 seconds after receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cut {
    Dispatch,
    BeforeHeaders,
    Headers,
    Body,
    BeforeBodyLimit,
    BodyLimit,
    Truncated,
    Refusal,
    LostAck,
}

const CUTS: [Cut; 9] = [
    Cut::Dispatch,
    Cut::BeforeHeaders,
    Cut::Headers,
    Cut::Body,
    Cut::BeforeBodyLimit,
    Cut::BodyLimit,
    Cut::Truncated,
    Cut::Refusal,
    Cut::LostAck,
];

impl Cut {
    fn prefix(self) -> &'static str {
        match self {
            Self::Dispatch | Self::BeforeHeaders => "A1 G D ",
            Self::BeforeBodyLimit => "A1 G D H403 ",
            Self::Headers => "A1 G D H429@1120 ",
            Self::Body => "A1 G D H200 ",
            Self::BodyLimit => "A1 G D H403 L@1120 ",
            Self::Truncated | Self::LostAck => "A1 G D H429@1120 S ",
            Self::Refusal => "A1 G D R503@1120 S ",
        }
    }

    fn interrupted(self) -> bool {
        matches!(
            self,
            Self::Dispatch
                | Self::BeforeHeaders
                | Self::Headers
                | Self::Body
                | Self::BeforeBodyLimit
                | Self::BodyLimit
        )
    }

    fn step(self, peer: &MockServer) -> Step {
        let o = peer.origin();
        let data = format!(
            r#"{{"newOrder":"{o}/order","newNonce":"{o}/nonce","newAccount":"{o}/account"}}"#
        );
        let problem = r#"{"type":"urn:ietf:params:acme:error:rateLimited","status":403}"#;
        let (status, fields, body) = match self {
            Self::Dispatch | Self::Body => (
                200,
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}",
                    data.len()
                ),
                data.as_str(),
            ),
            Self::BeforeBodyLimit | Self::BodyLimit => (
                403,
                format!(
                    "Content-Type: application/problem+json\r\nContent-Length: {}",
                    problem.len()
                ),
                problem,
            ),
            Self::Refusal => (503, "Content-Length: 2\r\nContent-Length: 2".into(), "{}"),
            _ => (
                429,
                "Content-Type: application/problem+json\r\nContent-Length: 99".into(),
                "{",
            ),
        };
        let head = format!("HTTP/1.1 {status} Status\r\nRetry-After: 120\r\n{fields}\r\n\r\n");
        Step::new(
            "GET",
            &peer.authority(),
            "/dir",
            head.as_bytes(),
            body.as_bytes(),
        )
        .unwrap()
        .status(status)
        .unwrap()
    }
}

fn append(event: &str) -> AdapterResult<()> {
    let write = || -> io::Result<()> {
        let mut file = OpenOptions::new().append(true).open(LOG)?;
        file.write_all(event.as_bytes())?;
        file.sync_all()
    };
    write().map_err(|_| AdapterError::Failed)
}

fn journal(path: &Path) -> String {
    let mut trace = String::new();
    File::open(path.join(LOG))
        .unwrap()
        .take(256)
        .read_to_string(&mut trace)
        .unwrap();
    trace
}

async fn paused() {
    // The parent blocks on this pipe, never on a scheduling delay. No secret data crosses it.
    let mut pipe = io::stdout();
    pipe.write_all(b"\nAT-CUT\n").unwrap();
    pipe.flush().unwrap();
    pending::<()>().await;
}

struct Store {
    cut: Cut,
    previous: Option<String>,
    observed: SystemTime,
    scope: Scope,
}

impl Observer for Store {
    fn namespace(&self) -> JournalId {
        JournalId::new([1; 16]).unwrap()
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        assert_eq!(request.scope(), &self.scope);
        assert_eq!(request.journal(), self.namespace());
        assert_eq!(request.attempt_limit(), 1);
        let id = if self.previous.is_some() { 2 } else { 1 };
        let saved = append(if id == 1 { "A1 " } else { "A2 " });
        ready(saved.map(|()| request.allocated(AttemptId::new([id; 16]).unwrap())))
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        assert_eq!(request.plan().scope(), &self.scope);
        assert_eq!(request.plan().purpose(), Purpose::Directory);
        if let Some(prior) = &self.previous {
            assert_eq!(prior.matches("D ").count(), 1);
            // Recompute the wait using a fresh wall clock and the committed absolute time.
            if let Some(deadline) = prior
                .split_ascii_whitespace()
                .find_map(|s| s.split_once('@').and_then(|(_, v)| v.parse::<u64>().ok()))
            {
                let earliest = UNIX_EPOCH
                    .checked_add(Duration::from_secs(deadline))
                    .unwrap();
                let remaining = earliest.duration_since(self.observed).unwrap();
                return ready(Ok(Admission::Defer(Deferral::new(remaining).unwrap())));
            }
            // Design §10.2. An unsettled debit can conceal a hold. The original intent has
            // no credit. Apply the test store's own minimum deferral to a fresh intent.
            assert!(!prior.contains("S "));
            if request.plan().operation() == OperationId::new([1; 16]).unwrap() {
                return ready(Ok(Admission::Deny));
            }
            return ready(Ok(Admission::Defer(
                Deferral::new(Duration::from_secs(60)).unwrap(),
            )));
        }
        ready(append("G ").map(|()| request.grant()))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        assert!(self.previous.is_none());
        assert_eq!(journal(Path::new(".")), "A1 G ");
        let allowance = request.plan().body_limit();
        let decision = request.record(allowance);
        assert!(matches!(decision, Dispatch::Recorded(_)));
        ready(append("D ").map(|()| decision))
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        assert!(self.previous.is_some());
        assert_eq!(request.plan().attempt(), AttemptId::new([2; 16]).unwrap());
        ready(append("C ").map(|()| request.closed()))
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let receipt = event.receipt();
        assert_eq!(event.plan().attempt(), AttemptId::new([1; 16]).unwrap());
        let kind = match event.kind() {
            ObservationKind::Headers => format!("H{}", receipt.status()),
            ObservationKind::FramingRefused => format!("R{}", receipt.status()),
            ObservationKind::BodyLimit => String::from("L"),
            _ => panic!("unexpected observation"),
        };
        let hold =
            matches!(receipt.status(), 429 | 503) || event.kind() == ObservationKind::BodyLimit;
        let time = if hold {
            let at = receipt
                .advice()
                .earliest()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap();
            format!("@{}", at.as_secs())
        } else {
            String::new()
        };
        if (self.cut == Cut::BeforeHeaders && event.kind() == ObservationKind::Headers)
            || (self.cut == Cut::BeforeBodyLimit && event.kind() == ObservationKind::BodyLimit)
        {
            assert!(hold);
            paused().await;
        }
        append(&format!("{kind}{time} "))?;
        if self.cut == Cut::LostAck {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let attempt = settlement.attempt();
        assert!(attempt.dispatched() && attempt.handed_off());
        assert_eq!(attempt.effect, Certainty::NotApplicable);
        if self.cut == Cut::Body {
            assert_eq!(attempt.stage, Stage::Validated);
            assert!(attempt.body_bytes.is_some());
            paused().await;
        } else if self.cut == Cut::BodyLimit {
            assert!(attempt.body_limit_recorded);
            paused().await;
        } else {
            assert!(!self.cut.interrupted());
            assert!(attempt.body_bytes.is_none());
        }
        append("S ")
    }
}

struct LocalOnly;

impl Resolver for LocalOnly {
    fn resolve(
        &self,
        host: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert_eq!(host, "localhost");
        ready(ResolvedAddresses::complete([LOOPBACK], limits))
    }
}

struct Interrupt {
    inner: HttpsTransport<LocalOnly>,
    cut: Cut,
    reopened: bool,
}

impl Transport for Interrupt {
    type Body = <HttpsTransport<LocalOnly> as Transport>::Body;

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
        assert!(!self.reopened);
        if self.cut == Cut::Dispatch {
            paused().await;
        }
        self.inner.start(request).await
    }

    async fn read(&self, body: Self::Body, grant: BodyLimits) -> AdapterResult<BodyBytes> {
        assert!(!matches!(self.cut, Cut::LostAck | Cut::Refusal));
        if self.cut == Cut::Headers {
            paused().await;
        }
        self.inner.read(body, grant).await
    }
}

struct FixedWall {
    timer: TokioClock,
    wall: SystemTime,
}

impl Clock for FixedWall {
    fn now(&self) -> Duration {
        self.timer.now()
    }

    fn utc(&self) -> SystemTime {
        self.wall
    }

    fn sleep_until(&self, at: Duration) -> impl Future<Output = ()> + Send {
        self.timer.sleep_until(at)
    }
}

async fn worker(cut: Cut, port: u16, reopened: bool, root: &[u8]) {
    let limits = Limits::new(WAIT, WAIT).unwrap();
    let url = DirectoryUrl::new(&format!("https://localhost:{port}/dir"), &limits).unwrap();
    let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 7, url.clone());
    let mut policy = RoutingPolicy::new(scope.clone());
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::NewOrder,
    ] {
        policy = policy
            .with_address(purpose, url.target(), LOOPBACK)
            .unwrap();
    }
    let previous = reopened.then(|| {
        let events = journal(Path::new("."));
        assert_eq!(events, cut.prefix());
        events
    });
    let transport = Interrupt {
        inner: HttpsTransport::new(policy.clone(), LocalOnly, &[root]).unwrap(),
        cut,
        reopened,
    };
    let clock = FixedWall {
        timer: TokioClock::new(),
        wall: UNIX_EPOCH
            .checked_add(Duration::from_secs(if reopened { 1_001 } else { 1_000 }))
            .unwrap(),
    };
    let store = Store {
        cut,
        previous,
        observed: clock.utc(),
        scope,
    };
    let identity = TransportIdentity::new(ProductVersion::new("hyper/1.13.1").unwrap(), None);
    let client = Client::new(transport, store, clock, limits, policy, identity);
    // A held scope must also block a new intent with its own unused credit.
    let saved_hold = cut.prefix().contains('@');
    let new_intent =
        reopened && (saved_hold || matches!(cut, Cut::BeforeHeaders | Cut::BeforeBodyLimit));
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([if new_intent { 2 } else { 1 }; 16]).unwrap(),
        correlation: &CorrelationToken::new("offline-restart").unwrap(),
        cancellation: &NeverCancel,
        deadline: client.deadline_after(WAIT).unwrap(),
        commit_timeout: WAIT,
        attempt_limit: 1,
    };
    let failure = client.directory(&op, &url).await.unwrap_err();
    assert_eq!(failure.effect, Certainty::NotApplicable);
    assert!(client.cached_directory().unwrap().is_none());
    let attempt = failure.evidence.decisive_attempt().unwrap();
    if reopened {
        assert_eq!(attempt.id, AttemptId::new([2; 16]).unwrap());
        assert!(!attempt.dispatched());
        if new_intent {
            let FailureKind::Deferred(delay) = failure.kind else {
                panic!("missing scope hold")
            };
            assert_eq!(
                delay.delay(),
                Duration::from_secs(if saved_hold { 119 } else { 60 })
            );
        } else {
            assert_eq!(failure.kind, FailureKind::PolicyDenied);
        }
    } else {
        assert!(attempt.dispatched() && attempt.settled);
        assert_eq!(attempt.headers_recorded, cut != Cut::LostAck);
        assert_eq!(
            attempt.status,
            Some(if cut == Cut::Refusal { 503 } else { 429 })
        );
        assert_eq!(failure.kind == FailureKind::Observer, cut == Cut::LostAck);
    }
}

// The harness supplies a fresh working directory and the public loopback root on stdin.
#[test]
fn journal_worker() {
    let Ok(value) = env::var(MODE) else { return };
    let index = value.parse::<usize>().unwrap();
    let cut = CUTS[index];
    let port = env::var(PORT).unwrap().parse::<u16>().unwrap();
    let mut root = Vec::new();
    io::stdin().take(4096).read_to_end(&mut root).unwrap();
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(worker(cut, port, env::var_os(RESUME).is_some(), &root));
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Scenario(PathBuf);

impl Scenario {
    fn new(index: usize) -> Self {
        let dir = env::temp_dir().join(format!("certwright-reopen-{}-{index}", process::id()));
        fs::create_dir(&dir).unwrap();
        File::create_new(dir.join(LOG)).unwrap().sync_all().unwrap();
        Self(dir)
    }

    fn start(&self, peer: &MockServer, index: usize, reopen: bool) {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .current_dir(&self.0)
            .args(["--exact", "journal_worker", "--nocapture"])
            .env(MODE, index.to_string())
            .env(PORT, peer.addr().port().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if reopen {
            command.env(RESUME, "1");
        } else {
            command.env_remove(RESUME);
        }
        let mut worker = ChildGuard(command.spawn().unwrap());
        worker
            .0
            .stdin
            .take()
            .unwrap()
            .write_all(peer.root_der())
            .unwrap();
        let output = worker.0.stdout.take().unwrap();
        let (send, recv) = mpsc::sync_channel(1);
        let reader = thread::spawn(move || {
            let stopped = io::BufReader::new(output)
                .lines()
                .any(|line| line.is_ok_and(|s| s == "AT-CUT"));
            let _ = send.send(stopped);
        });
        let result = recv.recv_timeout(WAIT);
        if result != Ok(false) {
            let _ = worker.0.kill();
        }
        let status = worker.0.wait().unwrap();
        reader.join().unwrap();
        let expected = CUTS[index].interrupted() && !reopen;
        assert_eq!(result, Ok(expected), "unexpected worker boundary");
        assert_eq!(status.success(), !expected, "unexpected worker exit");
    }
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join(LOG));
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn a_fresh_process_honors_debits_and_committed_holds_after_each_cut() {
    for (index, cut) in CUTS.into_iter().enumerate() {
        let peer = MockServer::start().unwrap();
        let id = peer.enqueue(cut.step(&peer)).unwrap();
        let scenario = Scenario::new(index);
        scenario.start(&peer, index, false);
        assert_eq!(journal(&scenario.0), cut.prefix());
        let expected = usize::from(cut != Cut::Dispatch);
        if expected != 0 {
            assert!(peer.wait_done(id, WAIT).unwrap().request);
        }
        assert_eq!(peer.journal().requests, expected);
        scenario.start(&peer, index, true);
        let trace = journal(&scenario.0);
        assert_eq!(trace, format!("{}A2 C ", cut.prefix()));
        assert_eq!(trace.matches("D ").count(), 1);
        let wire = peer.shutdown().unwrap();
        assert_eq!(
            (wire.connections, wire.requests, wire.effects),
            (expected, expected, 0)
        );
    }
}
