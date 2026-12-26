//! Public account setup, exact ES256 scripts and one isolated inventory per TLS connection series.

#[path = "../support/connection.rs"]
mod connection;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    fmt::{Debug, Write},
    future::ready,
    mem,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AdapterResult, AttemptId,
    AttemptSummary, AwsLcCrypto, AwsLcSigner, Certainty, Client, Clock, Confirmed,
    CorrelationToken, Deferral, DirectorySnapshot, DirectoryUrl, Evidence, Failure, FailureKind,
    HttpsTransport, IsolatedRegistry, JournalId, Limits, Method, NeverCancel, NonceStatus,
    OperationContext, OperationId, Outcome, PendingAccount, ProductVersion, ProviderId, Purpose,
    Receipt, ReceiptMetadata, Registration, RegistryId, ReleaseKind, ResolvedAddresses, Resolver,
    RetrySource, RetryStatus, RoutingPolicy, Scope, Signature, Signer, Stage, TokioClock,
    TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, Outcome as PeerOutcome, Step, TlsVersion};
use tokio::runtime::{Builder, Runtime};

use super::ledger::{Journal, Log};

pub(super) const WAIT: Duration = Duration::from_secs(30);
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// RFC 8555 §§6.4 and 7.1.1–2. None of the expected targets come from a client observation.
pub(super) const DIRECTORY: &str = "/directory?scope=%61";
pub(super) const NONCE: &str = "/nonce";
const REGISTER: &str = "/register";
pub(super) const ACCOUNT: &str = "/account/%61?k=%2f&k=%2F";
pub(super) const LIST: &str = "/my-orders?cursor=%41";
pub(super) const NEW_ORDER: &str = "/new-order?tag=%2F&tag=%2f";

// ACME Profiles draft 03 §§3–4. The descriptor is inert. Preserve the decoded spelling.
pub(super) const PROFILES: &str =
    r#""profiles":{"private-\"TLS\\β":"https://display.invalid/profile"}"#;
pub(super) const PROFILE: &str = r#"private-"TLS\β"#;

// 2030-01-01 and 2030-01-02 at 00:00 UTC. Keep socket timers independent of local policy time.
pub(super) const NOW: u64 = 1_893_456_000;
pub(super) const EXPIRY: u64 = 1_893_542_400;

// The only writer runs in the same task during a synchronous journal callback.
#[derive(Default)]
pub(super) struct Stop(pub(super) AtomicBool);

impl certwright::CancelSignal for Stop {
    fn is_cancelled(&self) -> bool {
        self.0.load(Relaxed)
    }

    fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
        if self.is_cancelled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

pub(super) struct TestClock {
    timer: TokioClock,
    utc: Arc<AtomicU64>,
    ticks: Option<Arc<AtomicU64>>,
}

impl Clock for TestClock {
    fn utc(&self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.utc.load(Relaxed)))
            .unwrap()
    }

    fn now(&self) -> Duration {
        self.ticks.as_ref().map_or_else(
            || self.timer.now(),
            |ticks| Duration::from_secs(ticks.load(Relaxed)),
        )
    }

    async fn sleep_until(&self, at: Duration) {
        if self.ticks.is_some() {
            // These scripts advance only between calls or within a synchronous commit.
            // Keep a real watchdog for a stalled socket even when policy time is frozen.
            let remaining = at.saturating_sub(self.now());
            self.timer
                .sleep_until(self.timer.now().saturating_add(remaining))
                .await;
            assert!(self.now() >= at, "manual clock watchdog expired");
        } else {
            self.timer.sleep_until(at).await;
        }
    }
}

pub(super) struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert!(name.eq_ignore_ascii_case("localhost"));
        ready(ResolvedAddresses::complete([IP], limits))
    }
}

// Only the primary peer can script a clock adjustment after transfer and before TCP.
pub(super) struct PeerResolver(Arc<Mutex<Log>>);

impl Resolver for PeerResolver {
    async fn resolve(&self, name: &str, limits: &Limits) -> AdapterResult<ResolvedAddresses> {
        let action = self.0.lock().unwrap().during_resolution.take();
        if let Some(adjust) = action {
            adjust();
        }
        Loopback.resolve(name, limits).await
    }
}

pub(super) struct AccountSigner {
    inner: AwsLcSigner,
    identities: AtomicUsize,
    signatures: AtomicUsize,
    refuse: AtomicBool,
    #[cfg(feature = "mtc")]
    pause: AtomicBool,
}

impl Signer for AccountSigner {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.identities.fetch_add(1, Relaxed);
        self.inner.public()
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        self.signatures.fetch_add(1, Relaxed);
        if self.refuse.load(Relaxed) {
            return Err(certwright::AdapterError::Failed);
        }
        #[cfg(feature = "mtc")]
        if self.pause.swap(false, Relaxed) {
            tokio::task::yield_now().await;
        }
        self.inner.sign(input).await
    }
}

pub(super) type Bound<'a> = Account<'a, AccountSigner, IsolatedRegistry>;
#[cfg(feature = "mtc")]
#[path = "timing.rs"]
mod timing;
#[cfg(feature = "mtc")]
type Connection = timing::Connection;
#[cfg(not(feature = "mtc"))]
type Connection = HttpsTransport<PeerResolver>;
type Host = Client<Connection, Journal, TestClock, AwsLcCrypto>;

pub(super) struct Peer {
    pub(super) server: MockServer,
    pub(super) client: Host,
    pub(super) inventory: Arc<IsolatedRegistry>,
    pub(super) claim: AccountClaim,
    pub(super) routes: RoutingPolicy,
    pub(super) utc: Arc<AtomicU64>,
    #[cfg(feature = "mtc")]
    pub(super) ticks: Arc<AtomicU64>,
    signer: AccountSigner,
    pub(super) point: Vec<u8>,
    tag: CorrelationToken,
    pub(super) runtime: Runtime,
    sequence: Cell<u8>,
    operations: RefCell<BTreeSet<OperationId>>,
    attempts: RefCell<BTreeSet<AttemptId>>,
    pub(super) debits: Cell<usize>,
    withheld: Cell<usize>,
    pub(super) log: Arc<Mutex<Log>>,
}

// Totals include directory GET, nonce HEAD and registration POST (effect 3).
pub(super) fn both(requests: usize, effects: &[usize], case: impl Fn(&Peer, &Bound<'_>)) {
    with_key(
        requests,
        effects,
        || {
            (
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
                (),
            )
        },
        |p, account, ()| case(p, account),
    );
}

#[cfg(feature = "mtc")]
pub(super) fn mtc(
    formats: certwright::Formats,
    requests: usize,
    case: impl Fn(&Peer, &Bound<'_>, certwright::MtcCapability),
) {
    mtc_script(formats, requests, &[3, 5], NOW, case);
}

#[cfg(feature = "mtc")]
pub(super) fn mtc_script(
    formats: certwright::Formats,
    requests: usize,
    effects: &[usize],
    utc: u64,
    case: impl Fn(&Peer, &Bound<'_>, certwright::MtcCapability),
) {
    series(
        requests,
        effects,
        None,
        |version| {
            let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            let mut p = Peer::with_slots(version, key, Some(Arc::default()), 2);
            p.utc.store(utc, Relaxed);
            let capability = certwright::MtcCapability::new(
                p.client.scope(),
                PROFILE,
                certwright::KeyAlgorithm::MlDsa44,
                formats,
                p.client.limits(),
            )
            .unwrap();
            p.client = p.client.with_mtc(capability.clone());
            (p, capability)
        },
        case,
    );
}

pub(super) fn with_key<T>(
    requests: usize,
    effects: &[usize],
    key: impl Fn() -> (EcdsaKeyPair, T),
    case: impl Fn(&Peer, &Bound<'_>, T),
) {
    series(
        requests,
        effects,
        None,
        |version| {
            let (key, data) = key();
            (Peer::new(version, key, None), data)
        },
        case,
    );
}

// RFC 9773 §§3 and 4.1. Preserve the advertised base exactly, including its final slash.
pub(super) fn renewal(
    base: &str,
    requests: usize,
    effects: &[usize],
    case: impl Fn(&Peer, &Bound<'_>),
) {
    series(
        requests,
        effects,
        Some(base),
        |version| {
            let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            (Peer::new(version, key, None), ())
        },
        |p, account, ()| case(p, account),
    );
}

// Use the protected test identity only to describe a previous issuance. This independent
// client has no registry, crypto provider, signed account operations or registration.
pub(super) fn reader(
    requests: usize,
    case: impl Fn(&Peer, &Client<HttpsTransport<Loopback>, VolatileObserver, TestClock>),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let p = Peer::new(version, key, None);
        let observer =
            VolatileObserver::new(JournalId::new([54; 16]).unwrap(), p.client.scope().clone());
        let tls = HttpsTransport::new(p.routes.clone(), Loopback, &[p.server.root_der()]).unwrap();
        let clock = TestClock {
            timer: TokioClock::new(),
            utc: p.utc.clone(),
            ticks: None,
        };
        let client = Client::new(
            tls,
            observer,
            clock,
            p.client.limits().clone(),
            p.routes.clone(),
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        );
        case(&p, &client);
        assert_eq!(p.signatures(), 0);
        assert!(p.client.cached_directory().unwrap().is_none());
        p.server.wait_done(requests, WAIT).unwrap();
        let journal = p.server.shutdown().unwrap();
        assert_eq!(
            (journal.requests, journal.connections, journal.events.len()),
            (requests, requests, requests)
        );
        assert_eq!((journal.effects, journal.exhausted), (0, 0));
        assert!(
            journal
                .events
                .iter()
                .all(|e| e.tls == Some(version) && e.request && e.outcome == PeerOutcome::Complete)
        );
    }
}

// Use a single monotonic origin from discovery onward, independent of UTC.
pub(super) fn timed(
    requests: usize,
    effects: &[usize],
    case: impl Fn(&Peer, &Bound<'_>, Arc<AtomicU64>),
) {
    series(
        requests,
        effects,
        None,
        |version| {
            let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            let ticks = Arc::default();
            (Peer::new(version, key, Some(Arc::clone(&ticks))), ticks)
        },
        case,
    );
}

fn series<T>(
    requests: usize,
    effects: &[usize],
    renewal: Option<&str>,
    setup: impl Fn(TlsVersion) -> (Peer, T),
    case: impl Fn(&Peer, &Bound<'_>, T),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let (p, data) = setup(version);
        let directory = p.discover_with_ari(PROFILES, renewal);
        let identity = p.identity(&directory);
        let confirmed = p.register(&identity);
        case(&p, &Account::new(&identity, &confirmed), data);
        assert!(p.log.lock().unwrap().before_dispatch.is_none());
        assert!(p.log.lock().unwrap().after_head.is_none());
        assert_eq!(
            p.debits.get(),
            requests.checked_add(p.withheld.get()).unwrap()
        );
        p.server.wait_done(requests, WAIT).unwrap();
        let journal = p.server.shutdown().unwrap();
        assert_eq!(journal.exhausted, 0);
        assert_eq!(
            (journal.requests, journal.connections, journal.events.len()),
            (requests, requests, requests)
        );
        assert_eq!(journal.effects, effects.len());
        for event in journal.events {
            connection::check_peer(&event, version);
            assert!(event.request && event.sni_present && event.resumed == Some(false));
            assert_eq!(event.effect, effects.contains(&event.id));
            assert!(matches!(
                event.outcome,
                PeerOutcome::Complete | PeerOutcome::Abrupt | PeerOutcome::Disconnected
            ));
        }
    }
}

impl Peer {
    fn new(version: TlsVersion, key: EcdsaKeyPair, ticks: Option<Arc<AtomicU64>>) -> Self {
        Self::with_slots(version, key, ticks, 1)
    }

    fn with_slots(
        version: TlsVersion,
        key: EcdsaKeyPair,
        ticks: Option<Arc<AtomicU64>>,
        slots: usize,
    ) -> Self {
        let server = MockServer::start_with(version).unwrap();
        let limits = Limits::new(WAIT, WAIT)
            .unwrap()
            .with_concurrency(slots)
            .unwrap();
        let url = DirectoryUrl::new(&format!("{}{DIRECTORY}", server.origin()), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, url.clone());
        let mut routes = connection::routes(scope.clone(), version);
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::ReadAccount,
            Purpose::NewOrder,
            Purpose::ReadOrder,
            Purpose::ReadAuthorization,
            Purpose::ReadChallenge,
            Purpose::Acknowledge,
            Purpose::Finalize,
            Purpose::Download,
            Purpose::RenewalInfo,
            Purpose::ListOrders,
        ] {
            routes = routes.with_address(purpose, url.target(), IP).unwrap();
        }
        let log = Arc::default();
        let connector = HttpsTransport::new(
            routes.clone(),
            PeerResolver(Arc::clone(&log)),
            &[server.root_der()],
        )
        .unwrap();
        let point = key.public_key().as_ref().to_vec();
        let inner = AwsLcSigner::new(key).unwrap();
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            &scope,
            AccountId::new([3; 16]).unwrap(),
            inner.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
        );
        let inventory = Arc::new(
            IsolatedRegistry::new(
                scope,
                claim.clone(),
                JournalId::new([4; 16]).unwrap(),
                Deferral::new(Duration::from_secs(1)).unwrap(),
            )
            .unwrap(),
        );
        let observer = Journal {
            inner: VolatileObserver::for_account(Arc::clone(&inventory)).unwrap(),
            log: Arc::clone(&log),
        };
        let utc = Arc::new(AtomicU64::new(NOW));
        #[cfg(feature = "mtc")]
        let connector = timing::Connection(connector, Arc::clone(&log));
        #[cfg(feature = "mtc")]
        let manual = ticks.clone().unwrap_or_default();
        let client = Client::new(
            connector,
            observer,
            TestClock {
                timer: TokioClock::new(),
                utc: Arc::clone(&utc),
                ticks,
            },
            limits,
            routes.clone(),
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            server,
            client,
            inventory,
            claim,
            routes,
            utc,
            #[cfg(feature = "mtc")]
            ticks: manual,
            point,
            log,
            signer: AccountSigner {
                inner,
                identities: AtomicUsize::default(),
                signatures: AtomicUsize::default(),
                refuse: AtomicBool::default(),
                #[cfg(feature = "mtc")]
                pause: AtomicBool::default(),
            },
            tag: CorrelationToken::new("private-correlation").unwrap(),
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
            sequence: Cell::default(),
            operations: RefCell::default(),
            attempts: RefCell::default(),
            debits: Cell::default(),
            withheld: Cell::default(),
        }
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.origin())
    }

    pub(super) fn op(&self) -> OperationContext<'_> {
        let next = self.sequence.get().checked_add(1).unwrap();
        self.sequence.set(next);
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([next; 16]).unwrap(),
            correlation: &self.tag,
            deadline: self.client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 4,
            commit_timeout: WAIT,
        }
    }

    pub(super) fn identity<'a>(
        &'a self,
        directory: &'a DirectorySnapshot,
    ) -> AccountIdentity<'a, AccountSigner, IsolatedRegistry> {
        AccountIdentity::new(
            directory,
            &self.signer,
            self.inventory.as_ref(),
            &self.claim,
        )
    }

    pub(super) fn identities(&self) -> usize {
        self.signer.identities.load(Relaxed)
    }

    pub(super) fn budget_result(&self, result: AdapterResult<certwright::BudgetStatus>) {
        self.log.lock().unwrap().budget = Some(result);
    }

    pub(super) fn disable_signing(&self) -> usize {
        self.signer.refuse.store(true, Relaxed);
        self.signatures()
    }

    #[cfg(feature = "mtc")]
    pub(super) fn pause_signing(&self) {
        self.signer.pause.store(true, Relaxed);
    }

    pub(super) fn signatures(&self) -> usize {
        self.signer.signatures.load(Relaxed)
    }

    pub(super) fn account_key(&self) -> &AccountKey {
        self.signer.public().unwrap()
    }

    pub(super) fn before_dispatch(&self, purpose: Purpose, action: impl FnOnce() + Send + 'static) {
        self.log.lock().unwrap().before_dispatch = Some((purpose, Box::new(action)));
    }

    pub(super) fn expect_no_request(&self) {
        self.withheld
            .set(self.withheld.get().checked_add(1).unwrap());
    }

    pub(super) fn after_dispatch(&self, purpose: Purpose, action: impl FnOnce() + Send + 'static) {
        let mut log = self.log.lock().unwrap();
        assert!(
            log.after_dispatch
                .replace((purpose, Box::new(action)))
                .is_none()
        );
    }

    pub(super) fn after_head(
        &self,
        method: Method,
        action: impl FnOnce() -> AdapterResult<()> + Send + 'static,
    ) {
        let mut log = self.log.lock().unwrap();
        assert!(log.after_head.is_none());
        log.after_head = Some((method, Box::new(action)));
    }

    pub(super) fn interrupt_download(
        &self,
        ticks: Arc<AtomicU64>,
        expire: bool,
        settled: bool,
    ) -> Arc<Stop> {
        let stop = Arc::new(Stop::default());
        let signal = Arc::clone(&stop);
        let interrupt = move || {
            if expire {
                ticks.store(1, Relaxed);
            } else {
                signal.0.store(true, Relaxed);
            }
        };
        if settled {
            self.log.lock().unwrap().after_settlement = Some(Box::new(interrupt));
        } else {
            self.after_head(Method::Post, move || {
                interrupt();
                Ok(())
            });
        }
        stop
    }

    pub(super) fn stop_at_order_commit(&self, signal: Arc<Stop>) {
        self.log.lock().unwrap().stop_at_order_commit = Some(signal);
    }

    pub(super) fn expect_conflict(&self, selection: certwright::ObservationId) {
        let mut log = self.log.lock().unwrap();
        assert!(log.conflict.replace(selection).is_none());
    }

    // The test supplies an independent bound from a prior order or member observation.
    // The parent and any nonce children must use it at admission and dispatch.
    pub(super) fn expect_retained_expiry(&self, expiry: SystemTime) {
        self.log.lock().unwrap().retained_expiry = Some(expiry);
    }

    pub(super) fn expect_collection(&self, budget: certwright::CollectionBudget) {
        self.log.lock().unwrap().collection = Some(budget);
    }

    pub(super) fn run<T: Debug>(
        &self,
        work: impl Future<Output = Outcome<T>> + Send,
    ) -> Outcome<T> {
        let before = self.signer.signatures.load(Relaxed);
        let result = self.runtime.block_on(work);
        let evidence = match &result {
            Ok(observed) => {
                masked(&observed.value);
                assert!(observed.evidence.provisional_order.is_none());
                &observed.evidence
            }
            Err(failure) => {
                masked(failure);
                masked(&failure.to_string());
                &failure.evidence
            }
        };
        connection::check_client(evidence, &self.routes, &self.server);
        masked(evidence);
        assert!(self.operations.borrow_mut().insert(evidence.operation));
        assert_eq!(evidence.operation.as_bytes(), &[self.sequence.get(); 16]);
        assert_eq!(evidence.correlation, self.tag);
        assert!(evidence.provisional_account.is_none());
        let log = mem::take(&mut *self.log.lock().unwrap());
        assert!(log.before_dispatch.is_none());
        log.check(evidence);
        let mut signed = 0_usize;
        for row in &evidence.attempts {
            assert!(self.attempts.borrow_mut().insert(row.id));
            assert!(row.retry_of.is_none() && row.retry_handoff.is_none());
            if row.method == Method::Post && (row.stage == Stage::Signed || row.dispatched()) {
                signed = signed.checked_add(1).unwrap();
            }
            if row.purpose == Purpose::NewNonce {
                assert_eq!(row.parent, Some(evidence.attempts[0].id));
                assert_eq!(row.effect, Certainty::NotApplicable);
                assert!(row.pin.is_none());
            } else {
                assert!(row.parent.is_none());
            }
            if let Some(Receipt::Headers(head)) = &row.metadata {
                assert_eq!(head.scope(), self.client.scope());
                assert_eq!(row.status, Some(head.status()));
                if row.purpose == Purpose::NewNonce {
                    assert!(head.target().as_str().eq(&self.url(NONCE)));
                }
            }
        }
        assert_eq!(
            self.signer.signatures.load(Relaxed),
            before.checked_add(signed).unwrap()
        );
        let spent = evidence
            .attempts
            .iter()
            .filter(|row| row.dispatched())
            .count();
        let total = self.debits.get().checked_add(spent).unwrap();
        self.debits.set(total);
        let seen = self.server.journal();
        let requests = total.checked_sub(self.withheld.get()).unwrap();
        assert_eq!((seen.connections, seen.requests), (requests, requests));
        result
    }

    // RFC 8555 §7.1.1. No discovery, account or profile response is synthesized by the client.
    pub(super) fn discover(&self, meta: &str) -> DirectorySnapshot {
        self.discover_with_ari(meta, None)
    }

    fn discover_with_ari(&self, meta: &str, renewal: Option<&str>) -> DirectorySnapshot {
        let origin = self.server.origin();
        let ari = renewal.map_or_else(String::new, |path| {
            format!(r#","renewalInfo":"{origin}{path}""#)
        });
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{REGISTER}","newOrder":"{origin}{NEW_ORDER}"{ari},"meta":{{{meta}}}}}"#
        );
        self.queue(
            self.step("GET", DIRECTORY, &Reply::json(200, &body))
                .expect_body(&[])
                .unwrap(),
        );
        let observed = self
            .run(
                self.client
                    .directory(&self.op(), self.client.scope().directory()),
            )
            .unwrap();
        let [row] = &observed.evidence.attempts[..] else {
            panic!("expected one discovery")
        };
        assert_eq!(
            (row.method, row.purpose, row.stage),
            (Method::Get, Purpose::Directory, Stage::Validated)
        );
        assert!(head(row).target().as_str().eq(&self.url(DIRECTORY)));
        observed.value
    }

    // RFC 8555 §§6.2, 7.1.2 and 7.3. The JWK nonce from registration cannot fund a KID POST.
    fn register(
        &self,
        identity: &AccountIdentity<'_, AccountSigner, IsolatedRegistry>,
    ) -> Confirmed {
        self.nonce("AQ");
        let body = format!(r#"{{"status":"valid","orders":"{}"}}"#, self.url(LIST));
        let reply = Reply::json(201, &body)
            .field("Location", ACCOUNT)
            .nonce("Ag");
        self.queue(
            self.step("POST", REGISTER, &reply)
                .expect_jwk(&self.url(REGISTER), &self.point, "AQ", b"{}")
                .unwrap()
                .effect(),
        );
        let registered = self
            .run(self.client.register_account(
                &self.op(),
                &PendingAccount::new(identity),
                Registration::new(),
            ))
            .unwrap();
        post(
            &registered.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Confirmed,
        );
        let confirmed = registered.value.usable().unwrap();
        let saved = confirmed.as_unconfirmed().reference();
        assert!(saved.url().as_str().eq(&self.url(ACCOUNT)));
        assert_eq!(saved.claim(), &self.claim);
        self.inventory
            .record_confirmation(self.client.scope(), &self.claim, saved.url())
            .unwrap();
        confirmed.clone()
    }

    pub(super) fn queue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    pub(super) fn step(&self, method: &str, path: &str, reply: &Reply<'_>) -> Step {
        let head = format!(
            "HTTP/1.1 {} Test\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}\r\n",
            reply.status,
            reply.media,
            reply.body.len(),
            reply.fields,
        );
        let step = Step::new(
            method,
            &self.server.authority(),
            path,
            head.as_bytes(),
            reply.body.as_bytes(),
        )
        .unwrap()
        .timeout(WAIT)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap();
        match reply.nonce {
            Some(nonce) => step.issue_nonce(nonce).unwrap(),
            None => step,
        }
    }

    // RFC 8555 §§6.5 and 7.2. Only a flushed response head issues a grant to the peer.
    pub(super) fn nonce(&self, nonce: &'static str) {
        let reply = Reply::json(200, "")
            .field("Cache-Control", "no-store")
            .nonce(nonce);
        self.queue(self.step("HEAD", NONCE, &reply).expect_body(&[]).unwrap());
    }

    // RFC 8555 §7.2 and RFC 9110 §8.6. A fallback GET 204 has no Content-Length, even zero.
    pub(super) fn nonce_fallback(&self, value: Option<&'static str>) {
        self.queue(
            self.step("HEAD", NONCE, &Reply::json(405, ""))
                .expect_body(&[])
                .unwrap(),
        );
        let Some(value) = value else { return };
        let fields = format!(
            "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nReplay-Nonce: {value}\r\n\r\n"
        );
        self.queue(
            Step::new(
                "GET",
                &self.server.authority(),
                NONCE,
                fields.as_bytes(),
                &[],
            )
            .unwrap()
            .timeout(WAIT)
            .unwrap()
            .expect_sni("localhost")
            .unwrap()
            .expect_body(&[])
            .unwrap()
            .issue_nonce(value)
            .unwrap(),
        );
    }

    // RFC 8555 §§6.2–6.4. Compare the provisioned point, exact account, target and bytes.
    pub(super) fn kid(&self, path: &str, nonce: &str, payload: &str, reply: &Reply<'_>) -> Step {
        self.step("POST", path, reply)
            .expect_kid(
                &self.url(path),
                &self.point,
                &self.url(ACCOUNT),
                nonce,
                payload.as_bytes(),
            )
            .unwrap()
    }
}

pub(super) struct Reply<'a> {
    status: u16,
    media: &'static str,
    body: &'a str,
    fields: String,
    nonce: Option<&'static str>,
}

impl<'a> Reply<'a> {
    pub(super) fn json(status: u16, body: &'a str) -> Self {
        Self {
            status,
            body,
            media: "application/json",
            fields: String::new(),
            nonce: None,
        }
    }

    // RFC 8555 §6.7 and RFC 7807 §3.
    pub(super) fn problem(status: u16, body: &'a str) -> Self {
        Self {
            media: "application/problem+json",
            ..Self::json(status, body)
        }
    }

    pub(super) fn field(mut self, name: &str, value: &str) -> Self {
        write!(self.fields, "{name}: {value}\r\n").unwrap();
        self
    }

    pub(super) fn media(mut self, value: &'static str) -> Self {
        self.media = value;
        self
    }

    pub(super) fn nonce(mut self, value: &'static str) -> Self {
        self.nonce = Some(value);
        self.field("Replay-Nonce", value)
    }
}

pub(super) fn head(row: &AttemptSummary) -> &ReceiptMetadata {
    let Some(Receipt::Headers(head)) = &row.metadata else {
        panic!("expected an accepted response head")
    };
    head
}

pub(super) fn post(
    evidence: &Evidence,
    purpose: Purpose,
    status: u16,
    effect: Certainty,
) -> &AttemptSummary {
    let row = evidence.decisive_attempt().unwrap();
    assert_eq!(row.id, evidence.attempts[0].id);
    assert_eq!((row.method, row.purpose), (Method::Post, purpose));
    assert_eq!((row.status, row.effect), (Some(status), effect));
    assert!(row.handed_off() && row.headers_recorded && row.settled);
    assert_eq!(row.issuance.binding_conflict(), evidence.binding_conflict);
    if matches!(purpose, Purpose::NewAccount | Purpose::Finalize) {
        let pin = row.pin.as_ref().unwrap();
        assert!(pin.id.is_some());
        assert_eq!(
            pin.released,
            (effect != Certainty::Unknown).then_some(ReleaseKind::Settled)
        );
    } else {
        assert!(row.pin.is_none());
    }
    row
}

pub(super) fn cold(evidence: &Evidence) {
    let [parent, child] = evidence.attempts.as_slice() else {
        panic!("expected one nonce child")
    };
    assert_eq!(
        (child.method, child.purpose, child.parent),
        (Method::Head, Purpose::NewNonce, Some(parent.id))
    );
    assert_eq!((child.status, child.stage), (Some(200), Stage::Validated));
    assert!(head(child).no_store());
    assert_eq!(head(child).nonce_status(), NonceStatus::Valid);
}

pub(super) fn local(failure: &Failure, kind: FailureKind, effect: Certainty) {
    assert_eq!(
        (failure.kind, failure.stage, failure.effect),
        (kind, Stage::Local, effect)
    );
    let evidence = &failure.evidence;
    assert!(
        evidence.attempts.is_empty() && evidence.decisive.is_none() && evidence.journal.is_none()
    );
    assert!(evidence.provisional_order.is_none() && failure.problem.is_none());
}

// RFC 9110 §10.2.3. No automatic polling and no clamping to the operation deadline.
pub(super) fn delay(row: &AttemptSummary, seconds: u64) {
    let head = head(row);
    let advice = head.advice();
    assert_eq!(advice.status(), RetryStatus::Valid);
    assert_eq!(advice.source(), Some(RetrySource::DelaySeconds));
    assert_eq!(advice.observed_at(), head.observed_at());
    let wait = Duration::from_secs(seconds);
    assert_eq!(advice.delay(), Some(wait));
    assert_eq!(advice.earliest(), head.observed_at().checked_add(wait));
}

pub(super) fn masked(value: &(impl Debug + ?Sized)) {
    for text in [format!("{value:?}"), format!("{value:#?}")] {
        for marker in [
            "localhost",
            "private-",
            "remote-",
            "opaque-",
            "leaf.test",
            "eyJ",
            "MIIB",
        ] {
            assert!(
                !text.contains(marker),
                "sensitive value in diagnostic output"
            );
        }
    }
}
