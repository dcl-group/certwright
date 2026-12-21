//! One loopback peer, one account, two slots and no background client tasks.

use std::{
    cell::Cell,
    future::{pending, poll_fn, ready},
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        Arc, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AdapterResult, AwsLcCrypto,
    AwsLcSigner, Certainty, Client, Clock, CorrelationToken, Deferral, DirectoryUrl,
    HttpsTransport, IsolatedRegistry, JournalId, Limits, Method, NeverCancel, OperationContext,
    OperationId, Outcome, PendingAccount, ProductVersion, ProviderId, Purpose, Registration,
    RegistryId, ResolvedAddresses, Resolver, RoutingPolicy, Scope, Signature, Signer,
    TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, Outcome as PeerOutcome, Step, TlsVersion};
use tokio::{
    runtime::{Builder, Runtime},
    time::timeout,
};

use super::journal::{Gates, Inventory, Journal, Log};

const WAIT: Duration = Duration::from_secs(30);
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// RFC 8555 §§6.4–5, 7.1.1–3, 7.2–4 and 9.1. Script coordinates never come from the client.
const DIRECTORY: &str = "/directory";
const NONCE: &str = "/nonce";
const REGISTER: &str = "/register";
pub(super) const ACCOUNT: &str = "/account/%41?k=%2f&k=%2F";
pub(super) const CREATE: &str = "/orders?batch=%2F";
pub(super) const CHAIN: &str = "/chain/%41?leaf=%2F";
const PEM: &str = "application/pem-certificate-chain";

pub(super) struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        host: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert!(host.eq_ignore_ascii_case("localhost"));
        ready(ResolvedAddresses::complete([IP], limits))
    }
}

// 2030-01-01 UTC. All policy samples are fixed. A separate real timeout bounds every poll loop.
pub(super) fn instant(seconds: u64) -> SystemTime {
    const EPOCH_SECONDS: u64 = 1_893_456_000;
    UNIX_EPOCH
        .checked_add(Duration::from_secs(EPOCH_SECONDS))
        .unwrap()
        .checked_add(Duration::from_secs(seconds))
        .unwrap()
}

pub(super) struct Fixed;

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        instant(0)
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

pub(super) struct Key {
    inner: AwsLcSigner,
    signatures: AtomicUsize,
}

impl Signer for Key {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.inner.public()
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        self.signatures.fetch_add(1, SeqCst);
        self.inner.sign(input).await
    }
}

pub(super) type Bound<'a> = Account<'a, Key, Inventory>;
type Host = Client<HttpsTransport<Loopback>, Journal, Fixed, AwsLcCrypto>;

pub(super) struct Peer {
    pub(super) client: Host,
    pub(super) gates: Arc<Gates>,
    pub(super) inventory: Inventory,
    pub(super) claim: AccountClaim,
    server: MockServer,
    signer: Key,
    point: Vec<u8>,
    correlation: CorrelationToken,
    next: Cell<u8>,
    runtime: Runtime,
}

pub(super) fn both(
    requests: usize,
    effects: &[usize],
    case: impl Fn(&Peer, &Bound<'_>, &Bound<'_>),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let p = Peer::new(version);
        // RFC 8555 §§7.1.1, 7.2–3. The pending-key grant cannot authorize a KID request.
        let origin = p.server.origin();
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{REGISTER}","newOrder":"{origin}{CREATE}"}}"#
        );
        p.enqueue(
            p.step("GET", DIRECTORY, &body, None, None)
                .expect_body(&[])
                .unwrap(),
        );
        let op = p.op(1);
        let directory = p
            .run(&op, p.client.directory(&op, p.client.scope().directory()))
            .unwrap();
        let identity = AccountIdentity::new(&directory.value, &p.signer, &p.inventory, &p.claim);
        p.nonce("AQ");
        p.enqueue(
            p.step(
                "POST",
                REGISTER,
                r#"{"status":"valid"}"#,
                Some("Ag"),
                Some(ACCOUNT),
            )
            .expect_jwk(&p.url(REGISTER), &p.point, "AQ", b"{}")
            .unwrap()
            .effect(),
        );
        let op = p.op(2);
        let registered = p
            .run(
                &op,
                p.client.register_account(
                    &op,
                    &PendingAccount::new(&identity),
                    Registration::new(),
                ),
            )
            .unwrap();
        assert_eq!(
            registered.evidence.decisive_attempt().unwrap().effect,
            Certainty::Confirmed
        );
        let confirmed = registered.value.usable().unwrap();
        let reference = confirmed.as_unconfirmed().reference();
        assert!(reference.url().as_str().eq(&p.url(ACCOUNT)));
        p.inventory
            .inner
            .record_confirmation(p.client.scope(), &p.claim, reference.url())
            .unwrap();
        let other = AccountClaim::new(
            p.claim.registry(),
            p.client.scope(),
            AccountId::new([9; 16]).unwrap(),
            p.claim.fingerprint(),
        );
        let wrong = AccountIdentity::new(&directory.value, &p.signer, &p.inventory, &other);
        case(
            &p,
            &Account::new(&identity, confirmed),
            &Account::new(&wrong, confirmed),
        );

        p.verify(requests, effects, version);
    }
}

impl Peer {
    fn verify(self, requests: usize, effects: &[usize], version: TlsVersion) {
        self.server.wait_done(requests, WAIT).unwrap();
        let seen = self.server.shutdown().unwrap();
        let log = self.inventory.log.lock().unwrap();
        assert_eq!(
            (seen.connections, seen.requests, seen.events.len()),
            (requests, requests, requests)
        );
        assert_eq!((seen.effects, seen.exhausted), (effects.len(), 0));
        let posts = log
            .dispatched()
            .filter(|row| row.method == Method::Post)
            .count();
        assert_eq!(
            self.signer.signatures.load(SeqCst),
            posts.checked_add(log.unsent_triggers.len()).unwrap()
        );
        for (event, row) in seen.events.iter().zip(log.dispatched()) {
            assert_eq!(event.tls, Some(version));
            assert!(event.request && event.sni_present && event.resumed == Some(false));
            assert_eq!(event.effect, effects.contains(&event.id));
            assert_eq!(event.status, row.status);
            assert_eq!(
                event.effect,
                matches!(row.effect, Certainty::Confirmed | Certainty::Unknown)
            );
            if row.effect == Certainty::Unknown {
                assert_eq!(row.purpose, Purpose::Finalize);
                assert_eq!((event.outcome, event.body_bytes), (PeerOutcome::Abrupt, 9));
                assert!(row.body_bytes.is_none());
            } else {
                assert!(matches!(
                    event.outcome,
                    PeerOutcome::Complete | PeerOutcome::Disconnected
                ));
                assert_eq!(row.body_bytes, Some(event.body_bytes));
            }
        }
    }

    fn new(version: TlsVersion) -> Self {
        let server = MockServer::start_with(version).unwrap();
        let limits = Limits::new(WAIT, WAIT)
            .unwrap()
            .with_concurrency(2)
            .unwrap();
        let directory =
            DirectoryUrl::new(&format!("{}{DIRECTORY}", server.origin()), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory.clone());
        let mut routes = RoutingPolicy::new(scope.clone());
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
        ] {
            routes = routes
                .with_address(purpose, directory.target(), IP)
                .unwrap();
        }
        let transport =
            HttpsTransport::new(routes.clone(), Loopback, &[server.root_der()]).unwrap();
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = key.public_key().as_ref().to_vec();
        let signer = Key {
            inner: AwsLcSigner::new(key).unwrap(),
            signatures: AtomicUsize::default(),
        };
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            &scope,
            AccountId::new([3; 16]).unwrap(),
            signer.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
        );
        let inventory = Inventory {
            inner: Arc::new(
                IsolatedRegistry::new(
                    scope,
                    claim.clone(),
                    JournalId::new([4; 16]).unwrap(),
                    Deferral::new(Duration::from_secs(1)).unwrap(),
                )
                .unwrap(),
            ),
            log: Arc::default(),
        };
        let gates = Arc::default();
        let observer = Journal {
            inner: VolatileObserver::for_account(Arc::clone(&inventory.inner)).unwrap(),
            gates: Arc::clone(&gates),
            log: Arc::clone(&inventory.log),
        };
        let client = Client::new(
            transport,
            observer,
            Fixed,
            limits,
            routes,
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            client,
            gates,
            inventory,
            claim,
            server,
            signer,
            point,
            correlation: CorrelationToken::new("private-parallel").unwrap(),
            next: Cell::new(0),
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
        }
    }

    pub(super) fn log(&self) -> MutexGuard<'_, Log> {
        self.inventory.log.lock().unwrap()
    }

    pub(super) fn account_key(&self) -> &AccountKey {
        self.signer.public().unwrap()
    }

    pub(super) fn op(&self, credits: u32) -> OperationContext<'_> {
        let id = self.next.get().checked_add(1).unwrap();
        self.next.set(id);
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([id; 16]).unwrap(),
            correlation: &self.correlation,
            deadline: self.client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: credits,
            commit_timeout: WAIT,
        }
    }

    pub(super) fn drive<F: Future + Send>(&self, work: F) -> F::Output {
        self.runtime
            .block_on(async { timeout(WAIT, work).await.expect("test watchdog expired") })
    }

    pub(super) fn run<T>(
        &self,
        op: &OperationContext<'_>,
        work: impl Future<Output = Outcome<T>> + Send,
    ) -> Outcome<T> {
        let result = self.drive(work);
        let evidence = match &result {
            Ok(success) => &success.evidence,
            Err(error) => &error.evidence,
        };
        self.log().check(op, evidence);
        result
    }

    pub(super) fn park<F: Future + Send>(&self, gate: &AtomicBool, mut work: Pin<&mut F>) {
        assert!(!gate.swap(true, SeqCst));
        self.drive(poll_fn(|cx| {
            assert!(
                work.as_mut().poll(cx).is_pending(),
                "operation missed its barrier"
            );
            if gate.load(SeqCst) {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.origin())
    }

    pub(super) fn enqueue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    // RFC 9112 §2.1, RFC 8555 §§6.5 and 7.2–4. A grant is usable only after the peer emits it.
    fn step(
        &self,
        method: &str,
        path: &str,
        body: &str,
        next: Option<&str>,
        location: Option<&str>,
    ) -> Step {
        let status = if location.is_some() { 201 } else { 200 };
        let media = if path == CHAIN {
            PEM
        } else {
            "application/json"
        };
        let grant = next.map_or_else(String::new, |value| format!("Replay-Nonce: {value}\r\n"));
        let field = location.map_or_else(String::new, |value| format!("Location: {value}\r\n"));
        let head = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: {media}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{field}{grant}\r\n",
            body.len()
        );
        let step = Step::new(
            method,
            &self.server.authority(),
            path,
            head.as_bytes(),
            body.as_bytes(),
        )
        .unwrap()
        .status(status)
        .unwrap()
        .timeout(WAIT)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("accept-encoding", b"identity")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap();
        match next {
            Some(nonce) => step.issue_nonce(nonce).unwrap(),
            None => step,
        }
    }

    pub(super) fn nonce(&self, nonce: &str) {
        self.enqueue(
            self.step("HEAD", NONCE, "", Some(nonce), None)
                .expect_body(&[])
                .unwrap(),
        );
    }

    // RFC 8555 §§6.2–5. Verify the exact request target, account, nonce, payload and signature.
    pub(super) fn post(
        &self,
        path: &str,
        nonce: &str,
        input: &str,
        body: &str,
        next: Option<&str>,
        location: Option<&str>,
    ) -> Step {
        let step = self
            .step("POST", path, body, next, location)
            .expect_kid(
                &self.url(path),
                &self.point,
                &self.url(ACCOUNT),
                nonce,
                input.as_bytes(),
            )
            .unwrap();
        if path == CHAIN {
            step.expect_header("accept", PEM.as_bytes()).unwrap()
        } else {
            step
        }
    }
}
