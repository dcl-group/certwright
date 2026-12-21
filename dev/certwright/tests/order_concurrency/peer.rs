//! Two exchange slots, one sequential TLS listener and one isolated volatile journal.

use std::{
    cell::Cell,
    future::{poll_fn, ready},
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::Poll,
    time::Duration,
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AdapterResult, AwsLcCrypto,
    AwsLcSigner, BodyBytes, BodyLimits, CertificateRef, Client, CollectionBudget, CorrelationToken,
    Deferral, DirectoryUrl, Dispatched, DnsNames, Formats, FramingPolicy, HttpsBody,
    HttpsTransport, IsolatedRegistry, JournalId, Limits, NeverCancel, OperationContext,
    OperationId, OrderInput, OrderSnapshot, OrderStatus, PendingAccount, ProductVersion,
    ProviderId, Purpose, Received, RecordId, Registration, RegistryId, ResolvedAddresses, Resolver,
    RoutingPolicy, Scope, Signature, Signer, TokioClock, Transport, TransportIdentity,
    VolatileObserver,
};
use certwright_mock::{MockServer, Outcome, Step, TlsVersion};
use tokio::runtime::{Builder, Runtime};

use super::{
    observer::{Journal, Log},
    pki::{NAMES, chain, leaf, payload, pem, signed},
};

const WAIT: Duration = Duration::from_secs(30);
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// RFC 8555 §§6.4, 7.1.1–3, 7.4 and 7.4.2. The peer checks the raw and protected targets.
const DIRECTORY: &str = "/directory";
const NONCE: &str = "/nonce";
const REGISTER: &str = "/register";
const ACCOUNT: &str = "/account/1";
pub(super) const CREATE: &str = "/new-order";
pub(super) const INPUT: &str =
    r#"{"identifiers":[{"type":"dns","value":"*.leaf.test"},{"type":"dns","value":"leaf.test"}]}"#;
pub(super) const ORDER: &str = "/order/%41?o=%2f&o=%2F";
pub(super) const FINALIZE: &str = "/finalize/%61?ref=%2F";
pub(super) const CERTIFICATE: &str = "/chain/%41?leaf=%2F";
pub(super) const APEX: &str = "/authorization/apex";
pub(super) const WILDCARD: &str = "/authorization/wildcard";
const PEM: &str = "application/pem-certificate-chain";

struct Loopback;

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

#[derive(Clone, Copy)]
pub(super) enum Cut {
    Body,
    Settlement,
    Signature,
    NonceAdmission,
    BeforeDebit,
    AfterDebit,
}

pub(super) async fn pause_once(armed: &AtomicBool) {
    poll_fn(|cx| {
        if armed.swap(false, SeqCst) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

pub(super) struct Key {
    inner: AwsLcSigner,
    pause: AtomicBool,
}

impl Signer for Key {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.inner.public()
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        let signature = self.inner.sign(input).await?;
        pause_once(&self.pause).await;
        Ok(signature)
    }
}

pub(super) struct Paused {
    inner: HttpsTransport<Loopback>,
    pause: Arc<AtomicBool>,
}

impl Transport for Paused {
    type Body = HttpsBody;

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
        self.inner.start(request).await
    }

    async fn read(&self, body: Self::Body, limits: BodyLimits) -> AdapterResult<BodyBytes> {
        // Release the socket after the acknowledged read, but keep the bound bytes inside
        // this future. The peer can now serve a second request before either body is decoded.
        let bytes = self.inner.read(body, limits).await?;
        pause_once(&self.pause).await;
        Ok(bytes)
    }
}

pub(super) type Bound<'a> = Account<'a, Key, IsolatedRegistry>;
type Host = Client<Paused, Journal, TokioClock, AwsLcCrypto>;

pub(super) struct Peer {
    pub(super) client: Host,
    pub(super) signer: Key,
    pub(super) log: Arc<Mutex<Log>>,
    pub(super) der: Vec<u8>,
    key: EcdsaKeyPair,
    pause: Arc<AtomicBool>,
    settlement: Arc<AtomicBool>,
    nonce_admission: Arc<AtomicBool>,
    before_debit: Arc<AtomicBool>,
    after_debit: Arc<AtomicBool>,
    server: MockServer,
    point: Vec<u8>,
    correlation: CorrelationToken,
    next: Cell<u8>,
    runtime: Runtime,
}

// Requests 3 and 5 are registration and creation. Processing requires exactly one CSR at 6.
pub(super) fn both(
    start: &OrderStatus,
    requests: usize,
    case: impl Fn(&Peer, &Bound<'_>, &OrderSnapshot),
) {
    let effects: &[usize] = if *start == OrderStatus::Processing {
        &[3, 5, 6]
    } else {
        &[3, 5]
    };
    with_account(requests, effects, |p, account| {
        let order = p.create(account, start);
        assert_eq!(order.status(), start);
        case(p, account, &order);
    });
}

pub(super) fn with_account(requests: usize, effects: &[usize], case: impl Fn(&Peer, &Bound<'_>)) {
    with_debits(requests, requests, effects, case);
}

pub(super) fn with_debits(
    requests: usize,
    debits: usize,
    effects: &[usize],
    case: impl Fn(&Peer, &Bound<'_>),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let (p, registry, claim) = Peer::new(version);
        let origin = p.server.origin();
        // RFC 8555 §§7.1.1, 7.2 and 7.3. The first KID operation starts cold.
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{REGISTER}","newOrder":"{origin}{CREATE}"}}"#
        );
        p.enqueue(
            p.step("GET", DIRECTORY, &body, None)
                .expect_body(&[])
                .unwrap(),
        );
        let directory = p
            .run(p.client.directory(&p.op(), p.client.scope().directory()))
            .unwrap();
        let identity = AccountIdentity::new(&directory.value, &p.signer, registry.as_ref(), &claim);
        p.nonce("AQ");
        p.enqueue(
            p.step("POST", REGISTER, r#"{"status":"valid"}"#, None)
                .expect_jwk(&p.url(REGISTER), &p.point, "AQ", b"{}")
                .unwrap()
                .effect(),
        );
        let registered = p
            .run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap();
        let confirmed = registered.value.usable().unwrap();
        registry
            .record_confirmation(
                p.client.scope(),
                &claim,
                confirmed.as_unconfirmed().reference().url(),
            )
            .unwrap();
        let account = Account::new(&identity, confirmed);
        case(&p, &account);
        p.log.lock().unwrap().check_debits(requests, debits);
        p.server.wait_done(requests, WAIT).unwrap();
        let seen = p.server.shutdown().unwrap();
        assert_eq!(
            (seen.connections, seen.requests, seen.events.len()),
            (requests, requests, requests)
        );
        assert_eq!(seen.exhausted, 0);
        assert_eq!(seen.effects, effects.len());
        for event in seen.events {
            assert_eq!(event.tls, Some(version));
            assert!(event.request && event.sni_present && event.resumed == Some(false));
            assert_eq!(event.effect, effects.contains(&event.id));
            assert_eq!(event.outcome, Outcome::ClientClosed);
        }
    }
}

impl Peer {
    fn new(version: TlsVersion) -> (Self, Arc<IsolatedRegistry>, AccountClaim) {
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
            Purpose::Finalize,
            Purpose::Download,
            Purpose::ReadChallenge,
            Purpose::Acknowledge,
        ] {
            routes = routes
                .with_address(purpose, directory.target(), IP)
                .unwrap();
        }
        let pause = Arc::default();
        let transport = Paused {
            inner: HttpsTransport::new(routes.clone(), Loopback, &[server.root_der()]).unwrap(),
            pause: Arc::clone(&pause),
        };
        let account = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = account.public_key().as_ref().to_vec();
        let signer = Key {
            inner: AwsLcSigner::new(account).unwrap(),
            pause: AtomicBool::default(),
        };
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            &scope,
            AccountId::new([3; 16]).unwrap(),
            signer.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
        );
        let registry = Arc::new(
            IsolatedRegistry::new(
                scope,
                claim.clone(),
                JournalId::new([4; 16]).unwrap(),
                Deferral::new(Duration::from_secs(1)).unwrap(),
            )
            .unwrap(),
        );
        let log = Arc::default();
        let settlement = Arc::default();
        let nonce_admission = Arc::default();
        let before_debit = Arc::default();
        let after_debit = Arc::default();
        let observer = Journal {
            pause: Arc::clone(&settlement),
            nonce_admission: Arc::clone(&nonce_admission),
            before_debit: Arc::clone(&before_debit),
            after_debit: Arc::clone(&after_debit),
            inner: VolatileObserver::for_account(Arc::clone(&registry)).unwrap(),
            log: Arc::clone(&log),
        };
        let client = Client::new(
            transport,
            observer,
            TokioClock::new(),
            limits,
            routes,
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        let key = leaf();
        let peer = Self {
            client,
            signer,
            log,
            der: signed(&key, NAMES),
            key,
            pause,
            settlement,
            nonce_admission,
            before_debit,
            after_debit,
            server,
            point,
            correlation: CorrelationToken::new("private-poll").unwrap(),
            next: Cell::new(0),
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
        };
        (peer, registry, claim)
    }

    pub(super) fn op(&self) -> OperationContext<'_> {
        let id = self.next.get().checked_add(1).unwrap();
        self.next.set(id);
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([id; 16]).unwrap(),
            correlation: &self.correlation,
            deadline: self.client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 2,
            commit_timeout: WAIT,
        }
    }

    pub(super) fn run<F: Future + Send>(&self, work: F) -> F::Output {
        self.runtime.block_on(work)
    }

    // Only poll the selected operation. The caller resumes each pinned future explicitly.
    pub(super) fn park<F: Future + Send>(&self, cut: Cut, mut work: Pin<&mut F>) {
        let armed = match cut {
            Cut::Body => self.pause.as_ref(),
            Cut::Settlement => &self.settlement,
            Cut::Signature => &self.signer.pause,
            Cut::NonceAdmission => &self.nonce_admission,
            Cut::BeforeDebit => &self.before_debit,
            Cut::AfterDebit => &self.after_debit,
        };
        assert!(!armed.swap(true, SeqCst));
        self.runtime.block_on(poll_fn(|cx| {
            assert!(
                work.as_mut().poll(cx).is_pending(),
                "operation missed the requested barrier"
            );
            if armed.load(SeqCst) {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.origin())
    }

    fn enqueue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    // RFC 9112 §2.1, RFC 8555 §§6.5, 7.2–4 and 9.1. The mock grants only emitted nonces.
    fn step(&self, method: &str, path: &str, body: &str, next: Option<&str>) -> Step {
        let (status, location) = match path {
            REGISTER => (201, format!("Location: {ACCOUNT}\r\n")),
            CREATE => (201, format!("Location: {ORDER}\r\n")),
            _ => (200, String::new()),
        };
        let media = if path == CERTIFICATE {
            PEM
        } else {
            "application/json"
        };
        let grant = next.map_or_else(String::new, |nonce| format!("Replay-Nonce: {nonce}\r\n"));
        let head = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: {media}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{location}{grant}\r\n",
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
        .timeout(WAIT)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("accept-encoding", b"identity")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
        .await_client_close();
        match next {
            Some(nonce) => step.issue_nonce(nonce).unwrap(),
            None => step,
        }
    }

    pub(super) fn nonce(&self, value: &str) {
        self.enqueue(
            self.step("HEAD", NONCE, "", Some(value))
                .expect_body(&[])
                .unwrap(),
        );
    }

    // RFC 8555 §7.2 and design §5.2. A successful HEAD can leave the
    // client without a nonce. The fallback GET needs its own admission.
    pub(super) fn empty_head(&self) {
        self.enqueue(self.step("HEAD", NONCE, "", None).expect_body(&[]).unwrap());
    }

    // RFC 8555 §§6.2–5. Verify the granted nonce, account, exact target, signature and payload.
    pub(super) fn post(
        &self,
        path: &str,
        nonce: &str,
        input: &str,
        body: &str,
        next: Option<&str>,
    ) {
        let step = self
            .step("POST", path, body, next)
            .expect_kid(
                &self.url(path),
                &self.point,
                &self.url(ACCOUNT),
                nonce,
                input.as_bytes(),
            )
            .unwrap();
        self.enqueue(match path {
            CREATE | FINALIZE => step.effect(),
            "/challenge/apex" if input == "{}" => step.effect(),
            CERTIFICATE => step.expect_header("accept", PEM.as_bytes()).unwrap(),
            _ => step,
        });
    }

    // RFC 8555 §§7.1.3, 7.1.6 and 7.4. Keep every previously known target stable.
    pub(super) fn body(&self, status: &str) -> String {
        let origin = self.server.origin();
        let certificate = if status == "valid" {
            format!(r#","certificate":"{origin}{CERTIFICATE}""#)
        } else {
            String::new()
        };
        format!(
            r#"{{
                "status":"{status}", "expires":"2099-01-02T00:00:00Z",
                "identifiers":[{{"type":"dns","value":"leaf.test"}},{{"type":"dns","value":"*.leaf.test"}}],
                "authorizations":["{origin}{APEX}","{origin}{WILDCARD}"],
                "finalize":"{origin}{FINALIZE}"{certificate}
            }}"#
        )
    }

    pub(super) fn create(&self, account: &Bound<'_>, start: &OrderStatus) -> OrderSnapshot {
        self.nonce("Ag");
        let (status, grant) = match start {
            OrderStatus::Pending => ("pending", "BA"),
            OrderStatus::Ready => ("ready", "BA"),
            OrderStatus::Processing => ("ready", "Aw"),
            _ => panic!("unsupported initial state"),
        };
        self.post(CREATE, "Ag", INPUT, &self.body(status), Some(grant));
        let input =
            OrderInput::new(DnsNames::parse(NAMES.iter().copied(), self.client.limits()).unwrap());
        let created = self
            .run(self.client.new_order(&self.op(), account, input))
            .unwrap()
            .value;
        if *start != OrderStatus::Processing {
            return created;
        }
        let ready = created.ready().unwrap();
        self.post(
            FINALIZE,
            "Aw",
            &payload(&self.der),
            &self.body("processing"),
            Some("BA"),
        );
        self.run(
            self.client
                .finalize_csr(&self.op(), account, &ready, &self.der),
        )
        .unwrap()
        .value
    }

    // RFC 8555 §7.4.2. A real authenticated download exercises both the local guard and
    // the observer's current revision. Byte equality is independent of trust in this chain.
    pub(super) fn download(&self, account: &Bound<'_>, certificate: &CertificateRef, nonce: &str) {
        let [leaf, issuer] = chain(&self.key);
        let body = pem(&leaf) + &pem(&issuer);
        let budget = CollectionBudget::new(
            RecordId::new([5; 16]).unwrap(),
            RecordId::new([6; 16]).unwrap(),
            certificate.order().details().expires().unwrap(),
            1,
            self.client.limits(),
        )
        .unwrap();
        self.post(CERTIFICATE, nonce, "", &body, None);
        let result = self
            .run(self.client.download(
                &self.op(),
                account,
                certificate,
                &Formats::PemChain,
                &budget,
            ))
            .unwrap();
        assert_eq!(result.evidence.attempts.len(), 1);
        assert!(
            result.value.pem() == body.as_bytes() && result.value.source() == certificate.url()
        );
    }
}
