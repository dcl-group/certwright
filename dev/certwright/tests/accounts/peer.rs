//! Independent, byte-exact loopback scripts and a single fresh account per scenario.

#[path = "../support/connection.rs"]
mod connection;

use std::{
    cell::Cell,
    error::Error,
    fmt::Debug,
    future::ready,
    mem,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use certwright::{
    AccountClaim, AccountId, AccountIdentity, AccountKey, AccountRole, AccountSnapshot,
    AdapterResult, AttemptSummary, AwsLcCrypto, AwsLcSigner, Certainty, Client, CorrelationToken,
    Deferral, DirectorySnapshot, DirectoryUrl, Evidence, Failure, FailureKind, HttpsTransport,
    IsolatedRegistry, JournalId, Limits, Method, NeverCancel, OperationContext, OperationId,
    Outcome, PendingAccount, ProductVersion, ProviderId, Purpose, Receipt, ReceiptMetadata,
    Registration, Registry, RegistryId, ResolvedAddresses, Resolver, RoutingPolicy, Scope,
    Signature, Signer, Stage, TokioClock, TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, Outcome as PeerOutcome, Step, TlsVersion};
use tokio::runtime::{Builder, Runtime};

use super::journal::{Journal, Log, Stop};

const WAIT: Duration = Duration::from_secs(30);
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// RFC 8555 §§6.4, 7.1.1 and 7.3. Repeated query keys and escape case are significant.
const DIRECTORY: &str = "/directory?scope=%61";
const NONCE: &str = "/nonce";
pub(super) const REGISTER: &str = "/register?tag=%2f&tag=%2F";
pub(super) const ACCOUNT: &str = "/account/%61?ref=%2F&ref=%2f";
pub(super) const VALID: &str = r#"{"status":"valid"}"#;
// RFC 8555 §7.3.1. A lookup never carries contacts, agreement or an external binding.
pub(super) const LOOKUP: &str = r#"{"onlyReturnExisting":true}"#;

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

pub(super) struct AccountSigner {
    inner: AwsLcSigner,
    identities: AtomicUsize,
    signatures: AtomicUsize,
}

impl Signer for AccountSigner {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.identities.fetch_add(1, Relaxed);
        self.inner.public()
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        self.signatures.fetch_add(1, Relaxed);
        self.inner.sign(input)
    }
}

type Host = Client<HttpsTransport<Loopback>, Journal, TokioClock, AwsLcCrypto>;

pub(super) struct Peer {
    pub(super) server: MockServer,
    pub(super) client: Host,
    pub(super) inventory: Arc<IsolatedRegistry>,
    pub(super) claim: AccountClaim,
    pub(super) signer: AccountSigner,
    pub(super) point: Vec<u8>,
    pub(super) routes: RoutingPolicy,
    tag: CorrelationToken,
    runtime: Runtime,
    sequence: Cell<u8>,
    debits: Cell<usize>,
    posts: Cell<usize>,
    log: Arc<Mutex<Log>>,
}

pub(super) fn limits() -> Limits {
    Limits::new(WAIT, WAIT)
        .unwrap()
        .with_concurrency(1)
        .unwrap()
}

// Count connections and HTTP requests independently of the observer. Effect IDs are one-based.
pub(super) fn both(requests: usize, effects: &[usize], case: impl Fn(&Peer)) {
    configured(&limits(), None, requests, effects, case);
}

pub(super) fn configured(
    limits: &Limits,
    omit: Option<Purpose>,
    requests: usize,
    effects: &[usize],
    case: impl Fn(&Peer),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = Peer::new(version, limits.clone(), omit);
        case(&peer);
        assert_eq!(peer.debits.get(), requests);
        assert_eq!(peer.signer.signatures.load(Relaxed), peer.posts.get());
        assert_eq!(peer.server.journal().connections, requests);
        if requests != 0 {
            peer.server.wait_done(requests, WAIT).unwrap();
        }
        let journal = peer.server.shutdown().unwrap();
        assert_eq!(journal.exhausted, 0);
        assert_eq!(
            (journal.requests, journal.connections),
            (requests, requests)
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
    fn new(version: TlsVersion, limits: Limits, omit: Option<Purpose>) -> Self {
        let server = MockServer::start_with(version).unwrap();
        let url = DirectoryUrl::new(&format!("{}{DIRECTORY}", server.origin()), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, url.clone());
        let mut routes = connection::routes(scope.clone(), version);
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::NewOrder,
            Purpose::ReadAccount,
            Purpose::UpdateContacts,
            Purpose::ListOrders,
        ] {
            if Some(purpose) != omit {
                routes = routes.with_address(purpose, url.target(), IP).unwrap();
            }
        }
        let connector =
            HttpsTransport::new(routes.clone(), Loopback, &[server.root_der()]).unwrap();
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        // Pin the provisioner's point before handing the key to the client (RFC 5480 §2.2).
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
        let log = Arc::default();
        let observer = Journal {
            inner: VolatileObserver::for_account(Arc::clone(&inventory)).unwrap(),
            log: Arc::clone(&log),
        };
        let client = Client::new(
            connector,
            observer,
            TokioClock::new(),
            limits,
            routes.clone(),
            TransportIdentity::new(ProductVersion::new("hyper/1.13.1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            server,
            client,
            inventory,
            claim,
            routes,
            point,
            log,
            signer: AccountSigner {
                inner,
                identities: AtomicUsize::default(),
                signatures: AtomicUsize::default(),
            },
            tag: CorrelationToken::new("private-correlation").unwrap(),
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
            sequence: Cell::default(),
            debits: Cell::default(),
            posts: Cell::default(),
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

    pub(super) fn role(&self) -> AccountRole {
        self.runtime
            .block_on(
                self.inventory
                    .account_role(self.client.scope(), &self.claim),
            )
            .unwrap()
    }

    pub(super) fn commit(&self, snapshot: &AccountSnapshot) {
        let reference = snapshot.reference().reference();
        assert!(reference.url().as_str().eq(&self.url(ACCOUNT)));
        assert_eq!(reference.scope(), self.client.scope());
        assert_eq!(reference.claim(), &self.claim);
        assert_eq!(self.role(), AccountRole::Pending);
        self.inventory
            .record_confirmation(self.client.scope(), &self.claim, reference.url())
            .unwrap();
        assert_eq!(self.role().active_target().unwrap(), reference.url());
    }

    pub(super) fn at_post_settlement(
        &self,
        lose_ack: bool,
        check: impl FnOnce(certwright::Stage, Option<certwright::FailureKind>) + Send + 'static,
    ) {
        let mut log = self.log.lock().unwrap();
        log.lose_post_ack = lose_ack;
        log.post_check = Some(Box::new(check));
    }

    pub(super) fn after_head(&self, purpose: Purpose, action: impl FnOnce() + Send + 'static) {
        self.log.lock().unwrap().after_head = Some((purpose, Box::new(action)));
    }

    pub(super) fn cancel_on_registration_head(&self) -> Arc<Stop> {
        let stop = Arc::new(Stop::default());
        let signal = Arc::clone(&stop);
        self.after_head(Purpose::NewAccount, move || signal.request());
        stop
    }

    pub(super) fn run<T: Debug>(
        &self,
        work: impl Future<Output = Outcome<T>> + Send,
    ) -> Outcome<T> {
        let result = self.runtime.block_on(work);
        let evidence = match &result {
            Ok(observed) => {
                masked(&observed.value);
                assert!(observed.evidence.provisional_account.is_none());
                &observed.evidence
            }
            Err(failure) => {
                for error in std::iter::successors(Some(failure as &dyn Error), |&e| e.source()) {
                    masked(error);
                    private(&error.to_string());
                }
                &failure.evidence
            }
        };
        masked(&result);
        connection::check_client(evidence, &self.routes, &self.server);
        masked(evidence);
        assert_eq!(evidence.operation.as_bytes(), &[self.sequence.get(); 16]);
        assert_eq!(evidence.correlation, self.tag);
        let log = mem::take(&mut *self.log.lock().unwrap());
        let charged = log.check(evidence);
        self.debits
            .set(self.debits.get().checked_add(charged).unwrap());
        assert_eq!(self.server.journal().requests, self.debits.get());
        for row in &evidence.attempts {
            assert!(row.retry_of.is_none());
            if row.method == Method::Post && row.dispatched() {
                self.posts.set(self.posts.get().checked_add(1).unwrap());
            }
            if row.purpose == Purpose::NewNonce {
                assert_eq!(row.parent, Some(evidence.attempts[0].id));
                assert!(row.pin.is_none());
                assert_eq!(row.effect, Certainty::NotApplicable);
            } else {
                assert!(row.parent.is_none());
            }
            if let Some(Receipt::Headers(head)) = &row.metadata {
                assert_eq!(head.scope(), self.client.scope());
                let path = match row.purpose {
                    Purpose::Directory => DIRECTORY,
                    Purpose::NewNonce => NONCE,
                    Purpose::NewAccount => REGISTER,
                    Purpose::ReadAccount | Purpose::UpdateContacts => ACCOUNT,
                    _ => panic!("unexpected account request"),
                };
                assert!(head.target().as_str().eq(&self.url(path)));
            }
        }
        result
    }

    // RFC 8555 §7.1.1. The endpoint map is independent of the client's decoded snapshot.
    pub(super) fn discover(&self, meta: &str) -> DirectorySnapshot {
        let origin = self.server.origin();
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{REGISTER}","newOrder":"{origin}/orders","meta":{{{meta}}}}}"#
        );
        let reply = Reply::json(200, &body);
        self.queue(
            self.step("GET", DIRECTORY, &reply)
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
            panic!("unexpected discovery attempt")
        };
        assert_eq!(
            (row.method, row.purpose, row.stage),
            (Method::Get, Purpose::Directory, Stage::Validated)
        );
        assert_eq!(row.effect, Certainty::NotApplicable);
        observed.value
    }

    pub(super) fn queue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    fn step(&self, method: &str, path: &str, reply: &Reply<'_>) -> Step {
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

    // RFC 8555 §§6.5 and 7.2. A grant is usable only after the peer flushes its head.
    pub(super) fn nonce(&self, nonce: &'static str) {
        let reply = Reply::json(200, "")
            .field("Cache-Control", "no-store")
            .nonce(nonce);
        self.queue(self.step("HEAD", NONCE, &reply).expect_body(&[]).unwrap());
    }

    pub(super) fn fallback(&self, reply: &Reply<'_>) {
        self.queue(
            self.step("HEAD", NONCE, &Reply::json(405, ""))
                .expect_body(&[])
                .unwrap(),
        );
        self.queue(self.step("GET", NONCE, reply).expect_body(&[]).unwrap());
    }

    // RFC 8555 §§6.2–6.4. The verifier checks the received ES256 segments and decoded bytes.
    pub(super) fn jwk(&self, nonce: &str, payload: &str, reply: &Reply<'_>) -> Step {
        // Compare the host's dispatch decision with the script's exact expected fields.
        if payload != LOOKUP {
            self.log.lock().unwrap().registration = Some((
                payload.contains(r#""termsOfServiceAgreed""#),
                payload.contains(r#""externalAccountBinding""#),
            ));
        }
        self.step("POST", REGISTER, reply)
            .expect_jwk(&self.url(REGISTER), &self.point, nonce, payload.as_bytes())
            .unwrap()
    }

    pub(super) fn kid(&self, nonce: &str, payload: &str, reply: &Reply<'_>) -> Step {
        let url = self.url(ACCOUNT);
        self.step("POST", ACCOUNT, reply)
            .expect_kid(&url, &self.point, &url, nonce, payload.as_bytes())
            .unwrap()
    }

    pub(super) fn create(&self, directory: &DirectorySnapshot) -> AccountSnapshot {
        self.nonce("AQ");
        self.queue(self.jwk("AQ", "{}", &Reply::account(201, VALID)).effect());
        let identity = self.identity(directory);
        let created = self
            .run(self.client.register_account(
                &self.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap();
        post(
            &created.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Confirmed,
        );
        self.commit(&created.value);
        created.value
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

    pub(super) fn account(status: u16, body: &'a str) -> Self {
        Self::json(status, body).field("Location", ACCOUNT)
    }

    // RFC 8555 §6.7 and RFC 7807 §3.
    pub(super) fn problem(status: u16, body: &'a str) -> Self {
        Self {
            media: "application/problem+json",
            ..Self::json(status, body)
        }
    }

    pub(super) fn field(mut self, name: &str, value: &str) -> Self {
        use std::fmt::Write;
        write!(self.fields, "{name}: {value}\r\n").unwrap();
        self
    }

    pub(super) fn nonce(mut self, value: &'static str) -> Self {
        self.nonce = Some(value);
        self.field("Replay-Nonce", value)
    }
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
    assert!(row.settled && row.headers_recorded && row.handed_off());
    assert_eq!(
        row.pin.is_some(),
        purpose == Purpose::NewAccount && effect != Certainty::NotApplicable
    );
    row
}

pub(super) fn head(row: &AttemptSummary) -> &ReceiptMetadata {
    let Some(Receipt::Headers(head)) = &row.metadata else {
        panic!("missing response metadata")
    };
    head
}

pub(super) fn local(failure: &Failure, kind: FailureKind, effect: Certainty) {
    assert_eq!(
        (failure.kind, failure.stage, failure.effect),
        (kind, Stage::Local, effect)
    );
    assert!(failure.evidence.decisive_attempt().is_none());
    assert!(failure.evidence.attempts.is_empty() && failure.evidence.journal.is_none());
    assert!(failure.evidence.provisional_account.is_none() && failure.problem.is_none());
}

// Design §12.3. Do not print a leaked value even on assertion failure.
pub(super) fn masked(value: &(impl Debug + ?Sized)) {
    private(&format!("{value:?}"));
    private(&format!("{value:#?}"));
}

fn private(text: &str) {
    for marker in [
        "localhost",
        "/account/",
        "mailto:",
        "private-",
        "opaque-",
        "remote-",
        "externalAccountBinding",
        "eyJ",
        "termsOfServiceAgreed",
    ] {
        assert!(
            !text.contains(marker),
            "sensitive value in diagnostic output"
        );
    }
}
