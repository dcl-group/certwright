//! A single restored order, real ES256 and an independently scripted HTTPS recipient.

use std::{
    cell::Cell,
    collections::BTreeSet,
    future::{poll_fn, ready},
    net::{IpAddr, Ipv4Addr},
    pin::pin,
    sync::Mutex,
    task::Poll,
    time::Duration,
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AccountReference, AdapterResult,
    AttemptId, AwsLcCrypto, AwsLcSigner, Client, CorrelationToken, DirectoryUrl, DnsNames,
    HttpsTransport, Limits, NeverCancel, ObservationId, OperationContext, OperationId, OrderIntent,
    OrderReference, OrderStatus, ProductVersion, ProviderId, Purpose, ReadyOrder, RegistryId,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Signature, Signer, Target, TokioClock,
    TransportIdentity,
};
use certwright_mock::{MockServer, Outcome, Step, TlsVersion};
use tokio::runtime::{Builder, Runtime};

use super::{
    journal::{Cut, Store, journal_id},
    pki::{NAMES, leaf, payload, signed},
};

const WAIT: Duration = Duration::from_secs(30);
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// RFC 8555 §§6.4 and 7.1.1–3. The peer checks the raw target separately from the protected URL.
const DIRECTORY: &str = "/directory";
const NONCE: &str = "/nonce";
const ACCOUNT: &str = "/account/%61?k=%2F&k=%2f";
const ORDER: &str = "/order/%41?o=%2f&o=%2F";
const FINALIZE: &str = "/finalize/%61?ref=%2F&ref=%2f";

// RFC 8555 §§6.5 and 6.7. A single symbol cannot encode even one octet (RFC 4648 §5).
pub(super) const INVALID: &str = "A";
const BAD_NONCE: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;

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

pub(super) struct Key {
    inner: AwsLcSigner,
    // Check fresh signatures separately from the observer. Keep no input, signature or nonce.
    signatures: Mutex<BTreeSet<[u8; 32]>>,
}

impl Signer for Key {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.inner.public()
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        let signature = self.inner.sign(input).await?;
        let hash = digest(&SHA256, signature.as_bytes());
        assert!(
            self.signatures
                .lock()
                .unwrap()
                .insert(hash.as_ref().try_into().unwrap())
        );
        Ok(signature)
    }
}

pub(super) type Bound<'a> = Account<'a, Key, Store>;
type Host = Client<HttpsTransport<Loopback>, Store, TokioClock, AwsLcCrypto>;

pub(super) struct Peer {
    pub(super) client: Host,
    pub(super) store: Store,
    server: MockServer,
    key: Key,
    point: Vec<u8>,
    correlation: CorrelationToken,
    next: Cell<u8>,
    runtime: Runtime,
}

// Four setup exchanges. All effects counted by this fixture are accepted finalize POSTs.
pub(super) fn both(
    requests: usize,
    effect: Option<usize>,
    case: impl Fn(&Peer, &Bound<'_>, &ReadyOrder, &[u8]),
) {
    with_slots(1, requests, effect, case);
}

// Only the revision races need a second slot to read while the first dispatch is paused.
pub(super) fn with_slots(
    slots: usize,
    requests: usize,
    effect: Option<usize>,
    case: impl Fn(&Peer, &Bound<'_>, &ReadyOrder, &[u8]),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let p = Peer::new(version, slots);
        let saved = p
            .client
            .resume_account(&p.op(), &p.key, &p.store.account)
            .unwrap();
        let directory = p.client.scope().directory();
        let origin = p.server.origin();
        // RFC 8555 §§6.3, 7.1.1–2 and 7.2. Only a fresh account read enables the order read.
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}/register","newOrder":"{origin}/create"}}"#
        );
        p.enqueue(
            p.step("GET", DIRECTORY, 200, &body, None)
                .expect_body(&[])
                .unwrap(),
        );
        let discovered = p.run(p.client.directory(&p.op(), directory)).unwrap();
        let identity =
            AccountIdentity::new(&discovered.value, &p.key, &p.store, p.store.account.claim());
        let restored = Account::new(&identity, &saved.value);
        p.nonce("AQ");
        p.post(ACCOUNT, "AQ", "", 200, r#"{"status":"valid"}"#, Some("Ag"));
        let refreshed = p.run(p.client.read_account(&p.op(), &restored)).unwrap();
        let account = Account::new(&identity, refreshed.value.usable().unwrap());
        let order = p.read(&account, "Ag", Some("Aw"));
        let key = leaf();
        let der = signed(&key, NAMES);
        assert_eq!(p.signatures(), 2);
        case(&p, &account, &order, &der);
        p.store.check_totals(requests);
        p.server.wait_done(requests, WAIT).unwrap();
        let seen = p.server.shutdown().unwrap();
        assert_eq!(
            (seen.connections, seen.requests, seen.events.len()),
            (requests, requests, requests)
        );
        assert_eq!(
            (seen.exhausted, seen.effects),
            (0, usize::from(effect.is_some()))
        );
        for event in seen.events {
            assert_eq!(event.tls, Some(version));
            assert!(event.request && event.sni_present && event.resumed == Some(false));
            assert_eq!(event.effect, Some(event.id) == effect);
            assert!(matches!(
                event.outcome,
                Outcome::Complete | Outcome::Disconnected
            ));
        }
    }
}

impl Peer {
    fn new(version: TlsVersion, slots: usize) -> Self {
        let server = MockServer::start_with(version).unwrap();
        let limits = Limits::new(WAIT, WAIT)
            .unwrap()
            .with_concurrency(slots)
            .unwrap();
        let target =
            |path: &str| Target::parse(&format!("{}{path}", server.origin()), &limits).unwrap();
        let directory =
            DirectoryUrl::new(&format!("{}{DIRECTORY}", server.origin()), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 7, directory.clone());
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
        ] {
            routes = routes
                .with_address(purpose, directory.target(), IP)
                .unwrap();
        }
        let connector =
            HttpsTransport::new(routes.clone(), Loopback, &[server.root_der()]).unwrap();
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = key.public_key().as_ref().to_vec();
        let key = Key {
            inner: AwsLcSigner::new(key).unwrap(),
            signatures: Mutex::default(),
        };
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            &scope,
            AccountId::new([3; 16]).unwrap(),
            key.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
        );
        // Design §10.1. The fixture vouches for a saved account and one original 201 Location.
        let account =
            AccountReference::from_trusted(&routes, &claim, &target(ACCOUNT), &limits).unwrap();
        let intent = OrderIntent::from_trusted(
            &account,
            OperationId::new([90; 16]).unwrap(),
            ObservationId::new(journal_id(), AttemptId::new([91; 16]).unwrap()),
            DnsNames::parse(NAMES.iter().copied(), &limits).unwrap(),
            None,
            &limits,
        )
        .unwrap();
        let saved = OrderReference::from_trusted(intent, &target(ORDER), &routes, &limits).unwrap();
        let store = Store::new(account, saved, target(FINALIZE));
        let client = Client::new(
            connector,
            store.clone(),
            TokioClock::new(),
            limits,
            routes,
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            client,
            store,
            server,
            key,
            point,
            correlation: CorrelationToken::new("private-finalization").unwrap(),
            next: Cell::new(0),
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
        }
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
            attempt_limit: 8,
            commit_timeout: WAIT,
        }
    }

    pub(super) fn run<F: Future + Send>(&self, work: F) -> F::Output {
        self.runtime.block_on(work)
    }

    // Poll until the selected transaction yields. Stop polling that future while the rival
    // runs. No task, sleep, thread scheduling or lock spanning an await decides who wins.
    pub(super) fn interrupt<F: Future + Send>(
        &self,
        cut: Cut,
        work: F,
        action: impl FnOnce(),
    ) -> F::Output {
        self.store.arm(cut);
        let mut work = pin!(work);
        self.runtime.block_on(poll_fn(|cx| {
            assert!(
                work.as_mut().poll(cx).is_pending(),
                "operation missed the requested cut"
            );
            if self.store.paused() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        action();
        self.runtime.block_on(work)
    }

    pub(super) fn signatures(&self) -> usize {
        self.key.signatures.lock().unwrap().len()
    }

    fn enqueue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    // RFC 8555 §§6.5, 6.7, 7.2 and RFC 9112 §2.1. Never grant the malformed fault value.
    fn step(&self, method: &str, path: &str, status: u16, body: &str, nonce: Option<&str>) -> Step {
        let media = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        let field = nonce.map_or_else(String::new, |value| format!("Replay-Nonce: {value}\r\n"));
        let head = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: {media}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{field}\r\n",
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
        .expect_header("connection", b"close")
        .unwrap();
        match nonce {
            Some(value) if value != INVALID => step.issue_nonce(value).unwrap(),
            _ => step,
        }
    }

    pub(super) fn nonce(&self, value: &str) {
        self.enqueue(
            self.step("HEAD", NONCE, 200, "", Some(value))
                .expect_body(&[])
                .unwrap(),
        );
    }

    // RFC 8555 §§6.2–5. Verify the KID, exact target, granted nonce, ES256 and original payload.
    fn post(
        &self,
        path: &str,
        nonce: &str,
        bytes: &str,
        status: u16,
        body: &str,
        next: Option<&str>,
    ) {
        let origin = self.server.origin();
        let step = self
            .step("POST", path, status, body, next)
            .expect_kid(
                &format!("{origin}{path}"),
                &self.point,
                &format!("{origin}{ACCOUNT}"),
                nonce,
                bytes.as_bytes(),
            )
            .unwrap();
        self.enqueue(if path == FINALIZE && status == 200 {
            step.effect()
        } else {
            step
        });
    }

    // RFC 8555 §§7.1.3, 7.1.6 and 7.4. These orders have no separate authorization observations.
    fn body(&self, status: &str) -> String {
        let origin = self.server.origin();
        format!(
            r#"{{
            "status":"{status}",
            "expires":"2099-01-02T00:00:00Z",
            "identifiers":[{{"type":"dns","value":"leaf.test"}},{{"type":"dns","value":"*.leaf.test"}}],
            "authorizations":["{origin}/authorization"],
            "finalize":"{origin}{FINALIZE}"
        }}"#
        )
    }

    pub(super) fn read(&self, account: &Bound<'_>, nonce: &str, next: Option<&str>) -> ReadyOrder {
        self.post(ORDER, nonce, "", 200, &self.body("ready"), next);
        let read = self
            .run(
                self.client
                    .read_order(&self.op(), account, &self.store.reference()),
            )
            .unwrap();
        assert_eq!(read.value.status(), &OrderStatus::Ready);
        let ready = read.value.ready().unwrap();
        self.store.commit_ready(&ready);
        ready
    }

    pub(super) fn reject(&self, der: &[u8], nonce: &str, replacement: Option<&str>) {
        self.post(FINALIZE, nonce, &payload(der), 400, BAD_NONCE, replacement);
    }

    pub(super) fn problem(&self, der: &[u8], status: u16, body: &str) {
        self.post(FINALIZE, "Aw", &payload(der), status, body, Some("BQ"));
    }

    // RFC 8555 §7.4. The peer applies the submitted CSR but cannot supply a valid order.
    pub(super) fn malformed_success(&self, der: &[u8], nonce: &str) {
        self.post(FINALIZE, nonce, &payload(der), 200, "{", Some("8A"));
    }

    pub(super) fn accept(&self, der: &[u8], nonce: &str) {
        self.post(
            FINALIZE,
            nonce,
            &payload(der),
            200,
            &self.body("processing"),
            Some("8A"),
        );
    }
}

impl Peer {
    pub(super) fn reject_read(&self) {
        self.post(ORDER, "Aw", "", 400, BAD_NONCE, Some("BQ"));
    }
}
