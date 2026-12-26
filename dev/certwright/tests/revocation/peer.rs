//! Independent HTTPS and ES256 checks, one fresh inventory and one synthetic issuer.

#[path = "../support/connection.rs"]
mod connection;

use std::{
    cell::Cell,
    fmt::Debug,
    future::ready,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountClaim, AccountId, AccountIdentity, AccountKey, AdapterResult, AwsLcCrypto, AwsLcSigner,
    Certainty, Client, Confirmed, CorrelationToken, Crypto, Deferral, DirectorySnapshot,
    DirectoryUrl, Failure, FailureKind, HttpsTransport, IsolatedRegistry, IssuanceRecord,
    JournalId, Limits, NeverCancel, OperationContext, OperationId, Outcome, PendingAccount,
    ProductVersion, ProviderId, Purpose, RecordId, Registration, RegistryId, ResolvedAddresses,
    Resolver, RevocationReason, RoutingPolicy, Scope, Signature, Signer, Stage, Target, TokioClock,
    TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, Outcome as PeerOutcome, Step, TlsVersion};
use tokio::runtime::{Builder, Runtime};

use super::{
    journal::{Approval, Journal, Log, Point, Route},
    pki,
};

const WAIT: Duration = Duration::from_secs(30);
// RFC 8555 §§6.4, 7.1.1 and 7.6. Preserve query spelling on both the KID and target.
const DIRECTORY: &str = "/directory?scope=%61";
const NEW_ACCOUNT: &str = "/register";
pub(super) const NONCE: &str = "/nonce";
pub(super) const ACCOUNT: &str = "/account/%61?ref=%2F&ref=%2f";
pub(super) const REVOKE: &str = "/revoke/%61?tag=%2f&tag=%2F";
pub(super) const VALID: &str = r#"{"status":"valid"}"#;
pub(super) const JSON: &str = "Content-Type: application/json\r\n";
pub(super) const PROBLEM: &str = "Content-Type: application/problem+json\r\n";

pub(super) struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert!(name.eq_ignore_ascii_case("localhost"));
        ready(ResolvedAddresses::complete(
            [Ipv4Addr::LOCALHOST.into()],
            limits,
        ))
    }
}

pub(super) struct Key {
    inner: AwsLcSigner,
    identities: AtomicUsize,
    signatures: AtomicUsize,
}

impl Signer for Key {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.identities.fetch_add(1, SeqCst);
        self.inner.public()
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        self.signatures.fetch_add(1, SeqCst);
        self.inner.sign(input)
    }
}

pub(super) struct Peer {
    pub(super) server: MockServer,
    pub(super) client: Client<HttpsTransport<Loopback>, Journal, TokioClock, AwsLcCrypto>,
    pub(super) registry: Arc<IsolatedRegistry>,
    pub(super) claim: AccountClaim,
    pub(super) routes: RoutingPolicy,
    pub(super) key: Key,
    pub(super) log: Arc<Mutex<Log>>,
    pub(super) runtime: Runtime,
    tag: CorrelationToken,
    next: Cell<u8>,
    point: Vec<u8>,
}

pub(super) struct Issuer {
    pub(super) directory: DirectorySnapshot,
    pub(super) active: Confirmed,
    pub(super) record: IssuanceRecord,
    pub(super) der: Vec<u8>,
}

pub(super) fn limits() -> Limits {
    Limits::new(WAIT, WAIT)
        .unwrap()
        .with_concurrency(1)
        .unwrap()
}

pub(super) fn both(requests: usize, effects: &[usize], case: impl Fn(&Peer, &Issuer)) {
    configured(&limits(), false, requests, effects, case);
}

pub(super) fn configured(
    limits: &Limits,
    durable: bool,
    requests: usize,
    effects: &[usize],
    case: impl Fn(&Peer, &Issuer),
) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let p = Peer::new(version, limits.clone(), durable);
        let issuer = p.issuer();
        case(&p, &issuer);
        assert!(p.log.lock().unwrap().hook.is_none());
        p.server.wait_done(requests, WAIT).unwrap();
        let log = p.server.shutdown().unwrap();
        assert_eq!(log.exhausted, 0);
        assert_eq!((log.connections, log.requests), (requests, requests));
        assert_eq!(log.effects, effects.len());
        for event in log.events {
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
    fn new(version: TlsVersion, limits: Limits, durable: bool) -> Self {
        let server = MockServer::start_with(version).unwrap();
        let url = DirectoryUrl::new(&format!("{}{DIRECTORY}", server.origin()), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, url.clone());
        let mut routes = connection::routes(scope.clone(), version);
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::ReadAccount,
            Purpose::ReadAccountForRevocation,
            Purpose::RevokeCert,
            Purpose::NewOrder,
        ] {
            routes = routes
                .with_address(purpose, url.target(), Ipv4Addr::LOCALHOST.into())
                .unwrap();
        }
        let connector =
            HttpsTransport::new(routes.clone(), Loopback, &[server.root_der()]).unwrap();
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let inner = AwsLcSigner::new(pair).unwrap();
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            &scope,
            AccountId::new([3; 16]).unwrap(),
            inner.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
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
        let journal = Journal {
            inner: VolatileObserver::for_account(Arc::clone(&registry)).unwrap(),
            log: Arc::clone(&log),
            durable,
        };
        let client = Client::new(
            connector,
            journal,
            TokioClock::new(),
            limits,
            routes.clone(),
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            server,
            client,
            registry,
            claim,
            routes,
            key: Key {
                inner,
                identities: AtomicUsize::default(),
                signatures: AtomicUsize::default(),
            },
            log,
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
            tag: CorrelationToken::new("private-correlation").unwrap(),
            next: Cell::default(),
            point,
        }
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.origin())
    }

    pub(super) fn op(&self) -> OperationContext<'_> {
        let value = self.next.get().checked_add(1).unwrap();
        self.next.set(value);
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([value; 16]).unwrap(),
            correlation: &self.tag,
            deadline: self.client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 4,
            commit_timeout: WAIT,
        }
    }

    pub(super) fn approve(
        &self,
        record: &IssuanceRecord,
        route: Route,
        reason: Option<RevocationReason>,
    ) -> OperationContext<'_> {
        let op = self.op();
        let path = if route == Route::Refresh {
            ACCOUNT
        } else {
            REVOKE
        };
        self.log.lock().unwrap().approval = Some(Approval {
            operation: op.operation,
            record: record.clone(),
            route,
            reason,
            target: Target::parse(&self.url(path), self.client.limits()).unwrap(),
        });
        op
    }

    pub(super) fn at(&self, point: Point, hook: impl FnOnce(&mut Log) + Send + 'static) {
        let mut log = self.log.lock().unwrap();
        assert!(log.hook.replace((point, Box::new(hook))).is_none());
    }

    pub(super) fn identity<'a>(
        &'a self,
        directory: &'a DirectorySnapshot,
    ) -> AccountIdentity<'a, Key, IsolatedRegistry> {
        AccountIdentity::new(directory, &self.key, self.registry.as_ref(), &self.claim)
    }

    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (
            self.key.identities.load(SeqCst),
            self.key.signatures.load(SeqCst),
            self.log.lock().unwrap().debits.len(),
        )
    }

    pub(super) fn run<T: Debug>(
        &self,
        future: impl Future<Output = Outcome<T>> + Send,
    ) -> Outcome<T> {
        let result = self.runtime.block_on(future);
        let evidence = match &result {
            Ok(value) => &value.evidence,
            Err(error) => &error.evidence,
        };
        masked(&result);
        connection::check_client(evidence, &self.routes, &self.server);
        masked(evidence);
        assert!(evidence.provisional_account.is_none());
        self.log.lock().unwrap().compare(evidence);
        result
    }

    pub(super) fn discover(&self, revoke: Option<&str>) -> DirectorySnapshot {
        let origin = self.server.origin();
        let optional = revoke.map_or_else(String::new, |path| {
            format!(r#","revokeCert":"{origin}{path}""#)
        });
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{NEW_ACCOUNT}","newOrder":"{origin}/orders"{optional}}}"#
        );
        self.queue(
            self.step("GET", DIRECTORY, 200, JSON, &body)
                .expect_body(&[])
                .unwrap(),
        );
        self.run(
            self.client
                .directory(&self.op(), self.client.scope().directory()),
        )
        .unwrap()
        .value
    }

    fn issuer(&self) -> Issuer {
        let directory = self.discover(Some(REVOKE));
        let identity = self.identity(&directory);
        self.nonce("AQ");
        let fields = format!("{JSON}Location: {ACCOUNT}\r\n");
        self.queue(
            self.step("POST", NEW_ACCOUNT, 201, &fields, VALID)
                .expect_jwk(&self.url(NEW_ACCOUNT), &self.point, "AQ", b"{}")
                .unwrap()
                .effect(),
        );
        let result = self
            .run(self.client.register_account(
                &self.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap();
        let active = result.value.usable().unwrap().clone();
        let account = active.as_unconfirmed().reference();
        self.registry
            .record_confirmation(account.scope(), account.claim(), account.url())
            .unwrap();
        let [der, _] = pki::chain(&pki::leaf());
        let record = IssuanceRecord::from_trusted_classic(
            account,
            RecordId::new([7; 16]).unwrap(),
            AwsLcCrypto.sha256(&der).unwrap(),
        );
        Issuer {
            directory,
            active,
            record,
            der,
        }
    }

    pub(super) fn queue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    pub(super) fn step(
        &self,
        method: &str,
        path: &str,
        status: u16,
        fields: &str,
        body: &str,
    ) -> Step {
        let head = format!(
            "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n{fields}\r\n",
            body.len()
        );
        Step::new(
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
        .unwrap()
    }

    pub(super) fn nonce(&self, nonce: &str) {
        self.queue(
            self.step(
                "HEAD",
                NONCE,
                200,
                &format!("Cache-Control: no-store\r\nReplay-Nonce: {nonce}\r\n"),
                "",
            )
            .expect_body(&[])
            .unwrap()
            .issue_nonce(nonce)
            .unwrap(),
        );
    }

    pub(super) fn read(&self, nonce: &str, fields: &str, body: &str) -> Step {
        self.step("POST", ACCOUNT, 200, fields, body)
            .expect_kid(
                &self.url(ACCOUNT),
                &self.point,
                &self.url(ACCOUNT),
                nonce,
                b"",
            )
            .unwrap()
    }

    // RFC 8555 §7.6. The mock verifies the signature, exact KID and protected URL, and
    // compares decoded bytes against an independently constructed payload.
    pub(super) fn revoke(
        &self,
        nonce: &str,
        der: &[u8],
        code: Option<u8>,
        status: u16,
        fields: &str,
        body: &str,
    ) -> Step {
        let mut bytes = vec![0; Base64UrlUnpadded::encoded_len(der)];
        let encoded = Base64UrlUnpadded::encode(der, &mut bytes).unwrap();
        let optional = code.map_or_else(String::new, |n| format!(r#","reason":{n}"#));
        let payload = format!(r#"{{"certificate":"{encoded}"{optional}}}"#);
        self.step("POST", REVOKE, status, fields, body)
            .expect_kid(
                &self.url(REVOKE),
                &self.point,
                &self.url(ACCOUNT),
                nonce,
                payload.as_bytes(),
            )
            .unwrap()
    }
}

pub(super) fn local(failure: &Failure, kind: FailureKind, effect: Certainty) {
    assert_eq!(
        (failure.kind, failure.effect, failure.stage),
        (kind, effect, Stage::Local)
    );
    assert!(failure.evidence.journal.is_none() && failure.evidence.attempts.is_empty());
    assert!(failure.problem.is_none());
}

pub(super) fn masked(value: &impl Debug) {
    for text in [format!("{value:?}"), format!("{value:#?}")] {
        for marker in [
            "localhost",
            "private-",
            "remote-",
            "/revoke/",
            "eyJ",
            "MII",
            "mailto:",
        ] {
            assert!(
                !text.contains(marker),
                "sensitive revocation evidence appeared in diagnostics"
            );
        }
    }
}
