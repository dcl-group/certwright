//! Two fresh issuers, one numeric directory address, and caller-provisioned existing accounts.

use std::{
    cell::Cell,
    future::{pending, poll_fn},
    net::Ipv4Addr,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::{Duration, SystemTime},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AccountOrigin, AccountReference,
    AdapterResult, AwsLcCrypto, AwsLcSigner, Certainty, Client, Clock, ContactUpdate,
    CorrelationToken, DirectorySnapshot, DirectoryUrl, Evidence, FailureKind, HttpsTransport,
    Limits, Method, NeverCancel, NonceStatus, OperationContext, OperationId, ProductVersion,
    ProviderId, Purpose, Receipt, Registry, ResolvedAddresses, Resolver, RoutingPolicy, Scope,
    Signature, Signer, Stage, Target, TransportIdentity,
};
use certwright_mock::{MockServer, Outcome, Step, TlsVersion};
use rustls::{RootCertStore, pki_types::CertificateDer};
use tokio::{runtime::Builder, time::timeout};

use super::application::{Access, Application, Journal};

const WAIT: Duration = Duration::from_secs(30);

// RFC 8555 §§6.3–6.5, 7.1.1, 7.2 and 7.3.2. Both providers use the same exact targets.
const DIRECTORY: &str = "/directory?tag=%2f&tag=%2F";
pub(super) const NONCE: &str = "/nonce";
const ACCOUNT: &str = "/account/%61?ref=%2F";
const VALID: &str = r#"{"status":"valid"}"#;
const CLEAR: &[u8] = br#"{"contact":[]}"#;
const CLEARED: &str = r#"{"status":"valid","contact":[]}"#;

// Hold UTC, permit age and nonce age fixed. A separate real watchdog bounds the scenario.
pub(super) struct Fixed;

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    async fn sleep_until(&self, at: Duration) {
        if at != Duration::ZERO {
            pending::<()>().await;
        }
    }
}

pub(super) struct NoDns;

impl Resolver for NoDns {
    fn resolve(
        &self,
        _: &str,
        _: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        poll_fn(|_| panic!("numeric loopback must skip resolution"))
    }
}

pub(super) struct Owner {
    pub claim: AccountClaim,
    key: AwsLcSigner,
    point: Vec<u8>,
    identities: AtomicUsize,
    signatures: AtomicUsize,
}

impl Signer for Owner {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.identities.fetch_add(1, Relaxed);
        self.key.public()
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        self.signatures.fetch_add(1, Relaxed);
        self.key.sign(input).await
    }
}

impl Owner {
    pub fn counts(&self) -> (usize, usize) {
        (self.identities.load(Relaxed), self.signatures.load(Relaxed))
    }

    pub fn policy(&self, generation: u64) -> RoutingPolicy {
        let directory = self.claim.directory();
        let scope = Scope::new(self.claim.provider(), generation, directory.clone());
        let mut policy = RoutingPolicy::new(scope);
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::NewOrder,
            Purpose::ReadAccount,
            Purpose::UpdateContacts,
        ] {
            policy = policy
                .with_address(purpose, directory.target(), Ipv4Addr::LOCALHOST.into())
                .unwrap();
        }
        policy
    }
}

enum Roots {
    Der,
    Prepared,
}

pub(super) struct Peer {
    pub server: MockServer,
    pub other: MockServer,
    pub app: Application,
    roots: Roots,
    tag: CorrelationToken,
    next: Cell<u8>,
}

type Host<'a> = Client<HttpsTransport<NoDns>, Journal<'a>, Fixed, AwsLcCrypto>;

pub(super) struct Session<'a> {
    pub client: Host<'a>,
    pub owner: &'a Owner,
    pub saved: AccountReference,
    peer: &'a Peer,
}

pub(super) fn both(
    connections: usize,
    failed: &[usize],
    effects: &[usize],
    case: &impl AsyncFn(&Peer),
) {
    for (version, roots) in [
        (TlsVersion::Tls12, Roots::Der),
        (TlsVersion::Tls13, Roots::Der),
        (TlsVersion::Tls12, Roots::Prepared),
        (TlsVersion::Tls13, Roots::Prepared),
    ] {
        let peer = Peer {
            server: MockServer::start_with(version).unwrap(),
            other: MockServer::start_with(version).unwrap(),
            app: Application::default(),
            roots,
            tag: CorrelationToken::new("trust-rotation").unwrap(),
            next: Cell::default(),
        };
        assert_ne!(peer.server.addr(), peer.other.addr());
        assert!(peer.server.root_der() != peer.other.root_der());
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            timeout(WAIT, case(&peer))
                .await
                .expect("loopback watchdog expired");
        });
        assert_eq!(peer.other.shutdown().unwrap().connections, 0);
        peer.server.wait_done(connections, WAIT).unwrap();
        let journal = peer.server.shutdown().unwrap();
        assert_eq!(
            (journal.connections, journal.events.len()),
            (connections, connections)
        );
        assert_eq!(
            journal.requests,
            connections.checked_sub(failed.len()).unwrap()
        );
        assert_eq!((journal.effects, journal.exhausted), (effects.len(), 0));
        for event in journal.events {
            assert_eq!(event.effect, effects.contains(&event.id));
            // RFC 6066 §3 excludes IP literals from the server_name extension.
            assert!(!event.sni_present);
            if failed.contains(&event.id) {
                assert_eq!(event.outcome, Outcome::TlsFailed);
                assert!(event.tls.is_none() && !event.request && event.resumed.is_none());
                assert_eq!((event.request_bytes, event.response_bytes), (0, 0));
            } else {
                assert_eq!(event.tls, Some(version));
                assert_eq!(event.resumed, Some(false));
                assert!(event.request && event.request_bytes > 0 && event.response_bytes > 0);
                assert!(matches!(
                    event.outcome,
                    Outcome::Complete | Outcome::Disconnected
                ));
            }
        }
    }
}

pub(super) fn limits() -> Limits {
    Limits::new(WAIT, WAIT)
        .unwrap()
        .with_concurrency(1)
        .unwrap()
}

impl Peer {
    fn origin(&self) -> String {
        format!("https://{}", self.server.addr())
    }

    pub fn owner(&self, id: u8) -> Owner {
        let directory =
            DirectoryUrl::new(&format!("{}{DIRECTORY}", self.origin()), &limits()).unwrap();
        let scope = Scope::new(ProviderId::new([id; 16]).unwrap(), 1, directory);
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        // Pin the provisioner's public point independently of the client's JWS (RFC 5480 §2.2).
        let point = key.public_key().as_ref().to_vec();
        let key = AwsLcSigner::new(key).unwrap();
        let claim = AccountClaim::new(
            self.app.namespace(),
            &scope,
            AccountId::new([id; 16]).unwrap(),
            key.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
        );
        Owner {
            claim,
            key,
            point,
            identities: AtomicUsize::default(),
            signatures: AtomicUsize::default(),
        }
    }

    pub fn client(&self, policy: RoutingPolicy, connector: HttpsTransport<NoDns>) -> Host<'_> {
        Client::new(
            connector,
            Journal(&self.app),
            Fixed,
            limits(),
            policy,
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto)
    }

    pub fn connector(&self, policy: RoutingPolicy, roots: &[&[u8]]) -> HttpsTransport<NoDns> {
        match self.roots {
            Roots::Der => HttpsTransport::new(policy, NoDns, roots),
            Roots::Prepared => {
                let mut store = RootCertStore::empty();
                for &root in roots {
                    store.add(CertificateDer::from(root)).unwrap();
                }
                HttpsTransport::with_root_store(policy, NoDns, store)
            }
        }
        .unwrap()
    }

    pub fn activate<'a>(
        &'a self,
        owner: &'a Owner,
        generation: u64,
        roots: &[&[u8]],
    ) -> Session<'a> {
        let policy = owner.policy(generation);
        let connector = self.connector(policy.clone(), roots);
        // The test provisioner independently vouches for this same KID and key at each change.
        let url = Target::parse(&format!("{}{ACCOUNT}", self.origin()), &limits()).unwrap();
        let saved = AccountReference::from_trusted(&policy, &owner.claim, &url, &limits()).unwrap();
        let client = self.client(policy, connector);
        self.app.activate(saved.clone());
        assert!(self.app.cached(client.scope()).is_none());
        assert!(client.cached_directory().unwrap().is_none());
        Session {
            client,
            saved,
            owner,
            peer: self,
        }
    }

    pub fn op<'a>(&'a self, client: &'a Host<'_>) -> OperationContext<'a> {
        let id = self.next.get().checked_add(1).unwrap();
        self.next.set(id);
        OperationContext {
            scope: client.scope(),
            operation: OperationId::new([id; 16]).unwrap(),
            correlation: &self.tag,
            deadline: client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 2,
            commit_timeout: WAIT,
        }
    }

    // RFC 9112 §§2.1, 6.3 and RFC 8555 §§6.5, 7.2. Only explicit nonce grants enter the script.
    fn step(&self, method: &str, path: &str, body: &str, nonce: Option<&str>) -> Step {
        let fields = nonce.map_or_else(String::new, |value| {
            format!("Replay-Nonce: {value}\r\nCache-Control: no-store\r\n")
        });
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{fields}\r\n",
            body.len()
        );
        let step = Step::new(
            method,
            &self.server.addr().to_string(),
            path,
            head.as_bytes(),
            body.as_bytes(),
        )
        .unwrap()
        .timeout(WAIT)
        .unwrap()
        .expect_no_header("authorization")
        .unwrap()
        .expect_no_header("cookie")
        .unwrap();
        match nonce {
            Some(value) => step.issue_nonce(value).unwrap(),
            None => step,
        }
    }

    fn directory(&self) {
        let o = self.origin();
        // RFC 8555 §7.1.1 and ACME Profiles draft 03 §3. Every observation is byte-identical.
        let body = format!(
            r#"{{"newNonce":"{o}{NONCE}","newAccount":"{o}/register","newOrder":"{o}/order","meta":{{"profiles":{{"example":"synthetic"}}}}}}"#
        );
        let step = self
            .step("GET", DIRECTORY, &body, None)
            .expect_body(b"")
            .unwrap();
        self.server.enqueue(step).unwrap();
    }
}

impl Session<'_> {
    pub fn op(&self) -> OperationContext<'_> {
        self.peer.op(&self.client)
    }

    pub fn identity<'a>(
        &'a self,
        directory: &'a DirectorySnapshot,
    ) -> AccountIdentity<'a, Owner, Application> {
        AccountIdentity::new(directory, self.owner, &self.peer.app, &self.owner.claim)
    }

    fn check(&self, op: &OperationContext<'_>, evidence: &Evidence) {
        assert!(!evidence.cancellation_requested);
        self.peer.app.check(op, evidence);
        for attempt in &evidence.attempts {
            assert_eq!(
                (attempt.stage, attempt.status),
                (Stage::Validated, Some(200))
            );
            assert!(attempt.handed_off() && attempt.settled && attempt.headers_recorded);
            let Some(Receipt::Headers(head)) = &attempt.metadata else {
                panic!("missing accepted head")
            };
            assert_eq!(head.observed_at(), Fixed.utc());
            assert_eq!(head.scope(), self.client.scope());
            let expected = match attempt.purpose {
                Purpose::ReadAccount | Purpose::NewNonce => NonceStatus::Valid,
                _ => NonceStatus::Missing,
            };
            assert_eq!(head.nonce_status(), expected);
        }
    }

    pub async fn discover(&self) -> DirectorySnapshot {
        self.peer.directory();
        let op = self.op();
        let observed = self
            .client
            .directory(&op, op.scope.directory())
            .await
            .unwrap();
        self.check(&op, &observed.evidence);
        let [row] = &observed.evidence.attempts[..] else {
            panic!("expected one discovery")
        };
        assert_eq!((row.method, row.purpose), (Method::Get, Purpose::Directory));
        assert_eq!(observed.value.scope(), self.client.scope());
        assert_eq!(observed.value.endpoint_revision(), 1);
        assert_eq!(observed.value.observed_at(), Fixed.utc());
        observed.value
    }

    pub async fn untrusted(&self) {
        self.peer.directory();
        let op = self.op();
        let failure = self
            .client
            .directory(&op, op.scope.directory())
            .await
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::TlsCertificate,
                Stage::PossibleWrite,
                Certainty::NotApplicable
            )
        );
        self.peer.app.check(&op, &failure.evidence);
        let [row] = &failure.evidence.attempts[..] else {
            panic!("expected one TLS attempt")
        };
        assert_eq!((row.method, row.purpose), (Method::Get, Purpose::Directory));
        assert_eq!(failure.evidence.decisive, Some(row.id));
        assert!(row.dispatched() && row.handed_off() && row.settled);
        assert!(!row.headers_recorded && row.metadata.is_none() && row.body_bytes.is_none());
        assert!(!failure.evidence.cancellation_requested);
        assert!(self.client.cached_directory().unwrap().is_none());
        assert!(self.peer.app.cached(op.scope).is_none());
    }

    fn post(&self, nonce: &str, payload: &[u8], reply: &str, next: Option<&str>) -> Step {
        // RFC 8555 §§6.2–6.5. Verify the KID, protected URL, nonce, payload and ES256 signature.
        let url = format!("{}{ACCOUNT}", self.peer.origin());
        self.peer
            .step("POST", ACCOUNT, reply, next)
            .expect_kid(&url, &self.owner.point, &url, nonce, payload)
            .unwrap()
    }

    pub async fn refresh(&self, first: &str, next: &str) -> Access {
        let restored = self
            .client
            .resume_account(&self.op(), self.owner, &self.saved)
            .unwrap();
        assert!(restored.evidence.attempts.is_empty());
        let directory = self.discover().await;
        let profile = directory
            .select_profile("example", self.client.limits())
            .unwrap();
        profile.check(&directory, self.client.limits()).unwrap();
        let identity = self.identity(&directory);
        let account = Account::new(&identity, &restored.value);
        let head = self
            .peer
            .step("HEAD", NONCE, "", Some(first))
            .expect_body(b"")
            .unwrap();
        self.peer.server.enqueue(head).unwrap();
        self.peer
            .server
            .enqueue(self.post(first, b"", VALID, Some(next)))
            .unwrap();
        let op = self.op();
        let read = self.client.read_account(&op, &account).await.unwrap();
        self.check(&op, &read.evidence);
        let [post, nonce] = &read.evidence.attempts[..] else {
            panic!("fresh client must start cold")
        };
        assert_eq!(
            (post.method, post.purpose),
            (Method::Post, Purpose::ReadAccount)
        );
        assert_eq!(
            (nonce.method, nonce.purpose),
            (Method::Head, Purpose::NewNonce)
        );
        assert_eq!(nonce.parent, Some(post.id));
        assert_eq!(read.evidence.decisive, Some(post.id));
        assert_eq!((nonce.body_grant, nonce.body_bytes), (Some(0), Some(0)));
        assert_eq!(read.value.origin(), AccountOrigin::Read);
        assert!(self.peer.app.publish(Access {
            directory,
            profile,
            confirmed: read.value.usable().unwrap().clone(),
        }));
        self.peer.app.cached(op.scope).unwrap()
    }

    pub fn expect_clear(&self, nonce: &str) {
        self.peer
            .server
            .enqueue(self.post(nonce, CLEAR, CLEARED, None).effect())
            .unwrap();
    }

    pub async fn clear(&self, op: &OperationContext<'_>) {
        let access = self.peer.app.cached(self.client.scope()).unwrap();
        let identity = self.identity(&access.directory);
        let account = Account::new(&identity, &access.confirmed);
        let updated = self
            .client
            .update_contacts(op, &account, ContactUpdate::clear(op.scope))
            .await
            .unwrap();
        self.check(op, &updated.evidence);
        let [row] = &updated.evidence.attempts[..] else {
            panic!("expected the cached nonce")
        };
        assert_eq!(
            (row.method, row.purpose, row.effect),
            (Method::Post, Purpose::UpdateContacts, Certainty::Confirmed)
        );
        assert_eq!(updated.value.origin(), AccountOrigin::Updated);
    }
}
