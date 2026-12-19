//! Two exchange slots let a directory GET complete while another dispatch awaits its receipt.
//! Each case owns one client, account, monotonic clock, journal and independent TLS verifier.

use std::{
    cell::Cell,
    future::poll_fn,
    net::Ipv4Addr,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use certwright::{
    AccountClaim, AccountId, AccountIdentity, AwsLcCrypto, AwsLcSigner, Certainty, Client, Clock,
    Confirmed, CorrelationToken, Deferral, DirectorySnapshot, DirectoryUrl, DnsNames, FailureKind,
    HttpsTransport, IsolatedRegistry, JournalId, Limits, Method, NeverCancel, OperationContext,
    OperationId, OrderInput, PendingAccount, ProductVersion, ProviderId, Purpose, Registration,
    RegistryId, RoutingPolicy, Scope, Signer, Stage, TermsConsent, TokioClock, TransportIdentity,
    VolatileObserver,
};
use certwright_mock::{MockServer, Outcome, Step, TlsVersion};
use tokio::{
    runtime::{Builder, Runtime},
    time::timeout,
};

use crate::{
    ACCOUNT, CERTIFICATE, CREATE, ECHO, FINALIZE, NEW_ORDER, ORDER, PROFILE, PROFILED, cold,
    peer::{Loopback, NONCE, NOW, PROFILES},
    post,
};

use super::journal::{Cut, Gate, Journal};

const WAIT: Duration = Duration::from_secs(30);
// RFC 8555 §§7.1.1 and 7.3. The inline terms identify the pinned local fixture (design §8.1).
const DIRECTORY: &str = "/directory";
const REGISTER: &str = "/register";
const TERMS: &str = "data:text/plain,Do%20what%20thou%20wilt";
const JSON: &str = "Content-Type: application/json\r\n";

pub(super) struct Wall(TokioClock);

impl Clock for Wall {
    fn utc(&self) -> SystemTime {
        UNIX_EPOCH.checked_add(Duration::from_secs(NOW)).unwrap()
    }

    fn now(&self) -> Duration {
        self.0.now()
    }

    async fn sleep_until(&self, at: Duration) {
        self.0.sleep_until(at).await;
    }
}

pub(super) struct Peer {
    pub(super) client: Client<HttpsTransport<Loopback>, Journal, Wall, AwsLcCrypto>,
    server: MockServer,
    gate: Gate,
    runtime: Runtime,
    signer: AwsLcSigner,
    point: Vec<u8>,
    claim: AccountClaim,
    inventory: Arc<IsolatedRegistry>,
    tag: CorrelationToken,
    next: Cell<u8>,
}

impl Peer {
    pub(super) fn new(version: TlsVersion) -> Self {
        let server = MockServer::start_with(version).unwrap();
        let limits = Limits::new(WAIT, WAIT)
            .unwrap()
            .with_concurrency(2)
            .unwrap();
        let url = DirectoryUrl::new(&format!("{}{DIRECTORY}", server.origin()), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, url.clone());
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
            Purpose::RenewalInfo,
        ] {
            routes = routes
                .with_address(purpose, url.target(), Ipv4Addr::LOCALHOST.into())
                .unwrap();
        }
        let transport =
            HttpsTransport::new(routes.clone(), Loopback, &[server.root_der()]).unwrap();
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = key.public_key().as_ref().to_vec();
        let signer = AwsLcSigner::new(key).unwrap();
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            &scope,
            AccountId::new([3; 16]).unwrap(),
            signer.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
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
        let gate = Gate::default();
        let journal = Journal {
            inner: VolatileObserver::for_account(Arc::clone(&inventory)).unwrap(),
            gate: gate.clone(),
        };
        let client = Client::new(
            transport,
            journal,
            Wall(TokioClock::new()),
            limits,
            routes,
            TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            client,
            server,
            gate,
            signer,
            point,
            claim,
            inventory,
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
            tag: CorrelationToken::new("private-refresh").unwrap(),
            next: Cell::default(),
        }
    }

    pub(super) fn op(&self) -> OperationContext<'_> {
        let next = self.next.get().checked_add(1).unwrap();
        self.next.set(next);
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([next; 16]).unwrap(),
            correlation: &self.tag,
            deadline: self.client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 3,
            commit_timeout: WAIT,
        }
    }

    pub(super) fn run<F: Future>(&self, work: F) -> F::Output {
        self.runtime.block_on(async {
            timeout(WAIT, work)
                .await
                .expect("loopback workflow watchdog expired")
        })
    }

    pub(super) fn queue(&self, step: Step) {
        self.server.enqueue(step).unwrap();
    }

    // RFC 9112 §6.3 and RFC 9110 §8.6. A nonce GET 204 omits Content-Length.
    fn step(&self, method: &str, path: &str, status: u16, fields: &str, body: &str) -> Step {
        let length = if status == 204 {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        let head = format!("HTTP/1.1 {status} Test\r\n{fields}{length}\r\n");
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

    // RFC 8555 §§6.2–6.5. The peer checks the original target, nonce, account, payload and signature.
    pub(super) fn signed(
        &self,
        path: &str,
        nonce: &str,
        payload: &str,
        status: u16,
        fields: &str,
        body: &str,
    ) -> Step {
        let origin = self.server.origin();
        self.step("POST", path, status, fields, body)
            .expect_kid(
                &format!("{origin}{path}"),
                &self.point,
                &format!("{origin}{ACCOUNT}"),
                nonce,
                payload.as_bytes(),
            )
            .unwrap()
    }

    pub(super) fn nonce(&self, value: &str) {
        let fields = format!("Cache-Control: no-store\r\nReplay-Nonce: {value}\r\n");
        self.queue(
            self.step("HEAD", NONCE, 200, &fields, "")
                .expect_body(&[])
                .unwrap()
                .issue_nonce(value)
                .unwrap(),
        );
    }

    pub(super) async fn discover(&self) -> DirectorySnapshot {
        let origin = self.server.origin();
        let body = format!(
            r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{REGISTER}","newOrder":"{origin}{NEW_ORDER}","renewalInfo":"{origin}/renewal","meta":{{"termsOfService":"{TERMS}",{PROFILES}}}}}"#
        );
        self.queue(
            self.step("GET", DIRECTORY, 200, JSON, &body)
                .expect_body(&[])
                .unwrap(),
        );
        let result = self
            .client
            .directory(&self.op(), self.client.scope().directory())
            .await
            .unwrap();
        let [row] = &result.evidence.attempts[..] else {
            panic!("expected a single directory GET")
        };
        assert_eq!(
            (row.method, row.purpose, row.stage),
            (Method::Get, Purpose::Directory, Stage::Validated)
        );
        assert!(row.handed_off() && row.headers_recorded && row.settled);
        result.value
    }

    pub(super) fn identity<'a>(
        &'a self,
        directory: &'a DirectorySnapshot,
    ) -> AccountIdentity<'a, AwsLcSigner, IsolatedRegistry> {
        AccountIdentity::new(
            directory,
            &self.signer,
            self.inventory.as_ref(),
            &self.claim,
        )
    }

    pub(super) fn register(&self, directory: &DirectorySnapshot) -> Confirmed {
        let approval =
            TermsConsent::approve_local_fixture(directory, TERMS, "Do what thou wilt", None)
                .unwrap();
        self.nonce("AQ");
        let fields = format!("{JSON}Location: {ACCOUNT}\r\n");
        self.queue(
            self.step("POST", REGISTER, 201, &fields, r#"{"status":"valid"}"#)
                .expect_jwk(
                    &format!("{}{REGISTER}", self.server.origin()),
                    &self.point,
                    "AQ",
                    br#"{"termsOfServiceAgreed":true}"#,
                )
                .unwrap()
                .effect(),
        );
        let result = self
            .run(self.client.register_account(
                &self.op(),
                &PendingAccount::new(&self.identity(directory)),
                Registration::new().with_consent(approval),
            ))
            .unwrap();
        cold(&result.evidence);
        post(
            &result.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Confirmed,
        );
        let confirmed = result.value.usable().unwrap();
        self.inventory
            .record_confirmation(
                self.client.scope(),
                &self.claim,
                confirmed.as_unconfirmed().reference().url(),
            )
            .unwrap();
        confirmed.clone()
    }

    pub(super) fn input(&self) -> OrderInput {
        OrderInput::new(
            DnsNames::parse(["leaf.test", "*.leaf.test"], self.client.limits()).unwrap(),
        )
    }

    // RFC 8555 §§7.1.3, 7.4 and ACME Profiles draft 03 §4.
    pub(super) fn order(&self, status: &str, echo: &str) -> String {
        let origin = self.server.origin();
        let certificate = if status == "valid" {
            format!(r#","certificate":"{origin}{CERTIFICATE}""#)
        } else {
            String::new()
        };
        format!(
            r#"{{
            "identifiers":[{{"type":"dns","value":"leaf.test"}},{{"type":"dns","value":"*.leaf.test"}}],
            "status":"{status}","expires":"2030-01-02T00:00:00Z",
            "authorizations":["{origin}/authorization"],"finalize":"{origin}{FINALIZE}"{echo}{certificate}
        }}"#
        )
    }

    pub(super) fn creation(&self, nonce: &str, profiled: bool) -> Step {
        let (payload, echo) = if profiled {
            (PROFILED, ECHO)
        } else {
            (CREATE, "")
        };
        self.created(nonce, payload, echo)
    }

    pub(super) fn created(&self, nonce: &str, payload: &str, echo: &str) -> Step {
        let fields = format!("{JSON}Location: {ORDER}\r\nReplay-Nonce: BA\r\n");
        self.signed(
            NEW_ORDER,
            nonce,
            payload,
            201,
            &fields,
            &self.order("ready", echo),
        )
        .issue_nonce("BA")
        .unwrap()
        .effect()
    }

    // RFC 8555 §7.2. The selected exchange cannot reach the peer until the new GET publishes.
    pub(super) fn refresh<F: Future>(&self, cut: Cut, work: F, control: Option<Step>) -> F::Output {
        let head = self
            .step("HEAD", NONCE, 405, "", "")
            .expect_body(&[])
            .unwrap();
        let fields = "Cache-Control: no-store\r\nReplay-Nonce: BQ\r\n";
        let get = self
            .step("GET", NONCE, 204, fields, "")
            .expect_body(&[])
            .unwrap()
            .issue_nonce("BQ")
            .unwrap();
        let mut children = [head, get].into_iter();
        for step in children.by_ref().take(cut.completed()) {
            self.queue(step);
        }

        let old = self.client.cached_directory().unwrap().unwrap();
        let choice = old.select_profile(PROFILE, self.client.limits()).unwrap();
        let before = self.server.journal().requests;
        // One independent watchdog spans suspension, publication and resumption.
        self.run(async {
            self.gate.arm(cut);
            let mut work = pin!(work);
            poll_fn(|cx| {
                assert!(
                    work.as_mut().poll(cx).is_pending(),
                    "operation missed the dispatch pause"
                );
                if self.gate.paused() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(
                self.server.journal().requests,
                before.checked_add(cut.completed()).unwrap()
            );
            let current = self.discover().await;
            assert_eq!(current.endpoint_revision(), old.endpoint_revision());
            assert_eq!(current.observed_at(), old.observed_at());
            assert_eq!(
                choice.check(&current, self.client.limits()),
                Err(FailureKind::BindingMismatch)
            );
            if let Some(post) = control {
                for step in children.chain([post]) {
                    self.queue(step);
                }
            }
            work.await
        })
    }

    pub(super) fn finish(
        self,
        version: TlsVersion,
        requests: usize,
        effects: &[usize],
        withheld: bool,
    ) {
        self.gate.check(requests, withheld);
        self.server.wait_done(requests, WAIT).unwrap();
        let seen = self.server.shutdown().unwrap();
        assert_eq!(
            (seen.connections, seen.requests, seen.events.len()),
            (requests, requests, requests)
        );
        assert_eq!((seen.exhausted, seen.effects), (0, effects.len()));
        for event in seen.events {
            assert_eq!(event.tls, Some(version));
            assert_eq!(event.effect, effects.contains(&event.id));
            assert!(event.request && event.sni_present && event.resumed == Some(false));
            // The client may close after receiving the response but before TLS shutdown.
            assert!(event.response_bytes > 0);
            assert!(matches!(
                event.outcome,
                Outcome::Complete | Outcome::Disconnected
            ));
        }
    }
}
