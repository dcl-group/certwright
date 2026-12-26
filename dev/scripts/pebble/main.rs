//! Public API acceptance with Pebble v2.10.3, isolated DNS and synthetic inputs only.
//! Run with the isolated harness under TESTING.md. Never a default network test.
#![cfg(test)]
#![cfg(feature = "https")]

use std::{
    future::ready,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use aws_lc_rs::{
    hmac,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AdapterResult, AuthorizationStatus,
    AwsLcCrypto, AwsLcSigner, Client, CollectionBudget, CorrelationToken, Deferral, DirectoryUrl,
    DnsNames, EabHandle, Formats, HttpsTransport, IsolatedRegistry, JournalId, Limits, NeverCancel,
    OperationContext, OperationId, OrderInput, OrderSnapshot, OrderStatus, Outcome, PendingAccount,
    Primary, ProductVersion, ProviderId, Purpose, RecordId, Registration, RegistryId,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Signer, Stage, Target, TermsConsent,
    TlsPolicy, TokioClock, TransportIdentity, VolatileObserver,
};
use tokio::runtime::Builder;

mod diagnosis;
mod dns;
mod fixture;
mod history;
mod receipts;
mod wire;

use self::wire::{CheckedSigner, Ledger, Peer};

type Host = Client<Peer, VolatileObserver, TokioClock, AwsLcCrypto>;
type Active<'a> = Account<'a, CheckedSigner, IsolatedRegistry>;

// Fixture-only receipt under docs/vectors/pebble.json. No generic acceptance of terms.
const TERMS: &str = "data:text/plain,Do%20what%20thou%20wilt";
const TEXT: &str = "Do what thou wilt";
const WAIT: Duration = Duration::from_secs(30);

struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert_eq!(name, "localhost");
        ready(ResolvedAddresses::complete(
            [IpAddr::V4(fixture::HOST)],
            limits,
        ))
    }
}

struct Context {
    client: Host,
    signer: CheckedSigner,
    registry: Arc<IsolatedRegistry>,
    claim: AccountClaim,
    tag: CorrelationToken,
    next: AtomicU64,
    ledger: Arc<Mutex<Ledger>>,
}

impl Context {
    fn new(port: u16) -> Self {
        assert!((14000..=14002).contains(&port));
        let id = u8::try_from(port.checked_sub(13999).unwrap()).unwrap();
        let limits = Limits::new(fixture::WAIT, WAIT).unwrap();
        let url = DirectoryUrl::new(&format!("https://localhost:{port}/dir"), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([id; 16]).unwrap(), 1, url.clone());
        let mut routes = RoutingPolicy::new(scope.clone());
        // Keep the short-lived EAB case on the default. Exercise required
        // hybrid transport on the issuance, diagnosis and renewal fixtures.
        if matches!(port, 14000 | 14002) {
            routes = routes.with_tls_policy(TlsPolicy::RequireHybrid);
        }
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::NewOrder,
            Purpose::ReadAccount,
            Purpose::UpdateContacts,
            Purpose::ListOrders,
            Purpose::RevokeCert,
            Purpose::RenewalInfo,
            Purpose::ReadOrder,
            Purpose::ReadAuthorization,
            Purpose::Acknowledge,
            Purpose::ReadChallenge,
            Purpose::Finalize,
            Purpose::Download,
        ] {
            routes = routes
                .with_address(purpose, url.target(), fixture::HOST.into())
                .unwrap();
        }
        let connector = HttpsTransport::new(routes.clone(), Loopback, &[&fixture::root()]).unwrap();
        let ledger = Arc::new(Mutex::new(Ledger::default()));
        let signer = CheckedSigner {
            key: AwsLcSigner::new(
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            )
            .unwrap(),
            ledger: ledger.clone(),
        };
        let claim = AccountClaim::new(
            RegistryId::new([4; 16]).unwrap(),
            &scope,
            AccountId::new([5; 16]).unwrap(),
            signer.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
        );
        let registry = Arc::new(
            IsolatedRegistry::new(
                scope,
                claim.clone(),
                JournalId::new([6; 16]).unwrap(),
                Deferral::new(Duration::from_secs(1)).unwrap(),
            )
            .unwrap(),
        );
        let peer = Peer {
            connector,
            port,
            ledger: ledger.clone(),
        };
        let client = Client::new(
            peer,
            VolatileObserver::for_account(Arc::clone(&registry)).unwrap(),
            TokioClock::new(),
            limits,
            routes,
            TransportIdentity::new(ProductVersion::new("local-test/1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto);
        Self {
            client,
            signer,
            registry,
            claim,
            tag: CorrelationToken::new("isolated-dns").unwrap(),
            next: AtomicU64::new(1),
            ledger,
        }
    }

    fn op(&self) -> OperationContext<'_> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new(u128::from(id).to_be_bytes()).unwrap(),
            correlation: &self.tag,
            deadline: self.client.deadline_after(WAIT).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit: 3,
            commit_timeout: fixture::WAIT,
        }
    }

    fn check<R>(&self, outcome: Outcome<R>, purpose: Purpose) -> (R, Duration) {
        let result = outcome.unwrap_or_else(|e| {
            if let Some(attempt) = e.evidence.decisive_attempt() {
                eprintln!(
                    "Receipt {:?}, grant {:?}, body {:?}",
                    attempt.metadata, attempt.body_grant, attempt.body_bytes
                );
                if let Some(certwright::Receipt::Headers(head)) = &attempt.metadata {
                    eprintln!(
                        "Fields {:?} {:?} {:?}",
                        head.info().media_type(),
                        head.info().content_coding(),
                        head.info().link_status()
                    );
                }
            }
            panic!(
                "{purpose:?} failed {:?} {:?} status {:?}",
                e.kind,
                e.stage,
                e.evidence.decisive_attempt().and_then(|r| r.status)
            )
        });
        let main = result.evidence.decisive_attempt().unwrap();
        self.ledger.lock().unwrap().settle(
            &result.evidence,
            self.client.scope(),
            purpose,
            Stage::Validated,
        );
        let wait = main
            .metadata
            .as_ref()
            .unwrap()
            .advice()
            .delay()
            .unwrap_or(Duration::from_millis(150));
        (result.value, wait)
    }
}

fn provision(c: &Context, directory: &certwright::DirectorySnapshot) -> EabHandle {
    EabHandle::new(
        c.client.scope().clone(),
        directory.data().new_account().clone(),
        c.claim.fingerprint(),
        "fixture-only",
        Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &[0x55; 32])),
        32,
        c.client.limits(),
    )
    .unwrap()
}

async fn session(port: u16, cases: &[Case]) {
    let c = Context::new(port);
    let client = &c.client;
    let directory = c
        .check(
            client.directory(&c.op(), client.scope().directory()).await,
            Purpose::Directory,
        )
        .0;
    c.ledger.lock().unwrap().directory = Some(directory.clone());
    let eab = port == 14001;
    assert_eq!(directory.data().external_account_required(), eab);
    let consent =
        TermsConsent::approve_local_fixture(&directory, TERMS, TEXT, Some("v2.10.3")).unwrap();
    let mut identity = AccountIdentity::new(&directory, &c.signer, c.registry.as_ref(), &c.claim);
    if eab {
        identity = identity.require_external_association();
    }
    let mut pending = PendingAccount::new(&identity);
    let external;
    if eab {
        external = provision(&c, &directory);
        pending = pending.with_eab(&external);
    }
    let current = c
        .check(
            client
                .register_account(&c.op(), &pending, Registration::new().with_consent(consent))
                .await,
            Purpose::NewAccount,
        )
        .0;
    let issuer = current.reference().reference();
    let url = issuer.url();
    c.registry
        .record_confirmation(client.scope(), &c.claim, url)
        .unwrap();
    c.ledger.lock().unwrap().kid = Some(url.as_str().to_owned());
    let confirmed = current.usable().unwrap();
    let account = Account::new(&identity, confirmed);
    let root = fixture::save_issuer(port);
    let mut original: Option<history::Verified> = None;
    let mut previous = Vec::new();
    for case in cases {
        let profile = directory
            .select_profile(case.profile, client.limits())
            .unwrap();
        c.ledger.lock().unwrap().case = Some(*case);
        let input =
            OrderInput::new(DnsNames::parse(case.names.iter().copied(), client.limits()).unwrap())
                .with_profile(profile);
        // RFC 9773 §5. Only the second same-account issue is a replacement.
        let input = if case.id == 6 {
            input.replacing(&original.as_ref().unwrap().binding.approve().unwrap())
        } else {
            input
        };
        let (created, _) = c.check(
            client.new_order(&c.op(), &account, input).await,
            Purpose::NewOrder,
        );
        previous = case.check_members(&created, &previous);
        if case.id == 7 {
            Box::pin(diagnosis::order_first(&c, &account, created, *case)).await;
            continue;
        }
        let validated = validate(&c, &account, &created, *case).await;
        assert_eq!(validated, !case.wrong);
        let current = poll_order(
            &c,
            &account,
            created,
            if validated {
                OrderStatus::Ready
            } else {
                OrderStatus::Invalid
            },
        )
        .await;
        if !validated {
            continue;
        }
        let primary = Box::pin(obtain(&c, &account, &current, *case)).await;
        if matches!(case.id, 5 | 6) {
            assert_eq!(port, 14002);
            let issue = history::verify(&c, *case, primary, &root, issuer).await;
            if case.id == 5 {
                Box::pin(issue.renewal(&c, &directory)).await;
                original = Some(issue);
            } else {
                let narrow = Account::new(&identity, confirmed.as_revocation_only());
                Box::pin(original.as_ref().unwrap().supersede(&c, &issue, &narrow)).await;
            }
        }
    }
    c.ledger.lock().unwrap().verify(cases);
}

#[derive(Clone, Copy)]
struct Case {
    id: u8,
    names: &'static [&'static str],
    profile: &'static str,
    wrong: bool,
    reuse: bool,
}

impl Case {
    fn check_members(self, created: &OrderSnapshot, previous: &[Target]) -> Vec<Target> {
        let members = created
            .authorizations()
            .iter()
            .map(|reference| reference.url().clone())
            .collect::<Vec<_>>();
        assert_eq!(members.len(), self.names.len());
        assert_eq!(
            created.observation().details().selected_profile(),
            Some(self.profile)
        );
        if self.reuse {
            assert!(!previous.is_empty() && members == previous);
            assert_eq!(created.status(), &OrderStatus::Ready);
        } else {
            assert!(members.iter().all(|url| !previous.contains(url)));
            assert_eq!(created.status(), &OrderStatus::Pending);
        }
        members
    }

    fn csr(self) -> Vec<u8> {
        std::fs::read(format!("/work/requests/{}.der", self.id)).unwrap()
    }
}

async fn pause(deadline: Instant, delay: Duration) {
    let delay = delay.max(Duration::from_millis(100));
    assert!(Instant::now().checked_add(delay).unwrap() < deadline);
    tokio::time::sleep(delay).await;
}

fn propagate(
    pending: Vec<certwright::Dns01Material>,
    changed: bool,
) -> (String, Vec<certwright::DnsApproval>) {
    let owner = pending.first().unwrap().owner().to_owned();
    assert!(pending.iter().all(|material| material.owner() == owner));
    let expected = pending
        .iter()
        .map(certwright::Dns01Material::value)
        .collect::<Vec<_>>();
    dns::publish(&owner, &expected);
    drop(expected);
    let observed = dns::query(&owner);
    let approvals = pending
        .into_iter()
        .map(|material| {
            let value = observed
                .iter()
                .find(|value| value.as_str() == material.value())
                .unwrap();
            material.approve(&owner, value).unwrap()
        })
        .collect::<Vec<_>>();
    if changed {
        // Simulate a propagation change after an honest observation. The CA must reject it.
        assert_eq!(approvals.len(), 1);
        let wrong = "A".repeat(43);
        assert!(!observed[0].eq(&wrong));
        dns::clear(&owner);
        dns::publish(&owner, &[&wrong]);
    }
    (owner, approvals)
}

async fn materials(
    c: &Context,
    account: &Active<'_>,
    order: &OrderSnapshot,
    case: Case,
) -> Vec<certwright::Dns01Material> {
    let client = &c.client;
    let mut pending = Vec::new();
    let mut seen = Vec::new();
    for reference in order.authorizations() {
        let auth = c
            .check(
                client.read_authorization(&c.op(), account, reference).await,
                Purpose::ReadAuthorization,
            )
            .0;
        let name = auth.observation().name();
        assert!(case.names.contains(&name.as_str()) && !seen.contains(name));
        seen.push(name.clone());
        if case.reuse {
            assert_eq!(auth.status(), &AuthorizationStatus::Valid);
            assert!(auth.observation().expires().unwrap() > SystemTime::now());
            continue;
        }
        assert_eq!(auth.status(), &AuthorizationStatus::Pending);
        let local = client
            .dns01(&c.op(), c.signer.public().unwrap(), order, &auth)
            .unwrap();
        assert!(local.evidence.attempts.is_empty());
        assert!(local.value.owner().eq(&name.dns01_owner()));
        pending.push(local.value);
    }
    assert_eq!(seen.len(), case.names.len());
    pending
}

async fn validate(c: &Context, account: &Active<'_>, order: &OrderSnapshot, case: Case) -> bool {
    let client = &c.client;
    let pending = materials(c, account, order, case).await;
    if case.reuse {
        assert!(pending.is_empty());
        return true;
    }
    let (owner, approvals) = propagate(pending, case.wrong);
    // From here until the independent history read there are no client DNS queries.
    let before = dns::count(&owner);
    assert!(before > 0);
    for approval in approvals {
        c.check(
            client.acknowledge(&c.op(), account, approval).await,
            Purpose::Acknowledge,
        );
    }
    for reference in order.authorizations() {
        let deadline = Instant::now().checked_add(WAIT).unwrap();
        loop {
            let (response, delay) = c.check(
                client.read_authorization(&c.op(), account, reference).await,
                Purpose::ReadAuthorization,
            );
            match response.status() {
                AuthorizationStatus::Valid if !case.wrong => break,
                AuthorizationStatus::Invalid if case.wrong => {
                    assert!(response.observation().challenges().iter().any(|challenge| {
                        challenge.challenge_type() == "dns-01" && challenge.error().is_some()
                    }));
                    break;
                }
                AuthorizationStatus::Pending => pause(deadline, delay).await,
                _ => panic!("unexpected authorization outcome for case {}", case.id),
            }
        }
    }
    let validations = dns::count(&owner).checked_sub(before).unwrap();
    assert!(validations >= case.names.len());
    dns::clear(&owner);
    let decision = if case.wrong { "rejected" } else { "validated" };
    println!(
        "case {} {decision} with {validations} issuer TXT queries, owner cleared",
        case.id
    );
    !case.wrong
}

async fn poll_order(
    c: &Context,
    account: &Active<'_>,
    mut order: OrderSnapshot,
    expected: OrderStatus,
) -> OrderSnapshot {
    let deadline = Instant::now().checked_add(WAIT).unwrap();
    loop {
        let (response, delay) = c.check(
            c.client
                .read_order(&c.op(), account, order.reference())
                .await,
            Purpose::ReadOrder,
        );
        assert_eq!(response.identifiers(), order.identifiers());
        if response.status() == &expected {
            return response;
        }
        assert!(matches!(
            response.status(),
            OrderStatus::Pending | OrderStatus::Processing
        ));
        order = response;
        pause(deadline, delay).await;
    }
}

async fn obtain(c: &Context, account: &Active<'_>, current: &OrderSnapshot, case: Case) -> Primary {
    let client = &c.client;
    let (result, delay) = c.check(
        client
            .finalize_csr(&c.op(), account, &current.ready().unwrap(), &case.csr())
            .await,
        Purpose::Finalize,
    );
    let valid = match result.status() {
        // Even a synchronous replacement must supply a terminal read with the same echo.
        OrderStatus::Valid if case.id == 6 => {
            poll_order(c, account, result, OrderStatus::Valid).await
        }
        OrderStatus::Valid => result,
        OrderStatus::Processing => {
            pause(Instant::now().checked_add(WAIT).unwrap(), delay).await;
            poll_order(c, account, result, OrderStatus::Valid).await
        }
        _ => panic!("unexpected finalization outcome for case {}", case.id),
    };
    let grant = CollectionBudget::new(
        RecordId::new([case.id; 16]).unwrap(),
        RecordId::new([case.id.checked_add(50).unwrap(); 16]).unwrap(),
        SystemTime::now().checked_add(WAIT).unwrap(),
        4,
        client.limits(),
    )
    .unwrap();
    // The pinned implementation adds one unregistered charset. First prove that the
    // ordinary profile still refuses it. This separately granted read is charged in full.
    if case.id == 1 {
        let strict = CollectionBudget::new(
            RecordId::new([90; 16]).unwrap(),
            grant.issuance(),
            grant.expires(),
            4,
            client.limits(),
        )
        .unwrap();
        let failure = client
            .download(
                &c.op(),
                account,
                valid.certificate().unwrap(),
                &Formats::PemChain,
                &strict,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.kind, certwright::FailureKind::InvalidResponse);
        let row = failure.evidence.decisive_attempt().unwrap();
        assert_eq!((row.status, row.body_bytes), (Some(200), None));
        let Some(certwright::Receipt::Headers(head)) = &row.metadata else {
            panic!("missing strict observation")
        };
        assert_eq!(
            head.info().media_type(),
            certwright::MediaType::PebblePemChain
        );
        c.ledger.lock().unwrap().settle(
            &failure.evidence,
            client.scope(),
            Purpose::Download,
            Stage::Headers,
        );
    }
    let primary = c
        .check(
            client
                .download(
                    &c.op(),
                    account,
                    valid.certificate().unwrap(),
                    &Formats::LocalPebble,
                    &grant,
                )
                .await,
            Purpose::Download,
        )
        .0;
    assert_eq!(primary.source(), valid.certificate().unwrap().url());
    assert_eq!(primary.media_type(), certwright::MediaType::PebblePemChain);
    assert_eq!(primary.certificates().count(), 2);
    assert_eq!(primary.budget().issuance(), grant.issuance());
    assert_eq!(primary.order().url(), valid.reference().url());
    assert_eq!(
        primary.order().intent().creation(),
        valid.reference().intent().creation()
    );
    std::fs::write(format!("/work/evidence/{}.pem", case.id), primary.pem()).unwrap();
    for (index, der) in primary.certificates().enumerate() {
        std::fs::write(format!("/work/evidence/{}-{index}.der", case.id), der).unwrap();
    }
    primary
}

#[test]
fn real_validation() {
    // The test runner supplies only loopback, an empty resolver file and a temporary work area.
    assert_eq!(std::fs::read_dir("/sys/class/net").unwrap().count(), 1);
    assert!(std::path::Path::new("/sys/class/net/lo").exists());
    assert_eq!(std::fs::metadata("/etc/resolv.conf").unwrap().len(), 0);
    let ordinary = Case {
        id: 1,
        names: &["ordinary.certwright.example"],
        profile: "default",
        wrong: false,
        reuse: false,
    };
    let wildcard = Case {
        id: 2,
        names: &["*.wild.certwright.example"],
        profile: "shortlived",
        ..ordinary
    };
    let combined = Case {
        id: 3,
        names: &["both.certwright.example", "*.both.certwright.example"],
        ..ordinary
    };
    let invalid = Case {
        id: 4,
        names: &["negative.certwright.example"],
        wrong: true,
        ..ordinary
    };
    let order_first = Case {
        id: 7,
        names: &["inspect.certwright.example", "*.inspect.certwright.example"],
        ..invalid
    };
    let first = Case {
        id: 5,
        names: &["reuse.certwright.example"],
        ..ordinary
    };
    let reused = Case {
        id: 6,
        reuse: true,
        ..first
    };
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        Box::pin(session(14000, &[ordinary, combined, invalid, order_first])).await;
        Box::pin(session(14001, &[wildcard])).await;
        Box::pin(session(14002, &[first, reused])).await;
    });
}
