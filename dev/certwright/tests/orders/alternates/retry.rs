//! Simulate an application journal's durable acknowledgments in memory for
//! one sequential TLS script. No storage or crash durability claim. RFC 8555
//! §§6.5, 6.7 and 7.4.2, design §§4.1, 5.2, 8.3 and 10.1.

use std::{
    collections::BTreeSet,
    future::ready,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    Account, AccountLookup, AccountSnapshot, AdapterError, AdapterResult, Admission,
    AdmissionRequest, Allocation, AllocationRequest, AttemptId, AttemptOrigin, AwsLcCrypto,
    BudgetStatus, Client, Clock, CloseRequest, CollectionBudget, Digest, DirectorySnapshot,
    Dispatch, DispatchRequest, Durability, FailureKind, Formats, HttpsTransport, JournalId,
    MediaType, Observation, ObservationId, ObservationKind, Observer, OperationContext,
    OperationId, OrderIntent, OrderReference, Plan, ProductVersion, Purpose, Rejection, Settlement,
    Target, TokioClock, TransportIdentity, UnsentProof,
};

use crate::{
    ACCOUNT, ORDER,
    peer::{Loopback, NOW},
};

use super::{BOTH, LEFT, MEDIA, Peer, Reply, both, chain, grant, leaf, pem, queue, step};

const WAIT: Duration = Duration::from_secs(30);
const REFUSAL: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Complete,
    Spent,
    LoseRejection,
    LosePrimary,
    MissingSource,
    LoseAlternate,
    ExpireAtCommit,
    LocalFixture,
    PlainFixture,
}

impl Case {
    fn requests(self) -> usize {
        match self {
            Self::LosePrimary | Self::MissingSource | Self::LocalFixture | Self::PlainFixture => 9,
            Self::Spent | Self::LoseRejection => 10,
            Self::Complete | Self::LoseAlternate | Self::ExpireAtCommit => 11,
        }
    }

    fn formats(self) -> Formats {
        if matches!(self, Self::LocalFixture | Self::PlainFixture) {
            Formats::LocalPebble
        } else {
            Formats::PemChain
        }
    }
}

#[derive(Default)]
struct Log {
    allocated: u8,
    permits: BTreeSet<AttemptId>,
    outstanding: Option<(AttemptId, usize)>,
    settlements: usize,
    debits: Vec<AttemptId>,
    charged: usize,
    primary: Option<(ObservationId, Digest)>,
    rejection: Option<(OperationId, AttemptId)>,
    retry: Option<AttemptId>,
}

struct Store {
    utc: Arc<AtomicU64>,
    log: Arc<Mutex<Log>>,
    budget: CollectionBudget,
    case: Case,
}

impl Store {
    fn check(&self, plan: &Plan, log: &Log) -> bool {
        assert!(log.outstanding.is_none());
        let Some(request) = plan.download() else {
            return true;
        };
        assert_eq!(request.budget(), &self.budget);
        assert_eq!(request.formats(), self.case.formats());
        assert_eq!(request.target(), plan.target());
        assert_eq!(plan.purpose(), Purpose::Download);
        assert_eq!(plan.expires_at(), Some(self.budget.expires()));
        if let Some(path) = request.path() {
            let (id, digest) = log.primary.unwrap();
            assert_eq!(path.incoming_sources().unwrap(), [id]);
            assert_eq!(path.primary_attempt(), id);
            assert_eq!(path.source_attempt(), id);
            assert_eq!(path.source_digest(), digest);
            assert_eq!(path.source_metadata().target(), request.certificate().url());
            assert_eq!(path.url(), plan.target());
            assert_eq!(path.fetched_by().unwrap(), None);
            if let AttemptOrigin::RetryOf(previous) = plan.origin() {
                assert_eq!(log.rejection, Some((plan.operation(), previous)));
                assert_eq!(log.retry, Some(plan.attempt()));
                assert_eq!(log.debits.last(), Some(&previous));
            }
        } else {
            assert!(log.primary.is_none());
        }
        log.debits.len() < usize::try_from(self.budget.attempt_limit()).unwrap()
            && log.charged < self.budget.byte_limit()
    }
}

impl Observer for Store {
    fn namespace(&self) -> JournalId {
        JournalId::new([95; 16]).unwrap()
    }

    fn supports_issuance(&self) -> bool {
        true
    }

    fn durability(&self) -> Durability {
        Durability::Durable
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        let mut log = self.log.lock().unwrap();
        assert!(log.outstanding.is_none());
        if let AttemptOrigin::NonceFor(parent) = request.origin() {
            assert!(log.permits.contains(&parent));
        } else {
            assert!(log.permits.is_empty());
        }
        log.allocated = log.allocated.checked_add(1).unwrap();
        let id = AttemptId::new([log.allocated; 16]).unwrap();
        if let AttemptOrigin::RetryOf(previous) = request.origin() {
            assert_eq!(log.rejection, Some((request.operation(), previous)));
            assert_eq!(log.debits.last(), Some(&previous));
            assert_ne!(id, previous);
            assert!(log.retry.replace(id).is_none());
        }
        ready(Ok(request.allocated(id)))
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        let mut log = self.log.lock().unwrap();
        // The application can have a settled receipt without a committed source.
        // Refuse the link before signing or spending any remaining credit.
        if request
            .plan()
            .download()
            .is_some_and(|request| request.path().is_some())
            && log.primary.is_none()
        {
            assert!(self.case == Case::MissingSource);
            return ready(Ok(Admission::Deny));
        }
        if !self.check(request.plan(), &log) {
            return ready(Ok(Admission::BudgetExhausted));
        }
        assert!(log.permits.insert(request.plan().attempt()));
        ready(Ok(request.grant()))
    }

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        let log = self.log.lock().unwrap();
        assert!(log.permits.contains(&plan.attempt()));
        assert!(self.check(plan, &log));
        ready(Ok(BudgetStatus::Available))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let mut log = self.log.lock().unwrap();
        let plan = request.plan();
        let id = plan.attempt();
        assert!(log.permits.remove(&id));
        assert!(self.check(plan, &log));
        let grant = if plan.download().is_some() {
            assert!(!log.debits.contains(&id));
            log.debits.push(id);
            self.budget.byte_limit().checked_sub(log.charged).unwrap()
        } else {
            plan.body_limit()
        };
        let decision = request.record(grant);
        let Dispatch::Recorded(receipt) = &decision else {
            panic!("expected debit")
        };
        log.outstanding = Some((id, receipt.body_limit()));
        ready(Ok(decision))
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        if self.case == Case::MissingSource {
            assert_eq!(request.reason(), FailureKind::PolicyDenied);
        } else {
            assert_eq!(
                self.log.lock().unwrap().retry,
                Some(request.plan().attempt())
            );
            assert_eq!(request.reason(), FailureKind::BudgetExhausted);
        }
        ready(Ok(request.closed()))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut log = self.log.lock().unwrap();
        let plan = event.plan();
        assert_eq!(log.outstanding.unwrap().0, plan.attempt());
        if event.kind() == ObservationKind::Rejected(Rejection::BadNonce) {
            assert_eq!(event.receipt().status(), 400);
            assert_eq!(plan.purpose(), Purpose::Download);
            if self.case == Case::LoseRejection {
                return ready(Err(AdapterError::Failed));
            }
            assert!(
                log.rejection
                    .replace((plan.operation(), plan.attempt()))
                    .is_none()
            );
        } else {
            assert_eq!(event.kind(), ObservationKind::Headers);
        }
        ready(Ok(()))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut log = self.log.lock().unwrap();
        let row = settlement.attempt();
        assert_eq!(
            log.outstanding.take(),
            Some((row.id, settlement.body_limit()))
        );
        log.settlements = log.settlements.checked_add(1).unwrap();
        if settlement.plan().download().is_some() {
            assert_eq!(log.debits.last(), Some(&row.id));
            log.charged = log.charged.checked_add(settlement.body_charge()).unwrap();
            assert!(log.charged <= self.budget.byte_limit());
            if let Some(primary) = row.issuance.primary() {
                assert!(primary.paths().is_empty());
                if self.case == Case::LosePrimary {
                    return ready(Err(AdapterError::Failed));
                }
                if self.case != Case::MissingSource {
                    log.primary = Some((primary.observed_by(), primary.digest()));
                }
            } else if let Some(alternate) = row.issuance.alternate() {
                assert!(alternate.paths().is_empty());
                assert_eq!(Some(row.id), log.retry);
                assert_eq!(log.primary.unwrap().0, alternate.advertised_by());
                if self.case == Case::ExpireAtCommit {
                    self.utc.store(NOW + 3600, Relaxed);
                }
                if self.case == Case::LoseAlternate {
                    return ready(Err(AdapterError::Failed));
                }
            } else {
                assert_eq!(row.status, Some(400));
                assert_eq!(settlement.body_charge(), REFUSAL.len());
            }
        }
        ready(Ok(()))
    }
}

struct Fixed(TokioClock, Arc<AtomicU64>);

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.1.load(Relaxed)))
            .unwrap()
    }

    fn now(&self) -> Duration {
        self.0.now()
    }

    async fn sleep_until(&self, at: Duration) {
        self.0.sleep_until(at).await;
    }
}

type Host = Client<HttpsTransport<Loopback>, Store, Fixed, AwsLcCrypto>;

fn op<'a>(p: &'a Peer, client: &Host) -> OperationContext<'a> {
    let mut op = p.op();
    op.deadline = client.deadline_after(WAIT).unwrap();
    op
}

// RFC 8555 §§7.1.1 and 7.3.1. Confirm this active account separately on
// the simulated durable client. Its directory, nonce pool and deadlines are local.
fn bind(p: &Peer, host: &Host, case: Case) -> (DirectorySnapshot, Box<AccountSnapshot>) {
    let known = p.client.cached_directory().unwrap().unwrap();
    let data = known.data();
    // Pebble v2.10.3 wfe/wfe.go:180, design §8.1. Exercise only on pinned loopback.
    let terms = if case.formats() == Formats::LocalPebble {
        r#","meta":{"termsOfService":"data:text/plain,Do%20what%20thou%20wilt"}"#
    } else {
        ""
    };
    let body = format!(
        r#"{{"newNonce":"{}","newAccount":"{}","newOrder":"{}"{terms}}}"#,
        data.new_nonce().as_str(),
        data.new_account().as_str(),
        data.new_order().as_str(),
    );
    let target = host.scope().directory();
    p.queue(p.step(
        "GET",
        target.target().origin_form(),
        &Reply::json(200, &body),
    ));
    let directory = p
        .runtime
        .block_on(host.directory(&op(p, host), target))
        .unwrap()
        .value;
    p.nonce("Aw");
    let reply = Reply::json(200, r#"{"status":"valid"}"#).field("Location", ACCOUNT);
    let account = data.new_account();
    p.queue(
        p.step("POST", account.origin_form(), &reply)
            .expect_jwk(
                account.as_str(),
                &p.point,
                "Aw",
                br#"{"onlyReturnExisting":true}"#,
            )
            .unwrap(),
    );
    let lookup = p
        .runtime
        .block_on(host.lookup_account(&op(p, host), &p.identity(&directory)))
        .unwrap();
    let AccountLookup::Found(found) = lookup.value else {
        panic!("expected account")
    };
    (directory, found)
}

fn run(p: &Peer, host: &Host, case: Case, budget: &CollectionBudget, original: &str, first: &str) {
    let (directory, found) = bind(p, host, case);
    let identity = p.identity(&directory);
    let account = Account::new(&identity, found.usable().unwrap());
    // Design §10.1. The test store supplies an authenticated, located synthetic
    // order in its own namespace. A read must still return a valid certificate URL.
    let intent = OrderIntent::from_trusted(
        found.reference().reference(),
        OperationId::new([96; 16]).unwrap(),
        ObservationId::new(
            JournalId::new([95; 16]).unwrap(),
            AttemptId::new([97; 16]).unwrap(),
        ),
        p.input().names().clone(),
        None,
        host.limits(),
    )
    .unwrap();
    let reference = OrderReference::from_trusted(
        intent,
        &Target::parse(&p.url(ORDER), host.limits()).unwrap(),
        &p.routes,
        host.limits(),
    )
    .unwrap();
    p.nonce("BA");
    p.queue(p.kid(
        ORDER,
        "BA",
        "",
        &Reply::json(200, &p.order("valid", "")).nonce("BQ"),
    ));
    let order = p
        .runtime
        .block_on(host.read_order(&op(p, host), &account, &reference))
        .unwrap();
    let certificate = order.value.certificate().unwrap();
    let mime = if case == Case::LocalFixture {
        "application/pem-certificate-chain; charset=utf-8"
    } else {
        MEDIA
    };
    let response = Reply::json(200, original)
        .media(mime)
        .field("Link", BOTH)
        .nonce("Bg");
    p.queue(step(p, "BQ", &response));
    let observed = p.runtime.block_on(host.download(
        &op(p, host),
        &account,
        certificate,
        &case.formats(),
        budget,
    ));
    if case == Case::LosePrimary {
        let error = observed.unwrap_err();
        assert_eq!(error.kind, FailureKind::Observer);
        let row = error.evidence.decisive_attempt().unwrap();
        assert!(!row.settled && row.issuance.primary().unwrap().paths().is_empty());
        return;
    }
    let primary = observed.unwrap().value;
    if case.formats() == Formats::LocalPebble {
        let actual = if case == Case::LocalFixture {
            MediaType::PebblePemChain
        } else {
            MediaType::PemChain
        };
        assert_eq!(primary.media_type(), actual);
        assert_eq!(primary.metadata().info().links().len(), 2);
        assert!(primary.paths().is_empty());
        return;
    }
    let path = &primary.paths()[0];
    if case != Case::MissingSource {
        queue(p, LEFT, "Bg", &Reply::problem(400, REFUSAL).nonce("Bw"));
    }
    if matches!(
        case,
        Case::Complete | Case::LoseAlternate | Case::ExpireAtCommit
    ) {
        queue(
            p,
            LEFT,
            "Bw",
            &Reply::json(200, first)
                .media(MEDIA)
                .field("Link", "<extra>; rel=alternate"),
        );
    }
    let result = p.runtime.block_on(host.download_alternate(
        &op(p, host),
        &account,
        path,
        &Formats::PemChain,
        budget,
    ));
    check_result(case, result, path, first);
    assert!(primary.pem().eq(original.as_bytes()));
}

fn check_result(
    case: Case,
    result: certwright::Outcome<super::Alternate>,
    path: &super::PathRef,
    first: &str,
) {
    let evidence = if case == Case::Complete {
        let success = result.unwrap();
        assert_eq!(success.value.paths().len(), 1);
        assert!(success.value.pem().eq(first.as_bytes()));
        assert_eq!(
            path.fetched_by().unwrap(),
            Some(success.value.observed_by())
        );
        success.evidence
    } else {
        let error = result.unwrap_err();
        let kind = match case {
            Case::Spent => FailureKind::BudgetExhausted,
            Case::MissingSource => FailureKind::PolicyDenied,
            Case::ExpireAtCommit => FailureKind::Deadline,
            _ => FailureKind::Observer,
        };
        assert_eq!(error.kind, kind);
        assert_eq!(path.fetched_by().unwrap(), None);
        *error.evidence
    };
    if case == Case::MissingSource {
        assert_eq!(evidence.attempts.len(), 1);
        assert!(!evidence.attempts[0].dispatched());
        return;
    }
    let rejected = &evidence.attempts[0];
    assert_eq!(rejected.status, Some(400));
    assert_eq!(rejected.body_bytes, Some(REFUSAL.len()));
    assert!(rejected.settled && rejected.headers_recorded && rejected.retry_of.is_none());
    if case == Case::LoseRejection {
        assert_eq!(evidence.attempts.len(), 1);
        assert!(!rejected.rejection.unwrap().acknowledged);
        return;
    }
    assert!(rejected.rejection.unwrap().acknowledged);
    assert_eq!(evidence.attempts.len(), 2);
    let next = &evidence.attempts[1];
    assert_eq!(next.retry_of, Some(rejected.id));
    assert_eq!(next.purpose, Purpose::Download);
    if case == Case::Spent {
        assert!(!next.dispatched() && next.body_grant.is_none());
    } else {
        assert_eq!(
            (next.body_grant, next.body_bytes),
            (Some(first.len()), Some(first.len()))
        );
        assert_eq!(next.settled, case != Case::LoseAlternate);
        assert!(next.issuance.alternate().unwrap().paths().is_empty());
    }
}

#[test]
fn only_durable_acknowledgment_and_fresh_credit_allow_the_same_alternate_to_retry() {
    for case in [
        Case::Complete,
        Case::Spent,
        Case::LoseRejection,
        Case::LosePrimary,
        Case::MissingSource,
        Case::LoseAlternate,
        Case::ExpireAtCommit,
        Case::LocalFixture,
        Case::PlainFixture,
    ] {
        both(case.requests(), &[3], |p, _| {
            let [end, issuer] = chain(&leaf());
            let first = pem(&end);
            let original = format!("{first}{}", pem(&issuer));
            let attempts = if case == Case::Spent { 2 } else { 3 };
            let budget = grant(p, 2, original.len() + REFUSAL.len() + first.len(), attempts);
            let log = Arc::default();
            let store = Store {
                utc: Arc::clone(&p.utc),
                log: Arc::clone(&log),
                budget,
                case,
            };
            let transport =
                HttpsTransport::new(p.routes.clone(), Loopback, &[p.server.root_der()]).unwrap();
            let client = Client::new(
                transport,
                store,
                Fixed(TokioClock::new(), Arc::clone(&p.utc)),
                p.client.limits().clone(),
                p.routes.clone(),
                TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
            )
            .with_crypto(AwsLcCrypto);
            run(p, &client, case, &budget, &original, &first);
            let log = log.lock().unwrap();
            assert!(log.outstanding.is_none() && log.permits.is_empty());
            assert_eq!(log.debits.len(), case.requests() - 8);
            let spent = match log.debits.len() {
                1 => original.len(),
                2 => original.len() + REFUSAL.len(),
                3 => budget.byte_limit(),
                _ => panic!("unexpected number of download debits"),
            };
            assert_eq!(log.charged, spent);
            p.debits
                .set(p.debits.get().checked_add(log.settlements).unwrap());
        });
    }
}
