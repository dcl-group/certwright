//! One cold worker. The only interprocess interface is its inherited bounded pipe.
//! A stalled callback is covered by the supervisor watchdog, including on panic.

use std::{
    future::{poll_fn, ready},
    io,
    net::Ipv4Addr,
    pin::pin,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AccountReference, AccountRole,
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptId,
    AwsLcCrypto, BodyBytes, BodyLimits, BudgetStatus, Client, Clock, CloseRequest,
    CollectionBudget, CollectionRecord, CorrelationToken, Dispatch, DispatchRequest, Dispatched,
    DnsNames, Durability, ExclusionWitness, FailureKind, Formats, FramingPolicy, HttpsBody,
    HttpsTransport, JournalId, Limits, Method, NeverCancel, Observation, ObservationId,
    ObservationKind, Observer, OperationContext, OperationId, OrderIntent, OrderReference,
    PinBinding, PinReservation, Plan, ProductVersion, Purpose, Received, Registry, RegistryError,
    RegistryId, RegistryResult, ReleaseProof, ResolvedAddresses, Resolver, RoutingPolicy, Scope,
    Settlement, Signature, Signer, Stage, Target, TokioClock, Transport, TransportIdentity,
    UnsentProof,
};
use serde_json::{Value, json};
use tokio::runtime::Builder;

use super::{
    ACCOUNT, EXPIRY, FIRST, HTTP, LEFT, MIB, NOW, ORDER, PRIMARY, RIGHT, SECOND, WAIT, number,
    pipe, projection, text,
};
use crate::worker::routes;

fn send(event: &Value) {
    pipe::write(
        &mut io::stdout().lock(),
        &serde_json::to_vec(event).unwrap(),
        pipe::FRAME,
    )
    .unwrap();
}

fn receive() -> Value {
    serde_json::from_slice(&pipe::read(&mut io::stdin().lock(), pipe::FRAME).unwrap()).unwrap()
}

fn call(event: &Value) -> Value {
    send(event);
    receive()
}

pub(super) fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap()
}

pub(super) fn journal() -> JournalId {
    JournalId::new([4; 16]).unwrap()
}

pub(super) fn attempt(id: u64) -> AttemptId {
    AttemptId::new(u128::from(id).to_be_bytes()).unwrap()
}

pub(super) fn operation(id: u64) -> OperationId {
    OperationId::new(u128::from(id).to_be_bytes()).unwrap()
}

pub(super) fn seq(id: &[u8; 16]) -> u64 {
    u64::try_from(u128::from_be_bytes(*id)).unwrap()
}

struct Time(TokioClock, SystemTime);

impl Clock for Time {
    fn utc(&self) -> SystemTime {
        self.1
    }

    fn now(&self) -> Duration {
        self.0.now()
    }

    async fn sleep_until(&self, at: Duration) {
        self.0.sleep_until(at).await;
    }
}

struct Local;

impl Resolver for Local {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert!(name.eq("localhost"));
        ready(ResolvedAddresses::complete(
            [Ipv4Addr::LOCALHOST.into()],
            limits,
        ))
    }
}

struct Probe(HttpsTransport<Local>);

impl Transport for Probe {
    type Body = HttpsBody;
    fn framing_policy(&self) -> FramingPolicy {
        self.0.framing_policy()
    }

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        self.0.supports(policy)
    }

    fn preflight(&self) -> AdapterResult<()> {
        self.0.preflight()
    }

    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        match request.target().origin_form() {
            LEFT => assert_eq!(request.body_limit(), FIRST),
            RIGHT => assert_eq!(request.body_limit(), SECOND),
            _ => {}
        }
        self.0.start(request).await
    }

    async fn read(&self, body: Self::Body, limits: BodyLimits) -> AdapterResult<BodyBytes> {
        let limit = limits.max_bytes();
        let mut read = pin!(self.0.read(body, limits));
        poll_fn(|cx| {
            let progress = read.as_mut().poll(cx);
            if limit == FIRST {
                // Reach the hard cut only after polling the actual HTTPS reader.
                assert!(progress.is_pending());
                call(&json!({"event":"reading","limit":limit}));
                panic!("an interrupted body cannot resume")
            }
            progress
        })
        .await
    }
}

struct Identity {
    key: AccountKey,
    account: AccountReference,
}

impl Signer for Identity {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.key)
    }

    fn sign(&self, bytes: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        send(&json!({"event":"sign"}));
        pipe::write(&mut io::stdout().lock(), bytes, pipe::FRAME).unwrap();
        ready(Ok(Signature::try_from(
            pipe::read(&mut io::stdin().lock(), 64).unwrap().as_slice(),
        )
        .unwrap()))
    }
}

// One independently approved account, read authority only.
impl Registry for Identity {
    fn namespace(&self) -> RegistryId {
        self.account.claim().registry()
    }

    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send {
        assert_eq!(scope, self.account.scope());
        assert_eq!(claim, self.account.claim());
        ready(Ok(AccountRole::Active(self.account.url().clone())))
    }

    fn reserve_account_key(
        &self,
        _: &AccountClaim,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn pin_csr_exclusion(
        &self,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn revalidate_pin(
        &self,
        _: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn release_pin(
        &self,
        _: &PinBinding,
        _: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }
}

struct Journal(CollectionBudget);

impl Journal {
    fn check(&self, p: &Plan) {
        assert_eq!(p.journal(), journal());
        if let Some(download) = p.download() {
            assert_eq!(p.method(), Method::Post);
            assert_eq!(p.purpose(), Purpose::Download);
            assert_eq!(p.expires_at(), Some(at(EXPIRY)));
            assert_eq!(download.budget(), &self.0);
            assert_eq!(download.formats(), Formats::PemChain);
            assert!(download.certificate().url().origin_form().eq(PRIMARY));
            if let Some(path) = download.path() {
                assert_eq!(path.url(), p.target());
                assert_eq!(path.source_attempt(), path.primary_attempt());
                assert!(matches!(path.url().origin_form(), LEFT | RIGHT));
            }
        }
    }
}

impl Observer for Journal {
    fn namespace(&self) -> JournalId {
        journal()
    }

    fn durability(&self) -> Durability {
        Durability::Durable
    }

    fn supports_issuance(&self) -> bool {
        true
    }

    fn allocate(
        &self,
        req: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        let id = call(&json!({"event":"allocate","op":seq(req.operation().as_bytes())}));
        ready(Ok(req.allocated(attempt(id.as_u64().unwrap()))))
    }

    fn admit<'a>(
        &self,
        req: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        let p = req.plan();
        self.check(p);
        let granted = call(&json!({"event":"admit","op":seq(p.operation().as_bytes()),
            "id":seq(p.attempt().as_bytes()),"path":p.target().origin_form()}));
        ready(Ok(if granted == true {
            req.grant()
        } else {
            Admission::BudgetExhausted
        }))
    }

    fn check_budget(&self, p: &Plan) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        self.check(p);
        let available = call(&json!({"event":"check","id":seq(p.attempt().as_bytes())}));
        ready(Ok(if available == true {
            BudgetStatus::Available
        } else {
            BudgetStatus::Exhausted
        }))
    }

    fn dispatch(
        &self,
        req: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let p = req.plan();
        self.check(p);
        let id = seq(p.attempt().as_bytes());
        let grant = if let Some(path) = p.download().and_then(|d| d.path()) {
            let answer = call(&json!({
                "event": "reserve", "id": id, "limit": p.body_limit(),
                "path": p.target().origin_form(), "target": p.target().as_str(),
                "source": seq(path.source_attempt().attempt().as_bytes()),
                "digest": path.source_digest().as_bytes(),
                "until": path.budget().expires().duration_since(UNIX_EPOCH).unwrap().as_secs()
            }));
            usize::try_from(answer.as_u64().unwrap()).unwrap()
        } else {
            p.body_limit()
        };
        let decision = req.record(grant);
        let Dispatch::Recorded(receipt) = &decision else {
            panic!("dispatch refused")
        };
        call(&json!({"event": "dispatch", "id": id, "grant": receipt.body_limit()}));
        ready(Ok(decision))
    }

    fn close_unsent(
        &self,
        req: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        assert_eq!(req.reason(), FailureKind::BudgetExhausted);
        call(&json!({"event":"close","id":seq(req.plan().attempt().as_bytes())}));
        ready(Ok(req.closed()))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        assert_eq!(event.kind(), ObservationKind::Headers);
        call(
            &json!({"event":"headers","id":seq(event.plan().attempt().as_bytes()),
            "status":event.receipt().status()}),
        );
        ready(Ok(()))
    }

    fn settle(&self, s: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let row = s.attempt();
        assert!(row.handed_off() && row.headers_recorded);
        assert_eq!(row.body_bytes, Some(s.body_charge()));
        if s.plan().download().is_some_and(|d| d.path().is_some()) {
            assert!(row.issuance.alternate().is_some());
        }
        call(&json!({"event":"settle","id":seq(row.id.as_bytes()),
            "grant":s.body_limit(),"spent":s.body_charge()}));
        ready(Ok(()))
    }
}

pub(super) fn run() {
    pipe::connect().unwrap();
    let job = receive();
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(visit(&job));
}

type Host = Client<Probe, Journal, Time, AwsLcCrypto>;

struct Session {
    client: Host,
    signer: Identity,
    known: OrderReference,
    routes: RoutingPolicy,
    budget: CollectionBudget,
    original: Option<projection::Parent>,
    tag: CorrelationToken,
}

fn session(job: &Value) -> Session {
    let port: u16 = serde_json::from_value(job["port"].clone()).unwrap();
    let origin = format!("https://localhost:{port}");
    let routes = routes(&origin);
    let limits = Limits::new(WAIT, WAIT)
        .unwrap()
        .with_collection_paths(number(&job["state"], "paths"))
        .unwrap();
    let target = |path: &str| Target::parse(&format!("{origin}{path}"), &limits).unwrap();
    let public: Vec<u8> = serde_json::from_value(job["public"].clone()).unwrap();
    let key = AccountKey::from_spki_der(&public, &AwsLcCrypto).unwrap();
    let claim = AccountClaim::new(
        RegistryId::new([2; 16]).unwrap(),
        routes.scope(),
        AccountId::new([3; 16]).unwrap(),
        key.fingerprint(&AwsLcCrypto).unwrap(),
    );
    let account =
        AccountReference::from_trusted(&routes, &claim, &target(ACCOUNT), &limits).unwrap();
    // The supervisor already authorized this order and its original creation.
    let intent = OrderIntent::from_trusted(
        &account,
        operation(1),
        ObservationId::new(journal(), attempt(1)),
        DnsNames::parse(["example.org", "*.example.org"], &limits).unwrap(),
        None,
        &limits,
    )
    .unwrap();
    let known = OrderReference::from_trusted(intent, &target(ORDER), &routes, &limits).unwrap();
    let signer = Identity { key, account };
    let root: Vec<u8> = serde_json::from_value(job["root"].clone()).unwrap();
    let tls = HttpsTransport::new(routes.clone(), Local, &[&root]).unwrap();
    let left = text(job, "path") == LEFT;
    let budget = projection::budget(&job["state"], &limits);
    let original =
        (!left).then(|| projection::Parent::open(&job["state"], &known, &routes, &limits));
    // A later restore must keep the original absolute expiry.
    let now = if left { NOW } else { NOW + 60 };
    let client = Client::new(
        Probe(tls),
        Journal(budget),
        Time(TokioClock::new(), at(now)),
        limits,
        routes.clone(),
        TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
    )
    .with_crypto(AwsLcCrypto);
    Session {
        client,
        signer,
        known,
        routes,
        budget,
        original,
        tag: CorrelationToken::new("bounds").unwrap(),
    }
}

impl Session {
    fn op(&self, index: u64) -> OperationContext<'_> {
        // Keep operation IDs disjoint across the two workers and the synthetic past.
        let base = if self.original.is_none() { 20 } else { 40 };
        OperationContext {
            scope: self.client.scope(),
            operation: operation(index.checked_add(base).unwrap()),
            deadline: self.client.deadline_after(WAIT).unwrap(),
            correlation: &self.tag,
            cancellation: &NeverCancel,
            attempt_limit: 4,
            commit_timeout: WAIT,
        }
    }
}

async fn visit(job: &Value) {
    let worker = session(job);
    let client = &worker.client;
    let budget = worker.budget;
    let local = client
        .resume_account(&worker.op(0), &worker.signer, &worker.signer.account)
        .unwrap()
        .value;
    let directory = client
        .directory(&worker.op(1), client.scope().directory())
        .await
        .unwrap()
        .value;
    let identity = AccountIdentity::new(
        &directory,
        &worker.signer,
        &worker.signer,
        worker.signer.account.claim(),
    );
    let fresh = client
        .read_account(&worker.op(2), &Account::new(&identity, &local))
        .await
        .unwrap()
        .value;
    let active = Account::new(&identity, fresh.usable().unwrap());
    let known = worker
        .original
        .as_ref()
        .map_or(&worker.known, |p| p.order.reference());
    let order = client
        .read_order(&worker.op(3), &active, known)
        .await
        .unwrap()
        .value;
    let cert = order.certificate().unwrap();
    let revision = if worker.original.is_some() { 2 } else { 1 };
    let parent = projection::Parent::observe(
        &fresh,
        &order,
        revision,
        budget,
        &worker.routes,
        client.limits(),
    );
    let context = parent.context(&worker.routes, client.limits(), worker.original.as_ref());
    if worker.original.is_none() {
        let primary = client
            .download(&worker.op(4), &active, cert, &Formats::PemChain, &budget)
            .await
            .unwrap()
            .value;
        let seed = call(&parent.publish(&primary));
        let stored = context.restore(&seed);
        assert_eq!(stored.spent_bytes(), 7 * MIB);
        assert!(stored.primary().unwrap().pem() == primary.pem());
        let [first, _] = primary.paths() else {
            panic!("expected two paths")
        };
        let _ = client
            .download_alternate(&worker.op(5), &active, first, &Formats::PemChain, &budget)
            .await;
        panic!("the first client must be killed during delivery")
    }
    let prior = context.restore(&job["state"]);
    assert_eq!((prior.spent_bytes(), prior.attempts_used()), (7 * MIB, 8));
    let paths = client.resume_paths(&fresh, cert, &prior).unwrap();
    let [first, second] = paths.as_slice() else {
        panic!("expected the original two paths")
    };
    let observed = client
        .download_alternate(&worker.op(4), &active, second, &Formats::PemChain, &budget)
        .await
        .unwrap();
    let [row] = observed.evidence.attempts.as_slice() else {
        panic!("expected a single POST")
    };
    assert_eq!(row.body_grant, Some(SECOND));
    assert_eq!(row.body_bytes, Some(observed.value.pem().len()));
    assert!(row.settled && row.stage == Stage::Validated);
    let restored = check_recovery(&context, &prior, observed.value.pem().len());
    assert_eq!(
        client.resume_paths(&fresh, cert, &restored).unwrap_err(),
        FailureKind::BudgetExhausted
    );
    let refused = client
        .download_alternate(&worker.op(5), &active, first, &Formats::PemChain, &budget)
        .await
        .unwrap_err();
    assert_eq!(
        (refused.kind, refused.stage),
        (FailureKind::BudgetExhausted, Stage::Allocated)
    );
    assert!(refused.evidence.attempts.iter().all(|a| !a.dispatched()));
    verify_primary(&context, &prior, &restored, observed.value.leaf_der());
}

fn verify_primary(
    context: &projection::Context<'_>,
    prior: &CollectionRecord,
    restored: &CollectionRecord,
    leaf: &[u8],
) {
    let final_state = call(&json!({"event":"done"}));
    let refused_state = context.restore(&final_state);
    assert_eq!(refused_state.spent_bytes(), restored.spent_bytes());
    assert_eq!(refused_state.attempts_used(), restored.attempts_used());
    let accepted = refused_state.primary().unwrap();
    assert_eq!(accepted.artifact(), prior.primary().unwrap().artifact());
    assert!(accepted.pem() == prior.primary().unwrap().pem());
    assert!(accepted.certificates().next().unwrap().eq(leaf));
}

fn check_recovery(
    context: &projection::Context<'_>,
    prior: &CollectionRecord,
    measured: usize,
) -> CollectionRecord {
    let states = call(&json!({"event":"reload"}));
    let [held, forfeited, settled] = states.as_array().unwrap().as_slice() else {
        panic!("missing durable checkpoint")
    };
    let charged = 7 * MIB + FIRST;
    let check = |state, spent, reserved, outstanding| {
        let record = context.restore(state);
        assert_eq!(record.budget(), prior.budget());
        assert_eq!(record.spent_bytes(), spent);
        assert_eq!(record.reserved_bytes(), reserved);
        assert_eq!(record.outstanding(), outstanding);
        assert_eq!(record.attempts_used(), u32::try_from(HTTP).unwrap());
        assert_eq!(record.targets().len(), 3);
        assert_eq!(
            record.primary().unwrap().artifact(),
            prior.primary().unwrap().artifact()
        );
        record
    };
    check(held, 7 * MIB, MIB, 2);
    check(forfeited, charged, SECOND, 1);
    check(settled, charged.checked_add(measured).unwrap(), 0, 0)
}
