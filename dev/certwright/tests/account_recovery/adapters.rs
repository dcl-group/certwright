//! Worker-side adapters for one serial, supervised account. The process has no private key.
//! These synchronous callbacks use a bounded test pipe. The observer never opts into retries.

use std::{
    future::ready,
    net::{IpAddr, Ipv4Addr},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AccountClaim, AccountId, AccountKey, AccountRole, AdapterError, AdapterResult, Admission,
    AdmissionRequest, Allocation, AllocationRequest, AttemptOrigin, AwsLcCrypto, BodyBytes,
    BodyLimits, Client, Clock, CloseRequest, CorrelationToken, DirectoryUrl, Dispatch,
    DispatchRequest, Dispatched, ExclusionWitness, FramingPolicy, HttpsBody, HttpsTransport,
    JournalId, Limits, MediaType, Method, NeverCancel, NonceStatus, Observation, ObservationKind,
    Observer, OperationContext, PinBinding, PinId, PinPurpose, PinReservation, Plan,
    ProductVersion, ProviderId, Purpose, Receipt, Received, Registry, RegistryError, RegistryId,
    RegistryResult, ReleaseKind, ReleaseProof, ResolvedAddresses, Resolver, RoutingPolicy, Scope,
    Settlement, Signature, Signer, Target, TokioClock, Transport, TransportIdentity, UnsentProof,
};
use zeroize::Zeroizing;

use super::{
    Call, Exchange, Fact, Location, WAIT, journal_id, peer,
    pipe::{self, Role, Startup},
};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

pub(super) struct Inventory {
    pub claim: AccountClaim,
    pub scope: Scope,
    pub origin: String,
    pub routing: RoutingPolicy,
    pub at: SystemTime,
    pub account: Target,
    pub initial: Role,
    pub record: Zeroizing<Vec<u8>>,
    key: AccountKey,
    root: Zeroizing<Vec<u8>>,
    pin: OnceLock<ExclusionWitness>,
    released: AtomicBool,
    confirmed: OnceLock<Target>,
    correlation: CorrelationToken,
    limits: Limits,
}

impl Inventory {
    pub fn open(start: Startup) -> Self {
        let limits = Limits::new(WAIT, WAIT)
            .unwrap()
            .with_concurrency(1)
            .unwrap();
        let origin = format!("https://localhost:{}", start.port);
        let url = DirectoryUrl::new(&format!("{origin}{}", peer::DIR), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([2; 16]).unwrap(), 7, url.clone());
        let mut routing = RoutingPolicy::new(scope.clone());
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::NewOrder,
            Purpose::ReadAccount,
            Purpose::UpdateContacts,
            Purpose::ListOrders,
        ] {
            routing = routing.with_address(purpose, url.target(), IP).unwrap();
        }
        let claim = AccountClaim::new(
            RegistryId::new([3; 16]).unwrap(),
            &scope,
            AccountId::new([4; 16]).unwrap(),
            start.key.fingerprint(&AwsLcCrypto).unwrap(),
        );
        let account = Target::parse(&format!("{origin}{}", peer::ACCOUNT), &limits).unwrap();
        let confirmed = OnceLock::new();
        if start.role == Role::Active {
            confirmed.set(account.clone()).unwrap();
        }
        Self {
            claim,
            scope,
            origin,
            routing,
            account,
            key: start.key,
            root: start.root,
            initial: start.role,
            record: start.record,
            pin: OnceLock::new(),
            released: AtomicBool::new(false),
            confirmed,
            limits,
            at: UNIX_EPOCH
                .checked_add(Duration::from_secs(start.utc))
                .unwrap(),
            correlation: CorrelationToken::new("account-interruption").unwrap(),
        }
    }

    pub fn client(&self) -> Host<'_> {
        let https = HttpsTransport::new(self.routing.clone(), Loopback, &[&self.root]).unwrap();
        Client::new(
            Traced(https),
            Journal(self),
            Wall(TokioClock::new(), self.at),
            self.limits.clone(),
            self.routing.clone(),
            TransportIdentity::new(ProductVersion::new("hyper/1.13.1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto)
    }

    pub fn op(&self, client: &Host<'_>, call: Call) -> OperationContext<'_> {
        OperationContext {
            scope: &self.scope,
            operation: call.operation(),
            correlation: &self.correlation,
            cancellation: &NeverCancel,
            deadline: client.deadline_after(WAIT).unwrap(),
            commit_timeout: WAIT,
            attempt_limit: call.budget(),
        }
    }

    pub fn confirm(&self, call: Call, url: &Target, record: &[u8]) {
        assert_eq!(url, &self.account);
        assert!(self.confirmed.get().is_none());
        pipe::confirm(call, record);
        self.confirmed.set(url.clone()).unwrap();
    }

    fn binding(&self, binding: &PinBinding) {
        assert_eq!(binding.journal(), journal_id());
        assert_eq!(binding.attempt(), Call::Register.primary().id());
        let intent = binding.intent();
        assert_eq!(intent.claim(), &self.claim);
        assert_eq!(intent.scope(), &self.scope);
        assert_eq!(intent.operation(), Call::Register.operation());
        assert!(matches!(intent.purpose(), PinPurpose::Register(_)));
        assert!(
            intent
                .target()
                .as_str()
                .eq(&format!("{}{}", self.origin, peer::ENROLL))
        );
    }

    fn check_plan(&self, plan: &Plan) -> Exchange {
        assert_eq!(plan.scope(), &self.scope);
        assert_eq!(plan.correlation(), &self.correlation);
        assert_eq!(plan.journal(), journal_id());
        let call = Call::from_operation(plan.operation());
        let exchange = identify(call, plan.origin());
        let (method, purpose, path) = exchange.route();
        assert_eq!(plan.attempt(), exchange.id());
        assert_eq!(plan.attempt_limit(), call.budget());
        assert_eq!((plan.method(), plan.purpose()), (method, purpose));
        assert!(plan.target().as_str().eq(&format!("{}{path}", self.origin)));
        assert_eq!(
            plan.endpoint_revision(),
            (purpose != Purpose::Directory).then_some(1)
        );
        assert_eq!(
            plan.claim(),
            (method == Method::Post).then_some(&self.claim)
        );
        assert!(!plan.uses_external_binding());
        let bound = matches!(purpose, Purpose::ReadAccount | Purpose::UpdateContacts);
        assert_eq!(plan.account_url(), bound.then_some(&self.account));
        if bound {
            assert_eq!(self.confirmed.get(), Some(&self.account));
        }
        if exchange == Call::Register.primary() {
            self.binding(plan.binding().unwrap());
            let terms = plan.terms_consent().unwrap();
            assert!(
                terms
                    .reference()
                    .eq(&format!("{}{}", self.origin, peer::TERMS))
            );
            assert!(terms.revision().eq(&Some("one")));
            assert_eq!(terms.observed_at(), self.at);
        } else {
            assert!(plan.binding().is_none() && plan.terms_consent().is_none());
        }
        exchange
    }
}

fn identify(call: Call, origin: AttemptOrigin) -> Exchange {
    match origin {
        AttemptOrigin::Initial => call.primary(),
        AttemptOrigin::NonceFor(parent) if parent == call.primary().id() => call.nonce(),
        _ => panic!("a retry or foreign nonce parent is forbidden"),
    }
}

impl Signer for Inventory {
    fn public(&self) -> AdapterResult<&AccountKey> {
        assert_ne!(self.initial, Role::Quarantined);
        Ok(&self.key)
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(Ok(pipe::sign(input)))
    }
}

impl Registry for Inventory {
    fn namespace(&self) -> RegistryId {
        self.claim.registry()
    }

    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send {
        assert_eq!((scope, claim), (&self.scope, &self.claim));
        ready(if self.initial == Role::Quarantined {
            Err(RegistryError::KeyConflict)
        } else if let Some(url) = self.confirmed.get() {
            Ok(AccountRole::Active(url.clone()))
        } else if self.initial != Role::Fresh || self.pin.get().is_some() {
            Ok(AccountRole::Pending)
        } else {
            Err(RegistryError::KeyConflict)
        })
    }

    fn reserve_account_key(
        &self,
        claim: &AccountClaim,
        binding: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        self.binding(binding);
        assert_eq!(claim, &self.claim);
        assert_eq!(self.initial, Role::Fresh);
        let witness = binding.witness(PinId::new([5; 16]).unwrap());
        pipe::commit(Fact::Pin);
        self.pin.set(witness.clone()).unwrap();
        ready(Ok(PinReservation::Pinned(witness)))
    }

    fn pin_csr_exclusion(
        &self,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn revalidate_pin(
        &self,
        witness: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        assert_eq!(self.pin.get(), Some(witness));
        assert!(!self.released.load(Ordering::SeqCst));
        ready(Ok(()))
    }

    fn release_pin(
        &self,
        binding: &PinBinding,
        proof: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        self.binding(binding);
        assert_eq!(proof.binding(), binding);
        assert_eq!(proof.kind(), ReleaseKind::Settled);
        assert_eq!(self.pin.get().unwrap().binding(), binding);
        pipe::commit(Fact::Release);
        assert!(!self.released.swap(true, Ordering::SeqCst));
        ready(Ok(()))
    }
}

pub(super) struct Journal<'a>(&'a Inventory);

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        journal_id()
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        assert_eq!(request.journal(), journal_id());
        assert_eq!(request.scope(), &self.0.scope);
        let call = Call::from_operation(request.operation());
        assert_eq!(request.attempt_limit(), call.budget());
        let exchange = identify(call, request.origin());
        assert_eq!(request.pin_intent().is_some(), exchange.registration());
        if let Some(intent) = request.pin_intent() {
            assert_eq!(intent.claim(), &self.0.claim);
            assert_eq!(intent.operation(), request.operation());
            assert!(matches!(intent.purpose(), PinPurpose::Register(_)));
        }
        ready(if pipe::ask(Fact::Allocate(exchange)) {
            Ok(request.allocated(exchange.id()))
        } else {
            Err(AdapterError::PolicyDenied)
        })
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        pipe::commit(Fact::Admit(self.0.check_plan(request.plan())));
        ready(Ok(request.grant()))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let exchange = self.0.check_plan(request.plan());
        if exchange == Call::Register.primary() {
            assert!(!self.0.released.load(Ordering::SeqCst));
            assert_eq!(request.witness().unwrap(), self.0.pin.get().unwrap());
        } else {
            assert!(request.witness().is_none());
        }
        let decision = request.record(exchange.grant());
        let Dispatch::Recorded(receipt) = &decision else {
            panic!("dispatch refused")
        };
        pipe::commit(Fact::Debit(exchange, receipt.body_limit()));
        ready(Ok(decision))
    }

    fn close_unsent(
        &self,
        _: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        // Replay probes must be denied before allocation. No live permit can be abandoned.
        ready(Err(AdapterError::Failed))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let exchange = self.0.check_plan(event.plan());
        assert_eq!(event.kind(), ObservationKind::Headers);
        let Receipt::Headers(head) = event.receipt() else {
            panic!("unexpected framing refusal")
        };
        assert_eq!(head.target(), event.plan().target());
        assert_eq!(head.scope(), &self.0.scope);
        assert_eq!(head.observed_at(), self.0.at);
        let media = match (event.plan().method(), head.status()) {
            (Method::Head, _) => {
                assert!(head.no_store());
                MediaType::Missing
            }
            (_, 400) => MediaType::ProblemJson,
            _ => MediaType::Json,
        };
        assert_eq!(head.info().media_type(), media);
        if event.plan().purpose() != Purpose::Directory {
            assert_eq!(head.nonce_status(), NonceStatus::Valid);
        }
        let location = match head.info().location() {
            None => Location::Missing,
            Some(url) if url == self.0.account.as_str() => Location::Original,
            Some(url) if url == format!("{}{}", self.0.origin, peer::DIFFERENT) => {
                Location::Different
            }
            Some(_) => panic!("unexpected account location"),
        };
        pipe::commit(Fact::Headers(exchange, head.status(), location));
        ready(Ok(()))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let exchange = self.0.check_plan(settlement.plan());
        let attempt = settlement.attempt();
        assert_eq!(attempt.id, exchange.id());
        assert!(attempt.dispatched() && attempt.handed_off() && !attempt.settled);
        assert_eq!(attempt.headers_recorded, attempt.status.is_some());
        assert_eq!(settlement.may_have_lost_hold(), attempt.status.is_none());
        assert_eq!(settlement.body_limit(), exchange.grant());
        assert!(attempt.retry_of.is_none() && attempt.rejection.is_none());
        assert_eq!(attempt.pin.is_some(), exchange == Call::Register.primary());
        pipe::commit(Fact::Settle(exchange, attempt.effect, attempt.body_bytes));
        ready(Ok(()))
    }
}

pub(super) type Host<'a> = Client<Traced, Journal<'a>, Wall, AwsLcCrypto>;

pub(super) struct Wall(TokioClock, SystemTime);

impl Clock for Wall {
    fn utc(&self) -> SystemTime {
        self.1
    }
    fn now(&self) -> Duration {
        self.0.now()
    }
    fn sleep_until(&self, at: Duration) -> impl Future<Output = ()> + Send {
        self.0.sleep_until(at)
    }
}

struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        host: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert!(host.eq("localhost"));
        pipe::commit(Fact::Resolve);
        ready(ResolvedAddresses::complete([IP], limits))
    }
}

pub(super) struct Traced(HttpsTransport<Loopback>);

impl Transport for Traced {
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
        pipe::commit(Fact::Handoff(request.method(), request.purpose()));
        self.0.start(request).await
    }

    async fn read(&self, body: Self::Body, grant: BodyLimits) -> AdapterResult<BodyBytes> {
        pipe::commit(Fact::Body);
        self.0.read(body, grant).await
    }
}
