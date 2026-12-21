//! Public worker adapters for one serial client. All grants, debits and key custody stay
//! in the supervisor. The registry caches its current witness. The live retry control
//! also retains one release message to repeat after ownership transfers.

use std::{
    future::ready,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AccountClaim, AccountKey, AccountRole, AdapterResult, AttemptOrigin, AwsLcCrypto, BodyBytes,
    BodyLimits, Client, Clock, CorrelationToken, Dispatched, Durability, ExclusionWitness,
    FramingPolicy, HttpsBody, HttpsTransport, Limits, NeverCancel, OperationContext, OperationId,
    PinBinding, PinIntent, PinPurpose, PinReservation, ProductVersion, Received, Registry,
    RegistryError, RegistryId, RegistryResult, ReleaseKind, ReleaseProof, ResolvedAddresses,
    Resolver, RoutingPolicy, Scope, Signature, Signer, TokioClock, Transport, TransportIdentity,
};
use zeroize::Zeroizing;

use super::{
    BUDGET, Call, Exchange, FETCH, Fact, Run, SUBMISSION, SUCCESSOR, WAIT,
    fixture::{Bindings, IP},
    journal::Journal,
    journal_id, peer,
    pipe::{self, Startup},
};

pub(super) struct Inventory {
    pub bindings: Bindings,
    pub worker: u8,
    pub durability: Durability,
    pub run: Run,
    pub at: SystemTime,
    pub correlation: CorrelationToken,
    pub pin: Mutex<Option<ExclusionWitness>>,
    prior_release: Mutex<Option<(PinBinding, ReleaseKind)>>,
    key: AccountKey,
    root: Zeroizing<Vec<u8>>,
}

impl Inventory {
    pub fn open(start: Startup) -> Self {
        Self {
            bindings: Bindings::new(start.port, &start.key),
            worker: start.worker,
            durability: start.durability,
            run: start.run,
            at: UNIX_EPOCH
                .checked_add(Duration::from_secs(start.utc))
                .unwrap(),
            correlation: CorrelationToken::new("order-interruption").unwrap(),
            pin: Mutex::new(None),
            prior_release: Mutex::new(None),
            key: start.key,
            root: start.root,
        }
    }

    pub fn client(&self) -> Host<'_> {
        let routes = self.bindings.routing.clone();
        let https = HttpsTransport::new(routes.clone(), Loopback, &[&self.root]).unwrap();
        Client::new(
            Traced(https),
            Journal(self),
            Wall(TokioClock::new(), self.at),
            self.bindings.limits.clone(),
            routes,
            TransportIdentity::new(ProductVersion::new("hyper/1.13.1").unwrap(), None),
        )
        .with_crypto(AwsLcCrypto)
    }

    pub fn op(&self, client: &Host<'_>, x: Exchange) -> OperationContext<'_> {
        OperationContext {
            scope: self.bindings.routing.scope(),
            operation: x.operation(),
            correlation: &self.correlation,
            cancellation: &NeverCancel,
            deadline: client.deadline_after(WAIT).unwrap(),
            commit_timeout: WAIT,
            attempt_limit: BUDGET,
        }
    }

    pub fn identify(&self, operation: OperationId, origin: AttemptOrigin) -> Exchange {
        let [worker, ..] = *operation.as_bytes();
        assert!(
            worker == self.worker
                || worker == 1
                || (self.run == Run::PrimaryResume && operation == FETCH.operation())
        );
        let x = [
            Call::Discover,
            Call::Refresh,
            Call::Create,
            Call::Read,
            Call::Unapproved,
            Call::Submit,
            Call::OtherLeaf,
            Call::Approved,
            Call::Authorization,
            Call::Challenge,
            Call::RecheckAuthorization,
            Call::Acknowledge,
            Call::UnapprovedAck,
            Call::Download,
            Call::Inspect,
        ]
        .into_iter()
        .map(|call| Exchange(worker, call))
        .find(|x| x.operation() == operation)
        .expect("unknown intent");
        match origin {
            AttemptOrigin::Initial => x,
            AttemptOrigin::NonceFor(parent) if x.1 == Call::Refresh && parent == x.id() => {
                Exchange(worker, Call::Nonce)
            }
            AttemptOrigin::RetryOf(prior)
                if self.worker == 1 && x == SUBMISSION && prior == SUBMISSION.id() =>
            {
                SUCCESSOR
            }
            _ => panic!("unexpected retry or nonce parent"),
        }
    }

    pub fn check_intent(&self, intent: &PinIntent) -> Exchange {
        let b = &self.bindings;
        assert_eq!(intent.scope(), b.routing.scope());
        assert_eq!(intent.claim(), b.account.claim());
        let PinPurpose::Finalize(submission) = intent.purpose() else {
            panic!("unexpected registration")
        };
        let origin = submission
            .retry_of()
            .map_or(AttemptOrigin::Initial, AttemptOrigin::RetryOf);
        let x = self.identify(intent.operation(), origin);
        let csr = x.csr();
        assert_eq!(submission.account(), b.account.url());
        assert_eq!(submission.order(), &b.target(peer::ORDER));
        assert_eq!(submission.target(), &b.target(peer::FINALIZE));
        assert_eq!(submission.revision(), 1);
        assert_eq!(submission.csr_digest(), csr.digest());
        assert_eq!(submission.leaf_fingerprint(), csr.leaf());
        assert_ne!(submission.leaf_fingerprint(), intent.claim().fingerprint());
        assert_eq!(
            submission.retry_of(),
            (x == SUCCESSOR).then(|| SUBMISSION.id())
        );
        x
    }

    pub fn check_binding(&self, binding: &PinBinding) -> Exchange {
        let x = self.check_intent(binding.intent());
        assert_eq!(binding.journal(), journal_id());
        assert_eq!(binding.attempt(), x.id());
        x
    }

    fn release(&self, binding: &PinBinding, kind: ReleaseKind) {
        // The supervisor checks the committed transition even if this process has
        // already discarded the witness or a different attempt owns the current pin.
        pipe::commit(Fact::Release(self.check_binding(binding), kind));
        self.pin
            .lock()
            .unwrap()
            .take_if(|pin| pin.binding() == binding);
    }

    pub fn repeat_predecessor_release(&self) {
        let (prior, kind) = self.prior_release.lock().unwrap().take().unwrap();
        let current = self.pin.lock().unwrap().clone().unwrap();
        assert_eq!(self.check_binding(current.binding()), SUCCESSOR);
        assert_eq!(self.check_binding(&prior), SUBMISSION);
        self.release(&prior, kind);
        assert_eq!(self.pin.lock().unwrap().as_ref(), Some(&current));
    }
}

impl Signer for Inventory {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.key)
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(Ok(pipe::sign(input)))
    }
}

impl Registry for Inventory {
    fn namespace(&self) -> RegistryId {
        self.bindings.account.claim().registry()
    }

    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send {
        let account = &self.bindings.account;
        assert_eq!((scope, claim), (account.scope(), account.claim()));
        ready(Ok(AccountRole::Active(account.url().clone())))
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
        binding: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        let x = self.check_binding(binding);
        let witness = binding.witness(x.pin());
        pipe::commit(Fact::Pin(x));
        assert!(self.pin.lock().unwrap().replace(witness.clone()).is_none());
        ready(Ok(PinReservation::Pinned(witness)))
    }

    fn revalidate_pin(
        &self,
        witness: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        assert_eq!(self.pin.lock().unwrap().as_ref(), Some(witness));
        ready(Ok(()))
    }

    fn release_pin(
        &self,
        binding: &PinBinding,
        proof: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        if proof.binding() != binding {
            return ready(Err(RegistryError::InvalidBinding));
        }
        self.release(binding, proof.kind());
        if self.run == Run::Retry && binding.attempt() == SUBMISSION.id() {
            *self.prior_release.lock().unwrap() = Some((binding.clone(), proof.kind()));
        }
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
