//! One cold client per lease. Restore only the supervisor's protected account and issuance.
//! The script, expected result and stop point never enter the worker.

use std::{
    future::ready,
    net::Ipv4Addr,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AccountRecord, AccountReference,
    AccountRole, AdapterResult, AwsLcCrypto, BindingConflict, Certainty, Client, Clock,
    CorrelationToken, CreationAction, Digest, DirectoryUrl, DnsNames, ExclusionWitness, Failure,
    FailureKind, HttpsTransport, IssuanceRecord, Limits, NeverCancel, OperationContext,
    OperationId, OrderInput, OrderOrigin, OrderReference, OrderSnapshot, OrderStatus, Outcome,
    PinBinding, PinReservation, Predecessor, ProductVersion, ProviderId, Purpose, RecordId,
    RecordVersion, Registry, RegistryError, RegistryId, RegistryResult, ReleaseProof,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Signature, Signer, Target, TokioClock,
    TransportIdentity,
};
use serde_json::{Value, json};

use super::{
    ACCOUNT, CERT_ID, CREATED, DENIED, HELD, NOW, PROVISIONAL, QUARANTINED, RECONCILED, REJECTED,
    UNLOCATED, WAIT,
    journal::{Journal, find},
    service,
};

fn instant(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap()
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
        host: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert_eq!(host, "localhost");
        ready(ResolvedAddresses::complete(
            [Ipv4Addr::LOCALHOST.into()],
            limits,
        ))
    }
}

pub(super) struct Worker {
    key: AccountKey,
    pub(super) account: AccountRecord,
    pub(super) prior: Predecessor,
    pub(super) routes: RoutingPolicy,
    pub(super) limits: Limits,
    pub(super) origin: String,
    pub(super) log: Mutex<Vec<Value>>,
    pub(super) job: Value,
}

impl Signer for Worker {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.key)
    }
    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(service::sign(input))
    }
}

// A fixed active role. Registration, finalization and key inventory changes are out of scope.
impl Registry for Worker {
    fn namespace(&self) -> RegistryId {
        self.account.reference().claim().registry()
    }
    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send {
        let saved = self.account.reference();
        assert_eq!((scope, claim), (saved.scope(), saved.claim()));
        ready(Ok(AccountRole::Active(saved.url().clone())))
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
        ready(Err(RegistryError::InvalidBinding))
    }
    fn release_pin(
        &self,
        _: &PinBinding,
        _: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::InvalidBinding))
    }
}

pub(super) fn version(revision: u64) -> RecordVersion {
    RecordVersion::new(RecordId::new([6; 16]).unwrap(), revision)
}

// The supervisor assigns leases monotonically. Within each lease, slots 0–2 are local
// resume, discovery and refresh. Slot 3 is the job and slot 4 probes an unapproved read.
pub(super) fn operation(worker: u8, slot: u8) -> OperationId {
    let mut id = [worker; 16];
    id[1] = slot;
    OperationId::new(id).unwrap()
}

impl Worker {
    fn open(start: service::Startup) -> Self {
        let seed = &start.history[0];
        let port: u16 = serde_json::from_value(seed["port"].clone()).unwrap();
        let origin = format!("https://localhost:{port}");
        let limits = Limits::new(Duration::from_secs(5), WAIT)
            .unwrap()
            .with_concurrency(1)
            .unwrap();
        let directory = DirectoryUrl::new(&format!("{origin}/directory"), &limits).unwrap();
        let scope = Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory.clone());
        let mut routes = RoutingPolicy::new(scope);
        for purpose in [
            Purpose::Directory,
            Purpose::NewNonce,
            Purpose::NewAccount,
            Purpose::ReadAccount,
            Purpose::NewOrder,
            Purpose::ReadOrder,
            Purpose::ReadAuthorization,
            Purpose::Finalize,
            Purpose::RenewalInfo,
        ] {
            routes = routes
                .with_address(purpose, directory.target(), Ipv4Addr::LOCALHOST.into())
                .unwrap();
        }
        let fingerprint = start.key.fingerprint(&AwsLcCrypto).unwrap();
        assert!(seed["key"].eq(&json!(fingerprint.as_bytes())));
        let claim = AccountClaim::new(
            RegistryId::new([2; 16]).unwrap(),
            routes.scope(),
            AccountId::new([3; 16]).unwrap(),
            fingerprint,
        );
        let url = Target::parse(seed["account"].as_str().unwrap(), &limits).unwrap();
        assert!(url.as_str().eq(&format!("{origin}{ACCOUNT}")));
        let saved = AccountReference::from_trusted(&routes, &claim, &url, &limits).unwrap();
        let account = AccountRecord::new(
            RecordVersion::new(RecordId::new([5; 16]).unwrap(), 1),
            &saved,
            instant(NOW),
            "valid",
            None,
            &routes,
            &limits,
        )
        .unwrap();
        let digest = Digest::new(serde_json::from_value(seed["digest"].clone()).unwrap());
        let issuance =
            RecordId::new(serde_json::from_value(seed["issuance"].clone()).unwrap()).unwrap();
        let record = IssuanceRecord::from_trusted_classic(&saved, issuance, digest);
        let leaf: Vec<u8> = serde_json::from_value(seed["leaf"].clone()).unwrap();
        let names = seed["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap());
        let prior = Predecessor::from_trusted(
            &record,
            &leaf,
            DnsNames::parse(names, &limits).unwrap(),
            instant(seed["expires"].as_u64().unwrap()),
            &AwsLcCrypto,
            &limits,
        )
        .unwrap()
        .unwrap();
        assert!(prior.identifier().as_str().eq(CERT_ID));
        Self {
            key: start.key,
            account,
            prior,
            routes,
            limits,
            origin,
            log: Mutex::new(start.history),
            job: start.job,
        }
    }

    pub(super) fn check_account(&self, current: &AccountReference) {
        let saved = self.account.reference();
        assert_eq!(current.scope(), saved.scope());
        assert_eq!(current.claim(), saved.claim());
        assert_eq!(current.url(), saved.url());
    }

    pub(super) fn check_prior(&self, prior: &Predecessor) {
        self.check_account(prior.account());
        assert_eq!(prior.digest(), self.prior.digest());
        assert_eq!(prior.issuance(), self.prior.issuance());
        assert_eq!(prior.identifier(), self.prior.identifier());
        assert_eq!(prior.names(), self.prior.names());
        assert_eq!(prior.expires(), self.prior.expires());
    }

    fn creation_input(&self) -> Option<(OrderInput, u32)> {
        let plain = OrderInput::new(self.prior.names().clone());
        match self.job["grant"].as_str().unwrap() {
            "replace" => Some((plain.replacing(&self.prior.approve().ok()?), 2)),
            "ordinary" | "review" => Some((plain, 1)),
            _ => None,
        }
    }

    fn creation_result(&self, result: Outcome<OrderSnapshot>, fresh: OperationId) -> u8 {
        match result {
            Ok(order) => {
                assert_eq!(order.value.reference().intent().operation(), fresh);
                self.snapshot(&order.value, OrderOrigin::Created);
                CREATED
            }
            Err(failure) if failure.effect == Certainty::Rejected => {
                assert_eq!(failure.evidence.attempts.len(), 1);
                assert_eq!(failure.kind, FailureKind::Acme);
                assert_eq!(failure.creation_action(), CreationAction::Stop);
                self.append(json!({"event": "returned", "call": "replace"}));
                REJECTED
            }
            Err(failure) if failure.effect == Certainty::Unknown => match failure.creation_action()
            {
                CreationAction::ReconcileLocation => PROVISIONAL,
                CreationAction::InvestigateMissingLocation => UNLOCATED,
                _ => panic!("unexpected unresolved creation"),
            },
            Err(failure) => {
                denied(&failure);
                DENIED
            }
        }
    }

    fn read_result(&self, result: Outcome<OrderSnapshot>, located: &OrderReference) -> u8 {
        match result {
            Err(failure)
                if failure.evidence.binding_conflict == Some(BindingConflict::Confirmed) =>
            {
                let attempt = failure.evidence.decisive_attempt().unwrap();
                assert_eq!(failure.kind, FailureKind::BindingMismatch);
                assert_eq!(
                    attempt.issuance.creation(),
                    Some(located.intent().creation())
                );
                assert!(self.quarantined());
                QUARANTINED
            }
            Err(failure) => {
                assert_eq!(
                    failure.evidence.binding_conflict,
                    Some(BindingConflict::Provisional)
                );
                PROVISIONAL
            }
            Ok(order) => {
                let current = order.value.reference();
                assert_eq!(current.intent().creation(), located.intent().creation());
                assert_eq!(current.intent().operation(), located.intent().operation());
                assert_eq!(current.url(), located.url());
                self.snapshot(&order.value, OrderOrigin::Read);
                RECONCILED
            }
        }
    }

    fn snapshot(&self, order: &OrderSnapshot, origin: OrderOrigin) {
        assert_eq!(order.status(), &OrderStatus::Ready);
        let observation = order.observation();
        assert_eq!(observation.origin(), origin);
        let intent = order.reference().intent();
        self.check_account(intent.account());
        assert_eq!(intent.names(), self.prior.names());
        if let Some(prior) = intent.predecessor() {
            self.check_prior(prior);
            assert_eq!(prior.is_withdrawn(), origin == OrderOrigin::Read);
        }
        if origin == OrderOrigin::Read {
            assert_ne!(intent.creation(), observation.observed_by());
        } else {
            assert_eq!(intent.creation(), observation.observed_by());
        }
        let record = self.order_record(observation);
        let id = json!(observation.observed_by().attempt().as_bytes());
        {
            let log = self.log.lock().unwrap();
            let settled = find(&log, &id, "settle").unwrap();
            assert!(settled["order_v1"].eq(&record));
        }
        self.append(json!({
            "event": "snapshot", "record": record, "observed": id,
        }));
    }
}

fn denied(failure: &Failure) {
    assert_eq!(
        (failure.kind, failure.effect),
        (FailureKind::PolicyDenied, Certainty::Unsent)
    );
    let [row] = failure.evidence.attempts.as_slice() else {
        panic!("expected one blocked creation")
    };
    assert!(!row.dispatched());
}

pub(super) async fn run(start: service::Startup) -> u8 {
    let at = start.job["at"].as_u64().unwrap();
    let lease: u8 = serde_json::from_value(start.job["worker"].clone()).unwrap();
    let root: Vec<u8> = serde_json::from_value(start.history[0]["root"].clone()).unwrap();
    let w = Worker::open(start);
    w.append(w.job.clone());
    if w.quarantined() {
        return QUARANTINED;
    }
    if w.held(at) {
        return HELD;
    }
    let located = w.restore_location();
    if w.job["grant"] == "read" && located.is_none() {
        return DENIED;
    }
    let transport = HttpsTransport::new(w.routes.clone(), Local, &[&root]).unwrap();
    let client = Client::new(
        transport,
        Journal(&w),
        Time(TokioClock::new(), instant(at)),
        w.limits.clone(),
        w.routes.clone(),
        TransportIdentity::new(ProductVersion::new("replacement/1").unwrap(), None),
    )
    .with_crypto(AwsLcCrypto);
    let tag = CorrelationToken::new("replacement").unwrap();
    let op = |operation, attempt_limit| OperationContext {
        scope: client.scope(),
        operation,
        attempt_limit,
        correlation: &tag,
        cancellation: &NeverCancel,
        deadline: client.deadline_after(WAIT).unwrap(),
        commit_timeout: WAIT,
    };
    let saved = w.account.reference();
    let restored = client
        .resume_account(&op(operation(lease, 0), 1), &w, saved)
        .unwrap()
        .value;
    let directory = client
        .directory(&op(operation(lease, 1), 1), client.scope().directory())
        .await
        .unwrap()
        .value;
    let identity = AccountIdentity::new(&directory, &w, &w, saved.claim());
    let current = client
        .read_account(
            &op(operation(lease, 2), 2),
            &Account::new(&identity, &restored),
        )
        .await
        .unwrap();
    let active = current.value.usable().unwrap();
    w.check_account(active.as_unconfirmed().reference());
    let account = Account::new(&identity, active);
    let fresh = operation(lease, 3);
    let original = operation(1, 3);
    if let Some(location) = located {
        if w.job["grant"] == "read" {
            let result = client.read_order(&op(fresh, 1), &account, &location).await;
            return w.read_result(result, &location);
        }
        // The saved URL alone supplies no read grant.
        let refusal = client
            .read_order(&op(operation(lease, 4), 1), &account, &location)
            .await
            .unwrap_err();
        assert_eq!(refusal.kind, FailureKind::PolicyDenied);
    }
    let Some((input, budget)) = w.creation_input() else {
        return DENIED;
    };
    if fresh != original {
        // Try the previous ID as well. Its spare credit cannot be reassigned.
        let replay = client
            .new_order(&op(original, 2), &account, input.clone())
            .await;
        denied(&replay.unwrap_err());
    }
    let result = client.new_order(&op(fresh, budget), &account, input).await;
    w.creation_result(result, fresh)
}
