//! Synthetic single-writer transactions for the second client. The original, checked
//! collection is immutable. New dispatches spend its remaining grant (design §§8.3, 10.1).

use std::{
    collections::BTreeSet,
    future::ready,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    AttemptId, AttemptOrigin, AwsLcCrypto, BudgetStatus, Client, Clock, CloseRequest,
    CollectionCharge, CollectionDebit, CollectionRecord, Crypto, Dispatch, DispatchRequest,
    Durability, Formats, HttpsTransport, JournalId, Method, Observation, ObservationKind, Observer,
    OperationId, Plan, ProductVersion, Purpose, Rejection, Settlement, TokioClock,
    TransportIdentity, UnsentProof,
};

use crate::{Peer, peer::Loopback};

pub(super) struct Fixed(TokioClock, Arc<AtomicU64>, Arc<AtomicU64>, Arc<AtomicBool>);

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.1.load(Relaxed)))
            .unwrap()
    }

    fn now(&self) -> Duration {
        if self.3.swap(false, Relaxed) {
            // Advance UTC after the paired sample, before the final expiry check.
            self.1.store(super::NOW + 3600, Relaxed);
        }
        Duration::from_secs(self.2.load(Relaxed))
    }

    async fn sleep_until(&self, at: Duration) {
        // Policy ticks advance only between calls. A real watchdog catches stalled I/O.
        self.0
            .sleep_until(self.0.now().saturating_add(at.saturating_sub(self.now())))
            .await;
        assert!(self.now() >= at, "manual clock watchdog expired");
    }
}

#[derive(Default)]
pub(super) struct Log {
    next: u8,
    permits: BTreeSet<AttemptId>,
    active: Option<AttemptId>,
    observed: Option<u16>,
    tls: Option<certwright::NegotiatedTls>,
    rejection: Option<(OperationId, AttemptId)>,
    successor: Option<AttemptId>,
    pub(super) pause_allocation: bool,
    pub(super) admission_closed: bool,
    pub(super) capture_certificate: bool,
    pub(super) certificate: Option<certwright::CertificateRef>,
    pub(super) lose_settlement: Option<u16>,
    pub(super) committed: Vec<super::state::Exchange>,
    pub(super) completed: usize,
    pub(super) debits: Vec<CollectionDebit>,
}

pub(super) struct Store<'a> {
    before: &'a CollectionRecord,
    policy: certwright::TlsPolicy,
    log: Arc<Mutex<Log>>,
    utc: Arc<AtomicU64>,
}

impl Store<'_> {
    fn check(&self, plan: &Plan) {
        assert_ne!(plan.purpose(), Purpose::NewOrder);
        let Some(download) = plan.download() else {
            return;
        };
        let budget = self.before.budget();
        assert_eq!(download.budget(), budget);
        assert_eq!(download.formats(), Formats::MtcFlexible);
        assert_eq!(plan.expires_at(), Some(budget.expires()));
        let path = download.path().unwrap();
        let original = self.before.primary().unwrap();
        let [timer] = self.before.pending() else {
            panic!("expected one timer")
        };
        assert_eq!(path.url(), timer.target());
        assert_eq!(path.source_attempt(), original.artifact().fetch);
        assert_eq!(path.primary_attempt(), original.artifact().fetch);
        assert_eq!(path.source_digest(), original.artifact().digest);
        assert_eq!(path.relations(), self.before.paths()[0].relations());
        assert_eq!(download.certificate().url(), original.source());
        let approved = download.poll().unwrap();
        assert_eq!(path.pending().unwrap().as_ref(), Some(approved.schedule()));
        assert_eq!(path.fetched_by().unwrap(), None);
        assert_eq!(approved.schedule().observed_by(), timer.observed_by());
        assert_eq!(approved.schedule().next_poll(), timer.next_poll());
        assert_eq!(approved.schedule().observed_at(), timer.observed_at());
        let now = UNIX_EPOCH
            .checked_add(Duration::from_secs(self.utc.load(Relaxed)))
            .unwrap();
        assert!(now >= approved.not_before() && now < budget.expires());
        assert_eq!(self.before.targets().len(), budget.path_limit());
        let target = AwsLcCrypto.sha256(path.url().as_str().as_bytes()).unwrap();
        assert!(self.before.targets().contains(&target));
        if plan.purpose() == Purpose::Download {
            assert_eq!(plan.target(), path.url());
            assert_eq!(plan.method(), Method::Post);
        } else {
            assert_eq!(
                (plan.purpose(), plan.method()),
                (Purpose::NewNonce, Method::Head)
            );
        }
    }

    fn allowance(&self, plan: &Plan, log: &Log) -> Option<usize> {
        if plan.download().is_none() {
            return Some(plan.body_limit());
        }
        let budget = self.before.budget();
        let used = self
            .before
            .attempts_used()
            .checked_add(u32::try_from(log.debits.len()).unwrap())
            .unwrap();
        if used >= budget.attempt_limit() {
            return None;
        }
        let mut balance = budget
            .byte_limit()
            .checked_sub(self.before.spent_bytes())
            .unwrap()
            .checked_sub(self.before.reserved_bytes())
            .unwrap();
        for row in &log.debits {
            let charge = match row.charge {
                CollectionCharge::Settled(n) => n,
                _ => row.reserved,
            };
            balance = balance.checked_sub(charge).unwrap();
        }
        (balance > 0).then_some(balance.min(plan.body_limit()))
    }
}

impl Observer for Store<'_> {
    fn namespace(&self) -> JournalId {
        self.before.primary().unwrap().artifact().fetch.journal()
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
        log.next = log.next.checked_add(1).unwrap();
        let id = AttemptId::new([log.next; 16]).unwrap();
        if let AttemptOrigin::RetryOf(previous) = request.origin() {
            // RFC 8555 §6.5. The rejection and debit must both have committed first.
            assert_eq!(log.rejection, Some((request.operation(), previous)));
            assert!(log.active.is_none() && log.permits.is_empty());
            let debit = log.debits.last().unwrap();
            assert_eq!(debit.attempt, previous);
            assert!(matches!(debit.charge, CollectionCharge::Settled(_)));
            assert!(log.successor.replace(id).is_none());
        }
        let pause = std::mem::take(&mut log.pause_allocation);
        let allocation = request.allocated(id);
        async move {
            if pause {
                tokio::task::yield_now().await;
            }
            Ok(allocation)
        }
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        let plan = request.plan();
        self.check(plan);
        let mut log = self.log.lock().unwrap();
        assert!(!log.admission_closed, "stale path reached admission");
        if std::mem::take(&mut log.capture_certificate) {
            log.certificate = Some(plan.download().unwrap().certificate().clone());
            return ready(Ok(Admission::Deny));
        }
        if let AttemptOrigin::RetryOf(previous) = plan.origin() {
            assert_eq!(log.successor, Some(plan.attempt()));
            assert_eq!(log.rejection, Some((plan.operation(), previous)));
        }
        if self.allowance(plan, &log).is_none() {
            return ready(Ok(Admission::BudgetExhausted));
        }
        assert!(log.permits.insert(plan.attempt()));
        ready(Ok(request.grant()))
    }

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        self.check(plan);
        let log = self.log.lock().unwrap();
        assert!(log.permits.contains(&plan.attempt()));
        ready(Ok(if self.allowance(plan, &log).is_some() {
            BudgetStatus::Available
        } else {
            BudgetStatus::Exhausted
        }))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let plan = request.plan();
        self.check(plan);
        let mut log = self.log.lock().unwrap();
        assert!(log.permits.remove(&plan.attempt()));
        let Some(reserved) = self.allowance(plan, &log) else {
            return ready(Ok(request.exhausted()));
        };
        let attempt = plan.attempt();
        let debit = plan.download().map(|download| CollectionDebit {
            attempt,
            collection: download.budget().collection(),
            target: AwsLcCrypto
                .sha256(plan.target().as_str().as_bytes())
                .unwrap(),
            reserved,
            charge: CollectionCharge::Reserved,
        });
        let decision = request.record(reserved);
        if let Dispatch::Recorded(receipt) = &decision {
            assert_eq!(receipt.body_limit(), reserved);
            assert!(log.active.replace(attempt).is_none());
            log.debits.extend(debit);
        }
        ready(Ok(decision))
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        self.log
            .lock()
            .unwrap()
            .permits
            .remove(&request.plan().attempt());
        ready(Ok(request.closed()))
    }

    fn observe(
        &self,
        observation: Observation<'_>,
    ) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut log = self.log.lock().unwrap();
        assert_eq!(log.active, Some(observation.plan().attempt()));
        let status = observation.receipt().status();
        let tls = observation
            .receipt()
            .tls()
            .expect("authenticated loopback head");
        if self.policy == certwright::TlsPolicy::RequireHybrid {
            assert_eq!(tls.version(), certwright::TlsVersion::Tls13);
            assert_eq!(tls.group(), certwright::TlsGroup::X25519MLKEM768);
        } else {
            assert_eq!(tls.version(), certwright::TlsVersion::Tls12);
        }
        if observation.kind() == ObservationKind::Rejected(Rejection::BadNonce) {
            let plan = observation.plan();
            assert_eq!(plan.purpose(), Purpose::Download);
            assert_eq!(plan.origin(), AttemptOrigin::Initial);
            assert_eq!((status, log.observed), (400, Some(400)));
            assert_eq!(log.tls, Some(tls));
            assert!(
                log.rejection
                    .replace((plan.operation(), plan.attempt()))
                    .is_none()
            );
        } else {
            assert_eq!(observation.kind(), ObservationKind::Headers);
            assert!(log.observed.replace(status).is_none());
            assert!(log.tls.replace(tls).is_none());
        }
        ready(Ok(()))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut log = self.log.lock().unwrap();
        assert_eq!(log.active.take(), Some(settlement.attempt().id));
        let status = log.observed.take().unwrap();
        assert_eq!(settlement.attempt().tls, log.tls.take());
        assert_eq!(settlement.attempt().status, Some(status));
        log.completed = log.completed.checked_add(1).unwrap();
        if settlement.plan().download().is_some() {
            let debit = log.debits.last_mut().unwrap();
            assert_eq!(debit.attempt, settlement.attempt().id);
            assert_eq!(debit.charge, CollectionCharge::Reserved);
            assert!(settlement.body_charge() <= debit.reserved);
            debit.charge = CollectionCharge::Settled(settlement.body_charge());
            log.committed
                .push(super::state::Exchange::settled(&settlement));
            if settlement.plan().purpose() == Purpose::Download {
                let row = settlement.attempt();
                if status == 400 {
                    let rejected = row.rejection.unwrap();
                    assert!(rejected.acknowledged && rejected.reason == Rejection::BadNonce);
                    assert_eq!(log.rejection, Some((settlement.plan().operation(), row.id)));
                    assert!(row.issuance.alternate().is_none());
                } else if status == 202 {
                    // The supervisor records the exact usage. Until it reconciles
                    // the lost reply, the replacement timer stays uncommitted.
                    assert!(row.issuance.pending_download().is_some());
                    assert_eq!(row.body_bytes, Some(0));
                    assert_eq!(log.lose_settlement, Some(202));
                } else {
                    assert_eq!(status, 200);
                    assert!(row.issuance.alternate().is_some());
                }
                // The store committed usage. Only the return path to the client fails.
                if log.lose_settlement == Some(status) {
                    return ready(Err(AdapterError::Failed));
                }
            }
        }
        ready(Ok(()))
    }
}

#[derive(Default)]
pub(super) struct Checks {
    pub(super) on_hash: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub(super) fail_hash: AtomicBool,
    pub(super) disagree_on_poll: AtomicBool,
    pub(super) expire_after_sample: Arc<AtomicBool>,
}

impl Crypto for Checks {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<certwright::Digest> {
        let action = self.on_hash.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
        if self.fail_hash.swap(false, Relaxed) {
            return Err(AdapterError::Failed);
        }
        if bytes.ends_with(super::LATER.as_bytes()) && self.disagree_on_poll.swap(false, Relaxed) {
            return Ok(certwright::Digest::new([0; 32]));
        }
        AwsLcCrypto.sha256(bytes)
    }

    fn validate_key(&self, key: &certwright::PublicKey) -> AdapterResult<()> {
        AwsLcCrypto.validate_key(key)
    }

    fn verify_es256(
        &self,
        key: &certwright::AccountKey,
        input: &[u8],
        signature: &certwright::Signature,
    ) -> AdapterResult<()> {
        AwsLcCrypto.verify_es256(key, input, signature)
    }
}

pub(super) type Host<'a> = Client<HttpsTransport<Loopback>, Store<'a>, Fixed, Checks>;

pub(super) fn restart<'a>(p: &Peer, before: &'a CollectionRecord) -> (Host<'a>, Arc<Mutex<Log>>) {
    let log = Arc::new(Mutex::new(Log {
        next: if before.alternates().is_empty() {
            195
        } else {
            210
        },
        ..Log::default()
    }));
    let store = Store {
        before,
        policy: p.routes.tls_policy(),
        log: Arc::clone(&log),
        utc: Arc::clone(&p.utc),
    };
    let transport =
        HttpsTransport::new(p.routes.clone(), Loopback, &[p.server.root_der()]).unwrap();
    // Fresh nonce pool, no cached directory and no capability for creating MTC orders.
    let checks = Checks::default();
    let client = Client::new(
        transport,
        store,
        Fixed(
            TokioClock::new(),
            Arc::clone(&p.utc),
            Arc::clone(&p.ticks),
            Arc::clone(&checks.expire_after_sample),
        ),
        p.client.limits().clone(),
        p.routes.clone(),
        TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
    )
    .with_crypto(checks);
    assert!(client.cached_directory().unwrap().is_none());
    (client, log)
}
