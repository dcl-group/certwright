//! Synthetic single-writer transactions for the second client. The original, checked
//! collection is immutable. New dispatches spend its remaining grant (design §§8.3, 10.1).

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
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptId,
    AwsLcCrypto, BudgetStatus, Client, Clock, CloseRequest, CollectionCharge, CollectionDebit,
    CollectionRecord, Crypto, Dispatch, DispatchRequest, Durability, Formats, HttpsTransport,
    JournalId, Method, Observation, ObservationKind, Observer, Plan, ProductVersion, Purpose,
    Settlement, TokioClock, TransportIdentity, UnsentProof,
};

use crate::{Peer, peer::Loopback};

pub(super) struct Fixed(TokioClock, Arc<AtomicU64>, Arc<AtomicU64>);

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.1.load(Relaxed)))
            .unwrap()
    }

    fn now(&self) -> Duration {
        self.0
            .now()
            .saturating_add(Duration::from_secs(self.2.load(Relaxed)))
    }

    async fn sleep_until(&self, at: Duration) {
        self.0
            .sleep_until(at.saturating_sub(Duration::from_secs(self.2.load(Relaxed))))
            .await;
    }
}

#[derive(Default)]
pub(super) struct Log {
    next: u8,
    permits: BTreeSet<AttemptId>,
    active: Option<AttemptId>,
    observed: bool,
    pub(super) completed: usize,
    pub(super) debits: Vec<CollectionDebit>,
}

pub(super) struct Store<'a> {
    before: &'a CollectionRecord,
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

    fn reserve(&self, plan: &Plan, log: &mut Log) -> usize {
        if plan.download().is_none() {
            return plan.body_limit();
        }
        let budget = self.before.budget();
        let used = self
            .before
            .attempts_used()
            .checked_add(u32::try_from(log.debits.len()).unwrap())
            .unwrap();
        assert!(used < budget.attempt_limit());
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
        let reserved = balance.min(plan.body_limit());
        assert_eq!(reserved == 0, plan.method() == Method::Head);
        log.debits.push(CollectionDebit {
            attempt: plan.attempt(),
            collection: budget.collection(),
            target: AwsLcCrypto
                .sha256(plan.target().as_str().as_bytes())
                .unwrap(),
            reserved,
            charge: CollectionCharge::Reserved,
        });
        reserved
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
        ready(Ok(
            request.allocated(AttemptId::new([log.next; 16]).unwrap())
        ))
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        self.check(request.plan());
        assert!(
            self.log
                .lock()
                .unwrap()
                .permits
                .insert(request.plan().attempt())
        );
        ready(Ok(request.grant()))
    }

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        self.check(plan);
        assert!(self.log.lock().unwrap().permits.contains(&plan.attempt()));
        ready(Ok(BudgetStatus::Available))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let plan = request.plan();
        self.check(plan);
        let mut log = self.log.lock().unwrap();
        assert!(log.permits.remove(&plan.attempt()));
        assert!(log.active.replace(plan.attempt()).is_none());
        let reserved = self.reserve(plan, &mut log);
        ready(Ok(request.record(reserved)))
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
        assert_eq!(observation.kind(), ObservationKind::Headers);
        assert!(!log.observed);
        log.observed = true;
        ready(Ok(()))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut log = self.log.lock().unwrap();
        assert_eq!(log.active.take(), Some(settlement.attempt().id));
        assert!(log.observed);
        log.observed = false;
        log.completed = log.completed.checked_add(1).unwrap();
        if settlement.plan().download().is_some() {
            let debit = log.debits.last_mut().unwrap();
            assert_eq!(debit.attempt, settlement.attempt().id);
            assert_eq!(debit.charge, CollectionCharge::Reserved);
            assert!(settlement.body_charge() <= debit.reserved);
            debit.charge = CollectionCharge::Settled(settlement.body_charge());
            if settlement.plan().purpose() == Purpose::Download {
                assert!(settlement.attempt().issuance.alternate().is_some());
            }
        }
        ready(Ok(()))
    }
}

pub(super) type Host<'a> = Client<HttpsTransport<Loopback>, Store<'a>, Fixed, AwsLcCrypto>;

pub(super) fn restart<'a>(p: &Peer, before: &'a CollectionRecord) -> (Host<'a>, Arc<Mutex<Log>>) {
    let log = Arc::new(Mutex::new(Log {
        next: 195,
        ..Log::default()
    }));
    let store = Store {
        before,
        log: Arc::clone(&log),
        utc: Arc::clone(&p.utc),
    };
    let transport =
        HttpsTransport::new(p.routes.clone(), Loopback, &[p.server.root_der()]).unwrap();
    // Fresh nonce pool, no cached directory and no capability for creating MTC orders.
    let client = Client::new(
        transport,
        store,
        Fixed(TokioClock::new(), Arc::clone(&p.utc), Arc::clone(&p.ticks)),
        p.client.limits().clone(),
        p.routes.clone(),
        TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
    )
    .with_crypto(AwsLcCrypto);
    assert!(client.cached_directory().unwrap().is_none());
    (client, log)
}
