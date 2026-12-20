//! One synthetic post-restart journal on a separate client. Acknowledgments model
//! durable transactions in memory only. The store starts with independently supplied
//! prior commitments, without importing any volatile observer or live handle.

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
    AwsLcCrypto, BudgetStatus, Client, Clock, CloseRequest, CollectionRecord, Dispatch,
    DispatchRequest, Durability, Formats, HttpsTransport, JournalId, Observation, ObservationKind,
    Observer, Plan, ProductVersion, Purpose, Settlement, TokioClock, TransportIdentity,
    UnsentProof,
};

use crate::{Peer, peer::Loopback};

// Dispatch samples the clock under the journal transaction. Give this test gate its own lock.
type Pause = Arc<Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>>;
pub(super) struct Fixed(TokioClock, Arc<AtomicU64>, Pause);

impl Clock for Fixed {
    fn utc(&self) -> SystemTime {
        let gate = self.2.lock().unwrap().take();
        if let Some((started, finish)) = gate {
            started.send(()).unwrap();
            finish.recv_timeout(Duration::from_secs(20)).unwrap();
        }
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

#[derive(Default)]
pub(super) struct Log {
    pub(super) during_recovery: Pause,
    next: u8,
    permits: BTreeSet<AttemptId>,
    active: Option<AttemptId>,
    observed: bool,
    pub(super) completed: usize,
    pub(super) downloads: usize,
    pub(super) spent: usize,
}

pub(super) struct Store<'a> {
    before: &'a CollectionRecord,
    log: Arc<Mutex<Log>>,
}

impl Store<'_> {
    fn check(&self, plan: &Plan) {
        let Some(download) = plan.download() else {
            return;
        };
        assert_eq!(plan.purpose(), Purpose::Download);
        assert_eq!(download.budget(), self.before.budget());
        assert_eq!(download.formats(), Formats::PemChain);
        let path = download.path().unwrap();
        let original = self.before.primary().unwrap();
        let via = &self.before.alternates()[2];
        assert_eq!(path.primary_attempt(), original.artifact().fetch);
        assert_eq!(path.source_attempt(), via.artifact().fetch);
        assert_eq!(path.source_digest(), via.artifact().digest);
        assert_eq!(path.source_metadata().target(), via.source());
        assert_eq!(path.url(), self.before.paths()[7].url());
        assert_eq!(path.url(), plan.target());
        assert_eq!(path.fetched_by().unwrap(), None);
        assert_eq!(
            path.incoming_sources().unwrap(),
            [
                self.before.alternates()[1].artifact().fetch,
                via.artifact().fetch,
            ]
        );
        assert_eq!(path.relations(), self.before.paths()[7].relations());
        assert_eq!(download.certificate().url(), original.source());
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
        let attempt = AttemptId::new([log.next; 16]).unwrap();
        ready(Ok(request.allocated(attempt)))
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        self.check(request.plan());
        let mut log = self.log.lock().unwrap();
        assert!(log.permits.insert(request.plan().attempt()));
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
        let grant = if let Some(download) = plan.download() {
            assert_eq!(log.downloads, 0);
            assert!(self.before.attempts_used() < download.budget().attempt_limit());
            assert!(self.before.targets().len() < download.budget().path_limit());
            log.downloads = 1;
            download
                .budget()
                .byte_limit()
                .checked_sub(self.before.spent_bytes())
                .and_then(|balance| balance.checked_sub(self.before.reserved_bytes()))
                .unwrap()
                .min(plan.body_limit())
        } else {
            plan.body_limit()
        };
        ready(Ok(request.record(grant)))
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
            assert!(settlement.attempt().issuance.alternate().is_some());
            log.spent = settlement.body_charge();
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
    };
    let transport =
        HttpsTransport::new(p.routes.clone(), Loopback, &[p.server.root_der()]).unwrap();
    let client = Client::new(
        transport,
        store,
        Fixed(
            TokioClock::new(),
            Arc::clone(&p.utc),
            Arc::clone(&log.lock().unwrap().during_recovery),
        ),
        p.client.limits().clone(),
        p.routes.clone(),
        TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
    )
    .with_crypto(AwsLcCrypto);
    (client, log)
}
