//! Observe committed callbacks without substituting a test policy for the real order fence.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

use certwright::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptId,
    AttemptSummary, CloseRequest, Dispatch, DispatchRequest, FailureKind, IssuanceEvidence,
    JournalId, Observation, ObservationId, ObservationKind, Observer, OperationId, Purpose,
    Settlement, UnsentProof, VolatileObserver,
};

pub(super) struct Journal {
    pub(super) pause: Arc<AtomicBool>,
    pub(super) nonce_admission: Arc<AtomicBool>,
    pub(super) before_debit: Arc<AtomicBool>,
    pub(super) after_debit: Arc<AtomicBool>,
    pub(super) inner: VolatileObserver,
    pub(super) log: Arc<Mutex<Log>>,
}

#[derive(Default)]
pub(super) struct Log {
    debits: BTreeSet<AttemptId>,
    heads: BTreeSet<AttemptId>,
    settlements: BTreeSet<AttemptId>,
    reads: Vec<(OperationId, AttemptId)>,
    pub(super) results: Vec<(AttemptId, Option<FailureKind>, IssuanceEvidence)>,
    pub(super) quarantines: Vec<(AttemptId, ObservationId)>,
}

impl Log {
    pub(super) fn both_pending(&self, operations: [OperationId; 2]) -> [AttemptId; 2] {
        let [(first, a), (second, b)] = self.reads.as_slice() else {
            panic!("expected two admitted order reads")
        };
        assert!(operations == [*first, *second] && first != second && a != b);
        assert_eq!(self.heads, self.debits);
        let pending: BTreeSet<_> = self.heads.difference(&self.settlements).copied().collect();
        assert_eq!(pending, BTreeSet::from([*a, *b]));
        assert!(self.results.is_empty() && self.quarantines.is_empty());
        [*a, *b]
    }

    pub(super) fn check_reads(&self, winner: &AttemptSummary, late: &AttemptSummary) {
        let [
            (first, None, published),
            (second, Some(FailureKind::BindingMismatch), delayed),
        ] = self.results.as_slice()
        else {
            panic!("unexpected order settlement sequence")
        };
        assert!(*first == winner.id && *second == late.id);
        let observation = published.order().unwrap();
        assert_eq!(observation.observed_by().attempt(), winner.id);
        assert_eq!(
            observation.details(),
            winner.issuance.order().unwrap().details()
        );
        assert_eq!(published.creation(), winner.issuance.creation());
        assert!(published.superseded_order().is_none() && published.binding_conflict().is_none());
        assert!(delayed.order().is_none() && delayed.creation() == published.creation());
        assert_eq!(delayed.superseded_order(), late.issuance.superseded_order());
        assert_eq!(delayed.binding_conflict(), late.issuance.binding_conflict());
        match (delayed.order_error(), late.issuance.order_error()) {
            (Some(logged), Some(returned)) => assert!(std::ptr::eq(logged, returned)),
            (None, None) => {}
            _ => panic!("inconsistent embedded order problem"),
        }
        let expected = (delayed.binding_conflict() == Some(certwright::BindingConflict::Confirmed))
            .then(|| (late.id, published.creation().unwrap()));
        assert!(self.quarantines.iter().copied().eq(expected));
    }

    pub(super) fn check_totals(&self, requests: usize) {
        self.check_debits(requests, requests);
    }

    pub(super) fn check_debits(&self, requests: usize, debits: usize) {
        assert_eq!(self.debits.len(), debits);
        assert_eq!(self.heads.len(), requests);
        assert!(self.heads.is_subset(&self.debits) && self.debits == self.settlements);
    }
}

impl Observer for Journal {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    fn supports_issuance(&self) -> bool {
        self.inner.supports_issuance()
    }

    async fn check_budget(
        &self,
        plan: &certwright::Plan,
    ) -> AdapterResult<certwright::BudgetStatus> {
        self.inner.check_budget(plan).await
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        self.inner.allocate(request)
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan();
        if plan.purpose() == Purpose::NewNonce {
            assert!(plan.issuance().is_none() && plan.binding().is_none());
            super::peer::pause_once(&self.nonce_admission).await;
        }
        let read =
            (plan.purpose() == Purpose::ReadOrder).then_some((plan.operation(), plan.attempt()));
        let result = self.inner.admit(request).await?;
        if let Some(row) = read {
            assert!(matches!(result, Admission::Grant(_)));
            self.log.lock().unwrap().reads.push(row);
        }
        Ok(result)
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let id = request.plan().attempt();
        super::peer::pause_once(&self.before_debit).await;
        let result = self.inner.dispatch(request).await?;
        if matches!(result, Dispatch::Recorded(_)) {
            assert!(self.log.lock().unwrap().debits.insert(id));
            super::peer::pause_once(&self.after_debit).await;
        }
        Ok(result)
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        self.inner.close_unsent(request)
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let id = event.plan().attempt();
        let kind = event.kind();
        self.inner.observe(event).await?;
        let mut log = self.log.lock().unwrap();
        assert!(log.debits.contains(&id) && !log.settlements.contains(&id));
        match kind {
            ObservationKind::Headers => assert!(log.heads.insert(id)),
            ObservationKind::Quarantine(creation) => {
                assert!(log.heads.contains(&id));
                log.quarantines.push((id, creation));
            }
            _ => panic!("unexpected observation"),
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let row = settlement.attempt();
        let id = row.id;
        let handed_off = row.handed_off();
        let facts = (row.purpose == Purpose::ReadOrder).then(|| {
            assert_eq!(row.body_bytes, Some(settlement.body_charge()));
            (id, settlement.failure(), row.issuance.clone())
        });
        // Header-only nonce responses also have a separate settlement
        // boundary before the fallback GET (RFC 8555 §7.2).
        if (facts.is_some() && row.issuance.order().is_some())
            || row.issuance.authorization().is_some()
            || (row.purpose == Purpose::NewNonce && row.method == certwright::Method::Head)
        {
            super::peer::pause_once(&self.pause).await;
        }
        self.inner.settle(settlement).await?;
        let mut log = self.log.lock().unwrap();
        assert!(log.debits.contains(&id) && log.settlements.insert(id));
        assert_eq!(log.heads.contains(&id), handed_off);
        if let Some(result) = facts {
            log.results.push(result);
        }
        Ok(())
    }
}
