//! An isolated, bounded journal. No disk, network, automatic retry or restart authority.

use std::{
    collections::BTreeMap,
    fmt,
    future::ready,
    sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
    time::Duration,
};

use crate::{
    AdapterError, AdapterResult, AttemptId, Deadline, Deferral, FailureKind, JournalId, Method,
    OperationId, Purpose, Rejection, Scope, Stage,
};

use super::{
    Admission, AdmissionRequest, Allocation, AllocationRequest, CloseRequest, Dispatch,
    DispatchRequest, Observation, ObservationKind, Observer, Plan, Settlement, UnsentProof,
};

const MAX_OPERATIONS: usize = 1_024;

/// One-shot, in-memory authorization for unsigned directory reads in one client.
///
/// Assign a new journal ID at construction and a fresh operation ID for each intent. It accepts
/// up to 1,024 operations. It never evicts a debit to make room. It allows overlapping reads,
/// remembers each attempt and fences an abandoned dispatch before another attempt can proceed.
///
/// Valid holds use the client's monotonic clock. Missing or unusable advice, unresolved
/// dispatches and stops that can hide a body-only hold block the scope until operator review.
/// There is no automatic reset. This observer
/// cannot provide evidence across process loss or authorize a retry. Use a durable application
/// journal for recovery or for budgets that span clients.
///
/// ```
/// use std::time::Duration;
/// use certwright::{DirectoryUrl, JournalId, Limits, Observer, ProviderId, Scope, VolatileObserver};
///
/// let limits = Limits::new(Duration::from_secs(3), Duration::from_secs(10))?;
/// let directory = DirectoryUrl::new("https://ca.example/directory", &limits)?;
/// let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
/// let journal = JournalId::new([2; 16])?;
/// let observer = VolatileObserver::new(journal, scope);
/// assert_eq!(observer.namespace(), journal);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct VolatileObserver {
    journal: JournalId,
    scope: Scope,
    domain: OnceLock<Deadline>,
    state: Mutex<Ledger>,
}

impl fmt::Debug for VolatileObserver {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("VolatileObserver").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Ledger {
    attempts: BTreeMap<OperationId, Entry>,
    hold: Hold,
}

// Distinct operation IDs are required for directory reads. No row or debit can be recycled.
// The wrapper is the sole strong owner. Receipts and journal rows cannot keep a plan alive.
struct Entry {
    id: AttemptId,
    key: Weak<()>,
    live: Weak<()>,
    phase: Phase,
    grant: Option<usize>,
    head: Option<(ObservationKind, u16)>,
    body_hold: bool,
    rejection: Option<Rejection>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Allocated,
    Admitted,
    Closed,
    Recorded,
    // Store only the bounded accounting projection. In particular, Dispatched preserves
    // no handoff and a missing byte count never becomes a claim of zero usage.
    Settled {
        stage: Stage,
        body_bytes: Option<usize>,
        failure: Option<FailureKind>,
    },
}

#[derive(Clone, Copy, Default)]
enum Hold {
    #[default]
    Clear,
    Until(Duration),
    Blocked,
}

impl Hold {
    fn merge(&mut self, event: &Observation<'_>) {
        // RFC 6585 §4, RFC 9110 §15.6.4 and RFC 8555 §6.6. Local policy requires a hold
        // even without actionable Retry-After. A body event uses the original head time.
        if !matches!(event.receipt().status(), 429 | 503)
            && event.kind() != ObservationKind::BodyLimit
        {
            return;
        }
        let until = event
            .receipt()
            .advice()
            .delay()
            .and_then(|delay| event.received.checked_add(delay));
        *self = match (*self, until) {
            (Self::Blocked, _) | (_, None) => Self::Blocked,
            (Self::Until(old), Some(new)) => Self::Until(old.max(new)),
            (Self::Clear, Some(new)) => Self::Until(new),
        };
    }
}

impl Ledger {
    fn check(&self, now: Duration) -> Result<(), FailureKind> {
        if self
            .attempts
            .values()
            .any(|entry| entry.phase == Phase::Recorded && entry.live.strong_count() == 0)
        {
            return Err(FailureKind::PolicyDenied);
        }
        match self.hold {
            Hold::Blocked => Err(FailureKind::PolicyDenied),
            Hold::Until(at) if at > now => {
                let delay =
                    Deferral::new(at.saturating_sub(now)).map_err(|_| FailureKind::PolicyDenied)?;
                Err(FailureKind::Deferred(delay))
            }
            Hold::Clear | Hold::Until(_) => Ok(()),
        }
    }

    fn entry(&mut self, plan: &Plan) -> AdapterResult<&mut Entry> {
        self.attempts
            .get_mut(&plan.operation())
            .filter(|entry| entry.id == plan.attempt() && plan.matches(&entry.key))
            .ok_or(AdapterError::PolicyDenied)
    }
}

impl VolatileObserver {
    /// Bind one new volatile journal to the exact provider configuration without I/O.
    #[must_use]
    pub fn new(journal: JournalId, scope: Scope) -> Self {
        Self {
            journal,
            scope,
            domain: OnceLock::new(),
            state: Mutex::default(),
        }
    }

    fn ledger(&self) -> AdapterResult<MutexGuard<'_, Ledger>> {
        self.state.lock().map_err(|_| AdapterError::Failed)
    }

    fn reserve(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        if request.journal() != self.journal || request.scope() != &self.scope {
            return Err(AdapterError::PolicyDenied);
        }
        let mut ledger = self.ledger()?;
        if ledger.attempts.contains_key(&request.operation()) {
            return Err(AdapterError::PolicyDenied);
        }
        let next = ledger
            .attempts
            .len()
            .checked_add(1)
            .filter(|n| *n <= MAX_OPERATIONS)
            .and_then(|n| u128::try_from(n).ok())
            .ok_or(AdapterError::BudgetExhausted)?;
        let id = AttemptId::new(next.to_be_bytes()).map_err(|_| AdapterError::Failed)?;
        ledger.attempts.insert(
            request.operation(),
            Entry {
                id,
                key: Arc::downgrade(request.key),
                live: Weak::new(),
                phase: Phase::Allocated,
                grant: None,
                head: None,
                body_hold: false,
                rejection: None,
            },
        );
        Ok(request.allocated(id))
    }

    fn allows(&self, plan: &Plan) -> bool {
        plan.journal() == self.journal
            && plan.scope() == &self.scope
            && plan.purpose() == Purpose::Directory
            && plan.method() == Method::Get
            && plan.target() == self.scope.directory().target()
            && plan.attempt_limit() > 0
    }

    fn authorize<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan;
        if !self.allows(plan) {
            return Ok(Admission::Deny);
        }
        let domain = self.domain.get_or_init(|| plan.deadline().clone());
        let now = request.time.now_in(domain)?;
        let mut ledger = self.ledger()?;
        if ledger.entry(plan)?.phase != Phase::Allocated {
            return Err(AdapterError::PolicyDenied);
        }
        match ledger.check(now) {
            Ok(()) => {
                ledger.entry(plan)?.phase = Phase::Admitted;
                Ok(request.grant())
            }
            Err(FailureKind::Deferred(delay)) => Ok(Admission::Defer(delay)),
            Err(_) => Ok(Admission::Deny),
        }
    }

    fn debit(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let plan = request.permit.request.plan;
        let domain = self.domain.get().ok_or(AdapterError::PolicyDenied)?;
        let now = request.permit.request.time.now_in(domain)?;
        // Run caller-supplied clock and cancellation callbacks outside the mutex. A candidate
        // receipt has no authority until all ledger checks and the debit commit below.
        let live = Arc::downgrade(request.live);
        let candidate = request.record(plan.body_limit());
        let mut ledger = self.ledger()?;
        let decision = if self.allows(plan) {
            match ledger.check(now) {
                Ok(()) => candidate,
                Err(reason) => Dispatch::unsent(plan, reason),
            }
        } else {
            Dispatch::unsent(plan, FailureKind::PolicyDenied)
        };
        let row = ledger.entry(plan)?;
        if row.phase != Phase::Admitted || row.grant.is_some() {
            return Err(AdapterError::PolicyDenied);
        }
        if let Dispatch::Recorded(receipt) = &decision {
            row.phase = Phase::Recorded;
            row.grant = Some(receipt.body_limit());
            row.live = live;
        } else {
            row.phase = Phase::Closed;
        }
        Ok(decision)
    }

    fn fence(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        let mut ledger = self.ledger()?;
        let row = ledger.entry(request.plan())?;
        if !matches!(row.phase, Phase::Allocated | Phase::Admitted) {
            return Err(AdapterError::PolicyDenied);
        }
        row.phase = Phase::Closed;
        Ok(request.closed())
    }

    fn observe_fact(&self, event: &Observation<'_>) -> AdapterResult<()> {
        let mut ledger = self.ledger()?;
        let row = ledger.entry(event.plan())?;
        if row.phase != Phase::Recorded {
            return Err(AdapterError::PolicyDenied);
        }
        let status = event.receipt().status();
        match event.kind() {
            ObservationKind::BodyLimit if row.head == Some((ObservationKind::Headers, status)) => {
                row.body_hold = true;
            }
            ObservationKind::Rejected(reason)
                if event.plan().method() == Method::Post
                    && row.head == Some((ObservationKind::Headers, status))
                    && row.rejection.is_none() =>
            {
                row.rejection = Some(reason);
            }
            kind @ (ObservationKind::Headers | ObservationKind::FramingRefused)
                if row.head.is_none() =>
            {
                row.head = Some((kind, status));
            }
            _ => return Err(AdapterError::PolicyDenied),
        }
        ledger.hold.merge(event);
        Ok(())
    }

    fn finish(&self, settlement: &Settlement<'_>) -> AdapterResult<()> {
        let mut ledger = self.ledger()?;
        let row = ledger.entry(settlement.plan())?;
        let attempt = settlement.attempt();
        if row.phase != Phase::Recorded
            || row.grant != Some(settlement.body_limit())
            || attempt.id != row.id
            || !attempt.dispatched()
            || attempt
                .body_bytes
                .is_some_and(|n| n > settlement.body_limit())
        {
            return Err(AdapterError::PolicyDenied);
        }
        row.phase = Phase::Settled {
            stage: attempt.stage,
            body_bytes: attempt.body_bytes,
            failure: settlement.failure(),
        };
        row.live = Weak::new();
        if settlement.failure() == Some(FailureKind::Observer)
            || settlement.may_have_lost_hold()
            || attempt.status != row.head.map(|(_, status)| status)
            || attempt.body_limit_recorded != row.body_hold
            || attempt.rejection.map(|r| r.reason) != row.rejection
        {
            ledger.hold = Hold::Blocked;
        }
        Ok(())
    }
}

impl Observer for VolatileObserver {
    fn namespace(&self) -> JournalId {
        self.journal
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        ready(self.reserve(request))
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        ready(self.authorize(request))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        ready(self.debit(request))
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        ready(self.fence(request))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        ready(self.observe_fact(&event))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        ready(self.finish(&settlement))
    }
}
