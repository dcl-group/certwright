//! An isolated, bounded journal. No disk, network, automatic retry or restart authority.

use std::{
    collections::BTreeMap,
    fmt,
    future::{poll_fn, ready},
    sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, Weak},
    task::Poll,
    time::Duration,
};

use crate::{
    AdapterError, AdapterResult, AttemptId, AttemptOrigin, Deadline, Deferral, FailureKind,
    IsolatedRegistry, JournalId, Method, OperationId, PinBinding, PinPurpose, Purpose, Rejection,
    Scope, Stage, Target,
};

use super::{
    Admission, AdmissionRequest, Allocation, AllocationRequest, BudgetStatus, CloseRequest,
    Dispatch, DispatchRequest, Observation, ObservationKind, Observer, Plan, Settlement,
    UnsentProof,
};

mod collection;
mod listing;
mod orders;

const MAX_ATTEMPTS: usize = 1_024;

/// In-memory authorization for one client, optionally bound to one account claim.
///
/// Assign a new journal ID at construction and a fresh operation ID for each intent. It accepts
/// up to 1,024 attempts including nonce children. It never evicts a debit to make room. It allows overlapping reads,
/// remembers each attempt and fences an abandoned dispatch before another attempt can proceed.
/// Registration stays blocked from debit through local confirmation, even with a fresh operation
/// ID. A lookup hit also blocks registration. A miss cannot resolve an uncertain creation.
/// An acknowledged definitive refusal permits a separate, explicitly authorized operation.
///
/// This observer accepts orders created under this journal only. It serializes submission
/// by the bound order, including across distinct operation IDs, and retains an uncertain
/// finalization until the end of its lifetime. After a definitive terms refusal, a new submission
/// needs operator confirmation, a fresh ready read and the identical checked CSR. Reuse never
/// extends outside this isolated process.
///
/// For revocation and retired refresh, an explicit operation is the caller's approval of
/// the authenticated classic history and exact [intent](Plan::revocation). The journal
/// checks the role at debit and blocks a second revocation on an unresolved write. Use an
/// application observer if approvals can be withdrawn independently of this inventory.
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
    registry: Option<Arc<IsolatedRegistry>>,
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
    operations: BTreeMap<OperationId, Operation>,
    allocated: usize,
    hold: Hold,
    // A one-account journal may never forget an enrollment just because its pin was released.
    // The attempt ID prevents a later rejection from clearing a racing lookup hit.
    enrollment: Option<AttemptId>,
    orders: orders::Orders,
    collections: collection::Collections,
    searches: listing::Searches,
}

struct Operation {
    first: Entry,
    children: Vec<Entry>,
    limit: u32,
}

impl Operation {
    fn rows(&self) -> impl Iterator<Item = &Entry> {
        std::iter::once(&self.first).chain(&self.children)
    }

    fn next_child(&self, parent: AttemptId, limit: u32) -> AdapterResult<Method> {
        if self.first.id != parent
            || self.first.phase != Phase::Admitted
            || self.first.key.strong_count() == 0
            || self.first.method != Some(Method::Post)
            || self.limit != limit
        {
            return Err(AdapterError::PolicyDenied);
        }
        // RFC 8555 §7.2 and design §5.2. The operation wrapper additionally checks
        // the nonce field before allowing fallback from a successful HEAD.
        match self.children.as_slice() {
            [] => Ok(Method::Head),
            [head]
                if head.method == Some(Method::Head)
                    && matches!(
                        head.head,
                        Some((ObservationKind::Headers, 200 | 204 | 405 | 501))
                    )
                    && matches!(head.phase, Phase::Settled { failure: None, .. }) =>
            {
                Ok(Method::Get)
            }
            _ => Err(AdapterError::PolicyDenied),
        }
    }

    fn registers(&self) -> bool {
        self.first
            .binding
            .as_ref()
            .is_some_and(|binding| matches!(binding.intent().purpose(), PinPurpose::Register(_)))
    }

    fn has_credit(&self) -> bool {
        self.rows().filter(|row| row.grant.is_some()).count()
            < usize::try_from(self.limit).unwrap_or(usize::MAX)
    }

    fn matches(&self, plan: &Plan) -> bool {
        if plan.attempt_limit() != self.limit {
            return false;
        }
        match plan.origin() {
            AttemptOrigin::Initial => self.first.id == plan.attempt(),
            AttemptOrigin::NonceFor(parent) => {
                self.first.id == parent
                    && self.first.phase == Phase::Admitted
                    && self.first.key.strong_count() != 0
                    && self.first.revision == plan.endpoint_revision()
                    && self.first.same_revocation(plan)
                    && self.children.iter().any(|child| {
                        child.id == plan.attempt() && child.method == Some(plan.method())
                    })
            }
            AttemptOrigin::RetryOf(_) => false,
        }
    }
}

// No row or debit can be recycled.
// The wrapper is the sole strong owner. Receipts and journal rows cannot keep a plan alive.
struct Entry {
    id: AttemptId,
    key: Weak<()>,
    method: Option<Method>,
    revision: Option<u64>,
    binding: Option<PinBinding>,
    account: Option<Target>,
    revocation: Option<Arc<crate::RevocationIntent>>,
    live: Weak<()>,
    phase: Phase,
    grant: Option<usize>,
    head: Option<(ObservationKind, u16)>,
    body_hold: bool,
    rejection: Option<Rejection>,
}

impl Entry {
    fn same_revocation(&self, plan: &Plan) -> bool {
        match (&self.revocation, &plan.revocation) {
            (Some(original), Some(current)) => Arc::ptr_eq(original, current),
            (None, None) => true,
            _ => false,
        }
    }

    fn unresolved_revocation(&self) -> bool {
        match self.phase {
            Phase::Allocated | Phase::Closed => false,
            Phase::Admitted => self.key.strong_count() != 0,
            Phase::Recorded => true,
            Phase::Settled { stage, .. } => {
                !matches!(stage, Stage::Dispatched | Stage::Validated) && self.rejection.is_none()
            }
        }
    }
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
            .operations
            .values()
            .flat_map(Operation::rows)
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

    // Design §§9.3 and 10.3. No new operation ID may bypass an unresolved write.
    // Once admitted, the same history must bind the same original digest in this inventory.
    fn check_revocation(&self, plan: &Plan) -> Result<(), FailureKind> {
        let Some(intent) = plan.revocation() else {
            return Ok(());
        };
        let record = intent.record();
        for (operation, prior) in &self.operations {
            let Some(other) = &prior.first.revocation else {
                continue;
            };
            let same_id = record.issuance() == other.record().issuance();
            let same_leaf = record.digest() == other.record().digest();
            if same_id != same_leaf {
                return Err(FailureKind::BindingMismatch);
            }
            if same_id
                && *operation != plan.operation()
                && intent.purpose() == Purpose::RevokeCert
                && other.purpose() == Purpose::RevokeCert
                && prior.first.unresolved_revocation()
            {
                return Err(FailureKind::PolicyDenied);
            }
        }
        Ok(())
    }

    fn entry(&mut self, plan: &Plan) -> AdapterResult<&mut Entry> {
        let operation = self
            .operations
            .get_mut(&plan.operation())
            .ok_or(AdapterError::PolicyDenied)?;
        std::iter::once(&mut operation.first)
            .chain(&mut operation.children)
            .find(|entry| {
                entry.id == plan.attempt()
                    && plan.matches(&entry.key)
                    && entry.binding.as_ref() == plan.binding()
            })
            .ok_or(AdapterError::PolicyDenied)
    }
}

impl VolatileObserver {
    /// Bind one new volatile journal to the exact provider configuration without I/O.
    ///
    /// This mode permits discovery and unsigned renewal checks. It has no account signer.
    /// Keep a single approved predecessor per issuance and withdraw it across all local
    /// users at replacement. Use a durable application journal to coordinate other processes.
    #[must_use]
    pub fn new(journal: JournalId, scope: Scope) -> Self {
        Self {
            journal,
            scope,
            registry: None,
            domain: OnceLock::new(),
            state: Mutex::default(),
        }
    }

    /// Link a single process-local journal to a fresh [`IsolatedRegistry`].
    ///
    /// Retain the same [`Arc`] for every key operation. The journal checks the live role and
    /// any applicable pin in the same critical section as the debit. A new journal cannot
    /// recover lost debits or authorize an automatic retry. Other registries require a
    /// caller-supplied [`Observer`] that coordinates dispatch with that inventory.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use certwright::{AdapterResult, IsolatedRegistry, VolatileObserver};
    ///
    /// fn link(inventory: &Arc<IsolatedRegistry>) -> AdapterResult<VolatileObserver> {
    ///     VolatileObserver::for_account(Arc::clone(inventory))
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Rejects an inventory already linked to a volatile observer, including one later dropped.
    pub fn for_account(registry: Arc<IsolatedRegistry>) -> AdapterResult<Self> {
        let (journal, scope) = registry
            .link_journal()
            .map_err(|_| AdapterError::PolicyDenied)?;
        Ok(Self {
            registry: Some(registry),
            ..Self::new(journal, scope)
        })
    }

    fn ledger(&self) -> AdapterResult<MutexGuard<'_, Ledger>> {
        self.state.lock().map_err(|_| AdapterError::Failed)
    }

    fn reserve(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        if request.journal() != self.journal || request.scope() != &self.scope {
            return Err(AdapterError::PolicyDenied);
        }
        let mut ledger = self.ledger()?;
        if ledger.enrollment.is_some()
            && request
                .pin_intent()
                .is_some_and(|intent| matches!(intent.purpose(), PinPurpose::Register(_)))
        {
            return Err(AdapterError::PolicyDenied);
        }
        let operation = request.operation();
        let limit = request.attempt_limit();
        let method = match request.origin() {
            AttemptOrigin::Initial if !ledger.operations.contains_key(&operation) => None,
            AttemptOrigin::NonceFor(parent) if request.pin_intent().is_none() => Some(
                ledger
                    .operations
                    .get(&operation)
                    .ok_or(AdapterError::PolicyDenied)?
                    .next_child(parent, limit)?,
            ),
            _ => return Err(AdapterError::PolicyDenied),
        };
        let next = ledger
            .allocated
            .checked_add(1)
            .filter(|n| *n <= MAX_ATTEMPTS)
            .ok_or(AdapterError::BudgetExhausted)?;
        let number = u128::try_from(next).map_err(|_| AdapterError::BudgetExhausted)?;
        let id = AttemptId::new(number.to_be_bytes()).map_err(|_| AdapterError::Failed)?;
        let key = Arc::downgrade(request.key);
        let allocation = request.allocated(id);
        let row = Entry {
            id,
            key,
            method,
            revision: None,
            binding: allocation.binding().cloned(),
            account: None,
            revocation: None,
            live: Weak::new(),
            phase: Phase::Allocated,
            grant: None,
            head: None,
            body_hold: false,
            rejection: None,
        };
        if method.is_some() {
            let item = ledger
                .operations
                .get_mut(&operation)
                .ok_or(AdapterError::PolicyDenied)?;
            item.children
                .try_reserve(1)
                .map_err(|_| AdapterError::BudgetExhausted)?;
            item.children.push(row);
        } else {
            ledger.operations.insert(
                operation,
                Operation {
                    first: row,
                    limit,
                    children: Vec::new(),
                },
            );
        }
        ledger.allocated = next;
        Ok(allocation)
    }

    fn allows(&self, plan: &Plan) -> bool {
        if plan.journal() != self.journal
            || plan.scope() != &self.scope
            || plan.attempt_limit() == 0
        {
            return false;
        }
        let claim = self.registry.as_ref().map(|registry| registry.claim());
        match (plan.purpose(), plan.method(), plan.origin()) {
            (_, Method::TlsProbe, AttemptOrigin::Initial) => {
                plan.body_limit() == 0
                    && plan.claim().is_none()
                    && plan.binding().is_none()
                    && plan.account_url().is_none()
                    && plan.directory.is_none()
                    && plan.issuance().is_none()
                    && plan.revocation().is_none()
            }
            (Purpose::Directory, Method::Get, AttemptOrigin::Initial) => {
                plan.target() == self.scope.directory().target()
                    && plan.claim().is_none()
                    && plan.binding().is_none()
            }
            // RFC 9773 §4.1. A renewal read has no account credential or nonce child.
            (Purpose::RenewalInfo, Method::Get, AttemptOrigin::Initial) => {
                plan.predecessor()
                    .is_some_and(|p| p.account().scope() == &self.scope && !p.is_withdrawn())
                    && plan.claim().is_none()
                    && plan.account_url().is_none()
                    && plan.binding().is_none()
                    && plan.endpoint_revision().is_some()
            }
            (Purpose::NewNonce, Method::Head | Method::Get, AttemptOrigin::NonceFor(_)) => {
                claim.is_some()
                    && plan.claim().is_none()
                    && plan.binding().is_none()
                    && plan.endpoint_revision().is_some()
            }
            (
                Purpose::ReadAccount | Purpose::UpdateContacts,
                Method::Post,
                AttemptOrigin::Initial,
            ) => {
                claim.is_some()
                    && plan.claim() == claim
                    && plan.endpoint_revision().is_some()
                    && plan.account_url() == Some(plan.target())
                    && plan.binding().is_none()
            }
            (
                Purpose::ReadAccountForRevocation | Purpose::RevokeCert,
                Method::Post,
                AttemptOrigin::Initial,
            ) => plan.revocation().is_some_and(|intent| {
                let issuer = intent.record().account();
                claim == Some(issuer.claim())
                    && plan.claim() == claim
                    && plan.account_url() == Some(issuer.url())
                    && plan.scope() == issuer.scope()
                    && plan.purpose() == intent.purpose()
                    && plan.target() == intent.target()
                    && plan.endpoint_revision().is_some()
                    && plan.binding().is_none()
            }),
            (Purpose::NewAccount, Method::Post, AttemptOrigin::Initial) => {
                claim.is_some()
                    && plan.claim() == claim
                    && plan.endpoint_revision().is_some()
                    && plan.account_url().is_none()
                    && plan.binding().is_none_or(|binding| {
                        Some(binding.intent().claim()) == claim
                            && matches!(binding.intent().purpose(), PinPurpose::Register(target)
                                if target == plan.target())
                    })
            }
            (_, Method::Post, AttemptOrigin::Initial) => {
                claim.is_some()
                    && plan.claim() == claim
                    && plan.endpoint_revision().is_some()
                    && plan
                        .issuance()
                        .is_some_and(|action| orders::allowed(plan, action))
            }
            _ => false,
        }
    }

    fn authorize<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let plan = request.plan;
        if !self.allows(plan) {
            return Ok(Admission::Deny);
        }
        let domain = self.domain.get_or_init(|| plan.deadline().clone());
        if plan
            .expires_at()
            .is_some_and(|end| request.time.utc() >= end)
        {
            return Ok(Admission::Expired);
        }
        let now = request.time.now_in(domain)?;
        let mut ledger = self.ledger()?;
        if ledger.entry(plan)?.phase != Phase::Allocated {
            return Err(AdapterError::PolicyDenied);
        }
        // An allocation can outlive its original view while this callback waits.
        // Check the inherited guard before granting a permit or changing any row.
        if plan.directory.as_ref().is_some_and(|guard| !guard.live())
            || !ledger.operations.get(&plan.operation()).is_some_and(|op| {
                op.matches(plan) && (!op.registers() || ledger.enrollment.is_none())
            })
        {
            return Ok(Admission::Deny);
        }
        match ledger
            .check(now)
            .and_then(|()| ledger.check_revocation(plan))
            .and_then(|()| ledger.orders.admit(plan))
            .and_then(|()| ledger.collections.admit(plan))
            .and_then(|()| ledger.searches.admit(plan))
        {
            Ok(()) => {
                let row = ledger.entry(plan)?;
                row.phase = Phase::Admitted;
                row.method = Some(plan.method());
                row.revision = plan.endpoint_revision();
                row.account = plan.account_url().cloned();
                row.revocation.clone_from(&plan.revocation);
                Ok(request.grant())
            }
            Err(FailureKind::Deferred(delay)) => Ok(Admission::Defer(delay)),
            Err(FailureKind::BudgetExhausted) => Ok(Admission::BudgetExhausted),
            Err(_) => Ok(Admission::Deny),
        }
    }

    fn shared_budget(&self, plan: &Plan) -> AdapterResult<BudgetStatus> {
        if plan.method() != Method::Post || (plan.listing().is_none() && plan.download().is_none())
        {
            return Ok(BudgetStatus::Denied);
        }
        let mut ledger = self.ledger()?;
        if ledger.entry(plan)?.phase != Phase::Admitted {
            return Ok(BudgetStatus::Denied);
        }
        let result = ledger
            .searches
            .check(plan)
            .and_then(|()| ledger.collections.allowance(plan));
        Ok(match result {
            Ok(0) | Err(FailureKind::BudgetExhausted) => BudgetStatus::Exhausted,
            Ok(_) => BudgetStatus::Available,
            Err(FailureKind::Deferred(delay)) => BudgetStatus::Deferred(delay),
            Err(FailureKind::BindingMismatch) => BudgetStatus::Stale,
            Err(FailureKind::PolicyDenied) => BudgetStatus::Denied,
            Err(_) => return Err(AdapterError::Failed),
        })
    }

    #[cfg(test)]
    pub(crate) fn hold_ledger_for_test(&self, work: impl FnOnce()) {
        let _guard = self.ledger().unwrap();
        work();
    }

    fn try_debit(
        &self,
        pending: &mut Option<DispatchRequest<'_>>,
    ) -> AdapterResult<Option<Dispatch>> {
        let request = pending.as_ref().ok_or(AdapterError::PolicyDenied)?;
        let plan = request.permit.request.plan;
        let domain = self.domain.get().ok_or(AdapterError::PolicyDenied)?;
        // Neither the clock nor cancellation may call back into a locked store. Discard
        // this sample if either lock is busy. No decision exists until both checks succeed.
        let sample = request.sample(domain)?;
        let mut ledger = match self.state.try_lock() {
            Ok(ledger) => ledger,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => return Err(AdapterError::Failed),
        };
        let operation = ledger
            .operations
            .get(&plan.operation())
            .ok_or(AdapterError::PolicyDenied)?;
        // The journal and inventory share one linearization point. A child checks the
        // admitted parent's current role and pin without receiving authority over either.
        let role = if plan.method() == Method::TlsProbe
            || matches!(plan.purpose(), Purpose::Directory | Purpose::RenewalInfo)
            || !sample.live()
        {
            Ok(None)
        } else if let Some(registry) = &self.registry {
            match registry.try_guard_dispatch(
                operation.first.binding.as_ref(),
                operation.first.account.as_ref(),
                operation.first.revocation.as_deref(),
                request.witness,
                matches!(plan.origin(), AttemptOrigin::NonceFor(_)),
            ) {
                Ok(None) => return Ok(None),
                Ok(Some(guard)) => Ok(Some(guard)),
                Err(error) => Err(error.failure_kind()),
            }
        } else {
            Err(FailureKind::PolicyDenied)
        };
        let request = pending.take().ok_or(AdapterError::PolicyDenied)?;
        let live = Arc::downgrade(request.live);
        let registration = operation.registers();
        let decision = if self.allows(plan)
            && operation.matches(plan)
            && (!registration || ledger.enrollment.is_none())
        {
            match ledger
                .check(sample.now)
                .and_then(|()| ledger.check_revocation(plan))
                .and_then(|()| ledger.orders.check(plan))
                .and_then(|()| ledger.searches.check(plan))
                .and_then(|()| ledger.collections.allowance(plan))
            {
                Ok(_) if !operation.has_credit() => {
                    Dispatch::unsent(plan, FailureKind::BudgetExhausted)
                }
                Ok(allowance) => match role.as_ref() {
                    Err(reason) => Dispatch::unsent(plan, *reason),
                    Ok(_) => request.record_at(allowance, &sample),
                },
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
            ledger.orders.record(plan);
            ledger.collections.record(plan, receipt.body_limit())?;
            ledger.searches.record(plan)?;
            if registration && matches!(plan.origin(), AttemptOrigin::Initial) {
                ledger.enrollment = Some(plan.attempt());
            }
        } else {
            row.phase = Phase::Closed;
            ledger.orders.fence(plan);
        }
        drop(role);
        Ok(Some(decision))
    }

    fn fence(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        let mut ledger = self.ledger()?;
        let row = ledger.entry(request.plan())?;
        if !matches!(row.phase, Phase::Allocated | Phase::Admitted) {
            return Err(AdapterError::PolicyDenied);
        }
        row.phase = Phase::Closed;
        ledger.orders.fence(request.plan());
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
            ObservationKind::Quarantine(_)
                if row.head == Some((ObservationKind::Headers, status)) => {}
            kind @ (ObservationKind::Headers | ObservationKind::FramingRefused)
                if row.head.is_none() =>
            {
                row.head = Some((kind, status));
            }
            _ => return Err(AdapterError::PolicyDenied),
        }
        // A 200 on onlyReturnExisting may locate the pending key, even if its body is
        // later lost. Keep the claim blocked for comparison and original-key recovery.
        if event.plan().purpose() == Purpose::NewAccount
            && event.plan().binding().is_none()
            && status == 200
        {
            ledger.enrollment = Some(event.plan().attempt());
        }
        let allocated = ledger.allocated;
        ledger.orders.observe(event, allocated)?;
        ledger.hold.merge(event);
        Ok(())
    }

    fn finish(&self, settlement: &Settlement<'_>) -> AdapterResult<()> {
        let mut ledger = self.ledger()?;
        let row = ledger.entry(settlement.plan())?;
        let attempt = settlement.attempt();
        if row.phase != Phase::Recorded
            || row.grant != Some(settlement.body_limit())
            || row.grant != attempt.body_grant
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
        } else if ledger.enrollment == Some(attempt.id)
            && settlement.plan().binding().is_some()
            && (!attempt.handed_off() || attempt.rejection.is_some_and(|r| r.acknowledged))
        {
            // A fresh user decision after definite refusal is a new intent. The observer
            // never returns a retry permit and never infers rejection from a lookup miss.
            ledger.enrollment = None;
        }
        let allocated = ledger.allocated;
        if let Err(error) = ledger.orders.finish(settlement, allocated) {
            ledger.hold = Hold::Blocked;
            return Err(error);
        }
        ledger.collections.finish(settlement)?;
        ledger.searches.finish(settlement)?;
        Ok(())
    }
}

impl Observer for VolatileObserver {
    fn supports_issuance(&self) -> bool {
        self.registry.is_some()
    }

    fn supports_revocation(&self) -> bool {
        self.registry.is_some()
    }

    fn check_revocation(&self, plan: &Plan) -> impl Future<Output = AdapterResult<bool>> + Send {
        ready(self.ledger().and_then(|mut ledger| {
            let row = ledger.entry(plan)?;
            Ok(plan.revocation().is_some()
                && plan.method() == Method::Post
                && self.allows(plan)
                && row.phase == Phase::Admitted
                && row.same_revocation(plan)
                && ledger.check_revocation(plan).is_ok())
        }))
    }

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

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        ready(self.shared_budget(plan))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let mut pending = Some(request);
        poll_fn(move |cx| match self.try_debit(&mut pending) {
            Ok(None) => {
                // Both locks cover only short, synchronous journal sections. Yield to
                // the executor and the commit timer before sampling the host again.
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Ok(Some(decision)) => Poll::Ready(Ok(decision)),
            Err(error) => Poll::Ready(Err(error)),
        })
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
