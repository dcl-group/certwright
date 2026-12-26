//! Single-use authority at the application journal boundary (design §§4.1 and 10.1).

use std::{
    fmt,
    future::Future,
    sync::{Arc, Weak},
    time::Duration,
};

use crate::{
    AccountClaim, AdapterError, AdapterResult, AttemptId, AttemptSummary, CancelSignal, Clock,
    CorrelationToken, Deadline, DeadlineError, Deferral, ExclusionWitness, FailureKind, HttpWrite,
    JournalId, Method, OperationContext, OperationId, PinBinding, PinIntent, Purpose, Receipt,
    Rejection, Scope, Target, TermsConsent, client::DirectoryGuard, clock::Time, nonce::Freshness,
};

// Never format a callback's target, correlation token, identity or scheduling policy.
macro_rules! redacted {
    ($name:ident $(<$lt:lifetime>)?) => {
        impl fmt::Debug for $name $(<$lt>)? {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

/// How long a successfully acknowledged transaction survives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Durability {
    /// Process-local only. Automatic retry is disabled.
    Volatile,
    /// Survives process loss. All workers share the same authoritative ledger.
    Durable,
}

/// Coordination decision at settlement of one finalization attempt (design §10.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FinalizeRetry {
    /// Do not reserve a successor. Keep an unresolved submission fenced.
    NoReservation,
    /// Reserve exactly one successor of the same definitively rejected submission.
    Reserve,
}

/// Read-only status of a shared search or collection grant (design §§4.1 and 8.3).
/// No result creates a permit, changes a reservation or spends any credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BudgetStatus {
    /// The admitted parent still has credit. Dispatch must check again atomically.
    Available,
    /// The applicable HTTP, path, candidate, page or byte ceiling has been reached.
    Exhausted,
    /// Concurrent work temporarily holds the required credit or resource.
    Deferred(Deferral),
    /// The admitted resource or cursor is no longer current.
    Stale,
    /// The plan does not qualify for the grant.
    Denied,
}

/// Caller-owned authorization, accounting and recovery journal for a single client.
///
/// Every callback must return promptly and every future must be safe to drop. The client gives
/// each transaction its own commit timeout. A cooperative stop cannot interrupt a commit in
/// progress. Hard drop, timeout or process loss can lose its acknowledgment. Before authorizing
/// further work, fence stale workers and resolve uncertain transactions using the authenticated
/// journal. A durable adapter must commit before returning success. Never rely on async cleanup.
///
/// Keep checks and updates atomic across workers. IDs identify rows, never permission to send.
/// Preserve holds and debits on uncertain outcomes. Do not log targets or correlation tokens.
/// Use [`VolatileObserver`](crate::VolatileObserver) only for an isolated process.
pub trait Observer: Send + Sync {
    /// Returns the stable namespace of this journal without I/O.
    fn namespace(&self) -> JournalId;

    /// Declare a stable recovery guarantee without I/O.
    ///
    /// Opt in only if every successful callback commits to an authenticated, persistent
    /// journal before replying. A durable observer must record each rejection separately
    /// from cost settlement. An uncertain callback never authorizes an automatic retry.
    fn durability(&self) -> Durability {
        Durability::Volatile
    }

    /// Opt in only when the observer enforces resource bindings, order-wide finalization
    /// and challenge ownership, cumulative search and collection budgets and quarantine.
    /// Each worker must use the same authoritative records. See design §§7, 8 and 10.
    /// Existing account-only adapters refuse issuance by default.
    fn supports_issuance(&self) -> bool {
        false
    }

    /// Opt in only with authoritative issuing-account history and revocation approval.
    ///
    /// At admission and atomically with every dispatch, including nonce acquisitions,
    /// compare [the intent](Plan::revocation) with the current authorization, inventory
    /// role, account status and authenticated issuance. Keep an unresolved revocation
    /// blocked across operations until the caller reconciles it (design §§9.3 and 10.3).
    fn supports_revocation(&self) -> bool {
        false
    }

    /// Check the admitted signed parent's current revocation or retired refresh approval.
    ///
    /// This cancellable inquiry never grants a permit or spends credit. Compare the exact
    /// operation, generation, account, role, issuance, digest, purpose, target and reason.
    /// The client rechecks before nonce acquisition, signing and dispatch. A true result
    /// never replaces the atomic authorization in [dispatch](Self::dispatch).
    ///
    /// # Errors
    ///
    /// Return false for a definitive denial, including missing approval. Return an error
    /// for an unavailable or uncertain decision. The default refuses both operations.
    fn check_revocation(&self, _plan: &Plan) -> impl Future<Output = AdapterResult<bool>> + Send {
        std::future::ready(Ok(false))
    }

    /// Recheck the shared budget of an admitted signed parent without mutating it.
    ///
    /// The client calls this for a page, candidate or download before nonce child
    /// allocation and before each signature, including a retry. Check the original
    /// plan and all earlier debits and reservations in the same journal. This
    /// cancellable read can be dropped on a stop or permit expiry. It cannot replace
    /// the atomic checks in [dispatch](Self::dispatch).
    ///
    /// # Errors
    ///
    /// Report unavailable or uncertain state as an error. Return a specific
    /// [status](BudgetStatus) for a conclusive decision. The default denies shared work.
    fn check_budget(
        &self,
        _plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        std::future::ready(Ok(BudgetStatus::Denied))
    }

    /// Close only the unconsumed reservation of this exact rejected predecessor.
    ///
    /// Serialize with successor allocation and admission. Recover any successor by the
    /// journal binding. An admitted successor owns its own fence. Repeating closure must
    /// not clear that fence or permit another allocation (design §10.1).
    ///
    /// # Errors
    ///
    /// A durable issuance adapter must implement this transaction. Refuse on uncertain
    /// successor dispatch or unproven pin cleanup and block the order until reconciliation.
    fn close_finalization_retry(
        &self,
        _predecessor: &PinBinding,
    ) -> impl Future<Output = AdapterResult<()>> + Send {
        std::future::ready(Err(AdapterError::PolicyDenied))
    }

    /// Reserve a fresh, never reused attempt ID in this namespace without spending HTTP credit.
    ///
    /// # Errors
    ///
    /// Use [`AdapterError::PolicyDenied`] or [`AdapterError::BudgetExhausted`] only for a
    /// conclusive refusal before reservation. All other errors are treated as uncertain.
    /// Locate a lost acknowledgment by operation ID.
    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send;

    /// Bind one attempt to its exact plan. A grant reserves neither a slot nor final credit.
    ///
    /// # Errors
    ///
    /// Return an error if admission is uncertain. Use [`Admission::Deny`] or [`Admission::Defer`]
    /// for a policy decision. The client closes any unspent allocation on cooperative exit.
    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send;

    /// Consume the permit in a single transaction. Compare the entire plan and current generation,
    /// holds and budgets. Debit once and store the byte grant only on [`Dispatch::Recorded`].
    /// Otherwise fence this attempt without a debit. Return the decision after commit.
    ///
    /// # Errors
    ///
    /// An error or lost acknowledgment leaves the transaction uncertain. No transport may start.
    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send;

    /// Fence this allocation and any outstanding admission before acknowledging no dispatch.
    ///
    /// # Errors
    ///
    /// Refuse if a dispatch may already exist or the fence cannot be established.
    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send;

    /// Commit an observed fact. On either kind of head, apply holds for 429 and 503. On
    /// [`ObservationKind::BodyLimit`], merge the hold even for another status. Never shorten a
    /// hold. Block unusable advice or use a positive caller-supplied fallback. Commit a
    /// definitive [rejection](ObservationKind::Rejected) even without a replacement nonce.
    /// Suspend use of a [conflicting order](Observation::conflicting_order_location) or
    /// [challenge](Observation::conflicting_challenge) in the same header transaction.
    /// Never record the raw nonce or launch a retry
    /// from this callback.
    ///
    /// # Errors
    ///
    /// An error blocks body access and further progress pending reconciliation. Settlement
    /// still accounts for the dispatch and cannot replace a missing observation.
    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send;

    /// Settle one recorded dispatch, preserving its debit and any outstanding uncertainty.
    /// Only a committed settlement can prove no transport handoff after dispatch.
    /// Apply [the retry decision](Settlement::finalize_retry) atomically. Never reopen
    /// a consumed reservation on a repeated settlement.
    ///
    /// # Errors
    ///
    /// Reject inconsistent evidence. Recover lost acknowledgments by the full attempt identity
    /// before allowing more work. Never count the same usage twice.
    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send;
}

/// How the journal should relate a fresh attempt to earlier work in the same operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttemptOrigin {
    /// An independent operation or the first signed submission.
    #[default]
    Initial,
    /// An unsigned nonce acquisition for an admitted parent. No pin transfers to this attempt.
    NonceFor(AttemptId),
    /// A signed successor of a definitively rejected attempt in this journal.
    RetryOf(AttemptId),
}

/// One request for a journal-local attempt. The client checks the returned allocation even when
/// two concurrent operations happen to use identical identifiers.
///
/// ```compile_fail
/// use certwright::{AllocationRequest, AttemptId};
/// fn reuse(request: AllocationRequest<'_>, id: AttemptId) {
///     let _first = request.allocated(id);
///     let _second = request.allocated(id);
/// }
/// ```
pub struct AllocationRequest<'a> {
    pub(super) journal: JournalId,
    pub(super) op: &'a OperationContext<'a>,
    pub(super) key: &'a Arc<()>,
    pub(super) origin: AttemptOrigin,
    pub(super) pin: Option<&'a PinIntent>,
}

redacted!(AllocationRequest<'_>);

impl AllocationRequest<'_> {
    /// The namespace to which the new attempt must belong.
    #[must_use]
    pub fn journal(&self) -> JournalId {
        self.journal
    }

    /// Caller-supplied intent, also used to locate a lost allocation reply.
    #[must_use]
    pub fn operation(&self) -> OperationId {
        self.op.operation
    }

    /// Exact provider, policy generation and directory.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        self.op.scope
    }

    /// Original HTTP budget for this operation. Allocation spends none of it.
    #[must_use]
    pub fn attempt_limit(&self) -> u32 {
        self.op.attempt_limit
    }

    /// Parent or predecessor in the current operation, when present.
    #[must_use]
    pub fn origin(&self) -> AttemptOrigin {
        self.origin
    }

    /// The authorized key reservation to store atomically with allocation.
    /// No nonce child can receive its parent's binding.
    #[must_use]
    pub fn pin_intent(&self) -> Option<&PinIntent> {
        self.pin
    }

    /// Bind the reserved attempt ID to this request exactly once.
    /// Persist the resulting [binding](Allocation::binding) before returning the allocation.
    #[must_use]
    pub fn allocated(self, attempt: AttemptId) -> Allocation {
        Allocation {
            key: Arc::downgrade(self.key),
            attempt,
            binding: self
                .pin
                .cloned()
                .map(|intent| PinBinding::new(self.journal, attempt, intent)),
        }
    }
}

/// A journal's acknowledgment of one allocation. It cannot authorize transport.
pub struct Allocation {
    pub(super) key: Weak<()>,
    pub(super) attempt: AttemptId,
    pub(super) binding: Option<PinBinding>,
}

redacted!(Allocation);

impl Allocation {
    /// Exact journal, attempt and intent association to commit for a pinned operation.
    #[must_use]
    pub fn binding(&self) -> Option<&PinBinding> {
        self.binding.as_ref()
    }
}

/// The complete immutable binding for a planned exchange. Contains no request payload.
pub struct Plan {
    pub(super) key: Arc<()>,
    pub(super) journal: JournalId,
    pub(super) attempt: AttemptId,
    pub(super) origin: AttemptOrigin,
    pub(super) directory: Option<DirectoryGuard>,
    pub(super) claim: Option<AccountClaim>,
    pub(super) account_url: Option<Target>,
    pub(super) consent: Option<TermsConsent>,
    pub(super) issuance: Option<Arc<crate::order::IssuePlan>>,
    pub(super) revocation: Option<Arc<crate::RevocationIntent>>,
    pub(super) external: bool,
    pub(super) binding: Option<PinBinding>,
    pub(super) operation: OperationId,
    pub(super) scope: Scope,
    pub(super) correlation: CorrelationToken,
    pub(super) deadline: Deadline,
    pub(super) purpose: Purpose,
    pub(super) method: Method,
    pub(super) target: Target,
    pub(super) attempt_limit: u32,
    pub(super) body_limit: usize,
}

redacted!(Plan);

impl Plan {
    /// Issuing journal, required with the attempt ID for recovery.
    #[must_use]
    pub fn journal(&self) -> JournalId {
        self.journal
    }

    /// The logical intent to charge on dispatch.
    #[must_use]
    pub fn operation(&self) -> OperationId {
        self.operation
    }

    /// The unique ID allocated to this exchange within its journal.
    #[must_use]
    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// Relationship to a waiting signed request or a rejected predecessor.
    #[must_use]
    pub fn origin(&self) -> AttemptOrigin {
        self.origin
    }

    /// Typed operation and original comparison fields for a signed issuance attempt.
    /// Never treat a nonce exchange as a submission. It has only the parent attempt ID.
    #[must_use]
    pub fn issuance(&self) -> Option<&crate::Issuance> {
        if matches!(self.origin(), AttemptOrigin::NonceFor(_)) {
            return None;
        }
        self.issuance.as_ref().map(|plan| &plan.action)
    }

    // RFC 8555 §7.4 and design §3.2. A 200 echo is optional. Only compare a single
    // usable Location on a bound operation. A listing hit has no order authority.
    pub(super) fn conflicting_order_location(
        &self,
        receipt: &Receipt,
    ) -> Option<crate::ObservationId> {
        let Receipt::Headers(head) = receipt else {
            return None;
        };
        let order = match self.issuance()? {
            crate::Issuance::ReadOrder(reference) => reference,
            crate::Issuance::Finalize { order, .. } => order.observation().reference(),
            _ => return None,
        };
        (head.status() == 200 && head.info().location_target()? != order.url())
            .then(|| order.intent().creation())
    }

    pub(super) fn conflicting_challenge(
        &self,
        receipt: &Receipt,
    ) -> Option<(&crate::ChallengeRef, FailureKind)> {
        let Receipt::Headers(head) = receipt else {
            return None;
        };
        let reference = match self.issuance()? {
            crate::Issuance::ReadChallenge(reference) => reference.as_ref(),
            crate::Issuance::Acknowledge(proof) => proof.challenge(),
            _ => return None,
        };
        (head.status() == 200).then_some(())?;
        reference
            .header_conflict(head.info())
            .map(|kind| (reference, kind))
    }

    /// Issuing-account revocation or retired refresh intent, also on its nonce children.
    /// On a child, compare the admitted parent by ID and revalidate the parent's authority.
    /// Never treat the child as signed work or transfer a permit (design §§4.1 and 9.3).
    #[must_use]
    pub fn revocation(&self) -> Option<&crate::RevocationIntent> {
        self.revocation.as_deref()
    }

    /// Shared search grant for a page, a read-only candidate or an auxiliary nonce exchange.
    /// Check the full page or candidate binding on the signed parent before granting its permit.
    #[must_use]
    pub fn listing(&self) -> Option<&crate::ListingBudget> {
        match &self.issuance.as_ref()?.action {
            crate::Issuance::ListOrders(page) => Some(page.before().budget()),
            crate::Issuance::InspectOrder(candidate) => Some(candidate.source().budget()),
            _ => None,
        }
    }

    /// Parent collection for a signed download or its HEAD/GET nonce exchange.
    /// Use the actual method and purpose on this plan for path and byte accounting.
    /// For [alternate paths](crate::Download::path), compare the original approved
    /// edge, completed source and primary against the protected collection. Serialize
    /// visits by exact destination, including across workers. Keep both incoming
    /// edges for a shared destination, with a single fetch and path slot. A response
    /// header or a byte settlement alone cannot establish a completed source.
    #[must_use]
    pub fn download(&self) -> Option<&crate::Download> {
        match &self.issuance.as_ref()?.action {
            crate::Issuance::Download(request) => Some(request),
            _ => None,
        }
    }

    pub(super) fn approval(&self) -> Option<&crate::EligiblePredecessor> {
        self.directory.as_ref()?.predecessor.as_ref()
    }

    /// The certificate selected for an ARI check or an explicit replacement request.
    ///
    /// Recheck the approved issuer, expiration and current replacement state in the
    /// authoritative inventory at admission and dispatch. A nonce child carries its parent ID.
    #[must_use]
    pub fn predecessor(&self) -> Option<&crate::Predecessor> {
        if matches!(self.origin(), AttemptOrigin::NonceFor(_)) {
            return None;
        }
        self.approval().map(crate::EligiblePredecessor::certificate)
    }

    /// The upper bound on this resource's UTC lifetime, if any. Apply independent local
    /// and stored deadlines at both admission and dispatch, including on nonce children.
    #[must_use]
    pub fn expires_at(&self) -> Option<std::time::SystemTime> {
        self.issuance
            .as_ref()
            .and_then(|plan| plan.expires)
            .or_else(|| self.approval().map(|p| p.certificate().expires()))
    }

    /// Executable endpoint revision used to select this target, absent for discovery.
    #[must_use]
    pub fn endpoint_revision(&self) -> Option<u64> {
        self.directory.as_ref().map(|guard| guard.revision)
    }

    /// Owner of the account key for a signed request. Protect the record from disclosure.
    #[must_use]
    pub fn claim(&self) -> Option<&AccountClaim> {
        self.claim.as_ref()
    }

    /// Exact protected account URL for a bound account. A JWK request has none.
    #[must_use]
    pub fn account_url(&self) -> Option<&Target> {
        self.account_url.as_ref()
    }

    /// The original allocation association for registration or finalization only.
    #[must_use]
    pub fn binding(&self) -> Option<&PinBinding> {
        self.binding.as_ref()
    }

    /// Local approval for advertised terms on a registration. Compare this with the
    /// authoritative revision and current operator decision in the dispatch transaction.
    /// No approval is implied by an absent receipt.
    #[must_use]
    pub fn terms_consent(&self) -> Option<&TermsConsent> {
        self.consent.as_ref()
    }

    /// Whether this registration uses the external credential bound to the operation.
    /// The host revalidates the original protected credential reference and its eligibility
    /// at dispatch. A nonce child carries no credential and must recheck its parent.
    #[must_use]
    pub fn uses_external_binding(&self) -> bool {
        self.external
    }

    /// The provider, generation and directory to revalidate.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The protected application correlation value. Keep it out of routine logs.
    #[must_use]
    pub fn correlation(&self) -> &CorrelationToken {
        &self.correlation
    }

    /// Operation deadline in the issuing client's clock domain. Never persist its ticks.
    #[must_use]
    pub fn deadline(&self) -> &Deadline {
        &self.deadline
    }

    /// Resource class for routing. For [TLS probes](Method::TlsProbe), this selects
    /// the authorized route without requesting or changing the resource.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// The only action allowed by this plan. A [TLS probe](Method::TlsProbe)
    /// consumes an attempt with zero body credit and has no HTTP method.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// Exact authorized target. Protect this URL in storage and diagnostics.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Upper bound on dispatches for this intent across workers.
    #[must_use]
    pub fn attempt_limit(&self) -> u32 {
        self.attempt_limit
    }

    /// Purpose-specific response ceiling before any narrower dispatch grant.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.body_limit
    }

    pub(super) fn matches(&self, key: &Weak<()>) -> bool {
        Weak::ptr_eq(&Arc::downgrade(&self.key), key)
    }
}

// Erase only the clock type at the public adapter boundary. The observer never supplies a tick
// or a foreign clock for permit validity. The volatile journal checks its domain before using
// in-process hold deadlines, even if its first operation has long since expired.
pub(super) trait PermitClock: Sync {
    fn cap_permit(&self, deadline: &Deadline, lifetime: Duration) -> AdapterResult<Deadline>;
    fn now_in(&self, domain: &Deadline) -> AdapterResult<Duration>;
    fn utc(&self) -> std::time::SystemTime;
}

impl<C: Clock> PermitClock for Time<C> {
    fn cap_permit(&self, deadline: &Deadline, lifetime: Duration) -> AdapterResult<Deadline> {
        self.cap(deadline, lifetime).map_err(|error| match error {
            DeadlineError::Expired => AdapterError::Deadline,
            _ => AdapterError::PolicyDenied,
        })
    }

    fn utc(&self) -> std::time::SystemTime {
        self.clock().utc()
    }

    fn now_in(&self, domain: &Deadline) -> AdapterResult<Duration> {
        self.sample_in(domain)
            .map_err(|_| AdapterError::PolicyDenied)
    }
}

/// One admission decision for a live operation. Consuming the request prevents a second grant.
///
/// ```compile_fail
/// use certwright::AdmissionRequest;
/// fn duplicate(request: AdmissionRequest<'_>) {
///     let _first = request.grant();
///     let _second = request.grant();
/// }
/// ```
pub struct AdmissionRequest<'a> {
    pub(super) plan: &'a Plan,
    pub(super) time: &'a dyn PermitClock,
}

redacted!(AdmissionRequest<'_>);

impl<'a> AdmissionRequest<'a> {
    /// Immutable attempt and resource binding to record at admission.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        self.plan
    }

    /// Grant one use, expiring at the operation deadline.
    #[must_use]
    pub fn grant(self) -> Admission<'a> {
        let expiry = self.plan.deadline.clone();
        Admission::Grant(Permit {
            request: self,
            expiry,
        })
    }

    /// Grant one use for a positive lifetime starting now on the client's monotonic clock.
    /// Cap it at the operation deadline, including when a later expiry would overflow the clock.
    /// Time spent waiting for acknowledgment counts toward this lifetime.
    ///
    /// # Errors
    ///
    /// Rejects a zero lifetime or an already elapsed operation deadline.
    pub fn grant_for(self, lifetime: Duration) -> AdapterResult<Admission<'a>> {
        let expiry = self.time.cap_permit(self.plan.deadline(), lifetime)?;
        Ok(Admission::Grant(Permit {
            request: self,
            expiry,
        }))
    }
}

/// Admission alone spends no credit and never permits a network operation.
#[derive(Debug)]
#[non_exhaustive]
pub enum Admission<'a> {
    /// One permit tied to this live operation.
    Grant(Permit<'a>),
    /// Reject this allocation permanently.
    Deny,
    /// No remaining HTTP attempts, pages, candidate slots, paths or unspent bytes.
    /// Temporarily reserved bytes alone require deferral.
    BudgetExhausted,
    /// The resource expired before the permit could be issued.
    Expired,
    /// A later decision requires a fresh allocation.
    Defer(Deferral),
}

/// The single-use approval consumed by a [`DispatchRequest`]. It cannot outlive the operation.
///
/// ```compile_fail
/// use certwright::Permit;
/// fn forged<'a>() -> Permit<'a> { Permit {} }
/// ```
///
/// ```compile_fail
/// use certwright::Permit;
/// fn retain(grant: Permit<'_>) -> Permit<'static> { grant }
/// ```
///
/// ```compile_fail
/// use certwright::{Admission, Permit};
/// fn reuse(grant: Permit<'_>) {
///     let _first = Admission::Grant(grant);
///     let _second = Admission::Grant(grant);
/// }
/// ```
pub struct Permit<'a> {
    pub(super) request: AdmissionRequest<'a>,
    pub(super) expiry: Deadline,
}

redacted!(Permit<'_>);

/// A permit consumed at the journal transaction boundary. Every decision consumes this request.
///
/// ```compile_fail
/// use certwright::DispatchRequest;
/// fn debit_twice(request: DispatchRequest<'_>) {
///     let _first = request.record(128);
///     let _again = request.record(128);
/// }
/// ```
pub struct DispatchRequest<'a> {
    pub(super) permit: Permit<'a>,
    pub(super) stop: &'a dyn CancelSignal,
    pub(super) live: &'a Arc<()>,
    pub(super) witness: Option<&'a ExclusionWitness>,
    pub(super) input_nonce: Option<Freshness>,
}

redacted!(DispatchRequest<'_>);

// A single sample shared by the operation, permit, nonce and volatile hold checks.
// Keep construction private. An observer cannot supply its own clock or stop state.
pub(super) struct DispatchTime {
    pub(super) now: Duration,
    refusal: Option<FailureKind>,
}

impl DispatchTime {
    pub(super) fn live(&self) -> bool {
        self.refusal.is_none()
    }
}

impl DispatchRequest<'_> {
    /// Compare the full binding against the active admission inside the dispatch transaction.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        self.permit.request.plan
    }

    /// Check this witness and its matching binding in the dispatch transaction.
    /// An auxiliary nonce request carries no witness, even if its parent has one.
    #[must_use]
    pub fn witness(&self) -> Option<&ExclusionWitness> {
        self.witness
    }

    /// Decide whether to debit after revalidating policy, credit and the stored admission.
    ///
    /// Call this inside the transaction, before recording the debit. The decision checks
    /// cancellation, permit expiration and signed nonce age before narrowing the allowance
    /// to the plan's ceiling. A zero grant for a request expecting a body yields an unsent
    /// budget refusal. Commit the chosen branch before returning it, even if a stop arrives
    /// after the decision.
    #[must_use]
    pub fn record(self, allowance: usize) -> Dispatch {
        let Ok(sample) = self.sample(self.plan().deadline()) else {
            return self.deny();
        };
        self.record_at(allowance, &sample)
    }

    pub(super) fn sample(&self, domain: &Deadline) -> AdapterResult<DispatchTime> {
        let cancelled = self.stop.is_cancelled();
        let window = self.plan().expires_at().and_then(|end| {
            let now = self.permit.request.time.utc();
            if now >= end {
                return Some(FailureKind::Deadline);
            }
            #[cfg(feature = "mtc")]
            if let Some(poll) = self.plan().download().and_then(crate::Download::poll) {
                return poll.check_time(now).err();
            }
            None
        });
        let now = self.permit.request.time.now_in(domain)?;
        let refusal = if cancelled {
            Some(FailureKind::Cancelled)
        } else if self.plan().deadline().reached(now) {
            Some(FailureKind::Deadline)
        } else if window.is_some() {
            window
        } else if self.permit.expiry.reached(now) {
            Some(FailureKind::PermitExpired)
        } else {
            self.input_nonce
                .and_then(|validity| validity.check(now).err())
        };
        Ok(DispatchTime { now, refusal })
    }

    /// The built-in journal never waits for a lock with a live sample.
    pub(super) fn record_at(self, allowance: usize, sample: &DispatchTime) -> Dispatch {
        let plan = self.plan();
        if plan.binding() != self.witness().map(ExclusionWitness::binding) {
            return Dispatch::unsent(plan, FailureKind::Registry);
        }
        let limit = allowance.min(plan.body_limit);
        if plan
            .directory
            .as_ref()
            .is_some_and(|snapshot| !snapshot.live())
        {
            return Dispatch::unsent(plan, FailureKind::BindingMismatch);
        }
        if let Some(reason) = sample.refusal {
            return Dispatch::unsent(plan, reason);
        }
        if limit == 0 && plan.body_limit != 0 {
            return self.exhausted();
        }
        Dispatch::Recorded(DispatchReceipt {
            directory: plan.directory.clone(),
            key: Arc::downgrade(&plan.key),
            body_limit: limit,
        })
    }

    /// Fence the attempt because the binding or current policy no longer permits dispatch.
    #[must_use]
    pub fn deny(self) -> Dispatch {
        Dispatch::unsent(self.plan(), FailureKind::PolicyDenied)
    }

    /// Fence the attempt without a debit. A new attempt can be considered after the delay.
    #[must_use]
    pub fn defer(self, delay: Deferral) -> Dispatch {
        Dispatch::unsent(self.plan(), FailureKind::Deferred(delay))
    }

    /// Fence this attempt without spending additional credit.
    #[must_use]
    pub fn exhausted(self) -> Dispatch {
        Dispatch::unsent(self.plan(), FailureKind::BudgetExhausted)
    }
}

/// One atomic journal decision. An unsent or deferred attempt is permanently fenced.
#[derive(Debug)]
#[non_exhaustive]
pub enum Dispatch {
    /// Acknowledged debit and response allowance. The client still checks for a stop.
    Recorded(DispatchReceipt),
    /// No debit. Includes the refusal reason and its exact fence.
    Unsent(FailureKind, UnsentProof),
    /// No debit. A later admission needs a new attempt.
    Deferred(Deferral, UnsentProof),
}

impl Dispatch {
    pub(super) fn unsent(plan: &Plan, reason: FailureKind) -> Self {
        let proof = UnsentProof::new(plan, reason);
        if let FailureKind::Deferred(delay) = reason {
            Self::Deferred(delay, proof)
        } else {
            Self::Unsent(reason, proof)
        }
    }
}

/// Single-use dispatch acknowledgment. A receipt from another attempt cannot authorize a send.
///
/// ```compile_fail
/// use certwright::DispatchReceipt;
/// fn forged() -> DispatchReceipt { DispatchReceipt {} }
/// ```
///
/// ```compile_fail
/// use certwright::DispatchReceipt;
/// fn replay(receipt: DispatchReceipt) -> (DispatchReceipt, DispatchReceipt) {
///     (receipt, receipt)
/// }
/// ```
pub struct DispatchReceipt {
    directory: Option<DirectoryGuard>,
    pub(super) key: Weak<()>,
    body_limit: usize,
}

redacted!(DispatchReceipt);

impl DispatchReceipt {
    pub(crate) fn predecessor(&self) -> Option<&crate::EligiblePredecessor> {
        self.directory.as_ref()?.predecessor.as_ref()
    }

    pub(crate) fn check_endpoints(&self) -> Result<(), FailureKind> {
        if self.directory.as_ref().is_none_or(DirectoryGuard::live) {
            Ok(())
        } else {
            Err(FailureKind::BindingMismatch)
        }
    }

    /// Exact byte allowance the journal must record with the debit.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.body_limit
    }
}

/// Request to close one allocation before dispatch, including any outstanding admission.
pub struct CloseRequest<'a> {
    pub(super) plan: &'a Plan,
    pub(super) reason: FailureKind,
}

redacted!(CloseRequest<'_>);

impl CloseRequest<'_> {
    /// The binding to fence permanently.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        self.plan
    }

    /// Local reason this attempt stopped before dispatch.
    #[must_use]
    pub fn reason(&self) -> FailureKind {
        self.reason
    }

    /// Acknowledge the no-dispatch fence after checking the exact binding.
    #[must_use]
    pub fn closed(self) -> UnsentProof {
        UnsentProof::new(self.plan, self.reason)
    }
}

/// Confirmation that one exact attempt was fenced before dispatch. It confers no new permission.
pub struct UnsentProof {
    key: Weak<()>,
    reason: FailureKind,
}

redacted!(UnsentProof);

impl UnsentProof {
    fn new(plan: &Plan, reason: FailureKind) -> Self {
        Self {
            key: Arc::downgrade(&plan.key),
            reason,
        }
    }

    pub(super) fn matches(&self, plan: &Plan, reason: FailureKind) -> bool {
        plan.matches(&self.key) && self.reason == reason
    }
}

/// Information that must be committed independently of final accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ObservationKind {
    /// An accepted final head. Merge a 429 or 503 hold before allowing body access.
    Headers,
    /// A reliable final status with rejected framing. Apply the same header hold rule.
    FramingRefused,
    /// A complete, matching, top-level rate limit problem. Merge the original head's advice.
    BodyLimit,
    /// A complete, definitive refusal of this signed attempt. No replay authority.
    Rejected(Rejection),
    /// Invalidate the original creation before further reads (design §§3.2 and 10.3).
    /// The observing attempt may be a later order read or CSR submission.
    Quarantine(crate::ObservationId),
}

/// Bounded facts about one recorded dispatch. No response body or raw headers are exposed.
pub struct Observation<'a> {
    pub(super) plan: &'a Plan,
    pub(super) kind: ObservationKind,
    pub(super) receipt: &'a Receipt,
    pub(super) received: Duration,
}

redacted!(Observation<'_>);

impl Observation<'_> {
    /// The exact attempt for this event.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        self.plan
    }

    /// Distinguishes the body decision from the prior head event.
    #[must_use]
    pub fn kind(&self) -> ObservationKind {
        self.kind
    }

    /// Original creation affected by a different, usable Location at a bound 200 head.
    /// Suspend permissions derived from prior observations before acknowledging the head.
    /// Keep the original URL for a separately approved reconciliation read. Only a later
    /// [quarantine](ObservationKind::Quarantine) establishes a confirmed conflict.
    #[must_use]
    pub fn conflicting_order_location(&self) -> Option<crate::ObservationId> {
        if self.kind == ObservationKind::Headers {
            self.plan.conflicting_order_location(self.receipt)
        } else {
            None
        }
    }

    /// Authorization observation whose selected DNS-01 challenge has an ambiguous
    /// link list, a different up target or a conflicting Location on an accepted 200 head.
    /// Withdraw this selection before acknowledging the head. Never clear a trigger debit.
    #[must_use]
    pub fn conflicting_challenge(&self) -> Option<crate::ObservationId> {
        if self.kind != ObservationKind::Headers {
            return None;
        }
        let (challenge, _) = self.plan.conflicting_challenge(self.receipt)?;
        Some(challenge.authorization_observation().observed_by())
    }

    /// Observed head or refusal. A body hold refers to the same accepted head and timestamp.
    #[must_use]
    pub fn receipt(&self) -> &Receipt {
        self.receipt
    }
}

/// Final usage of one acknowledged dispatch. A failed observation remains unresolved even
/// when usage itself commits. Never refund a dispatch credit on any settlement.
pub struct Settlement<'a> {
    pub(super) plan: &'a Plan,
    // Only the isolated observer can project a late restriction into this
    // client's existing decision windows. No callback or public capability.
    pub(super) validations: &'a crate::validation::ValidationBook,
    pub(super) attempt: &'a AttemptSummary,
    pub(super) body_read_started: bool,
    pub(super) body_limit: usize,
    pub(super) failure: Option<FailureKind>,
}

redacted!(Settlement<'_>);

impl Settlement<'_> {
    /// Reserve one successor only when explicitly requested after a definitive rejection.
    #[must_use]
    pub const fn finalize_retry(&self) -> FinalizeRetry {
        self.attempt.finalize_retry
    }

    /// The same binding the observer recorded at admission and dispatch.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        self.plan
    }

    /// Facts known before this commit. Check [`AttemptSummary::handed_off`] to record no handoff.
    /// An absent byte count never proves that a partial read consumed zero bytes.
    #[must_use]
    pub fn attempt(&self) -> &AttemptSummary {
        self.attempt
    }

    /// The response allowance originally granted at dispatch.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.body_limit
    }

    /// Charge for a successful settlement (design §8.3). Only a proven no-handoff or
    /// complete delivery can return credit. An acknowledged bodyless head proves delivery
    /// of zero bytes. An unsettled attempt keeps its entire grant.
    #[must_use]
    pub fn body_charge(&self) -> usize {
        if self.attempt.handed_off() {
            self.attempt.body_bytes.unwrap_or(self.body_limit)
        } else {
            0
        }
    }

    /// Whether this attempt can conceal an unacknowledged hold.
    ///
    /// A proven [`HttpWrite::NotStarted`] rules out a hidden response even after transport
    /// handoff. This changes neither [the charge](Self::body_charge) nor mutation certainty.
    /// Commit the decision with this settlement before relying on it after a restart.
    ///
    /// Reconcile the journal, block the scope or apply a positive recovery deferral before
    /// further work. An interrupted read can hide a body-only rate limit. Do not fabricate
    /// a problem or infer a delay from unread bytes. A false result never waives a hold
    /// already required by a header or body observation.
    #[must_use]
    pub fn may_have_lost_hold(&self) -> bool {
        let attempt = self.attempt;
        if attempt.http_write() == HttpWrite::NotStarted {
            return false;
        }
        if !attempt.headers_recorded || self.failure == Some(FailureKind::Observer) {
            return true;
        }
        // RFC 8555 §6.6 and design §10.2. A 429 or 503 already required a header hold.
        // A stop can race the header commit before the first body poll. Once reading
        // starts, any failure before complete delivery can conceal the same evidence.
        let interrupted = self.body_read_started
            || matches!(
                self.failure,
                Some(FailureKind::Cancelled | FailureKind::Deadline)
            );
        interrupted
            && self.plan.method() != Method::Head
            && attempt.body_bytes.is_none()
            && matches!(attempt.metadata.as_ref(), Some(Receipt::Headers(head))
                if (400..=599).contains(&head.status())
                && !matches!(head.status(), 429 | 503)
                && head.info().accepts_problem())
    }

    /// Why this exchange stopped, if known before settlement began.
    ///
    /// A lookup miss settles with [`FailureKind::Acme`]. After acknowledgment,
    /// [`Client::lookup_account`](crate::Client::lookup_account) may interpret that specific
    /// problem as [`AccountLookup::Absent`](crate::AccountLookup::Absent).
    #[must_use]
    pub fn failure(&self) -> Option<FailureKind> {
        self.failure
    }
}
