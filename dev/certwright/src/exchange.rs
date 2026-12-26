//! One admission, one debit, one handoff. No exchange can re-enter the send path.

use std::{
    future::Future,
    sync::{Arc, Weak},
    time::Duration,
};

use crate::{
    AdapterError, AdapterResult, AttemptSummary, BodyLimits, Certainty, Client, Clock,
    ContentCoding, Deadline, DirectoryData, Evidence, ExclusionWitness, FailureKind, HttpWrite,
    Method, Observed, OperationContext, OperatorAction, Outcome, PinBinding, Purpose, Receipt,
    ReceiptMetadata, Rejection, RejectionEvidence, ReleaseProof, Stage, Transport,
    nonce::{Freshness, Nonce, Session},
    protocol,
    transport::{self, Opened, RequestSpec},
};

mod authority;
#[cfg(feature = "https")]
mod probe;
mod reservation;
pub(crate) mod signed;
mod slots;
mod volatile;

pub use authority::*;
pub(crate) use slots::Slots;
pub use volatile::VolatileObserver;

use self::{reservation::Conditions, slots::Slot};

pub(crate) async fn directory<T: Transport, O: Observer, C: Clock, K: Send + Sync>(
    client: &Client<T, O, C, K>,
    op: &OperationContext<'_>,
) -> Outcome<DirectoryData> {
    // RFC 8555 §§6.3 and 7.1.1. Discovery is a single unsigned GET with no payload.
    let spec = RequestSpec {
        method: Method::Get,
        purpose: Purpose::Directory,
        target: op.scope.directory().target(),
        payload: &[],
        body_limit: client.limits.directory_body_bytes(),
    };
    execute(
        client,
        op,
        spec,
        Conditions::default(),
        Certainty::NotApplicable,
        |bytes| protocol::directory(bytes, &client.routing, &client.limits),
    )
    .await
}

pub(crate) async fn renewal<T: Transport, O: Observer, C: Clock, K: Send + Sync>(
    client: &Client<T, O, C, K>,
    op: &OperationContext<'_>,
    directory: &crate::DirectorySnapshot,
    predecessor: &crate::EligiblePredecessor,
    target: &crate::Target,
) -> Outcome<crate::RenewalInfo> {
    // RFC 9773 §4.1. No account authorization, signature or replay nonce for this GET.
    let spec = RequestSpec {
        method: Method::Get,
        purpose: Purpose::RenewalInfo,
        target,
        payload: &[],
        body_limit: client.limits.body_bytes(),
    };
    let conditions = Conditions {
        directory: Some(directory.clone()),
        renewal: Some(predecessor.clone()),
        ..Conditions::default()
    };
    execute(
        client,
        op,
        spec,
        conditions,
        Certainty::NotApplicable,
        |bytes| crate::ari::parse_renewal(bytes, &client.limits),
    )
    .await
}

struct Exchange<'a, T: Transport, O: Observer, C: Clock, K: Send + Sync> {
    client: &'a Client<T, O, C, K>,
    op: &'a OperationContext<'a>,
    plan: Plan,
}

// A success decoder can contribute checked facts before publication. It cannot
// modify the original receipt, dispatch, byte charge or operation certainty.
struct Response<'a> {
    #[cfg(feature = "mtc")]
    received: Duration,
    head: &'a ReceiptMetadata,
    body: &'a [u8],
    issuance: &'a mut crate::IssuanceEvidence,
    account_status: &'a mut Option<Arc<crate::AccountStatus>>,
}

// A valid resource can leave the mutation unconfirmed (design §§3.2 and 6.2).
// The observer needs that distinction before accepting the settlement.
pub(crate) struct Decoded<T> {
    pub(crate) value: T,
    pub(crate) confirms_effect: bool,
}

impl<T> Decoded<T> {
    pub(crate) fn confirmed(value: T) -> Self {
        Self {
            value,
            confirms_effect: true,
        }
    }
}

// The operation can have a definitive badNonce rejection but no credit left for
// another POST. Keep the two facts independent before any successor reservation.
struct Retry<'a, 'pool> {
    session: &'a mut Session<'pool>,
    has_credit: bool,
}

struct Attempt {
    summary: AttemptSummary,
    witness: Option<ExclusionWitness>,
    release: Option<ReleaseProof>,
    nonce: Option<(Nonce, Duration)>,
    input_nonce: Option<Freshness>,
    replacement_reserved: bool,
    body_read_started: bool,
    fence_failed: bool,
}

impl Attempt {
    fn new(plan: &Plan, effect: Certainty) -> Self {
        Self {
            summary: AttemptSummary::allocated(plan, effect),
            witness: None,
            release: None,
            nonce: None,
            input_nonce: None,
            replacement_reserved: false,
            body_read_started: false,
            fence_failed: false,
        }
    }

    // RFC 8555 §6.5 and design §5.2. An acknowledged rejection is independent of
    // replacement quality. Keep an eligible nonce exclusive across settlement and cleanup.
    fn reserve_replacement(
        &mut self,
        session: &mut Session<'_>,
        has_credit: bool,
        now: Duration,
    ) -> Result<(), FailureKind> {
        if self
            .summary
            .rejection
            .is_some_and(|fact| fact.reason == Rejection::BadNonce && fact.acknowledged)
            && let Some((value, received)) = self.nonce.take()
        {
            match session.reserve_for_post(value, received, now, has_credit) {
                Ok(()) => self.replacement_reserved = true,
                Err(FailureKind::InvalidResponse) => {}
                Err(kind) => return Err(kind),
            }
        }
        Ok(())
    }

    fn fenced(&mut self, plan: &Plan) {
        self.release = plan.binding().cloned().map(ReleaseProof::fenced);
    }

    fn settled(&mut self, plan: &Plan) {
        self.summary.settled = true;
        if !self.summary.handed_off() && self.summary.effect == Certainty::Unknown {
            self.summary.effect = Certainty::Unsent;
        }
        // Cost accounting does not resolve an uncertain effect or an unacknowledged refusal.
        let terminal = match self.summary.effect {
            Certainty::Unsent | Certainty::Confirmed => true,
            Certainty::Rejected => self.summary.rejection.is_some_and(|r| r.acknowledged),
            Certainty::Unknown | Certainty::NotApplicable => false,
        };
        if terminal {
            self.release = plan.binding().cloned().map(ReleaseProof::settled);
        }
    }
}

async fn execute<T: Transport, O: Observer, C: Clock, K: Send + Sync, R: Send>(
    client: &Client<T, O, C, K>,
    op: &OperationContext<'_>,
    spec: RequestSpec<'_>,
    conditions: Conditions,
    effect: Certainty,
    decode: impl FnOnce(&[u8]) -> Result<R, FailureKind> + Send,
) -> Outcome<R> {
    let (exchange, evidence) = single(client, op, &spec, conditions, effect).await?;
    let mut attempt = Attempt::new(&exchange.plan, effect);
    let result = exchange.run(&mut attempt, spec.payload, decode).await;
    exchange.finish(evidence, attempt, result)
}

// An unsigned operation has exactly one attempt. A TLS check uses the same
// evidence and journal boundaries without entering any HTTP response decoder.
async fn single<'a, T: Transport, O: Observer, C: Clock, K: Send + Sync>(
    client: &'a Client<T, O, C, K>,
    op: &'a OperationContext<'a>,
    spec: &RequestSpec<'_>,
    conditions: Conditions,
    effect: Certainty,
) -> Result<(Exchange<'a, T, O, C, K>, Evidence), crate::Failure> {
    let mut evidence = Evidence::local(op);
    let exchange = match Exchange::allocate(client, op, spec, conditions).await {
        Ok(exchange) => exchange,
        Err(kind) => {
            evidence.sample_stop(op);
            let mut failure = evidence.failure(kind);
            failure.effect = effect;
            return Err(failure);
        }
    };
    let plan = &exchange.plan;
    evidence.journal = Some(plan.journal());
    evidence.decisive = Some(plan.attempt());
    Ok((exchange, evidence))
}

impl<'a, T: Transport, O: Observer, C: Clock, K: Send + Sync> Exchange<'a, T, O, C, K> {
    fn finish<R>(
        &self,
        mut evidence: Evidence,
        attempt: Attempt,
        result: Result<R, FailureKind>,
    ) -> Outcome<R> {
        evidence.attempts.push(attempt.summary);
        // Returning the slot can synchronously wake a waiter after settlement.
        // The stop callback can itself overlap a clock or inventory update.
        // Sample it once, before the final time and authority checks.
        evidence.sample_stop(self.op);
        let result = result.and_then(|value| {
            if evidence.cancellation_requested {
                return Err(FailureKind::Cancelled);
            }
            self.client
                .time
                .remaining(self.plan.deadline())
                .map_err(|error| error.failure_kind())?;
            // RFC 9773 §4.3. A validated window can outlive its approval.
            if let Some(approval) = self.plan.approval() {
                approval.check(self.client.time.clock().utc())?;
            }
            if self
                .plan
                .directory
                .as_ref()
                .is_some_and(|guard| !guard.live())
            {
                return Err(FailureKind::BindingMismatch);
            }
            Ok(value)
        });
        match result {
            Ok(value) => Ok(Observed { value, evidence }),
            Err(kind) => Err(evidence.failure(kind)),
        }
    }

    // Keep parent and auxiliary requests bound to the same selection and withdrawal handles.
    fn directory_guard(
        client: &Client<T, O, C, K>,
        conditions: &mut Conditions,
    ) -> Result<Option<crate::client::DirectoryGuard>, FailureKind> {
        let Some(selected) = &conditions.directory else {
            return Ok(None);
        };
        let current = client.current_for(selected)?;
        let strict = conditions.registration
            || conditions.nonce_for_registration
            || conditions
                .issuance
                .as_ref()
                .is_some_and(|p| p.action.strict_directory());
        if strict && (!current.same_observation(selected) || !current.guard(true).live()) {
            return Err(FailureKind::BindingMismatch);
        }
        let mut guard = selected.guard(strict);
        guard.account = conditions.account_guard.take();
        guard.mutation = conditions.mutation_guard.take();
        guard.order = conditions.issuance.as_ref().and_then(|p| p.guard.clone());
        guard.predecessor = conditions
            .renewal
            .take()
            .or_else(|| conditions.issuance.as_ref()?.action.predecessor().cloned());
        if !guard.live() {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(Some(guard))
    }

    async fn allocate(
        client: &'a Client<T, O, C, K>,
        op: &'a OperationContext<'a>,
        spec: &RequestSpec<'_>,
        mut conditions: Conditions,
    ) -> Result<Self, FailureKind> {
        client.time.check(&op.deadline, op.cancellation)?;
        let directory = Self::directory_guard(client, &mut conditions)?;
        let pin = conditions.intent(op, spec)?;
        let journal = client.observer.namespace();
        if conditions
            .claim
            .as_ref()
            .is_some_and(|claim| claim.registry().as_bytes() == journal.as_bytes())
        {
            return Err(FailureKind::Registry);
        }
        let key = Arc::new(());
        let request = AllocationRequest {
            journal,
            op,
            key: &key,
            origin: conditions.origin,
            pin: pin.as_ref(),
        };
        let allocation = client
            .time
            .commit(op.commit_timeout, async {
                client.observer.allocate(request).await
            })
            .await
            .map_err(|_| FailureKind::Observer)?;
        if client.observer.namespace() != journal {
            return Err(FailureKind::Observer);
        }
        let allocation = allocation.map_err(|error| {
            let reason = match error {
                AdapterError::PolicyDenied => FailureKind::PolicyDenied,
                AdapterError::BudgetExhausted => FailureKind::BudgetExhausted,
                _ => return FailureKind::Observer,
            };
            // Only a conclusive refusal can yield to a stop racing this commit.
            client
                .time
                .check(&op.deadline, op.cancellation)
                .err()
                .unwrap_or(reason)
        })?;
        let binding = pin.map(|intent| PinBinding::new(journal, allocation.attempt, intent));
        if !Weak::ptr_eq(&allocation.key, &Arc::downgrade(&key)) || allocation.binding != binding {
            return Err(FailureKind::Observer);
        }
        let body_limit = match conditions.issuance.as_ref().map(|plan| &plan.action) {
            Some(crate::Issuance::Download(request)) => {
                spec.body_limit.min(request.budget().byte_limit())
            }
            _ => spec.body_limit,
        };
        let plan = Plan {
            key,
            journal,
            attempt: allocation.attempt,
            binding,
            origin: conditions.origin,
            directory,
            claim: conditions.claim,
            account_url: conditions.account_url,
            consent: conditions.consent,
            issuance: conditions.issuance,
            revocation: conditions.revocation,
            external: conditions.external,
            operation: op.operation,
            scope: op.scope.clone(),
            correlation: op.correlation.clone(),
            deadline: op.deadline.clone(),
            purpose: spec.purpose,
            method: spec.method,
            target: spec.target.clone(),
            attempt_limit: op.attempt_limit,
            body_limit,
        };
        Ok(Self { client, op, plan })
    }

    fn check(&self) -> Result<(), FailureKind> {
        self.client
            .time
            .check(self.plan.deadline(), self.op.cancellation)
    }

    // Every call starts a separate timer. Delay even the construction of adapter futures until
    // inside it. Once a transaction starts, only its own timeout or hard drop can interrupt it.
    async fn commit<A>(
        &self,
        work: impl Future<Output = AdapterResult<A>> + Send,
    ) -> Result<A, FailureKind> {
        let observer = &self.client.observer;
        let result = self
            .client
            .time
            .commit(self.op.commit_timeout, async {
                if observer.namespace() != self.plan.journal() {
                    return Err(AdapterError::Failed);
                }
                work.await
            })
            .await
            .map_err(|_| FailureKind::Observer)?
            .map_err(|_| FailureKind::Observer)?;
        if observer.namespace() != self.plan.journal() {
            return Err(FailureKind::Observer);
        }
        Ok(result)
    }

    async fn admit(&self, summary: &mut AttemptSummary) -> Result<Permit<'_>, FailureKind> {
        self.check()?;
        if let Some(predecessor) = self.plan.approval() {
            predecessor.check(self.client.time.clock().utc())?;
        }
        let request = AdmissionRequest {
            plan: &self.plan,
            time: &self.client.time,
        };
        let admission = self
            .commit(async { self.client.observer.admit(request).await })
            .await?;
        let permit = match admission {
            Admission::Grant(permit) if Arc::ptr_eq(&permit.request.plan.key, &self.plan.key) => {
                permit
            }
            Admission::Grant(_) => return Err(FailureKind::Observer),
            Admission::Deny => return Err(FailureKind::PolicyDenied),
            Admission::BudgetExhausted => return Err(FailureKind::BudgetExhausted),
            Admission::Expired => return Err(FailureKind::Deadline),
            Admission::Defer(delay) => return Err(FailureKind::Deferred(delay)),
        };
        summary.stage = Stage::Admitted;
        // A nonce child may need the only slot while its parent holds this permit.
        Ok(permit)
    }

    async fn slot(&self, permit: &Permit<'_>) -> Result<Slot<'_>, FailureKind> {
        let slot = self
            .client
            .time
            .wait(
                &permit.expiry,
                self.op.cancellation,
                self.client.slots.acquire(),
            )
            .await
            .map_err(|kind| self.permit_error(kind))??;
        self.client.check_transport()?;
        self.client
            .time
            .check(&permit.expiry, self.op.cancellation)
            .map_err(|kind| self.permit_error(kind))?;
        Ok(slot)
    }

    fn permit_error(&self, kind: FailureKind) -> FailureKind {
        if kind == FailureKind::Deadline {
            self.check().err().unwrap_or(FailureKind::PermitExpired)
        } else {
            kind
        }
    }

    async fn close(&self, attempt: &mut Attempt, reason: FailureKind) -> FailureKind {
        let request = CloseRequest {
            plan: &self.plan,
            reason,
        };
        let proof = self
            .commit(async { self.client.observer.close_unsent(request).await })
            .await;
        match proof {
            Ok(proof) if proof.matches(&self.plan, reason) => {
                attempt.fenced(&self.plan);
                if reason == FailureKind::Observer {
                    reason
                } else {
                    self.check().err().unwrap_or(reason)
                }
            }
            _ => {
                attempt.fence_failed = true;
                FailureKind::Observer
            }
        }
    }

    fn stopped<R>(&self, result: Result<R, FailureKind>) -> Result<R, FailureKind> {
        if matches!(result, Err(FailureKind::Observer)) {
            return result;
        }
        self.check()?;
        result
    }

    async fn dispatch(
        &self,
        permit: Permit<'_>,
        live: &Arc<()>,
        attempt: &mut Attempt,
    ) -> Result<DispatchReceipt, FailureKind> {
        let summary = &mut attempt.summary;
        let request = DispatchRequest {
            witness: attempt.witness.as_ref(),
            input_nonce: attempt.input_nonce,
            permit,
            stop: self.op.cancellation,
            live,
        };
        let before = summary.effect;
        // A lost acknowledgment can hide a debit. Only an authenticated unsent fence or
        // acknowledged no-handoff settlement can now rule out a mutation for recovery.
        if before == Certainty::Unsent {
            summary.effect = Certainty::Unknown;
        }
        let decision = self
            .commit(async { self.client.observer.dispatch(request).await })
            .await?;
        let (reason, proof) = match decision {
            Dispatch::Recorded(receipt) if self.plan.matches(&receipt.key) => {
                summary.stage = Stage::Dispatched;
                summary.body_grant = Some(receipt.body_limit());
                return Ok(receipt);
            }
            Dispatch::Recorded(_) => return Err(FailureKind::Observer),
            Dispatch::Deferred(delay, proof) => (FailureKind::Deferred(delay), proof),
            Dispatch::Unsent(reason, proof) => (reason, proof),
        };
        if !proof.matches(&self.plan, reason) {
            return Err(FailureKind::Observer);
        }
        summary.effect = before;
        attempt.fenced(&self.plan);
        self.stopped(Err(reason))
    }

    async fn run<R: Send>(
        &self,
        attempt: &mut Attempt,
        payload: &[u8],
        decode: impl FnOnce(&[u8]) -> Result<R, FailureKind> + Send,
    ) -> Result<R, FailureKind> {
        let permit = match self.admit(&mut attempt.summary).await {
            Ok(permit) => permit,
            Err(reason) => return Err(self.close(attempt, reason).await),
        };
        self.send(permit, attempt, payload, |_, bytes| decode(bytes))
            .await
    }

    async fn send<R: Send>(
        &self,
        permit: Permit<'_>,
        attempt: &mut Attempt,
        payload: &[u8],
        decode: impl FnOnce(&ReceiptMetadata, &[u8]) -> Result<R, FailureKind> + Send,
    ) -> Result<R, FailureKind> {
        let slot = match self.slot(&permit).await {
            Ok(slot) => slot,
            Err(reason) => return Err(self.close(attempt, reason).await),
        };
        self.emit(
            slot,
            permit,
            attempt,
            payload,
            |response| decode(response.head, response.body).map(Decoded::confirmed),
            None,
        )
        .await
    }

    // The slot and the permit are consumed together. Signing can recheck authorization
    // after queueing without adding a second path to transport or settlement.
    async fn emit<R: Send>(
        &self,
        _slot: Slot<'_>,
        permit: Permit<'_>,
        attempt: &mut Attempt,
        payload: &[u8],
        decode: impl FnOnce(Response<'_>) -> Result<Decoded<R>, FailureKind> + Send,
        retry: Option<Retry<'_, '_>>,
    ) -> Result<R, FailureKind> {
        // Drop this marker before the slot. A woken waiter must already see any abandoned
        // volatile dispatch, even if its waker immediately polls on this thread.
        let live = Arc::new(());
        let receipt = self.dispatch(permit, &live, attempt).await?;
        let body_limit = receipt.body_limit();
        // No early return between an acknowledged dispatch and the single settlement.
        let mut result = self.stopped(self.handoff(receipt, attempt, payload, decode).await);
        if matches!(result, Err(FailureKind::Acme))
            && let Some(Retry {
                session,
                has_credit,
            }) = retry
            && let Err(kind) =
                attempt.reserve_replacement(session, has_credit, self.client.time.clock().now())
        {
            result = Err(kind);
        }
        if self.plan.purpose() == Purpose::Finalize && attempt.replacement_reserved {
            attempt.summary.finalize_retry = FinalizeRetry::Reserve;
        }
        self.settle(attempt, body_limit, result).await
    }

    async fn settle<R: Send>(
        &self,
        attempt: &mut Attempt,
        body_limit: usize,
        result: Result<R, FailureKind>,
    ) -> Result<R, FailureKind> {
        let settlement = Settlement {
            plan: &self.plan,
            validations: &self.client.validations,
            attempt: &attempt.summary,
            body_read_started: attempt.body_read_started,
            body_limit,
            failure: result.as_ref().err().copied(),
        };
        self.commit(async { self.client.observer.settle(settlement).await })
            .await?;
        attempt.settled(&self.plan);
        self.stopped(result)
    }

    async fn handoff<R>(
        &self,
        receipt: DispatchReceipt,
        attempt: &mut Attempt,
        payload: &[u8],
        decode: impl FnOnce(Response<'_>) -> Result<Decoded<R>, FailureKind> + Send,
    ) -> Result<R, FailureKind> {
        let deadline = self.exchange_deadline()?;
        let result = self
            .receive(&deadline, receipt, attempt, payload, decode)
            .await;
        self.delivery(&deadline, result)
    }

    fn exchange_deadline(&self) -> Result<Deadline, FailureKind> {
        self.check()?;
        self.client
            .time
            .cap(self.plan.deadline(), self.client.limits.exchange_timeout())
            .map_err(|error| error.failure_kind())
    }

    fn delivery<R>(
        &self,
        deadline: &Deadline,
        result: Result<R, FailureKind>,
    ) -> Result<R, FailureKind> {
        // An in-progress poll may finish at expiry. Keep its facts (including required
        // observations) but reject a late delivery. Settlement has its own commit timer.
        if !matches!(result, Err(FailureKind::Observer)) {
            self.client.time.check(deadline, self.op.cancellation)?;
        }
        result
    }

    // Nothing may start the connector before the guarded poll. Keep the actual TLS
    // observation even if that poll failed or the next poll was canceled.
    async fn transfer<'r, R, F>(
        &'r self,
        deadline: &'r Deadline,
        receipt: DispatchReceipt,
        attempt: &mut Attempt,
        payload: &'r [u8],
        start: impl FnOnce(crate::Dispatched<'r>) -> F + Send,
    ) -> Result<(R, transport::ResponseKey), FailureKind>
    where
        F: Future<Output = AdapterResult<R>> + Send,
    {
        let client = self.client;
        receipt.check_endpoints()?;
        let (request, key) =
            transport::prepare(client, self.op, deadline, &self.plan, payload, receipt);
        let received = client
            .time
            .wait(deadline, self.op.cancellation, async {
                client.check_transport()?;
                if client.observer.namespace() != self.plan.journal() {
                    return Err(FailureKind::Observer);
                }
                // No host callback may follow the final guard check before transfer.
                request.check_limits(attempt.input_nonce)?;
                if self.plan.method() == Method::TlsProbe {
                    attempt.summary.stage = Stage::TlsProbe;
                } else {
                    attempt.summary.stage = Stage::PossibleWrite;
                    attempt.summary.http_write = HttpWrite::Possible;
                }
                start(request).await.map_err(AdapterError::transport_kind)
            })
            .await;
        // The handshake belongs to this dispatch even if HTTP fails before a final head.
        attempt.summary.tls = key.tls();
        // The start future has stopped. A dropped operation without settlement
        // never publishes this observation to a recovering observer.
        #[cfg(feature = "https")]
        if !matches!(&received, Ok(Ok(_))) && key.stopped_before_http() {
            attempt.summary.http_write = HttpWrite::NotStarted;
        }
        Ok((received??, key))
    }

    async fn receive<R>(
        &self,
        deadline: &Deadline,
        receipt: DispatchReceipt,
        attempt: &mut Attempt,
        payload: &[u8],
        decode: impl FnOnce(Response<'_>) -> Result<Decoded<R>, FailureKind> + Send,
    ) -> Result<R, FailureKind> {
        let client = self.client;
        let (received, key) = self
            .transfer(deadline, receipt, attempt, payload, |request| {
                client.transport.start(request)
            })
            .await?;

        // A head returned by the in-progress poll remains evidence even if a stop raced it.
        // Sample both clocks before any observer wait. A body hold reuses this exact instant.
        let utc = client.time.clock().utc();
        let at = client.time.clock().now();
        let opened = key
            .open(received, utc, &client.routing, &client.limits)
            .map_err(AdapterError::transport_kind)?;
        let (head, stream, kind) = match opened {
            Opened::Head(head, body, limits, nonce) => {
                if self.plan.method() == Method::Post || self.plan.purpose() == Purpose::NewNonce {
                    attempt.nonce = nonce.map(|value| (value, at));
                }
                (
                    Receipt::Headers(head),
                    Some((body, limits)),
                    ObservationKind::Headers,
                )
            }
            Opened::FramingRefused(head) => (
                Receipt::FramingRefused(head),
                None,
                ObservationKind::FramingRefused,
            ),
        };
        let status = head.status();
        attempt.summary.stage = Stage::Headers;
        attempt.summary.status = Some(status);
        attempt.summary.metadata = Some(head);
        // Keep the exact Location across a dropped observer future. A local conflict
        // still owes the journal its head and cannot replace a failed acknowledgment.
        let comparison = self.compare_binding(&mut attempt.summary);
        let receipt = attempt
            .summary
            .metadata
            .as_ref()
            .ok_or(FailureKind::InvalidResponse)?;
        self.observe(kind, receipt, at).await?;
        attempt.summary.headers_recorded = true;
        // RFC 9112 §6.3 and design §8.3. Accepted bodyless framing proves
        // zero consumption even when this status cannot satisfy the operation.
        if kind == ObservationKind::Headers && transport::bodyless(self.plan.method(), status) {
            attempt.summary.body_bytes = Some(0);
        }
        comparison?;
        client.time.check(deadline, self.op.cancellation)?;
        self.decode_response(deadline, attempt, stream, at, decode)
            .await
    }

    fn compare_binding(&self, summary: &mut AttemptSummary) -> Result<(), FailureKind> {
        let head = summary
            .metadata
            .as_ref()
            .ok_or(FailureKind::InvalidResponse)?;
        if let Some((challenge, kind)) = self.plan.conflicting_challenge(head) {
            self.client.validations.direct(challenge, None)?;
            return Err(kind);
        }
        if let Some(id) = self.plan.conflicting_order_location(head) {
            // Keep a provisional discrepancy even if the body or observer never returns.
            // A complete contradictory order will upgrade it before settlement.
            let conflict = crate::BindingConflict::Provisional;
            summary.issuance.creation = Some(id);
            summary.issuance.conflict = Some(conflict);
            return self.client.orders.withdraw(id, conflict);
        }
        if self
            .plan
            .directory
            .as_ref()
            .is_some_and(|guard| guard.account.is_some())
            && let Some(target) = summary.account_comparison()
            && let Some(claim) = self.plan.claim()
        {
            self.client.accounts.remember(claim, target)?;
        }
        Ok(())
    }

    fn permits_body(&self, head: &ReceiptMetadata) -> bool {
        // RFC 8555 §§6.7 and 7.1.1. Body-bearing success requires an accepted
        // representation plus the operation's own status and resource checks.
        match head.status() {
            // RFC 8555 §7.4.2. A download has its own success representation.
            200 if self.plan.purpose() == Purpose::Download => self
                .plan
                .download()
                .is_some_and(|request| request.formats().permits(head.info())),
            // MTC draft 09 §9.1. Charge and discard the bounded body, then recheck
            // all live relations. An ordinary constraint still rejects the 202.
            #[cfg(feature = "mtc")]
            202 if self.plan.purpose() == Purpose::Download => {
                self.plan.download().is_some_and(|request| {
                    request.formats().is_mtc()
                        && request.path().is_some()
                        && head.info().accepts_coding()
                })
            }
            // RFC 8555 §7.6. Read through end of message before confirming an empty
            // response. No media type is required, but the coding must still be usable.
            200 if self.plan.purpose() == Purpose::RevokeCert => head.info().accepts_coding(),
            200 => head.info().accepts_json(),
            201 if self.plan.method() == Method::Post
                && matches!(self.plan.purpose(), Purpose::NewAccount | Purpose::NewOrder) =>
            {
                head.info().accepts_json()
            }
            400..=599 => head.info().accepts_problem(),
            _ => false,
        }
    }

    async fn decode_response<R>(
        &self,
        deadline: &Deadline,
        attempt: &mut Attempt,
        stream: Option<(T::Body, Option<BodyLimits>)>,
        at: Duration,
        decode: impl FnOnce(Response<'_>) -> Result<Decoded<R>, FailureKind> + Send,
    ) -> Result<R, FailureKind> {
        let Some(Receipt::Headers(head)) = attempt.summary.metadata.as_ref() else {
            return Err(FailureKind::InvalidResponse);
        };
        let status = head.status();
        if matches!(self.plan.origin(), AttemptOrigin::NonceFor(_)) {
            // RFC 8555 §7.2. A HEAD refusal can allow a separately admitted GET. No
            // nonce success has a body. The accepted driver stayed alive through observation.
            let method = self.plan.method();
            if matches!(
                (method, status),
                (Method::Head, 200 | 204 | 405 | 501) | (Method::Get, 204)
            ) {
                if !matches!(
                    head.info().content_coding(),
                    ContentCoding::Identity | ContentCoding::Missing
                ) {
                    return Err(FailureKind::InvalidResponse);
                }
                if method == Method::Get && attempt.nonce.is_none() {
                    return Err(FailureKind::InvalidResponse);
                }
                let value = decode(Response {
                    #[cfg(feature = "mtc")]
                    received: at,
                    head,
                    body: &[],
                    issuance: &mut attempt.summary.issuance,
                    account_status: &mut attempt.summary.account_status,
                })?
                .value;
                attempt.summary.stage = Stage::Validated;
                return Ok(value);
            }
            if method == Method::Head || status < 400 {
                return Err(match status {
                    429 => FailureKind::RateLimited,
                    503 => FailureKind::Unavailable,
                    _ => FailureKind::InvalidResponse,
                });
            }
        }
        if !self.permits_body(head) {
            return Err(FailureKind::InvalidResponse);
        }
        let Some((body, Some(limits))) = stream else {
            return Err(FailureKind::InvalidResponse);
        };
        attempt.body_read_started = true;
        let bytes = self.read(deadline, body, limits).await?;
        attempt.summary.stage = Stage::BodyComplete;
        attempt.summary.body_bytes = Some(bytes.len());
        if status < 400 {
            let decoded = decode(Response {
                #[cfg(feature = "mtc")]
                received: at,
                head,
                body: &bytes,
                issuance: &mut attempt.summary.issuance,
                account_status: &mut attempt.summary.account_status,
            });
            if attempt.summary.issuance.binding_conflict()
                == Some(crate::BindingConflict::Confirmed)
            {
                let source = attempt
                    .summary
                    .issuance
                    .creation()
                    .ok_or(FailureKind::Observer)?;
                let receipt = attempt
                    .summary
                    .metadata
                    .as_ref()
                    .ok_or(FailureKind::Observer)?;
                self.observe(ObservationKind::Quarantine(source), receipt, at)
                    .await?;
            }
            let decoded = decoded?;
            attempt.summary.stage = Stage::Validated;
            if decoded.confirms_effect && attempt.summary.effect == Certainty::Unknown {
                attempt.summary.effect = Certainty::Confirmed;
            }
            return Ok(decoded.value);
        }

        self.problem(attempt, at, &bytes).await
    }

    async fn problem<R>(
        &self,
        attempt: &mut Attempt,
        at: Duration,
        bytes: &[u8],
    ) -> Result<R, FailureKind> {
        let receipt = attempt
            .summary
            .metadata
            .as_ref()
            .ok_or(FailureKind::InvalidResponse)?;
        let status = receipt.status();
        let problem = protocol::problem(bytes, &self.client.limits)?;
        let rate_limited = problem.is_rate_limited(status);
        // RFC 8555 sections 6.2 and 6.5. Every POST in this client is signed. A problem in an
        // unsigned exchange, subproblem or conflicting body cannot prove rejection.
        // RFC 8555 §7.3.3. Even an incomplete operator challenge withdraws consent.
        // No other attempt's head or problem can supply either display reference.
        let reason = if self.plan.purpose() == Purpose::NewOrder
            && self.plan.method() == Method::Post
            && self.plan.predecessor().is_some()
            && let Some(reason) = Rejection::for_replacement(status, &problem)
        {
            Some(reason)
        } else if self.plan.method() == Method::Post
            && let Some(reason) = Rejection::for_problem(self.plan.purpose(), status, &problem)
                .or_else(|| Rejection::for_profile(&self.plan, status, &problem))
        {
            Some(reason)
        } else if let Receipt::Headers(head) = receipt
            && self.plan.method() == Method::Post
            && let Some(action) = OperatorAction::from_problem(head, &problem)
        {
            attempt.summary.operator_action = Some(action);
            Some(Rejection::UserActionRequired)
        } else {
            None
        };
        // Keep ownership on the HTTP attempt through a retry or a later cleanup failure.
        attempt.summary.problem = Some(Arc::new(problem));
        if let Some(reason) = reason {
            let evidence = attempt.summary.rejection.insert(RejectionEvidence {
                reason,
                acknowledged: false,
            });
            if attempt.summary.effect == Certainty::Unknown {
                attempt.summary.effect = Certainty::Rejected;
            }
            if let Some(action) = &attempt.summary.operator_action {
                self.client.withdraw_terms(action)?;
            }
            self.observe(ObservationKind::Rejected(evidence.reason), receipt, at)
                .await?;
            evidence.acknowledged = true;
        } else if rate_limited {
            self.observe(ObservationKind::BodyLimit, receipt, at)
                .await?;
            attempt.summary.body_limit_recorded = true;
        }
        // RFC 6585 §4, RFC 9110 §15.6.4 and RFC 8555 §6.6. Status holds are independent
        // of any body interpretation, including on malformed or missing representations.
        Err(match status {
            _ if rate_limited => FailureKind::RateLimited,
            429 => FailureKind::RateLimited,
            503 => FailureKind::Unavailable,
            _ => FailureKind::Acme,
        })
    }

    async fn observe(
        &self,
        kind: ObservationKind,
        receipt: &Receipt,
        received: Duration,
    ) -> Result<(), FailureKind> {
        let event = Observation {
            plan: &self.plan,
            kind,
            receipt,
            received,
        };
        self.commit(async { self.client.observer.observe(event).await })
            .await
    }

    async fn read(
        &self,
        deadline: &Deadline,
        body: T::Body,
        limits: BodyLimits,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, FailureKind> {
        // A suspended driver may have waited through a storage transaction. Recheck the
        // connector's policy before authorizing any further network activity.
        self.client.check_transport()?;
        let key = limits.key();
        let bytes = self
            .client
            .time
            .wait(deadline, self.op.cancellation, async {
                self.client.transport.read(body, limits).await
            })
            .await?
            .map_err(AdapterError::transport_kind)?;
        key.open(bytes).map_err(AdapterError::transport_kind)
    }
}

#[cfg(test)]
mod tests;
