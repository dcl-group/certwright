//! The client owns one immutable provider configuration and one clock domain.

use std::{
    fmt,
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime},
};

use crate::{
    AdapterError, Clock, Crypto, Deadline, DeadlineError, DirectoryData, DirectoryUrl, Evidence,
    FailureKind, FramingPolicy, Limits, Observed, Observer, OperationContext, OperatorAction,
    Outcome, Purpose, Receipt, RoutingPolicy, Scope, TermsConsent, Transport, TransportIdentity,
    account::{AccountBook, AccountGuard},
    clock::Time,
    core_types::MAX_INTERVAL,
    exchange,
    nonce::Pool,
    order::{Guard, OrderBook},
};

/// An ACME client for one provider, policy generation and exact directory URL.
///
/// Share the client across calls to share its clock, publication order and exchange slots.
/// To change a trust root, routing rule or directory, fence old work in the observer and
/// create a new client with a new generation.
///
/// # Using different adapters
///
/// A generic application function accepts clients with different transports. To store one
/// concrete client type for two possible adapters, choose an [`EitherTransport`](crate::EitherTransport)
/// at construction. Measure your caller's future with its actual types, profile and target.
/// A deeply nested caller can put one large operation on the heap with `Box::pin`. This still
/// borrows the client and waits for the same operation. Dropping it still requires recovery
/// of any outstanding dispatch.
///
/// ```
/// use certwright::{
///     Account, Client, Clock, Crypto, Observer, OperationContext, OrderInput, OrderSnapshot,
///     Outcome, Registry, Signer, Transport,
/// };
///
/// async fn submit<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
///     client: &Client<T, O, C, K>,
///     op: &OperationContext<'_>,
///     account: &Account<'_, S, G>,
///     input: OrderInput,
/// ) -> Outcome<OrderSnapshot> {
///     Box::pin(client.new_order(op, account, input)).await
/// }
/// ```
pub struct Client<T: Transport, O: Observer, C: Clock, K = ()> {
    crypto: K,
    #[cfg(feature = "mtc")]
    pub(crate) mtc: Option<crate::MtcCapability>,
    pub(crate) transport: T,
    pub(crate) observer: O,
    pub(crate) time: Time<C>,
    pub(crate) limits: Limits,
    pub(crate) routing: RoutingPolicy,
    pub(crate) identity: TransportIdentity,
    pub(crate) slots: exchange::Slots,
    pub(crate) nonces: Pool,
    pub(crate) framing: FramingPolicy,
    pub(crate) accounts: AccountBook,
    pub(crate) orders: OrderBook,
    pub(crate) validations: crate::validation::ValidationBook,
    publication: Mutex<Publication>,
}

impl<T: Transport, O: Observer, C: Clock, K> fmt::Debug for Client<T, O, C, K> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Client")
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}

impl<T: Transport, O: Observer, C: Clock> Client<T, O, C> {
    /// Binds the supplied adapters without network or storage I/O.
    ///
    /// The client uses only explicit capabilities. It checks adapter support and the
    /// operation's full scope before allocating an attempt.
    #[must_use]
    pub fn new(
        transport: T,
        observer: O,
        clock: C,
        limits: Limits,
        routing: RoutingPolicy,
        identity: TransportIdentity,
    ) -> Self {
        Self {
            crypto: (),
            #[cfg(feature = "mtc")]
            mtc: None,
            framing: transport.framing_policy(),
            transport,
            observer,
            time: Time::new(clock),
            slots: exchange::Slots::new(limits.concurrency()),
            nonces: Pool::new(&limits),
            limits,
            routing,
            identity,
            accounts: AccountBook::default(),
            orders: OrderBook::default(),
            validations: crate::validation::ValidationBook::default(),
            publication: Mutex::default(),
        }
    }

    /// Attaches one cryptography provider without I/O or a new clock domain.
    ///
    /// The same observer, budget, directory state, routing policy and deadlines remain in
    /// force. Attaching a provider never creates an account or grants permission to sign.
    /// A client with a provider cannot replace it in place.
    #[must_use]
    pub fn with_crypto<K: Crypto>(self, crypto: K) -> Client<T, O, C, K> {
        Client {
            crypto,
            #[cfg(feature = "mtc")]
            mtc: self.mtc,
            transport: self.transport,
            observer: self.observer,
            time: self.time,
            limits: self.limits,
            routing: self.routing,
            identity: self.identity,
            slots: self.slots,
            nonces: self.nonces,
            framing: self.framing,
            accounts: self.accounts,
            orders: self.orders,
            validations: self.validations,
            publication: self.publication,
        }
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Borrows the attached provider for local checks on caller-supplied keys.
    #[must_use]
    pub fn crypto(&self) -> &K {
        &self.crypto
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Send + Sync> Client<T, O, C, K> {
    /// The immutable limits used for local validation and transport.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The provider, generation and directory bound at construction.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        self.routing.scope()
    }

    /// Issues a positive deadline in this client's monotonic clock domain.
    ///
    /// # Errors
    ///
    /// Returns [`DeadlineError::ZeroInterval`] or [`DeadlineError::Overflow`] for invalid input.
    pub fn deadline_after(&self, interval: Duration) -> Result<Deadline, DeadlineError> {
        self.time.deadline_after(interval)
    }

    /// Measures the remaining positive interval without extending the deadline.
    ///
    /// # Errors
    ///
    /// Rejects another client's domain before consulting the clock. An elapsed deadline
    /// returns [`DeadlineError::Expired`], including at exact equality.
    pub fn remaining(&self, deadline: &Deadline) -> Result<Duration, DeadlineError> {
        self.time.remaining(deadline)
    }

    /// Reads the latest successfully published discovery without network access.
    ///
    /// This client-local observation cannot authorize a request or restore a previous process.
    ///
    /// # Errors
    ///
    /// Fails closed if a panic interrupted a publication.
    pub fn cached_directory(&self) -> Result<Option<DirectorySnapshot>, FailureKind> {
        Ok(self
            .publication
            .lock()
            .map_err(|_| FailureKind::Observer)?
            .current
            .clone())
    }

    /// Fetches the exact configured directory once by unsigned HTTPS GET (RFC 8555 §7.1.1).
    ///
    /// A complete, validated 200 publishes an immutable observation after final settlement.
    /// No redirect, endpoint, link, terms reference or profile description is fetched.
    ///
    /// # Cancellation
    ///
    /// A stop prevents further network work. Observer commits already in progress use the
    /// independent commit timeout. Dropping the future closes the exchange without attempting
    /// asynchronous cleanup. Reconcile any missing acknowledgment in the observer's journal.
    ///
    /// # Errors
    ///
    /// Returns evidence for local refusals, admission and transport failures, invalid responses,
    /// ACME problems, cancellation and uncertain commits. A late refresh superseded by a later
    /// successful one returns [`FailureKind::PolicyDenied`] without replacing that observation.
    pub async fn directory(
        &self,
        op: &OperationContext<'_>,
        url: &DirectoryUrl,
    ) -> Outcome<DirectorySnapshot> {
        let sequence = self
            .begin(op, url)
            .map_err(|kind| Evidence::local(op).failure(kind))?;
        let Observed {
            value,
            mut evidence,
        } = exchange::directory(self, op).await?;
        let result = self.publish(op, sequence, value, &evidence);
        evidence.sample_stop(op);
        match result {
            Ok(value) => Ok(Observed { value, evidence }),
            Err(kind) => Err(evidence.failure(kind)),
        }
    }

    // A synchronous capability check can run before a runtime has been entered.
    pub(crate) fn check_transport_config(&self) -> Result<(), FailureKind> {
        if self.framing != self.transport.framing_policy()
            || self.routing.tls_policy() != self.transport.tls_policy()
            || (self.routing.required_framing() == FramingPolicy::RawHttp1
                && self.framing != FramingPolicy::RawHttp1)
            || !self.transport.supports(&self.routing)
        {
            return Err(FailureKind::Unsupported);
        }
        Ok(())
    }

    pub(crate) fn check_transport(&self) -> Result<(), FailureKind> {
        self.check_transport_config()?;
        self.transport
            .preflight()
            .map_err(AdapterError::transport_kind)
    }

    pub(crate) fn check_context(&self, op: &OperationContext<'_>) -> Result<(), FailureKind> {
        self.check_local_context(op)?;
        self.check_transport()
    }

    pub(crate) fn check_local_context(&self, op: &OperationContext<'_>) -> Result<(), FailureKind> {
        if op.attempt_limit == 0 || op.commit_timeout.is_zero() || op.commit_timeout > MAX_INTERVAL
        {
            return Err(FailureKind::InvalidInput);
        }
        if op.scope != self.scope() {
            return Err(FailureKind::BindingMismatch);
        }
        self.time.check(&op.deadline, op.cancellation)
    }

    fn begin(&self, op: &OperationContext<'_>, url: &DirectoryUrl) -> Result<u64, FailureKind> {
        if url != self.scope().directory() {
            return Err(FailureKind::BindingMismatch);
        }
        self.check_context(op)?;
        self.routing
            .authorize(Purpose::Directory, url.target(), &self.limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        self.next_sequence()
    }

    fn next_sequence(&self) -> Result<u64, FailureKind> {
        let mut state = self.publication.lock().map_err(|_| FailureKind::Observer)?;
        state.issued = state
            .issued
            .checked_add(1)
            .ok_or(FailureKind::BudgetExhausted)?;
        Ok(state.issued)
    }

    fn publish(
        &self,
        op: &OperationContext<'_>,
        sequence: u64,
        data: DirectoryData,
        evidence: &Evidence,
    ) -> Result<DirectorySnapshot, FailureKind> {
        self.time.check(&op.deadline, op.cancellation)?;
        let Some(Receipt::Headers(head)) = evidence
            .decisive_attempt()
            .and_then(|a| a.metadata.as_ref())
        else {
            return Err(FailureKind::InvalidResponse);
        };
        self.install(sequence, data, head.observed_at())
    }

    fn install(
        &self,
        sequence: u64,
        data: DirectoryData,
        observed_at: SystemTime,
    ) -> Result<DirectorySnapshot, FailureKind> {
        let mut state = self.publication.lock().map_err(|_| FailureKind::Observer)?;
        if sequence <= state.published {
            return Err(FailureKind::PolicyDenied);
        }
        let revision = match &state.current {
            None => 1,
            Some(previous) if previous.data().same_endpoints(&data) => previous.endpoint_revision(),
            Some(previous) => previous
                .endpoint_revision()
                .checked_add(1)
                .ok_or(FailureKind::BudgetExhausted)?,
        };
        self.nonces.publish(revision)?;
        // The publication is the sole strong owner. A retained snapshot or dispatch
        // receipt cannot keep an earlier endpoint map live, even if its URLs return.
        if state
            .current
            .as_ref()
            .is_some_and(|s| s.endpoint_revision() != revision)
        {
            state.endpoints = Arc::new(());
        }
        // Metadata can change on an otherwise identical refresh. Protect the exact
        // observation separately so a stale registration cannot survive that refresh.
        state.observation = Arc::new(());
        let snapshot = DirectorySnapshot(Arc::new(Snapshot {
            observation: Arc::downgrade(&state.observation),
            endpoints: Arc::downgrade(&state.endpoints),
            scope: self.scope().clone(),
            revision,
            observed_at,
            data,
        }));
        state.published = sequence;
        state.current = Some(snapshot.clone());
        Ok(snapshot)
    }

    // RFC 8555 §7.3.3. In-flight discovery may still return the old terms. Exclude its
    // publication without changing the map revision or disrupting original-key recovery.
    pub(crate) fn withdraw_terms(&self, action: &OperatorAction) -> Result<(), FailureKind> {
        let mut state = self.publication.lock().map_err(|_| FailureKind::Observer)?;
        state.operator = Some(action.clone());
        state.mutations = Arc::new(());
        state.observation = Arc::new(());
        state.published = state.issued;
        Ok(())
    }

    /// Records that the operator completed this client's latest challenge out of band.
    ///
    /// After human action, explicitly fetch the directory again, review the new HTTPS terms
    /// and supply a fresh receipt. Use the exact challenge from [`Evidence::operator_action`].
    /// The caller attests to completion and must also update its authoritative shared policy.
    /// Withdrawal blocks mutations on this client while permitting authorized reads. Only
    /// new calls can use a restored decision. This local call does not send an acceptance,
    /// retry a request or waive an existing hold.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete, foreign or superseded challenge, an inline fixture, a stale
    /// approval, mismatched terms or a failed publication lock. An incomplete challenge needs
    /// independent operator resolution and a new approved configuration or a complete challenge.
    pub fn confirm_operator_action(
        &self,
        action: &OperatorAction,
        consent: &TermsConsent,
    ) -> Result<(), FailureKind> {
        let mut state = self.publication.lock().map_err(|_| FailureKind::Observer)?;
        if consent.is_local_fixture()
            || !state
                .operator
                .as_ref()
                .is_some_and(|known| known.same_challenge(action))
            || action.terms() != Some(consent.reference())
        {
            return Err(FailureKind::PolicyDenied);
        }
        consent.check(state.current.as_ref().ok_or(FailureKind::BindingMismatch)?)?;
        state.operator = None;
        Ok(())
    }

    // Design §6.3. Bind each mutation to the operator decision at entry.
    // Later resolution can authorize a new call, never revive an older one.
    pub(crate) fn mutation_guard(&self) -> Result<Weak<()>, FailureKind> {
        let state = self.publication.lock().map_err(|_| FailureKind::Observer)?;
        if state.operator.is_some() {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(Arc::downgrade(&state.mutations))
    }

    pub(crate) fn check_enrollment(
        &self,
        directory: &DirectorySnapshot,
        consent: Option<&TermsConsent>,
    ) -> Result<(), FailureKind> {
        let state = self.publication.lock().map_err(|_| FailureKind::Observer)?;
        if state.operator.is_some() {
            return Err(FailureKind::PolicyDenied);
        }
        let current = state.current.as_ref().ok_or(FailureKind::BindingMismatch)?;
        if !current.same_observation(directory) || !current.guard(true).live() {
            return Err(FailureKind::BindingMismatch);
        }
        match (current.data().terms_of_service(), consent) {
            (None, None) => Ok(()),
            (Some(_), Some(receipt)) => {
                receipt.check(current)?;
                if receipt.is_local_fixture() {
                    self.routing.check_fixture(current, &self.limits)?;
                }
                Ok(())
            }
            _ => Err(FailureKind::PolicyDenied),
        }
    }

    pub(crate) fn current_for(
        &self,
        selected: &DirectorySnapshot,
    ) -> Result<DirectorySnapshot, FailureKind> {
        self.cached_directory()?
            .filter(|current| {
                Weak::ptr_eq(&current.0.endpoints, &selected.0.endpoints)
                    && current.endpoint_revision() == selected.endpoint_revision()
                    && selected.scope() == self.scope()
            })
            .ok_or(FailureKind::BindingMismatch)
    }

    #[cfg(test)]
    pub(crate) fn install_fixture(&self, bytes: &[u8]) -> Result<DirectorySnapshot, FailureKind> {
        let data = crate::protocol::directory(bytes, &self.routing, &self.limits)?;
        self.install(self.next_sequence()?, data, SystemTime::UNIX_EPOCH)
    }
}

#[derive(Default)]
struct Publication {
    operator: Option<OperatorAction>,
    mutations: Arc<()>,
    observation: Arc<()>,
    endpoints: Arc<()>,
    issued: u64,
    published: u64,
    current: Option<DirectorySnapshot>,
}

struct Snapshot {
    observation: Weak<()>,
    endpoints: Weak<()>,
    scope: Scope,
    revision: u64,
    observed_at: SystemTime,
    data: DirectoryData,
}

// A dispatch only needs the selected revision and the publication's liveness marker.
// Keeping either the plan or the original snapshot cannot prolong this authority.
#[derive(Clone)]
pub(crate) struct DirectoryGuard {
    pub(crate) revision: u64,
    current: Weak<()>,
    pub(crate) account: Option<AccountGuard>,
    pub(crate) mutation: Option<Weak<()>>,
    pub(crate) order: Option<Guard>,
    pub(crate) predecessor: Option<crate::EligiblePredecessor>,
}

impl DirectoryGuard {
    pub(crate) fn live(&self) -> bool {
        self.current.strong_count() != 0
            && self
                .predecessor
                .as_ref()
                .is_none_or(|p| !p.certificate().is_withdrawn())
            && self.account.as_ref().is_none_or(AccountGuard::live)
            && self.order.as_ref().is_none_or(Guard::live)
            && self
                .mutation
                .as_ref()
                .is_none_or(|guard| guard.strong_count() != 0)
    }
}

/// An immutable, validated directory observation. Refreshing leaves earlier values intact.
#[derive(Clone)]
pub struct DirectorySnapshot(Arc<Snapshot>);

impl DirectorySnapshot {
    pub(crate) fn same_observation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn guard(&self, require_metadata: bool) -> DirectoryGuard {
        DirectoryGuard {
            revision: self.endpoint_revision(),
            account: None,
            mutation: None,
            order: None,
            predecessor: None,
            current: if require_metadata {
                self.0.observation.clone()
            } else {
                self.0.endpoints.clone()
            },
        }
    }

    /// Provider configuration under which this observation was obtained.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.0.scope
    }

    /// Client-local revision beginning at one. Changes only when the executable endpoint
    /// map changes, including when a previously seen map returns.
    #[must_use]
    pub fn endpoint_revision(&self) -> u64 {
        self.0.revision
    }

    /// Time the client observed the successful response head.
    #[must_use]
    pub fn observed_at(&self) -> SystemTime {
        self.0.observed_at
    }

    /// Validated endpoints, capability diagnostics and inert directory metadata.
    #[must_use]
    pub fn data(&self) -> &DirectoryData {
        &self.0.data
    }
}

impl fmt::Debug for DirectorySnapshot {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DirectorySnapshot")
            .field("endpoint_revision", &self.endpoint_revision())
            .finish_non_exhaustive()
    }
}
