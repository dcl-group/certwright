//! Validate all local prerequisites before acquiring a nonce or using a reserved replacement.

use super::{
    super::{Attempt, Conditions, Exchange, Permit},
    Access, Flow, Partition, State,
};
use crate::{
    AttemptOrigin, BudgetStatus, Clock, Crypto, Deadline, FailureKind, Observer, Purpose, Registry,
    Signer, Transport, jose,
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>
    Flow<'_, T, O, C, K, S, G>
{
    fn approved(&self) -> Result<(), FailureKind> {
        let client = self.client;
        let r = &self.request;
        client.check_context(self.op)?;
        if self
            .mutation
            .as_ref()
            .is_some_and(|guard| guard.strong_count() == 0)
        {
            return Err(FailureKind::PolicyDenied);
        }
        if r.account_guard.is_some_and(|guard| !guard.live()) {
            return Err(FailureKind::BindingMismatch);
        }
        // Even a capability probe can consult key material. Validate the entire claim,
        // registry and journal before exposing the credential to the provider.
        self.stores()?;
        let current = client.current_for(r.directory)?;
        client
            .routing
            .authorize(r.purpose, r.target, &client.limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        let data = current.data();
        if let Some(issue) = &r.issuance {
            let Access::Account { kid, payload } = r.access else {
                return Err(FailureKind::BindingMismatch);
            };
            if !client.observer.supports_issuance() {
                return Err(FailureKind::Unsupported);
            }
            if issue.action.purpose() != r.purpose
                || issue.action.target(r.directory) != r.target
                || issue.account.claim() != r.claim
                || issue.account.url() != kid
                || payload.is_empty() != (r.effect == crate::Certainty::NotApplicable)
                || (issue.action.strict_directory() && !current.same_observation(r.directory))
            {
                return Err(FailureKind::BindingMismatch);
            }
            client
                .routing
                .authorize(Purpose::ReadAccount, kid, &client.limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
            return issue.check(client.time.clock().utc());
        }
        match &r.access {
            Access::Revocation(work) => self.approved_revocation(work, &current)?,
            Access::Register { external, .. } => {
                if r.purpose != Purpose::NewAccount
                    || data.new_account() != r.target
                    || !current.same_observation(r.directory)
                {
                    return Err(FailureKind::BindingMismatch);
                }
                client.check_enrollment(r.directory, r.consent)?;
                if let Some(handle) = external {
                    handle
                        .check_binding(
                            self.op.scope,
                            r.target,
                            r.claim.fingerprint(),
                            &client.limits,
                        )
                        .map_err(jose::eab_binding_error)?;
                    if !client.crypto().supports_eab(handle) {
                        return Err(FailureKind::Unsupported);
                    }
                } else if data.external_account_required() {
                    return Err(FailureKind::InvalidInput);
                }
            }
            Access::Lookup { .. }
                if r.purpose == Purpose::NewAccount && data.new_account() == r.target => {}
            Access::Account { kid, payload }
                if *kid == r.target
                    && matches!(r.purpose, Purpose::ReadAccount | Purpose::UpdateContacts) =>
            {
                // RFC 8555 §§6.3 and 7.3.2. A read has a zero-byte payload and an
                // update has an explicit body. An update route alone cannot bind a KID.
                if (r.purpose == Purpose::ReadAccount) != payload.is_empty() {
                    return Err(FailureKind::InvalidInput);
                }
                client
                    .routing
                    .authorize(Purpose::ReadAccount, kid, &client.limits)
                    .map_err(|_| FailureKind::PolicyDenied)?;
            }
            #[cfg(test)]
            Access::Account { .. }
                if r.purpose == Purpose::NewOrder && data.new_order() == r.target => {}
            Access::Lookup { .. } | Access::Account { .. } => {
                return Err(FailureKind::BindingMismatch);
            }
        }
        Ok(())
    }

    fn approved_revocation(
        &self,
        work: &crate::account::RevocationRequest<'_>,
        current: &crate::DirectorySnapshot,
    ) -> Result<(), FailureKind> {
        let client = self.client;
        let r = &self.request;
        if !client.observer.supports_revocation() {
            return Err(FailureKind::Unsupported);
        }
        let intent = &work.intent;
        let account = intent.record().account();
        if intent.purpose() != r.purpose
            || intent.target() != r.target
            || intent.effect() != r.effect
            || account.scope() != self.op.scope
            || account.claim() != r.claim
            || r.account_guard.is_none()
        {
            return Err(FailureKind::BindingMismatch);
        }
        client
            .routing
            .authorize(Purpose::ReadAccount, work.kid(), &client.limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        work.check(current, client.crypto())
    }

    pub(super) async fn start(&self) -> Result<State<'_>, FailureKind> {
        self.approved()?;
        let original = self.account().await?;
        let r = &self.request;
        // A disagreement between the active inventory and an earlier protected
        // observation needs no key access. Keep the comparison across an interrupted lookup.
        if r.account_guard.is_some()
            && let Some(url) = &original
        {
            self.client.accounts.remember(r.claim, url)?;
        }
        let crypto = self.client.crypto();
        let key = r.signer.public().map_err(|_| FailureKind::Signer)?;
        crypto
            .validate_key(key.public_key())
            .map_err(|_| FailureKind::Crypto)?;
        let fingerprint = key.fingerprint(crypto).map_err(|_| FailureKind::Crypto)?;
        if fingerprint != r.claim.fingerprint() {
            return Err(FailureKind::KeyConflict);
        }
        let partition = match r.access {
            Access::Account { .. } | Access::Revocation(_) => Partition::Account(r.claim.clone()),
            Access::Lookup { .. } | Access::Register { .. } => Partition::Pending(fingerprint),
        };
        let session = self
            .client
            .nonces
            .begin(r.directory.endpoint_revision(), partition)?;
        let state = State {
            key,
            original,
            session,
            origin: AttemptOrigin::Initial,
            registration: None,
            external_binding: None,
        };
        if !matches!(r.access, Access::Register { .. }) {
            self.input(&state)?.preflight(&self.client.limits)?;
        }
        Ok(state)
    }

    pub(super) fn conditions(&self, origin: AttemptOrigin) -> Conditions {
        let r = &self.request;
        Conditions {
            origin,
            directory: Some(r.directory.clone()),
            renewal: None,
            claim: Some(r.claim.clone()),
            account_url: match r.access {
                Access::Account { kid, .. } => Some(kid.clone()),
                Access::Revocation(work) => Some(work.kid().clone()),
                _ => None,
            },
            registration: matches!(r.access, Access::Register { .. }),
            account_guard: r.account_guard.cloned(),
            mutation_guard: self.mutation.clone(),
            consent: r.consent.cloned(),
            external: matches!(
                r.access,
                Access::Register {
                    external: Some(_),
                    ..
                }
            ),
            nonce_for_registration: false,
            issuance: r.issuance.clone(),
            revocation: match r.access {
                Access::Revocation(work) => Some(work.intent.clone()),
                _ => None,
            },
            leaf: r.issuance.as_ref().and_then(|issue| match &issue.action {
                crate::Issuance::Finalize { order, csr } => Some(super::super::reservation::Leaf {
                    order: order.observation().reference().url().clone(),
                    ready_revision: order.observation().revision(),
                    fingerprint: csr.fingerprint(),
                    digest: csr.digest(),
                }),
                _ => None,
            }),
        }
    }

    pub(super) async fn authorize(
        &self,
        state: &State<'_>,
        deadline: &Deadline,
    ) -> Result<(), FailureKind> {
        self.client.time.check(deadline, self.op.cancellation)?;
        if self.account().await? != state.original {
            return Err(FailureKind::KeyConflict);
        }
        self.local(state, deadline)
    }

    fn local(&self, state: &State<'_>, deadline: &Deadline) -> Result<(), FailureKind> {
        self.client.time.check(deadline, self.op.cancellation)?;
        self.approved()?;
        let current = self
            .request
            .signer
            .public()
            .map_err(|_| FailureKind::Signer)?;
        if current != state.key {
            return Err(FailureKind::Signer);
        }
        if let Some(issue) = &self.request.issuance
            && let crate::Issuance::Acknowledge(approval) = &issue.action
        {
            approval.check(current, self.client.crypto(), &self.client.limits)?;
        }
        self.client.time.check(deadline, self.op.cancellation)
    }

    // Design §9.3. Re-read the current decision after waits, including on a badNonce retry.
    // The host also enforces this decision atomically with the debit, including on a child.
    pub(super) async fn check_revocation(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        permit: &Permit<'_>,
    ) -> Result<(), FailureKind> {
        if exchange.plan.revocation().is_none() {
            return Ok(());
        }
        let client = self.client;
        let eligible = client
            .time
            .wait(&permit.expiry, self.op.cancellation, async {
                client.observer.check_revocation(&exchange.plan).await
            })
            .await
            .map_err(|kind| exchange.permit_error(kind))?
            .map_err(|_| FailureKind::Observer)?;
        self.stores()?;
        if !eligible {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }

    // Design §4.1. A settled nonce can spend the final shared credit even though
    // this operation has more. This read never reserves credit or consumes the permit.
    pub(super) async fn check_approval(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        permit: &Permit<'_>,
    ) -> Result<(), FailureKind> {
        let plan = &exchange.plan;
        if plan.listing().is_none() && plan.download().is_none() {
            return self.check_revocation(exchange, permit).await;
        }
        let client = self.client;
        let status = client
            .time
            .wait(&permit.expiry, self.op.cancellation, async {
                client.observer.check_budget(plan).await
            })
            .await
            .map_err(|kind| exchange.permit_error(kind))?
            .map_err(|_| FailureKind::Observer)?;
        if client.observer.namespace() != self.journal {
            return Err(FailureKind::Observer);
        }
        match status {
            BudgetStatus::Available => Ok(()),
            BudgetStatus::Exhausted => Err(FailureKind::BudgetExhausted),
            BudgetStatus::Deferred(delay) => Err(FailureKind::Deferred(delay)),
            BudgetStatus::Stale => Err(FailureKind::BindingMismatch),
            BudgetStatus::Denied => Err(FailureKind::PolicyDenied),
        }
    }

    pub(super) async fn recheck(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        attempt: &Attempt,
        state: &State<'_>,
        permit: &Permit<'_>,
    ) -> Result<(), FailureKind> {
        self.client
            .time
            .check(&permit.expiry, self.op.cancellation)
            .map_err(|e| exchange.permit_error(e))?;
        self.revalidate(exchange, attempt, state.original.as_ref())
            .await?;
        self.local(state, &permit.expiry)
            .map_err(|e| exchange.permit_error(e))
    }

    pub(super) async fn prepare_registration(
        &self,
        state: &mut State<'_>,
        permit: &Permit<'_>,
    ) -> Result<(), FailureKind> {
        let r = &self.request;
        let Access::Register { external, encode } = r.access else {
            return Ok(());
        };
        if state.registration.is_some() {
            // RFC 8555 §6.5. Keep the same payload and inner MAC for the whole retry chain.
            return Ok(());
        }
        let inner = if let Some(handle) = external {
            let client = self.client;
            let work = async {
                jose::eab(
                    client.crypto(),
                    handle,
                    self.op.scope,
                    r.target,
                    state.key,
                    &client.limits,
                )
                .await
            };
            Some(
                client
                    .time
                    .wait(&permit.expiry, self.op.cancellation, work)
                    .await??,
            )
        } else {
            None
        };
        self.local(state, &permit.expiry)?;
        state.registration = Some(encode(inner.as_ref().map(|value| value.as_slice()))?);
        state.external_binding = inner;
        Ok(())
    }

    pub(super) fn input<'a>(
        &'a self,
        state: &'a State<'_>,
    ) -> Result<jose::Input<'a>, FailureKind> {
        let (authorization, payload) = match self.request.access {
            Access::Lookup { payload } => (jose::Authorization::Jwk, payload),
            Access::Register { .. } => (
                jose::Authorization::Jwk,
                state
                    .registration
                    .as_ref()
                    .ok_or(FailureKind::InvalidInput)?
                    .as_slice(),
            ),
            Access::Account { kid, payload } => (jose::Authorization::Kid(kid), payload),
            Access::Revocation(work) => (jose::Authorization::Kid(work.kid()), work.payload()),
        };
        Ok(jose::Input {
            target: self.request.target,
            key: state.key,
            authorization,
            payload,
        })
    }
}
