//! RFC 8555 §7.4. One explicit operation, with no polling or automatic creation.

use std::sync::Arc;

use crate::{
    Account, Certainty, CheckedCsr, Client, Clock, Crypto, CsrError, FailureKind, Observer,
    OperationContext, Outcome, Registry, Signer, Transport,
};

use super::{Issuance, OrderInput, OrderReference, OrderSnapshot, ReadyOrder, wire};

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Requests one order on a confirmed account (RFC 8555 §7.4).
    ///
    /// The caller commits the creation evidence before acting on the result. Inspect
    /// [the origin](super::OrderObservation::requires_reconciliation) and the CA status.
    /// [`OrderInput::replacing`] requests the exact RFC 9773 §5 predecessor. A refusal
    /// never causes the client to retry without it. Preserve that binding on every read.
    /// No authorization fetch, DNS update or CSR submission follows automatically.
    ///
    /// # Cancellation
    ///
    /// Drop or interruption after dispatch can hide an accepted creation. Preserve its debit
    /// and use the journal's Location for a separate, approved read. Do not retry on a timeout.
    ///
    /// # Errors
    ///
    /// Rejects stale account, profile or replacement authority, an unsupported observer, invalid input,
    /// transport or commitment failures, and inconsistent replies. See
    /// [the creation decision](crate::Failure::creation_action).
    pub async fn new_order<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        input: OrderInput,
    ) -> Outcome<OrderSnapshot> {
        let local = |kind| op.local_failure(kind, Certainty::Unsent);
        let plan = self
            .issue_plan(op, account, Issuance::Create(input.clone()))
            .map_err(local)?;
        let payload = wire::creation(
            input.names(),
            input.profile().map(crate::ProfileSelection::name),
            input
                .predecessor()
                .map(|value| value.certificate().identifier().as_str()),
            &self.limits,
        )
        .map_err(local)?;
        self.issue(op, account, &plan, &payload, |reply| {
            self.order_response(&plan, reply)
        })
        .await
    }

    /// Reconciles one located order using a signed empty payload (RFC 8555 §§6.3 and 7.4).
    /// The original intent, account and observed immutable coordinates stay bound on every read.
    /// A well-formed [invalid order](crate::OrderStatus::Invalid) is a successful observation.
    /// Its current members are available for [diagnosis](Self::inspect_authorization).
    ///
    /// # Cancellation
    ///
    /// An interrupted read spends its recorded credit. Reconcile the original creation and
    /// any pending finalization independently. A later ready read cannot disprove issuance.
    ///
    /// # Errors
    ///
    /// Fails for a missing binding, quarantine, inadmissible route, transport or observer
    /// failure, or a malformed or inconsistent order. A confirmed conflict withdraws local permissions.
    /// A denied link can still leave [checked evidence](crate::IssuanceEvidence::superseded_order)
    /// that prevents submission. Never follow a link from that evidence.
    pub async fn read_order<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        order: &OrderReference,
    ) -> Outcome<OrderSnapshot> {
        let plan = self
            .issue_plan(op, account, Issuance::ReadOrder(order.clone()))
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        self.issue(op, account, &plan, &[], |reply| {
            self.order_response(&plan, reply)
        })
        .await
    }

    /// Submits the caller's exact signed PKCS #10 DER to a current ready order (RFC 8555 §7.4).
    ///
    /// The caller must independently verify the CSR signature, own the reserved leaf key, and
    /// approve the subject and SANs. The client additionally checks the DNS set and key roles.
    /// An order may arrive ready before any authorization read (RFC 8555 §7.1.3). Every known
    /// member must still be valid and unexpired, including those shared with earlier orders.
    /// The observer must serialize admission and dispatch by account and order across workers.
    ///
    /// # Cancellation
    ///
    /// Preserve the immutable CSR and fence across interruption. Never repeat an unresolved
    /// submission, even when a later read still reports ready. Reconcile by admitted reads.
    ///
    /// # Errors
    ///
    /// Rejects malformed or mismatched input, account key reuse, stale observations, unavailable
    /// coordination, transport errors or inconsistent replies. Only a definitively rejected
    /// badNonce attempt with an acknowledged reservation can have an automatic successor.
    pub async fn finalize_csr<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        order: &ReadyOrder,
        csr_der: &[u8],
    ) -> Outcome<OrderSnapshot> {
        let local = |kind| op.local_failure(kind, Certainty::Unsent);
        self.check_context(op).map_err(local)?;
        if !self.observer.supports_issuance() {
            return Err(local(FailureKind::Unsupported));
        }
        self.confirmed_guard(op, account).map_err(local)?;
        self.orders.current(&order.0.guard).map_err(local)?;
        let reference = order.observation().reference();
        self.check_order(account.state.as_unconfirmed().reference(), reference)
            .map_err(local)?;
        let (_, expires) = self.validations.ready(order).map_err(local)?;
        if expires.is_some_and(|at| self.time.clock().utc() >= at) {
            return Err(local(FailureKind::Deadline));
        }
        let csr = CheckedCsr::from_der(
            csr_der,
            reference.intent().names(),
            self.crypto(),
            &self.limits,
        )
        .map_err(|error| {
            local(match error {
                CsrError::Crypto(_) => FailureKind::Crypto,
                CsrError::Allocation => FailureKind::BudgetExhausted,
                _ => FailureKind::InvalidInput,
            })
        })?;
        let csr = Arc::new(csr);
        let action = Issuance::Finalize {
            order: order.clone(),
            csr: Arc::clone(&csr),
        };
        let plan = self.issue_plan(op, account, action).map_err(local)?;
        let payload = wire::finalize(&csr, &self.limits).map_err(local)?;
        self.issue(op, account, &plan, &payload, |reply| {
            self.order_response(&plan, reply)
        })
        .await
    }
}
