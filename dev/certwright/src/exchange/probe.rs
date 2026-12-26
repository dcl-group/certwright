//! A single admitted connection to an already authorized ACME origin, without HTTP.

use std::sync::Arc;

use crate::{
    Certainty, Client, Clock, DispatchReceipt, FailureKind, Method, NegotiatedTls, Observer,
    OperationContext, Outcome, Purpose, Target, Transport,
    transport::{self, RequestSpec},
};

use super::{Attempt, Conditions, Exchange, single};

impl<T: Transport, O: Observer, C: Clock, K: Send + Sync> Client<T, O, C, K> {
    /// Checks one authorized ACME route with the configured HTTPS connector.
    ///
    /// Pass the same purpose and target used for routing. For example, use
    /// [`Purpose::RenewalInfo`] with the [advertised base](crate::DirectoryData::renewal_info).
    /// A renewal base must have no query. A separate origin requires explicit
    /// approval for that purpose. This checks only
    /// the connection, including server authentication, TLS policy and HTTP/1.1 ALPN.
    /// It cannot establish resource availability or authorize a later request.
    ///
    /// The observer admits and charges one [`Method::TlsProbe`] attempt with zero body
    /// credit. The connector closes the stream without sending HTTP, acquiring a nonce
    /// or signing anything. It never retries a failed handshake. The directory cache
    /// and account state are unchanged. Use a fresh operation ID for each check.
    ///
    /// ```
    /// use certwright::{
    ///     Client, Clock, NegotiatedTls, Observer, OperationContext, Outcome, Purpose, Transport,
    /// };
    ///
    /// fn check_directory<'a, T: Transport, O: Observer, C: Clock>(
    ///     client: &'a Client<T, O, C>,
    ///     op: &'a OperationContext<'a>,
    /// ) -> impl Future<Output = Outcome<NegotiatedTls>> + Send + 'a {
    ///     client.probe_tls(op, Purpose::Directory, client.scope().directory().target())
    /// }
    /// ```
    ///
    /// # Cancellation
    ///
    /// Cancellation stops setup. The normal settlement has an independent commit timeout.
    /// Dropping the future drops any pending lookup or socket. Reconcile a missing
    /// acknowledgment in the observer before proceeding.
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::Unsupported`] for custom adapters, including forwarding
    /// wrappers. [`crate::EitherTransport`] follows its selected branch. A local refusal,
    /// connection failure, cancellation or unconfirmed commit returns the usual evidence.
    /// An authenticated [selection](crate::AttemptSummary::tls) can survive an ALPN refusal.
    /// A transport error alone cannot identify the peer's supported groups.
    pub async fn probe_tls(
        &self,
        op: &OperationContext<'_>,
        purpose: Purpose,
        target: &Target,
    ) -> Outcome<NegotiatedTls> {
        let failure = |kind| op.local_failure(kind, Certainty::NotApplicable);
        self.check_local_context(op).map_err(failure)?;
        if !transport::bundled_https(&self.transport)
            || matches!(purpose, Purpose::KeyChange | Purpose::NewAuthz)
        {
            return Err(failure(FailureKind::Unsupported));
        }
        self.check_transport().map_err(failure)?;
        self.routing
            .authorize(purpose, target, &self.limits)
            .map_err(|_| failure(FailureKind::PolicyDenied))?;
        let spec = RequestSpec {
            method: Method::TlsProbe,
            purpose,
            target,
            payload: &[],
            body_limit: 0,
        };
        let (exchange, evidence) = single(
            self,
            op,
            &spec,
            Conditions::default(),
            Certainty::NotApplicable,
        )
        .await?;
        let mut attempt = Attempt::new(&exchange.plan, Certainty::NotApplicable);
        let result = exchange.probe(&mut attempt).await;
        exchange.finish(evidence, attempt, result)
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Send + Sync> Exchange<'_, T, O, C, K> {
    async fn probe(&self, attempt: &mut Attempt) -> Result<NegotiatedTls, FailureKind> {
        let permit = match self.admit(&mut attempt.summary).await {
            Ok(permit) => permit,
            Err(reason) => return Err(self.close(attempt, reason).await),
        };
        let _slot = match self.slot(&permit).await {
            Ok(slot) => slot,
            Err(reason) => return Err(self.close(attempt, reason).await),
        };
        // As in emit, an abandoned dispatch must lose its marker before the slot.
        let live = Arc::new(());
        let receipt = self.dispatch(permit, &live, attempt).await?;
        let limit = receipt.body_limit();
        let result = self.stopped(self.handshake(receipt, attempt).await);
        self.settle(attempt, limit, result).await
    }

    async fn handshake(
        &self,
        receipt: DispatchReceipt,
        attempt: &mut Attempt,
    ) -> Result<NegotiatedTls, FailureKind> {
        let deadline = self.exchange_deadline()?;
        let result = self
            .transfer(&deadline, receipt, attempt, &[], |request| {
                transport::probe_tls(&self.client.transport, request)
            })
            .await;
        self.delivery(&deadline, result)?;
        attempt.summary.tls.ok_or(FailureKind::PolicyDenied)
    }
}
