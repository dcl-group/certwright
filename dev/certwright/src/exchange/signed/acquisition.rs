//! A permit on the signed request owns no slot. Each child has its own admission and debit.

use crate::{
    AttemptOrigin, Certainty, Clock, Crypto, FailureKind, Method, Observer, OperationContext,
    Purpose, Registry, Signer, Transport, transport::RequestSpec,
};

use super::{
    super::{Attempt, Conditions, Exchange, Permit},
    Flow, History, State,
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>
    Flow<'_, T, O, C, K, S, G>
{
    pub(super) async fn acquire(
        &self,
        parent: &Exchange<'_, T, O, C, K>,
        attempt: &Attempt,
        state: &mut State<'_>,
        history: &mut History,
        permit: &Permit<'_>,
    ) -> Result<(), FailureKind> {
        // RFC 8555 §7.2 and design §5.2. Only a cold initial checkout reaches this loop.
        for method in [Method::Head, Method::Get] {
            history.credit()?;
            self.check_approval(parent, permit).await?;
            self.recheck(parent, attempt, state, permit).await?;
            let result = match self.child(parent, state, history, permit, method).await {
                Err(FailureKind::Deadline) => {
                    // A shorter connector or exchange timer can expire while both the
                    // operation and its parent permit are still valid.
                    self.client
                        .time
                        .check(&permit.expiry, self.op.cancellation)
                        .map_err(|kind| parent.permit_error(kind))?;
                    return Err(FailureKind::Deadline);
                }
                result => result?,
            };
            self.recheck(parent, attempt, state, permit).await?;
            history.credit()?;
            if result {
                return Ok(());
            }
        }
        Err(FailureKind::InvalidResponse)
    }

    async fn child(
        &self,
        parent: &Exchange<'_, T, O, C, K>,
        state: &mut State<'_>,
        history: &mut History,
        permit: &Permit<'_>,
        method: Method,
    ) -> Result<bool, FailureKind> {
        let client = self.client;
        let directory = self.request.directory;
        let target = directory.data().new_nonce();
        client
            .routing
            .authorize(Purpose::NewNonce, target, &client.limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        let op = OperationContext {
            scope: self.op.scope,
            operation: self.op.operation,
            correlation: self.op.correlation,
            deadline: permit.expiry.clone(),
            cancellation: self.op.cancellation,
            attempt_limit: self.op.attempt_limit,
            commit_timeout: self.op.commit_timeout,
        };
        let request = RequestSpec {
            purpose: Purpose::NewNonce,
            method,
            target,
            payload: &[],
            body_limit: match method {
                Method::Head => 0,
                Method::Get => client.limits.nonce_error_bytes(),
                Method::Post | Method::TlsProbe => return Err(FailureKind::InvalidInput),
            },
        };
        let conditions = Conditions {
            origin: AttemptOrigin::NonceFor(parent.plan.attempt()),
            directory: Some(directory.clone()),
            account_guard: self.request.account_guard.cloned(),
            mutation_guard: self.mutation.clone(),
            issuance: self.request.issuance.clone(),
            revocation: parent.plan.revocation.clone(),
            nonce_for_registration: matches!(self.request.access, super::Access::Register { .. }),
            ..Conditions::default()
        };
        let exchange = Exchange::allocate(client, &op, &request, conditions).await?;
        let mut attempt = history.begin(self.journal, &exchange.plan, Certainty::NotApplicable)?;
        let result = exchange
            .run(&mut attempt, &[], |_| Ok(()))
            .await
            .and_then(
                |()| match (method, attempt.summary.status, attempt.nonce.take()) {
                    (Method::Head, Some(405 | 501), _) | (Method::Head, Some(200 | 204), None) => {
                        Ok(false)
                    }
                    (Method::Head, Some(200 | 204), Some((nonce, at)))
                    | (Method::Get, Some(204), Some((nonce, at))) => {
                        state
                            .session
                            .reserve(nonce, at, client.time.clock().now())?;
                        Ok(true)
                    }
                    _ => Err(FailureKind::InvalidResponse),
                },
            );
        history.end(attempt, result.is_err())?;
        result
    }
}
