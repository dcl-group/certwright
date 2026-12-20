//! RFC 8555 §§6.3, 7.3.6 and 7.6. A locally retired issuer has a separate read path.

use std::sync::Arc;

use zeroize::Zeroizing;

use crate::{
    Account, AccountStatus, Certainty, Client, Clock, Crypto, Failure, FailureKind, Method,
    Observed, Observer, OperationContext, Outcome, Purpose, Registry, Rejection, Signer, Stage,
    Transport, Unconfirmed,
    account::{
        AccountGuard, AccountIdentity, ExternalAssociation, response::Intent, wire as account_wire,
    },
    exchange::{
        Decoded,
        signed::{self, Access, Request},
    },
    order::same_account,
};

use super::{
    Action, IssuanceRecord, RevocationIntent, RevocationOnly, RevocationOutcome, RevocationReason,
    RevocationRequest, wire,
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Explicitly refresh a locally retired issuer for one authenticated classic issuance.
    ///
    /// The caller authorizes this POST-as-GET separately from any later revocation. Verify the
    /// history before calling. Only a valid account with the original URL, claim and signer
    /// can yield [revocation-only access](RevocationOnly). No active confirmation is issued.
    /// Use [the ordinary read](Self::read_account) for an active account.
    ///
    /// # Cancellation
    ///
    /// A stop prevents new work. Journal commits have an independent timeout. A dropped future
    /// can leave charged attempts or an observed conflict. Reconcile the original journal first.
    ///
    /// # Errors
    ///
    /// Rejects missing capability, foreign history, ineligible role, withdrawn approval,
    /// conflicting Location, unusable account or incomplete response. Inspect the returned
    /// evidence on admission, signing, transport or observer failure.
    pub async fn read_account_for_revocation<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G, Unconfirmed>,
        issuance: &IssuanceRecord,
    ) -> Outcome<RevocationOnly> {
        let refuse = |kind| op.local_failure(kind, Certainty::NotApplicable);
        let identity = account.identity;
        let reference = account.state.reference();
        let guard = self
            .account_guard(op, identity, Some(reference), None)
            .map_err(refuse)?;
        if !same_account(reference, issuance.account()) {
            return Err(refuse(FailureKind::BindingMismatch));
        }
        if identity.require_association && reference.association() == ExternalAssociation::Unproven
        {
            return Err(refuse(FailureKind::PolicyDenied));
        }
        let work = RevocationRequest {
            intent: Arc::new(RevocationIntent {
                record: issuance.clone(),
                action: Action::Refresh,
            }),
            der: None,
            payload: Zeroizing::new(Vec::new()),
        };
        let request = work.request(identity, &guard, self.limits.body_bytes());
        signed::execute(self, op, request, |reply| {
            let url = self.account_location(identity, Intent::Read(reference), &reply)?;
            let document = account_wire::decode(reply.body, None, &self.limits)?;
            let status = AccountStatus::observed(document.status);
            *reply.account_status = Some(Arc::new(status.clone()));
            // Withdraw earlier views even if settlement or delivery of this observation fails.
            self.accounts
                .observe(identity.claim, &guard, url, &status)?;
            if status != AccountStatus::Valid {
                return Err(FailureKind::PolicyDenied);
            }
            Ok(Decoded::confirmed(RevocationOnly {
                reference: account.state.clone(),
                guard: guard.clone(),
                retired: Some(issuance.clone()),
            }))
        })
        .await
    }

    /// Revoke the approved original certificate using its issuing account (RFC 8555 §7.6).
    ///
    /// Authenticate the [classic history](IssuanceRecord) and authorize this exact operation
    /// and optional reason before calling. Narrow an active [confirmation](crate::Confirmed)
    /// or use [a retired issuer refresh](Self::read_account_for_revocation). Pass the original
    /// primary leaf DER, even if a different path was deployed. No signer substitution occurs.
    ///
    /// Only a complete HTTP 200 response with an empty body confirms this request. A nonempty
    /// 200 leaves the effect [unknown](Certainty::Unknown). A matching top-level HTTP 400
    /// `alreadyRevoked` problem is a distinct terminal outcome after both rejection and
    /// settlement acknowledgments. That attempt retains [rejected](Certainty::Rejected)
    /// effect and the validated problem in evidence.
    ///
    /// # Cancellation
    ///
    /// Cancellation stops new work. A lost reply or interrupted dispatch can leave revocation
    /// uncertain. Preserve the debit and reconcile the original intent before any new decision.
    /// No generic revocation status read is available. Dropping this future returns no evidence.
    ///
    /// # Errors
    ///
    /// Rejects stale authority, an unsupported endpoint or observer, malformed or oversized DER,
    /// a mismatched account, issuance or digest, and policy or inventory refusals. Remote problems,
    /// including badRevocationReason, remain available on the decisive attempt. Only an
    /// acknowledged badNonce can qualify for an automatic retry under a durable observer.
    pub async fn revoke<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G, RevocationOnly>,
        issuance: &IssuanceRecord,
        der: &[u8],
        reason: Option<RevocationReason>,
    ) -> Outcome<RevocationOutcome> {
        let refuse = |kind| op.local_failure(kind, Certainty::Unsent);
        let identity = account.identity;
        let state = account.state;
        let guard = self
            .account_guard(
                op,
                identity,
                Some(state.as_unconfirmed().reference()),
                Some(state.guard()),
            )
            .map_err(refuse)?;
        let access = state.access(issuance).map_err(refuse)?;
        let target = identity
            .directory
            .data()
            .revoke_cert()
            .ok_or_else(|| refuse(FailureKind::Unsupported))?;
        let work = RevocationRequest {
            intent: Arc::new(RevocationIntent {
                record: issuance.clone(),
                action: Action::Revoke {
                    access,
                    target: target.clone(),
                    reason,
                },
            }),
            der: Some(der),
            payload: wire::encode(der, reason, &self.limits).map_err(refuse)?,
        };
        let request = work.request(identity, &guard, self.limits.body_bytes());
        match signed::execute(self, op, request, |reply| {
            // RFC 8555 §7.6. Confirm only a complete empty response to the exact POST.
            if reply.head.status() != 200 || !reply.body.is_empty() {
                return Err(FailureKind::InvalidResponse);
            }
            Ok(Decoded::confirmed(RevocationOutcome::Revoked))
        })
        .await
        {
            Err(error) if already_revoked(&error) => Ok(Observed {
                value: RevocationOutcome::AlreadyRevoked,
                evidence: *error.evidence,
            }),
            other => other,
        }
    }
}

impl RevocationRequest<'_> {
    fn request<'a, S, G>(
        &'a self,
        identity: &'a AccountIdentity<'_, S, G>,
        guard: &'a AccountGuard,
        body_limit: usize,
    ) -> Request<'a, S, G> {
        Request {
            directory: identity.directory,
            signer: identity.signer,
            registry: identity.registry,
            claim: identity.claim,
            access: Access::Revocation(self),
            account_guard: Some(guard),
            consent: None,
            issuance: None,
            target: self.intent.target(),
            purpose: self.intent.purpose(),
            effect: self.intent.effect(),
            body_limit,
        }
    }
}

// RFC 8555 §7.6 and design §9.3. The shared problem classifier checks the entire decoded
// type and advisory status. Never promote a child, lost acknowledgment or interrupted result.
fn already_revoked(error: &Failure) -> bool {
    error.kind == FailureKind::Acme
        && error.evidence.decisive_attempt().is_some_and(|row| {
            row.purpose == Purpose::RevokeCert
                && row.method == Method::Post
                && row.parent.is_none()
                && row.status == Some(400)
                && row.stage == Stage::BodyComplete
                && row.headers_recorded
                && row.settled
                && row.rejection.is_some_and(|refusal| {
                    refusal.acknowledged && refusal.reason == Rejection::AlreadyRevoked
                })
        })
}
