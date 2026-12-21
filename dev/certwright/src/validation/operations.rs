//! Signed authorization and challenge operations (RFC 8555 §§7.5 and 7.5.1).

use std::sync::Arc;

use crate::{
    Account, AuthorizationRef, Certainty, Client, Clock, Crypto, FailureKind, Issuance, LinkStatus,
    Observer, OperationContext, Outcome, Purpose, Registry, Relation, Signer, Transport,
    exchange::{Decoded, signed::Representation},
    order::IssuePlan,
};

use super::{
    AuthorizationObservation, AuthorizationSnapshot, AuthorizationStatus, ChallengeDetails,
    ChallengeObservation, ChallengeRef, ChallengeSnapshot, DnsApproval, wire,
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Read one authorization of a pending or ready order by signed POST-as-GET.
    /// Use [inspection](Self::inspect_authorization) to diagnose an invalid order.
    ///
    /// The result describes observed state. For a valid authorization compare its expiry.
    /// For a pending one inspect the DNS-01 challenge before publishing anything. A refresh
    /// invalidates earlier local permissions, even if it is interrupted.
    ///
    /// # Cancellation
    ///
    /// The observer retains all committed debits. A fresh read can restore eligibility.
    ///
    /// # Errors
    ///
    /// Rejects stale or foreign parents, a different identifier, non-200 or malformed data,
    /// and pending authorizations without a unique usable DNS-01 choice. The attempt retains
    /// the checked authorization even if selection fails or routing denies the challenge.
    /// Neither refusal can lift a suspension or extend a known deadline.
    /// A terminal failure blocks triggers for the entire order. Reconcile ambiguous, unknown
    /// or malformed observations with an independent authorization read.
    pub async fn read_authorization<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        authorization: &AuthorizationRef,
    ) -> Outcome<AuthorizationSnapshot> {
        let action = Issuance::ReadAuthorization(authorization.clone());
        let plan = self
            .issue_plan(op, account, action)
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        self.issue(op, account, &plan, &[], |reply| {
            self.authorization_response(&plan, authorization, reply)
        })
        .await
    }

    /// Inspect one member of a current invalid order (RFC 8555 §§6.3, 7.1.3–4 and 7.5).
    ///
    /// Supply the original confirmed account and a member from the latest
    /// [order snapshot](crate::OrderSnapshot::authorizations). This separately admitted
    /// POST-as-GET uses [`Purpose::ReadAuthorization`] and [`Issuance::InspectAuthorization`].
    /// It can investigate an expired order within the operation deadline. An unavailable
    /// member or a pending challenge alone cannot identify a failed validation.
    ///
    /// The observation contains no token or permission to answer a challenge. If another
    /// order shares the member, refresh it under that order before relying on its validity.
    /// A terminal failure still blocks further issuance using this authorization.
    /// For a pending member, a missing or ambiguous DNS-01 choice suspends issuance until
    /// an independent active refresh. Only a uniquely identified DNS-01 can establish
    /// a terminal challenge failure while the authorization is pending.
    ///
    /// # Cancellation
    ///
    /// Committed debits remain spent. Check the attempt's
    /// [authorization evidence](crate::IssuanceEvidence::authorization) and reconcile
    /// any interrupted journal commit before recording a failure against a name.
    ///
    /// # Errors
    ///
    /// Rejects a stale, foreign or non-invalid parent, a conflicting name or location,
    /// invalid representations, unsuccessful HTTP responses and adapter failures.
    pub async fn inspect_authorization<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        authorization: &AuthorizationRef,
    ) -> Outcome<AuthorizationObservation> {
        let action = Issuance::InspectAuthorization(authorization.clone());
        let plan = self
            .issue_plan(op, account, action)
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        self.issue(op, account, &plan, &[], |reply| {
            let checked = self.authorization_response(&plan, authorization, reply)?;
            Ok(Decoded::confirmed(checked.value.observation().clone()))
        })
        .await
    }

    fn authorization_response(
        &self,
        plan: &IssuePlan,
        reference: &AuthorizationRef,
        mut reply: Representation<'_>,
    ) -> Result<Decoded<AuthorizationSnapshot>, FailureKind> {
        if reply.head.status() != 200 {
            return Err(FailureKind::InvalidResponse);
        }
        let result = self.checked_authorization(plan, reference, &mut reply);
        // A fully checked but superseded observation has already been
        // reconciled by the book. A malformed body has no such observation.
        if reply.facts.authorization.is_none()
            && matches!(
                result,
                Err(FailureKind::InvalidResponse
                    | FailureKind::Unsupported
                    | FailureKind::BindingMismatch)
            )
        {
            self.validations.suspend(reference)?;
        }
        result
    }

    fn checked_authorization(
        &self,
        plan: &IssuePlan,
        reference: &AuthorizationRef,
        reply: &mut Representation<'_>,
    ) -> Result<Decoded<AuthorizationSnapshot>, FailureKind> {
        let mut document = wire::authorization(reply.body, &self.limits)?;
        let intent = reference.order().reference().intent();
        if !intent.names().contains(&document.name)
            || reply
                .head
                .info()
                .location_target()
                .is_some_and(|url| url != reference.url())
        {
            return Err(FailureKind::BindingMismatch);
        }
        // Use the same evidence rule for active and diagnostic reads. Inspection
        // retains even an ambiguous list and never extracts a challenge token.
        let pending = (document.status == "pending").then(|| wire::dns_index(&document));
        let choice = match (&plan.action, pending) {
            (Issuance::ReadAuthorization(_), Some(index)) => Some(index.and_then(|at| {
                let challenge = document
                    .challenges
                    .get_mut(at)
                    .ok_or(FailureKind::InvalidResponse)?;
                self.routing
                    .authorize(Purpose::ReadChallenge, &challenge.url, &self.limits)
                    .map_err(|_| FailureKind::PolicyDenied)?;
                challenge.token.take().ok_or(FailureKind::InvalidResponse)
            })),
            _ => None,
        }
        .transpose();
        let observed = Arc::new(AuthorizationObservation {
            creation: intent.creation(),
            url: reference.url().clone(),
            observed_by: reply.id,
            observed_at: reply.head.observed_at(),
            name: document.name,
            status: AuthorizationStatus::observed(document.status),
            expires: document.expires,
            pending_dns: pending.and_then(Result::ok),
            challenges: document
                .challenges
                .into_iter()
                .map(ChallengeDetails::observed)
                .collect(),
        });
        // Compare and retain the member identity and deadline before reporting
        // a selection or route error. Neither error can erase those facts.
        let (authorization_epoch, challenge_epoch) = self.validations.publish(
            plan.guard.as_ref().ok_or(FailureKind::BindingMismatch)?,
            reference,
            &observed,
            choice.is_ok(),
            &mut reply.facts.authorization,
        )?;
        let selected = if let Some(token) = choice? {
            let details = observed.pending_dns().ok_or(FailureKind::InvalidResponse)?;
            Some(ChallengeRef {
                parent: reference.clone(),
                facts: Arc::clone(&observed),
                observed_at: observed.observed_at(),
                details: details.clone(),
                token: Arc::new(token),
                authorization_epoch,
                challenge_epoch,
            })
        } else {
            None
        };
        Ok(Decoded::confirmed(AuthorizationSnapshot {
            parent: reference.clone(),
            facts: observed,
            selected,
        }))
    }

    /// Read one previously selected DNS-01 challenge without triggering validation.
    /// A successful direct observation replaces the previous challenge handle. Read the
    /// authorization separately to learn whether the issuer has accepted the identifier.
    /// The order and selected member retain their deadlines across an omitted expiry.
    /// An unrelated sibling does not limit this reconciliation read.
    ///
    /// # Cancellation
    ///
    /// A stop never submits an acknowledgment. Reconcile any recorded read through the journal.
    ///
    /// # Errors
    ///
    /// Rejects a stale or expired parent, a conflicting URL, type, token or up relation,
    /// invalid content, admission failures and interrupted exchanges.
    pub async fn read_challenge<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        challenge: &ChallengeRef,
    ) -> Outcome<ChallengeSnapshot> {
        let action = Issuance::ReadChallenge(Arc::new(challenge.clone()));
        let plan = self
            .issue_plan(op, account, action)
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        self.issue(op, account, &plan, &[], |reply| {
            self.challenge_response(challenge, reply)
        })
        .await
    }

    /// Submit the empty JSON object for one explicitly approved DNS-01 challenge.
    /// Keep a copy of the scoped challenge reference for a possible reconciliation read.
    ///
    /// # Cancellation
    ///
    /// A lost acknowledgment can still trigger validation. Keep the TXT value published.
    /// Reconcile both the challenge and authorization before any new propagation decision.
    ///
    /// # Errors
    ///
    /// Rejects a different key or binding, missing authority, stale propagation evidence,
    /// transport or journal failures and inconsistent replies. A definitive badNonce
    /// refusal can retry only with durable approval for the same operation.
    pub async fn acknowledge<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        approval: DnsApproval,
    ) -> Outcome<ChallengeSnapshot> {
        let reference = approval.0.challenge().clone();
        let action = Issuance::Acknowledge(approval.0);
        let plan = self
            .issue_plan(op, account, action)
            .map_err(|kind| op.local_failure(kind, Certainty::Unsent))?;
        // RFC 8555 §7.5.1 and §8.4. Distinct from an empty POST-as-GET payload.
        self.issue(op, account, &plan, b"{}", |reply| {
            self.challenge_response(&reference, reply)
        })
        .await
    }

    fn challenge_response(
        &self,
        reference: &ChallengeRef,
        reply: Representation<'_>,
    ) -> Result<Decoded<ChallengeSnapshot>, FailureKind> {
        let result = self.checked_challenge(reference, reply);
        if result.is_err() {
            // A conflicting direct observation invalidates earlier propagation approval.
            // Rotate only the exact live epoch, never a concurrent refresh.
            let _ = self.validations.direct(reference, None);
        }
        result
    }

    fn checked_challenge(
        &self,
        reference: &ChallengeRef,
        reply: Representation<'_>,
    ) -> Result<Decoded<ChallengeSnapshot>, FailureKind> {
        if reply.head.status() != 200 {
            return Err(FailureKind::InvalidResponse);
        }
        let document = wire::challenge(reply.body, &self.limits)?;
        if document.kind != reference.details().challenge_type()
            || &document.url != reference.url()
            || document.token.as_ref().map(|token| token.as_str()) != Some(reference.token.as_str())
        {
            return Err(FailureKind::BindingMismatch);
        }
        let details = ChallengeDetails::observed(document);
        let facts = Arc::new(ChallengeObservation {
            authorization: reference.facts.observed_by(),
            observed_by: reply.id,
            observed_at: reply.head.observed_at(),
            details: details.clone(),
        });
        let journal = reply.facts;
        journal.challenge = Some(Arc::clone(&facts));
        let challenge_epoch = self.validations.direct(reference, Some(&details))?;
        let reference = ChallengeRef {
            observed_at: facts.observed_at(),
            details,
            challenge_epoch,
            ..reference.clone()
        };
        Ok(Decoded::confirmed(ChallengeSnapshot { reference, facts }))
    }
}

impl ChallengeRef {
    // RFC 8555 §7.1. No up link may change the bound parent. Compare independent
    // head evidence before any observer wait or attempt to read an incomplete body.
    pub(crate) fn header_conflict(&self, fields: &crate::ResponseInfo) -> Option<FailureKind> {
        if matches!(
            fields.link_status(),
            LinkStatus::Invalid | LinkStatus::TooMany
        ) {
            return Some(FailureKind::InvalidResponse);
        }
        let conflict = fields.links().iter().any(|link| {
            link.relations().contains(&Relation::Up)
                && link.target() != self.authorization().url().as_str()
        }) || fields
            .location_target()
            .is_some_and(|url| url != self.url());
        conflict.then_some(FailureKind::BindingMismatch)
    }
}
