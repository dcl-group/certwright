//! Design §7.3. Never persist the token, derived TXT string or a propagation approval.

use std::{sync::Arc, time::SystemTime};

use zeroize::Zeroizing;

use crate::{
    AccountKey, AuthorizationSnapshot, Certainty, Client, Clock, Crypto, Evidence, FailureKind,
    Limits, Observed, Observer, OperationContext, OrderSnapshot, Outcome, Purpose, Transport,
};

use super::{ChallengeRef, material};

struct Publication {
    guard: crate::order::Guard,
    reference: ChallengeRef,
    owner: String,
    value: Zeroizing<String>,
}

/// The exact owner and unquoted TXT value for one pending DNS-01 challenge.
/// Keep other values at the same owner intact. Distribution and cleanup belong to the caller.
pub struct Dns01Material(Arc<Publication>);

redacted!(Dns01Material);

impl Dns01Material {
    /// Lowercase DNS owner without a trailing dot, including the service label.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.0.owner
    }

    /// ASCII digest without quoting, whitespace or padding (RFC 8555 §8.4).
    #[must_use]
    pub fn value(&self) -> &str {
        &self.0.value
    }

    /// The scoped authorization and challenge that produced this exact value.
    #[must_use]
    pub fn challenge(&self) -> &ChallengeRef {
        &self.0.reference
    }

    /// Approve one logical acknowledgment after independently confirming propagation.
    /// Supply the exact owner and TXT value that the application observed. This check is
    /// local and performs no DNS lookup. Reobserve after an interruption, a binding change
    /// or a shorter validation window on any required authorization.
    ///
    /// # Errors
    ///
    /// Rejects different bytes or an invalidated observation. The signed operation also
    /// checks the active account, current authorization, resource deadlines and key.
    pub fn approve(self, owner: &str, value: &str) -> Result<DnsApproval, FailureKind> {
        if owner != self.owner() || value != self.value() || !self.0.guard.live() {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(DnsApproval(Acknowledgment(self.0)))
    }
}

/// A consumed-on-use propagation decision. Only [approval](Dns01Material::approve) can create it.
///
/// ```compile_fail
/// fn duplicate(proof: certwright::DnsApproval) {
///     let first = proof;
///     let second = proof;
/// }
/// ```
pub struct DnsApproval(pub(super) Acknowledgment);

redacted!(DnsApproval);

/// The checked binding for an admitted acknowledgment, for observer comparison only.
/// A copy grants no right to repeat the operation.
#[derive(Clone)]
pub struct Acknowledgment(Arc<Publication>);

redacted!(Acknowledgment);

impl Acknowledgment {
    /// Serialize by account and this challenge URL across all orders (design §10.3).
    #[must_use]
    pub fn challenge(&self) -> &ChallengeRef {
        &self.0.reference
    }

    pub(crate) fn check(
        &self,
        key: &AccountKey,
        crypto: &impl Crypto,
        limits: &Limits,
    ) -> Result<(), FailureKind> {
        let reference = self.challenge();
        let fingerprint = reference
            .parent
            .order()
            .reference()
            .intent()
            .account()
            .claim()
            .fingerprint();
        let value = material::txt(key, fingerprint, &reference.token, crypto, limits)?;
        if !self.0.guard.live()
            || self.0.owner != reference.facts.name().dns01_owner()
            || self.0.value.as_str() != value.as_str()
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Derive DNS-01 material with the bound public JWK (RFC 8555 §§8.1 and 8.4).
    ///
    /// This operation is local. It neither contacts DNS nor requests a signature or nonce.
    /// Use the current public key from [the signer](crate::Signer::public). A matching owner
    /// does not prove that the correct value propagated for this challenge.
    ///
    /// # Errors
    ///
    /// Rejects stale, foreign, inactive or expired inputs, missing DNS-01, unsupported routes
    /// and a different account key. Every known member must belong to this order's requested
    /// names, including the wildcard flag. A stop returns local evidence without an allocation.
    pub fn dns01(
        &self,
        op: &OperationContext<'_>,
        account_key: &AccountKey,
        order: &OrderSnapshot,
        authorization: &AuthorizationSnapshot,
    ) -> Outcome<Dns01Material> {
        let local = |kind| op.local_failure(kind, Certainty::NotApplicable);
        self.check_local_context(op).map_err(local)?;
        let reference = authorization
            .challenge()
            .ok_or_else(|| local(FailureKind::Unsupported))?;
        self.orders.current(&order.view.guard).map_err(local)?;
        if !reference.parent.view.guard.matches(&order.view.guard)
            || order.observation().observed_by() != reference.parent.order().observed_by()
            || !order.identifiers().contains(reference.facts.name())
        {
            return Err(local(FailureKind::BindingMismatch));
        }
        let (guard, cutoff) = reference
            .window(&self.validations, Purpose::Acknowledge)
            .map_err(local)?;
        self.orders.current(&guard).map_err(local)?;
        self.routing
            .authorize(Purpose::Acknowledge, reference.url(), &self.limits)
            .map_err(|_| local(FailureKind::PolicyDenied))?;
        let expired = |now: SystemTime| cutoff.is_some_and(|end| now >= end);
        if expired(self.time.clock().utc()) {
            return Err(local(FailureKind::Deadline));
        }
        let fingerprint = order.reference().intent().account().claim().fingerprint();
        let value = material::txt(
            account_key,
            fingerprint,
            &reference.token,
            self.crypto(),
            &self.limits,
        )
        .map_err(local)?;
        let owner = reference.facts.name().dns01_owner();
        self.check_local_context(op).map_err(local)?;
        if expired(self.time.clock().utc()) {
            return Err(local(FailureKind::Deadline));
        }
        self.orders.current(&guard).map_err(local)?;
        let publication = Publication {
            guard,
            reference: reference.clone(),
            owner,
            value,
        };
        Ok(Observed {
            value: Dns01Material(Arc::new(publication)),
            evidence: Evidence::local(op),
        })
    }
}
