//! Construct one immutable pin intention from the admitted account and request.

use crate::{
    AccountClaim, AttemptOrigin, Digest, DirectorySnapshot, FailureKind, Finalization,
    KeyFingerprint, Method, OperationContext, PinIntent, Purpose, Target, TermsConsent,
    account::AccountGuard, transport::RequestSpec,
};

/// Attributes selected by the operation before allocation. The signed parent carries
/// the pin. A child only references the parent's attempt, never its witness or content.
#[derive(Default)]
pub(super) struct Conditions {
    pub(super) origin: AttemptOrigin,
    pub(super) directory: Option<DirectorySnapshot>,
    pub(super) renewal: Option<crate::EligiblePredecessor>,
    pub(super) claim: Option<AccountClaim>,
    pub(super) account_guard: Option<AccountGuard>,
    pub(super) mutation_guard: Option<std::sync::Weak<()>>,
    pub(super) account_url: Option<Target>,
    pub(super) registration: bool,
    pub(super) consent: Option<TermsConsent>,
    pub(super) external: bool,
    // A nonce child can depend on current metadata without inheriting a pin.
    pub(super) nonce_for_registration: bool,
    pub(super) leaf: Option<Leaf>,
    pub(super) issuance: Option<std::sync::Arc<crate::order::IssuePlan>>,
    pub(super) revocation: Option<std::sync::Arc<crate::RevocationIntent>>,
}

/// Derived directly from one immutable checked request and the ready order.
pub(super) struct Leaf {
    pub(super) order: Target,
    pub(super) ready_revision: u64,
    pub(super) digest: Digest,
    pub(super) fingerprint: KeyFingerprint,
}

impl Conditions {
    pub(super) fn intent(
        &self,
        op: &OperationContext<'_>,
        spec: &RequestSpec<'_>,
    ) -> Result<Option<PinIntent>, FailureKind> {
        if !self.registration && (self.consent.is_some() || self.external) {
            return Err(FailureKind::BindingMismatch);
        }
        if matches!(self.origin, AttemptOrigin::NonceFor(_))
            && (self.claim.is_some()
                || self.account_url.is_some()
                || self.registration
                || self.leaf.is_some()
                || spec.purpose != Purpose::NewNonce
                || !matches!(spec.method, Method::Get | Method::Head))
        {
            return Err(FailureKind::BindingMismatch);
        }
        if !self.registration && self.leaf.is_none() {
            return Ok(None);
        }
        let claim = self.claim.as_ref().ok_or(FailureKind::KeyConflict)?;
        let intent = match (self.registration, &self.leaf, &self.account_url) {
            (true, None, None)
                if spec.purpose == Purpose::NewAccount && spec.method == Method::Post =>
            {
                PinIntent::registration(
                    op.scope.clone(),
                    op.operation,
                    claim.clone(),
                    spec.target.clone(),
                )
            }
            (false, Some(leaf), Some(account))
                if spec.purpose == Purpose::Finalize
                    && spec.method == Method::Post
                    && leaf.ready_revision != 0 =>
            {
                let retry = match self.origin {
                    AttemptOrigin::Initial => None,
                    AttemptOrigin::RetryOf(id) => Some(id),
                    AttemptOrigin::NonceFor(_) => return Err(FailureKind::BindingMismatch),
                };
                let request = Finalization::new(
                    account.clone(),
                    leaf.order.clone(),
                    spec.target.clone(),
                    leaf.ready_revision,
                    leaf.digest,
                    leaf.fingerprint,
                    retry,
                );
                PinIntent::finalization(op.scope.clone(), op.operation, claim.clone(), request)
            }
            _ => return Err(FailureKind::BindingMismatch),
        };
        intent.map(Some).map_err(|error| error.failure_kind())
    }
}
