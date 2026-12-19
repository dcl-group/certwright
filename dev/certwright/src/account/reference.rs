//! The registry role, a trusted record and a response header confer different rights.

use super::{
    AccountClaim, Arc, AttemptId, Client, Clock, Crypto, Evidence, FailureKind, JournalId, Limits,
    Observed, Observer, OperationContext, OperationId, Outcome, Purpose, RoutingPolicy, Scope,
    Signer, Target, Transport, fmt,
};

/// Evidence for the external account association, independent of login (RFC 8555 §7.3.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ExternalAssociation {
    /// This operation supplied no proof of association.
    Unproven,
    /// The issuer reflected the exact binding on creation.
    Reflected,
    /// The caller attested to separately authenticated association evidence.
    Attested,
}

/// A caller-authenticated or server-verified binding. A refresh still requires a valid role.
///
/// Use a trusted reference only after verifying the record's authenticity, latest revision,
/// claim and history. Treat every URL and key identifier as sensitive. Never construct this
/// value from a partial response, a provisional location or an unauthenticated record.
#[derive(Clone)]
pub struct AccountReference(Arc<Binding>);

struct Binding {
    scope: Scope,
    claim: AccountClaim,
    url: Target,
    association: ExternalAssociation,
}

redacted!(AccountReference);

impl AccountReference {
    /// Checks a caller-authenticated account reference locally (design §§6.2 and 10.1).
    ///
    /// The caller vouches for the exact URL's association with the claim and current
    /// configuration. This check grants neither registration nor signing authority.
    ///
    /// # Errors
    ///
    /// Rejects a different provider or directory and routes outside the current policy.
    pub fn from_trusted(
        routing: &RoutingPolicy,
        claim: &AccountClaim,
        url: &Target,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        claim
            .check_scope(routing.scope())
            .map_err(|e| e.failure_kind())?;
        routing
            .authorize(Purpose::ReadAccount, url, limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        Ok(Self::bound(
            routing.scope(),
            claim,
            url,
            ExternalAssociation::Unproven,
        ))
    }

    pub(super) fn bound(
        scope: &Scope,
        claim: &AccountClaim,
        url: &Target,
        association: ExternalAssociation,
    ) -> Self {
        Self(Arc::new(Binding {
            scope: scope.clone(),
            claim: claim.clone(),
            url: url.clone(),
            association,
        }))
    }

    /// Attests to protected external association evidence for this exact binding.
    ///
    /// Only call this after the application has independently verified the association,
    /// including the expected external identity. A successful lookup alone is insufficient.
    /// No receipt, external identifier or credential is stored here.
    #[must_use]
    pub fn with_verified_external_association(&self) -> Self {
        Self::bound(
            self.scope(),
            self.claim(),
            self.url(),
            ExternalAssociation::Attested,
        )
    }

    /// Provider, policy generation and exact directory of this binding.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.0.scope
    }

    /// The dedicated account key and its registry identity.
    #[must_use]
    pub fn claim(&self) -> &AccountClaim {
        &self.0.claim
    }

    /// The exact authenticated account URL. Protect its spelling in storage.
    #[must_use]
    pub fn url(&self) -> &Target {
        &self.0.url
    }

    /// Association evidence carried by this reference.
    #[must_use]
    pub fn association(&self) -> ExternalAssociation {
        self.0.association
    }
}

/// A checked account reference that can be used only for a separately admitted refresh.
#[derive(Clone)]
pub struct Unconfirmed(pub(super) AccountReference);

redacted!(Unconfirmed);

impl Unconfirmed {
    /// Borrows the authenticated identity. No remote status follows from this alone.
    #[must_use]
    pub fn reference(&self) -> &AccountReference {
        &self.0
    }
}

/// An account Location observed before delivery of a complete result (RFC 8555 §7.3).
///
/// Compare only with an original-key lookup. There is deliberately no conversion to an
/// account reference or read handle. A lost journal acknowledgment still needs reconciliation.
#[derive(Clone)]
pub struct ProvisionalAccountLocation {
    scope: Scope,
    claim: AccountClaim,
    operation: OperationId,
    journal: JournalId,
    attempt: AttemptId,
    url: Target,
}

redacted!(ProvisionalAccountLocation);

impl ProvisionalAccountLocation {
    /// Restores comparison evidence from an authenticated attempt row (design §10.1).
    ///
    /// Verify the attempt, original intent and successful response status in protected storage
    /// before this call. No role is created and no URL becomes a signing target.
    ///
    /// # Errors
    ///
    /// Rejects a different provider or directory, namespace collision, malformed target or
    /// URL outside the read policy.
    pub fn restore(
        routing: &RoutingPolicy,
        claim: &AccountClaim,
        operation: OperationId,
        journal: JournalId,
        attempt: AttemptId,
        url: &str,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        claim
            .check_scope(routing.scope())
            .map_err(|e| e.failure_kind())?;
        if claim.registry().as_bytes() == journal.as_bytes() {
            return Err(FailureKind::BindingMismatch);
        }
        let target = Target::parse(url, limits).map_err(|_| FailureKind::InvalidInput)?;
        routing
            .authorize(Purpose::ReadAccount, &target, limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        Ok(Self::observed(
            routing.scope(),
            claim,
            operation,
            journal,
            attempt,
            &target,
        ))
    }

    pub(crate) fn observed(
        scope: &Scope,
        claim: &AccountClaim,
        operation: OperationId,
        journal: JournalId,
        attempt: AttemptId,
        url: &Target,
    ) -> Self {
        Self {
            scope: scope.clone(),
            claim: claim.clone(),
            operation,
            journal,
            attempt,
            url: url.clone(),
        }
    }

    /// Exact spelling to retain only in the confidential attempt record.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }

    pub(super) const fn target(&self) -> &Target {
        &self.url
    }

    /// The provider configuration at observation.
    #[must_use]
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The original claim, including the account key fingerprint.
    #[must_use]
    pub const fn claim(&self) -> &AccountClaim {
        &self.claim
    }

    /// Original lookup or enrollment intent.
    #[must_use]
    pub const fn operation(&self) -> OperationId {
        self.operation
    }

    /// Namespace of the observing journal.
    #[must_use]
    pub const fn journal(&self) -> JournalId {
        self.journal
    }

    /// Attempt within that journal. Inspect its acknowledgment flags before persisting.
    #[must_use]
    pub const fn attempt(&self) -> AttemptId {
        self.attempt
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Checks a stored binding locally before discovery. The caller authenticates the record.
    ///
    /// This synchronous preflight checks directory and account routes, deadlines and the signer.
    /// It checks static transport compatibility without a live runtime. It performs no
    /// admission, signing or HTTP exchange. Obtain a current directory
    /// and perform an authenticated account read before using any saved resources.
    ///
    /// # Errors
    ///
    /// Rejects a wrong scope, journal collision, unusable route, changed key or unavailable
    /// signer. A stop before or after a local adapter call returns local evidence only.
    pub fn resume_account(
        &self,
        op: &OperationContext<'_>,
        signer: &impl Signer,
        saved: &AccountReference,
    ) -> Outcome<Unconfirmed> {
        let mut evidence = Evidence::local(op);
        let result = self.check_saved(op, signer, saved);
        evidence.sample_stop(op);
        match result {
            Ok(()) => Ok(Observed {
                value: Unconfirmed(saved.clone()),
                evidence,
            }),
            Err(kind) => Err(evidence.failure(kind)),
        }
    }

    fn check_saved(
        &self,
        op: &OperationContext<'_>,
        signer: &impl Signer,
        saved: &AccountReference,
    ) -> Result<(), FailureKind> {
        self.check_local_context(op)?;
        if saved.scope() != self.scope()
            || saved.claim().registry().as_bytes() == self.observer.namespace().as_bytes()
        {
            return Err(FailureKind::BindingMismatch);
        }
        // Design §§4.2 and 10.1. The stored scope can have been constructed under
        // a wider URL limit or different directory pins. Check both routes locally.
        for (purpose, url) in [
            (Purpose::Directory, saved.scope().directory().target()),
            (Purpose::ReadAccount, saved.url()),
        ] {
            self.routing
                .authorize(purpose, url, &self.limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
        }
        self.check_transport_config()?;
        self.time.check(&op.deadline, op.cancellation)?;
        let key = signer.public().map_err(|_| FailureKind::Signer)?;
        self.crypto()
            .validate_key(key.public_key())
            .map_err(|_| FailureKind::Crypto)?;
        let fingerprint = key
            .fingerprint(self.crypto())
            .map_err(|_| FailureKind::Crypto)?;
        self.time.check(&op.deadline, op.cancellation)?;
        if fingerprint != saved.claim().fingerprint() {
            return Err(FailureKind::KeyConflict);
        }
        Ok(())
    }
}
