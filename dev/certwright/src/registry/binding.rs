//! Immutable input to allocation, reservation and release (design §§5.5, 7.4 and 10.1).

use std::sync::Arc;

use crate::{
    AttemptId, Digest, JournalId, KeyFingerprint, OperationId, PinId, RegistryId, Scope, Target,
};

use super::{AccountClaim, RegistryError, RegistryResult};

/// The approved leaf key and exact CSR for one ready order revision.
///
/// The observer must also claim the authoritative order record at admission and recheck
/// ownership at dispatch, even if a different operation selects the same key and CSR.
#[derive(Clone, Eq, PartialEq)]
pub struct Finalization {
    account: Target,
    order: Target,
    target: Target,
    revision: u64,
    csr_digest: Digest,
    leaf_fingerprint: KeyFingerprint,
    retry_of: Option<AttemptId>,
}

redacted!(Finalization);

impl Finalization {
    pub(crate) fn new(
        account: Target,
        order: Target,
        target: Target,
        revision: u64,
        csr_digest: Digest,
        leaf_fingerprint: KeyFingerprint,
        retry_of: Option<AttemptId>,
    ) -> Self {
        Self {
            account,
            order,
            target,
            revision,
            csr_digest,
            leaf_fingerprint,
            retry_of,
        }
    }

    /// Exact confirmed account URL for the signing key.
    #[must_use]
    pub const fn account(&self) -> &Target {
        &self.account
    }

    /// Exact order URL to join to the shared order record.
    #[must_use]
    pub const fn order(&self) -> &Target {
        &self.order
    }

    /// Exact finalize endpoint observed on this order.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Ready revision that must still be current at admission and dispatch.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// SHA-256 of the entire immutable, checked DER request.
    #[must_use]
    pub const fn csr_digest(&self) -> Digest {
        self.csr_digest
    }

    /// Versioned canonical identity of the selected certificate key.
    #[must_use]
    pub const fn leaf_fingerprint(&self) -> KeyFingerprint {
        self.leaf_fingerprint
    }

    /// Rejected predecessor for a reserved successor in the same journal and operation.
    /// The observer must verify and consume the reservation before granting admission.
    #[must_use]
    pub const fn retry_of(&self) -> Option<AttemptId> {
        self.retry_of
    }

    pub(super) fn same_submission(&self, previous: &Self) -> bool {
        // A chain of rejected attempts changes only the immediate predecessor.
        let mut expected = previous.clone();
        expected.retry_of = self.retry_of;
        self == &expected
    }
}

/// The only exchanges that reserve an attempt pin. Account lookup is a read of an existing role.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum PinPurpose {
    /// Explicit registration at the selected directory's exact registration endpoint.
    Register(Target),
    /// Submission of an approved CSR on a ready order.
    Finalize(Finalization),
}

redacted!(PinPurpose);

/// Immutable input to the journal's allocation transaction.
///
/// Commit the entire intent together with the new attempt ID before acknowledging allocation.
/// Protect all of it in storage. The registry ID is part of the stable claim.
/// Only the client can originate an intent from the approved operation.
///
/// ```compile_fail
/// use certwright::{AccountClaim, OperationId, PinIntent, RegistryResult, Scope, Target};
/// fn enroll(scope: Scope, op: OperationId, claim: AccountClaim, target: Target)
///     -> RegistryResult<PinIntent>
/// {
///     PinIntent::registration(scope, op, claim, target)
/// }
/// ```
///
/// ```compile_fail
/// use certwright::{AccountClaim, Finalization, OperationId, PinIntent, RegistryResult, Scope};
/// fn reuse(scope: Scope, op: OperationId, claim: AccountClaim, request: Finalization)
///     -> RegistryResult<PinIntent>
/// {
///     PinIntent::finalization(scope, op, claim, request)
/// }
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct PinIntent(Arc<Intent>);

redacted!(PinIntent);

// The journal, live plan, registry and witness all need the same immutable association.
#[derive(Eq, PartialEq)]
struct Intent {
    scope: Scope,
    operation: OperationId,
    claim: AccountClaim,
    purpose: PinPurpose,
}

impl PinIntent {
    pub(crate) fn registration(
        scope: Scope,
        operation: OperationId,
        claim: AccountClaim,
        target: Target,
    ) -> RegistryResult<Self> {
        Self::new(scope, operation, claim, PinPurpose::Register(target))
    }

    pub(crate) fn finalization(
        scope: Scope,
        operation: OperationId,
        claim: AccountClaim,
        finalization: Finalization,
    ) -> RegistryResult<Self> {
        if finalization.leaf_fingerprint() == claim.fingerprint() {
            return Err(RegistryError::KeyConflict);
        }
        Self::new(scope, operation, claim, PinPurpose::Finalize(finalization))
    }

    fn new(
        scope: Scope,
        operation: OperationId,
        claim: AccountClaim,
        purpose: PinPurpose,
    ) -> RegistryResult<Self> {
        claim.check_scope(&scope)?;
        Ok(Self(Arc::new(Intent {
            scope,
            operation,
            claim,
            purpose,
        })))
    }

    /// The inventory selected before allocation.
    #[must_use]
    pub fn registry(&self) -> RegistryId {
        self.claim().registry()
    }

    /// Provider, policy generation and exact directory for this attempt.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.0.scope
    }

    /// Stable caller intent, including across eligible signed retries.
    #[must_use]
    pub fn operation(&self) -> OperationId {
        self.0.operation
    }

    /// The dedicated account key and its permanent owner.
    #[must_use]
    pub fn claim(&self) -> &AccountClaim {
        &self.0.claim
    }

    /// All purpose-specific inputs to compare before dispatch.
    #[must_use]
    pub fn purpose(&self) -> &PinPurpose {
        &self.0.purpose
    }

    /// Exact target of the signed POST that would use this pin.
    #[must_use]
    pub fn target(&self) -> &Target {
        match self.purpose() {
            PinPurpose::Register(target) => target,
            PinPurpose::Finalize(finalization) => finalization.target(),
        }
    }
}

/// A journal's association of one attempt with its entire pin intent.
///
/// A numeric attempt ID is unique only within its journal. Compare the complete binding
/// when joining the allocation, witness and any eventual release.
///
/// ```compile_fail
/// use certwright::{AttemptId, JournalId, PinBinding, PinIntent};
/// fn reassign(journal: JournalId, attempt: AttemptId, intent: PinIntent) -> PinBinding {
///     PinBinding::new(journal, attempt, intent)
/// }
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct PinBinding {
    journal: JournalId,
    attempt: AttemptId,
    intent: PinIntent,
}

redacted!(PinBinding);

impl PinBinding {
    pub(crate) fn new(journal: JournalId, attempt: AttemptId, intent: PinIntent) -> Self {
        Self {
            journal,
            attempt,
            intent,
        }
    }

    /// The authorized journal that assigned the attempt ID.
    #[must_use]
    pub const fn journal(&self) -> JournalId {
        self.journal
    }

    /// Unique allocation in the issuing journal.
    #[must_use]
    pub const fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// The immutable intent recorded with the allocation.
    #[must_use]
    pub const fn intent(&self) -> &PinIntent {
        &self.intent
    }

    /// Pairs this binding with an inventory-issued pin ID. A registry must commit the exact
    /// association before returning the witness. The ID alone grants no authority.
    #[must_use]
    pub fn witness(&self, pin: PinId) -> ExclusionWitness {
        ExclusionWitness {
            pin,
            binding: self.clone(),
        }
    }
}

/// A registry's assertion of key separation for this attempt, subject to revalidation.
#[derive(Clone, Eq, PartialEq)]
pub struct ExclusionWitness {
    pin: PinId,
    binding: PinBinding,
}

redacted!(ExclusionWitness);

impl ExclusionWitness {
    /// The pin ID in the issuing inventory.
    #[must_use]
    pub const fn pin(&self) -> PinId {
        self.pin
    }

    /// The full association that must match the journaled allocation.
    #[must_use]
    pub const fn binding(&self) -> &PinBinding {
        &self.binding
    }
}

/// The journal transition supporting a release (design §5.5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReleaseKind {
    /// The journal permanently fenced dispatch before a debit.
    Fenced,
    /// The journal established a terminal outcome after dispatch, including proven no handoff.
    Settled,
}

/// Read-only projection of an acknowledged journal transition for one pinned allocation.
///
/// Compare the full binding and authenticate the journal's committed evidence independently.
/// This projection cannot reconstruct lost authority across a restart. Closing a nonce child
/// produces no release for its parent. Accounting alone cannot resolve an uncertain dispatch.
///
/// ```compile_fail
/// use certwright::{PinBinding, ReleaseProof};
/// fn invent_fence(binding: PinBinding) -> ReleaseProof {
///     ReleaseProof::fenced(binding)
/// }
/// ```
///
/// ```compile_fail
/// use certwright::{PinBinding, ReleaseProof};
/// fn invent_settlement(binding: PinBinding) -> ReleaseProof {
///     ReleaseProof::settled(binding)
/// }
/// ```
#[derive(Eq, PartialEq)]
pub struct ReleaseProof {
    kind: ReleaseKind,
    binding: PinBinding,
}

redacted!(ReleaseProof);

impl ReleaseProof {
    // The wrapper checks the issuing journal's live acknowledgment before projecting the
    // original binding. Neither an allocation alone nor an uncertain commit is sufficient.
    pub(crate) fn fenced(binding: PinBinding) -> Self {
        Self {
            kind: ReleaseKind::Fenced,
            binding,
        }
    }

    pub(crate) fn settled(binding: PinBinding) -> Self {
        Self {
            kind: ReleaseKind::Settled,
            binding,
        }
    }

    /// The transition to verify against the bound journal.
    #[must_use]
    pub const fn kind(&self) -> ReleaseKind {
        self.kind
    }

    /// Exact allocation whose pin may be closed.
    #[must_use]
    pub const fn binding(&self) -> &PinBinding {
        &self.binding
    }
}
