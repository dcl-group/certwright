//! Inert primary-only collection checkpoints (design §§8.3 and 10.1).
//! The host authenticates the complete dispatch and debit sets independently of the
//! portable record. Comparing the sets cannot detect a row omitted from both sources.

use std::time::SystemTime;

use crate::{
    AccountReference, AttemptId, CollectionBudget, Crypto, Digest, Formats, JournalId, Limits,
    Method, ObservationId, OperationId, Purpose, RecordId, RoutingPolicy, Target,
};

use super::{
    CertificateRecord, EncodedRecord, Kind, Metadata, RecordVersion, ResumeError, decode, encode,
};

mod artifact;
mod ledger;
mod saved;

pub use artifact::{PrimaryArtifact, PrimaryReceipt, RecoveredPrimary};

/// Body accounting for one dispatch. Use the independent Attempt and ledger facts
/// from the same authoritative transaction. An unresolved hold remains charged in full.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CollectionCharge {
    /// An outstanding reservation, with no known final consumption.
    Reserved,
    /// The entire allowance was forfeited after uncertain delivery.
    Forfeited,
    /// Proven consumption. Zero includes a proven stop before transport handoff.
    Settled(usize),
}

/// A recorded dispatch projected from the authenticated Attempt table.
/// Include every debit, even when dispatch acknowledgment or a response was lost.
/// Omit allocations that never reached dispatch. Protect targets as confidential.
#[derive(Clone, Copy)]
pub struct CollectionDispatch<'a> {
    /// Journal and attempt ID from the original allocation.
    pub id: ObservationId,
    /// Logical operation. Nonce children and signed retries keep the same ID.
    pub operation: OperationId,
    /// Original HTTP grant for this operation.
    pub attempt_limit: u32,
    /// Authenticated account and provider of the signed parent.
    pub account: &'a AccountReference,
    /// Pinned certificate record of the signed parent.
    pub certificate: RecordVersion,
    /// Collection ID committed at dispatch.
    pub collection: RecordId,
    /// Actual HTTP method of this attempt.
    pub method: Method,
    /// Actual purpose of this attempt, including a nonce child.
    pub purpose: Purpose,
    /// Exact approved request target.
    pub target: &'a Target,
    /// Body allowance committed at dispatch.
    pub reserved: usize,
    /// Settlement evidence, independent of the ledger entry.
    pub charge: CollectionCharge,
    /// Present only on the attempt that committed a complete primary.
    pub primary: Option<PrimaryReceipt>,
}

redacted!(CollectionDispatch<'_>);

/// The corresponding debit from the authenticated ledger in its own journal namespace.
#[derive(Clone, Copy)]
pub struct CollectionDebit {
    /// Unique dispatched attempt.
    pub attempt: AttemptId,
    /// Collection charged.
    pub collection: RecordId,
    /// SHA-256 of the exact approved ASCII target URL.
    pub target: Digest,
    /// Committed body allowance, zero on HEAD.
    pub reserved: usize,
    /// Outstanding, forfeited or measured body charge.
    pub charge: CollectionCharge,
}

redacted!(CollectionDebit);

/// Authoritative input for a primary-only checkpoint. Authenticate the original grant,
/// the ledger revision and namespace, the complete dispatch sets, the authorized nonce
/// endpoint and all referenced rows and bytes before calling the codec. The caller also
/// checks the original attempt ancestry, historical authorization and any trust decision.
///
/// Supply both slices in strictly increasing attempt ID order. They are checked in both
/// directions. Never rebuild a missing ledger from the portable record.
#[derive(Clone, Copy)]
pub struct CollectionSnapshot<'a> {
    /// Independent original collection grant. Its ID is the resource ID.
    pub budget: CollectionBudget,
    /// Original negotiation profile. Only ordinary parameter-free PEM is portable here.
    pub formats: Formats,
    /// Exact authenticated ledger ID and revision.
    pub ledger: RecordVersion,
    /// One stable namespace for every dispatch in this ledger.
    pub journal: JournalId,
    /// Trusted exact newNonce endpoint, required for any nonce dispatch.
    pub nonce: Option<&'a Target>,
    /// All recorded collection dispatches, including nonce acquisitions.
    pub attempts: &'a [CollectionDispatch<'a>],
    /// All ledger entries at this revision.
    pub debits: &'a [CollectionDebit],
    /// One protected artifact row for a committed download.
    pub artifact: Option<PrimaryArtifact<'a>>,
    /// Independently authenticated blob revision and original PEM for that row.
    pub body: Option<(RecordVersion, &'a [u8])>,
}

redacted!(CollectionSnapshot<'_>);

/// A historical ordinary collection. Rechecking it never grants a download, resets a
/// reservation, supplies an account permission or makes a certificate trusted.
pub struct CollectionRecord {
    meta: Metadata,
    ledger: RecordVersion,
    budget: CollectionBudget,
    totals: ledger::Totals,
    primary: Option<RecoveredPrimary>,
}

record!(CollectionRecord, Collection);

impl CollectionRecord {
    /// Project a host-authenticated snapshot under the current limits and routes.
    /// Exhaustion and elapsed expiry preserve historical evidence. Before any new work,
    /// the observer must enforce current time and all reservations in its transaction.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent bindings, unsupported formats, invalid ledger joins or
    /// charges, an altered or malformed primary, denied routes or a limit violation.
    pub fn new(
        version: RecordVersion,
        parent: &CertificateRecord,
        snapshot: &CollectionSnapshot<'_>,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
        crypto: &impl Crypto,
    ) -> Result<Self, ResumeError> {
        let meta = Metadata::new(version, parent.version(), observed_at, routing)?;
        let totals = ledger::check(version, parent, snapshot, routing, limits, crypto)?;
        let primary = artifact::check(parent, snapshot, &totals, limits, crypto)?;
        Self {
            meta,
            ledger: snapshot.ledger,
            budget: snapshot.budget,
            totals,
            primary,
        }
        .measured(limits)
    }

    /// Check a decrypted, authenticated v1 collection against independent protected rows.
    /// This stage supports the ordinary primary alone. It refuses any edges or pending paths.
    /// The caller checks freshness and keeps the original evidence on any error.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, unsupported fields, changed grant, targets,
    /// ledger or artifact references, and any failure of [`Self::new`].
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &CertificateRecord,
        snapshot: &CollectionSnapshot<'_>,
        routing: &RoutingPolicy,
        limits: &Limits,
        crypto: &impl Crypto,
    ) -> Result<Self, ResumeError> {
        let (observed_at, fields) = decode::read::<saved::Saved>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            None,
            routing,
            limits,
        )?;
        fields.check(snapshot)?;
        let record = Self::new(
            version,
            parent,
            snapshot,
            observed_at,
            routing,
            limits,
            crypto,
        )?;
        fields.check_target(record.totals.target)?;
        Ok(record)
    }

    /// Original independent collection grant, including the absolute expiry.
    #[must_use]
    pub const fn budget(&self) -> &CollectionBudget {
        &self.budget
    }

    /// The exact referenced debit ledger.
    #[must_use]
    pub const fn ledger(&self) -> RecordVersion {
        self.ledger
    }

    /// All HTTP debits, including unsuccessful and auxiliary dispatches.
    #[must_use]
    pub const fn attempts_used(&self) -> u32 {
        self.totals.attempts
    }

    /// Proven body consumption and forfeitures, excluding open reservations.
    #[must_use]
    pub const fn spent_bytes(&self) -> usize {
        self.totals.spent
    }

    /// Outstanding body reservations. Count these in addition to spent bytes.
    #[must_use]
    pub const fn reserved_bytes(&self) -> usize {
        self.totals.reserved
    }

    /// Outstanding debits, including any unresolved zero-byte HEAD.
    #[must_use]
    pub const fn outstanding(&self) -> u32 {
        self.totals.outstanding
    }

    /// The consumed primary path slot, even if the request failed.
    #[must_use]
    pub const fn target(&self) -> Option<Digest> {
        self.totals.target
    }

    /// Locally reparsed historical material, with no live trust or signing capability.
    #[must_use]
    pub const fn primary(&self) -> Option<&RecoveredPrimary> {
        self.primary.as_ref()
    }
}
