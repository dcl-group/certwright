//! Authenticated caller tables for a complete graph (design §§8, 10.1 and 11.2).
//! These values are inert. V1 contains neither the store's proof nor live signing permissions.

use std::time::SystemTime;

use crate::{
    Alternate, CertificateRecord, CollectionBudget, ContentCoding, Crypto, Digest, Formats,
    FramingPolicy, IndexStatus, Limits, Link, LinkStatus, MediaType, NonceStatus, ObservationId,
    PathRecord, PathRef, Primary, ReceiptMetadata, RecordVersion, Relation, ResumeError, Scope,
    Target,
};

use super::{CollectionOperation, CollectionSnapshot, PrimaryArtifact, PrimaryReceipt};

/// One operation as originally approved, even when only a nonce child dispatched.
/// The operation's grant and path are independent of all later resource revisions.
#[derive(Clone, Copy)]
pub struct PathOperation<'a> {
    /// Operation ID, HTTP grant, original certificate revision and nonce endpoint.
    pub binding: CollectionOperation<'a>,
    /// Complete original collection grant. No field may be increased on restart.
    pub budget: CollectionBudget,
    /// Original ordered negotiation policy, including the requirement for properties.
    pub formats: Formats,
    /// The exact approved path revision under the operation's certificate. Absent for primary.
    pub path: Option<&'a PathRecord>,
}

redacted!(PathOperation<'_>);

/// The path chosen by the signed parent, preserved on each dispatch, including nonce children.
#[derive(Clone, Copy)]
pub struct PathSelection<'a> {
    /// The incoming edge revision checked at admission and dispatch.
    pub path: RecordVersion,
    /// The original primary fetch for this collection.
    pub primary: ObservationId,
    /// The completed advertising attempt.
    pub source: ObservationId,
    /// SHA-256 of the entire advertising PEM representation.
    pub source_digest: Digest,
    /// Exact resolved destination of the signed parent, even for a nonce child.
    pub url: &'a Target,
    /// Every recognized relation on the selected edge.
    pub relations: &'a [Relation],
}

redacted!(PathSelection<'_>);

impl<'a> PathSelection<'a> {
    /// Project the selected path from a [download plan](crate::Download::path).
    /// The observer must compare the version and these fields with its protected rows.
    #[must_use]
    pub fn from_reference(version: RecordVersion, path: &'a PathRef) -> Self {
        Self {
            path: version,
            primary: path.primary_attempt(),
            source: path.source_attempt(),
            source_digest: path.source_digest(),
            url: path.url(),
            relations: path.relations(),
        }
    }
}

/// Additional Attempt fields for each [recorded dispatch](crate::CollectionDispatch).
/// Include one row per dispatch in the same strictly increasing attempt ID order.
#[derive(Clone, Copy)]
pub struct PathAttempt<'a> {
    /// Journal and actual exchange, including a nonce or failed exchange.
    pub id: ObservationId,
    /// The approved alternate on the parent. Absent for primary work.
    pub selection: Option<PathSelection<'a>>,
    /// Current artifact reference and immutable fetch facts for a committed alternate only.
    /// Keep a primary's reverse join on [its dispatch](crate::CollectionDispatch::primary).
    pub alternate: Option<PrimaryReceipt>,
}

redacted!(PathAttempt<'_>);

/// Protected resource observations of a completed download, outside the v1 JSON.
/// Preserve the whole normalized resource Link list, including inert and cyclic links.
/// Omit raw headers, nonces, human references, Location and scheduling data. Authenticate
/// holds and retry advice separately. A restored projection cannot clear an existing hold.
#[derive(Clone, Copy)]
pub struct DownloadHead<'a> {
    /// Original provider generation and directory.
    pub scope: &'a Scope,
    /// Exact URL that served this response.
    pub target: &'a Target,
    /// Original response framing policy.
    pub framing: FramingPolicy,
    /// Actual status on the accepted head.
    pub status: u16,
    /// Original UTC receipt time.
    pub observed_at: SystemTime,
    /// Actual checked Content-Type, independent of the requested formats.
    pub media_type: MediaType,
    /// Content-Encoding observation.
    pub coding: ContentCoding,
    /// Diagnostic only. No nonce value enters the checkpoint.
    pub nonce: NonceStatus,
    /// Diagnostic for Cache-Control.
    pub no_store: bool,
    /// Diagnostic for the directory index.
    pub index: IndexStatus,
    /// Result of parsing all Link fields on this head.
    pub link_status: LinkStatus,
    /// Original number of values before merging and filtering, zero for unusable lists.
    pub link_count: usize,
    /// Independently recorded number of merged resource rows, including cyclic, self
    /// and inert links. This count can be smaller than the original Link value count.
    pub resource_count: usize,
    /// Complete merged resource observations in first-seen order. A store can use
    /// [the checked constructor](Link::from_stored) when reconstructing these rows.
    pub links: &'a [Link],
}

redacted!(DownloadHead<'_>);

impl<'a> DownloadHead<'a> {
    /// Project the checked head for protected storage. A head alone proves no completion.
    #[must_use]
    pub fn from_metadata(head: &'a ReceiptMetadata) -> Self {
        let info = head.info();
        Self {
            scope: head.scope(),
            target: head.target(),
            framing: head.framing(),
            status: head.status(),
            observed_at: head.observed_at(),
            media_type: info.media_type(),
            coding: info.content_coding(),
            nonce: head.nonce_status(),
            no_store: head.no_store(),
            index: info.index(),
            link_status: info.link_status(),
            link_count: info.link_count(),
            resource_count: info.links().len(),
            links: info.links(),
        }
    }
}

/// Protected, immutable publication of a completed source, including a source with no edges.
/// Authenticate it separately from the current artifact, body, paths and dispatch tables.
#[derive(Clone, Copy)]
pub struct PathReceipt<'a> {
    /// The original, pinned artifact at the fetch's certificate revision. Keep both
    /// revisions when explicitly revalidating this artifact under a refreshed certificate.
    pub original: PrimaryArtifact<'a>,
    /// Complete original grant carried by this published representation.
    pub budget: CollectionBudget,
    /// Original negotiated representation policy, independent of the actual media type.
    pub formats: Formats,
    /// The actual advertising source selected for this fetch. Absent only for the primary.
    pub advertised_by: Option<ObservationId>,
    /// Independent SHA-256 of the original first certificate's exact DER.
    pub leaf_digest: Digest,
    /// Original resource observations, before cycle filtering.
    pub head: DownloadHead<'a>,
    /// Original accepted outgoing edge revisions in publication order.
    pub edges: &'a [RecordVersion],
}

redacted!(PathReceipt<'_>);

impl<'a> PathReceipt<'a> {
    /// Prepare a primary publication and its reverse Attempt reference. Supply one stable
    /// revision per [accepted outgoing edge](Primary::paths), in that order. Commit the
    /// original artifact and exact PEM with this receipt and all checked path records.
    /// The prepared artifact is unverified.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent edge counts, digest failure or any failure of
    /// [the primary projection](PrimaryArtifact::from_primary).
    pub fn from_primary(
        version: RecordVersion,
        parent: &CertificateRecord,
        body: RecordVersion,
        primary: &'a Primary,
        edges: &'a [RecordVersion],
        crypto: &impl Crypto,
    ) -> Result<(Self, PrimaryReceipt), ResumeError> {
        if edges.len() != primary.paths().len() {
            return Err(ResumeError::BindingMismatch);
        }
        let (original, receipt) =
            PrimaryArtifact::from_primary(version, parent, body, primary, crypto)?;
        let publication = Self {
            original,
            budget: *primary.budget(),
            formats: primary.formats(),
            advertised_by: None,
            leaf_digest: crypto
                .sha256(primary.leaf_der())
                .map_err(|_| ResumeError::Crypto)?,
            head: DownloadHead::from_metadata(primary.metadata()),
            edges,
        };
        Ok((publication, receipt))
    }

    /// Prepare an unverified alternate publication and reverse Attempt reference. Supply
    /// the accepted outgoing edge revisions in [publication order](Alternate::paths).
    ///
    /// # Errors
    ///
    /// Rejects inconsistent edge counts, digest failure or any failure of
    /// [the alternate projection](PrimaryArtifact::from_alternate).
    pub fn from_alternate(
        version: RecordVersion,
        parent: &CertificateRecord,
        body: RecordVersion,
        alternate: &'a Alternate,
        edges: &'a [RecordVersion],
        crypto: &impl Crypto,
    ) -> Result<(Self, PrimaryReceipt), ResumeError> {
        if edges.len() != alternate.paths().len() {
            return Err(ResumeError::BindingMismatch);
        }
        let (original, receipt) =
            PrimaryArtifact::from_alternate(version, parent, body, alternate, crypto)?;
        let publication = Self {
            original,
            budget: *alternate.budget(),
            formats: alternate.formats(),
            advertised_by: Some(alternate.advertised_by()),
            leaf_digest: crypto
                .sha256(alternate.leaf_der())
                .map_err(|_| ResumeError::Crypto)?,
            head: DownloadHead::from_metadata(alternate.metadata()),
            edges,
        };
        Ok((publication, receipt))
    }
}

/// Additional completed destination. A shared target has exactly one such entry.
#[derive(Clone, Copy)]
pub struct AlternateArtifact<'a> {
    /// Current protected artifact metadata, including any past acceptance reference.
    pub artifact: PrimaryArtifact<'a>,
    /// Authenticated immutable blob revision and exact original bytes.
    pub body: (RecordVersion, &'a [u8]),
    /// Original publication of this representation and its outgoing observations.
    pub receipt: PathReceipt<'a>,
}

redacted!(AlternateArtifact<'_>);

/// Complete graph at one authenticated store revision. Supply every row, including
/// failed and interrupted work. Authenticate chronology, fencing, holds, admission, refunds,
/// the complete original receipts and each revalidation separately before projection or restore.
/// A row omitted from all independently authenticated tables cannot be detected by comparison.
///
/// Keep stable IDs. On a parent refresh, commit new child revisions and update the corresponding
/// reverse artifact references atomically. A changed caller acceptance decision likewise needs
/// a new artifact revision and matching reverse reference. Authenticate any changed decision
/// independently. Preserve original receipts and operation bindings.
#[derive(Clone, Copy)]
pub struct PathSnapshot<'a> {
    /// Original grant, current ledger and nonce endpoint, all dispatches and debits,
    /// current primary artifact and original body. Include alternate and nonce work here too.
    pub collection: CollectionSnapshot<'a>,
    /// One original binding per operation with a dispatch, in increasing operation ID order.
    pub operations: &'a [PathOperation<'a>],
    /// One extension per dispatch, in the same order as the collection's attempts.
    pub attempts: &'a [PathAttempt<'a>],
    /// Original primary publication. Required exactly when a primary was committed.
    pub primary: Option<PathReceipt<'a>>,
    /// Additional committed representations in authenticated publication order.
    pub alternates: &'a [AlternateArtifact<'a>],
    /// Current accepted edge revisions in source publication and first-observed link order.
    /// Include unfetched destinations and every incoming edge of a shared destination.
    pub paths: &'a [PathRecord],
}

redacted!(PathSnapshot<'_>);

impl PathSnapshot<'_> {
    pub(super) fn check_inputs(&self, limits: &Limits) -> Result<(), ResumeError> {
        if self.attempts.len() != self.collection.attempts.len()
            || self.primary.is_some() != self.collection.artifact.is_some()
            || (self.primary.is_none() && (!self.alternates.is_empty() || !self.paths.is_empty()))
        {
            return Err(ResumeError::BindingMismatch);
        }
        if self.alternates.len() >= self.collection.budget.path_limit()
            || self.paths.len() > crate::certificate::graph::MAX_EDGES
        {
            return Err(ResumeError::LimitExceeded);
        }
        // RFC 8555 §§7.4.2 and 9.1, RFC 9110 §8.4. Verify the separately stored
        // actual fields and link bounds before hashing or parsing any representation.
        let receipts = self
            .primary
            .iter()
            .chain(self.alternates.iter().map(|row| &row.receipt));
        for receipt in receipts {
            let head = &receipt.head;
            if head.link_count > limits.links() || head.links.len() > head.link_count {
                return Err(ResumeError::LimitExceeded);
            }
            if receipt.formats != self.collection.formats
                || receipt.budget != self.collection.budget
                || head.status != 200
                || !receipt.formats.permits_media(head.media_type)
                || super::artifact::media_name(head.media_type)? != receipt.original.media_type
                || !matches!(
                    head.coding,
                    ContentCoding::Missing | ContentCoding::Identity
                )
                || head.resource_count != head.links.len()
                || (head.link_status != LinkStatus::Valid && head.link_count != 0)
                || receipt.edges.len() > head.resource_count
            {
                return Err(ResumeError::BindingMismatch);
            }
        }
        Ok(())
    }
}
