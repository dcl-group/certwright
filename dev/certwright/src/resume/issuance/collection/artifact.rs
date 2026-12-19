//! A committed fetch joins four independently authenticated references (design §10.1).
//! Preserve the supplied blob outside JSON. Reconstruct the ordered DER from that blob alone.

use std::time::SystemTime;

use crate::{
    Crypto, Digest, Formats, Limits, MediaType, ObservationId, Primary, RecordId, RecordVersion,
    ResumeError, certificate::pem, protocol::PEM_CHAIN, resume::utc,
};

use super::{CertificateRecord, CollectionSnapshot, ledger::Totals};

/// Receipt fields from the authenticated fetch Attempt which committed a primary.
/// A 200 head alone is insufficient. Supply these only after the artifact commit.
#[derive(Clone, Copy)]
pub struct PrimaryReceipt {
    /// The exact artifact record attached in that commitment.
    pub artifact: RecordVersion,
    /// Accepted HTTP status.
    pub status: u16,
    /// Head receipt time.
    pub observed_at: SystemTime,
    /// Actual response media type, independent of the requested Accept value.
    pub media_type: MediaType,
    /// SHA-256 of the completed body, including every delimiter and line ending.
    pub digest: Digest,
}

redacted!(PrimaryReceipt);

/// Protected metadata for a single committed ordinary primary. The host authenticates the
/// complete row, every reference and any external acceptance decision in the same snapshot.
#[derive(Clone, Copy)]
pub struct PrimaryArtifact<'a> {
    /// Artifact ID and revision.
    pub version: RecordVersion,
    /// Parent certificate record.
    pub certificate: RecordVersion,
    /// Issuance ID assigned by the caller.
    pub issuance: RecordId,
    /// Collection ID committed with this body.
    pub collection: RecordId,
    /// SHA-256 of the exact URL that supplied the representation.
    pub target: Digest,
    /// Journal and completed fetch attempt.
    pub fetch: ObservationId,
    /// Actual response head time.
    pub observed_at: SystemTime,
    /// Checked lowercase type/subtype with no parameters.
    pub media_type: &'a str,
    /// Actual length of the immutable body.
    pub size: usize,
    /// SHA-256 of the original PEM representation.
    pub digest: Digest,
    /// Pinned blob ID and revision.
    pub body: RecordVersion,
    /// Absent for unverified material. A past acceptance never establishes current trust.
    pub acceptance: Option<RecordVersion>,
}

redacted!(PrimaryArtifact<'_>);

impl PrimaryArtifact<'static> {
    /// Prepare an unverified ordinary artifact and its matching fetch receipt for one
    /// atomic commit. Keep the exact [PEM bytes](Primary::pem) at the named blob revision.
    ///
    /// # Errors
    ///
    /// Rejects the local fixture profile, a changed parent or grant, an unavailable
    /// digest or an unrepresentable response timestamp.
    pub fn from_primary(
        version: RecordVersion,
        parent: &CertificateRecord,
        body: RecordVersion,
        primary: &Primary,
        crypto: &impl Crypto,
    ) -> Result<(Self, PrimaryReceipt), ResumeError> {
        if primary.formats() != Formats::PemChain || primary.media_type() != MediaType::PemChain {
            return Err(ResumeError::Unsupported);
        }
        parent
            .order
            .compare_observation(primary.order_observation())?;
        if primary.source() != parent.url() || primary.budget().issuance() != parent.issuance() {
            return Err(ResumeError::BindingMismatch);
        }
        let observed_at = primary.metadata().observed_at();
        utc::observation(observed_at)?;
        let target = crypto
            .sha256(primary.source().as_str().as_bytes())
            .map_err(|_| ResumeError::Crypto)?;
        let artifact = Self {
            version,
            certificate: parent.version(),
            issuance: parent.issuance(),
            collection: primary.budget().collection(),
            target,
            fetch: primary.observed_by(),
            observed_at,
            media_type: PEM_CHAIN,
            size: primary.pem().len(),
            digest: primary.digest(),
            body,
            acceptance: None,
        };
        let receipt = PrimaryReceipt {
            artifact: version,
            status: primary.metadata().status(),
            observed_at,
            media_type: primary.media_type(),
            digest: primary.digest(),
        };
        Ok((artifact, receipt))
    }
}

/// A historical artifact reparsed from a protected, byte-exact ordinary body.
/// Always recheck the certificate, identity, trust and revocation before use.
pub struct RecoveredPrimary {
    artifact: PrimaryArtifact<'static>,
    chain: Vec<Vec<u8>>,
}

redacted!(RecoveredPrimary);

impl RecoveredPrimary {
    /// Compared metadata including the past external decision reference, if any.
    #[must_use]
    pub const fn artifact(&self) -> &PrimaryArtifact<'static> {
        &self.artifact
    }

    /// The original DER blocks in response order. No path validation is implied.
    pub fn certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.chain.iter().map(Vec::as_slice)
    }
}

pub(super) fn check(
    parent: &CertificateRecord,
    snapshot: &CollectionSnapshot<'_>,
    totals: &Totals,
    limits: &Limits,
    crypto: &impl Crypto,
) -> Result<Option<RecoveredPrimary>, ResumeError> {
    let (row, body, fetch, size, receipt) = match (snapshot.artifact, snapshot.body, totals.primary)
    {
        (None, None, None) => return Ok(None),
        (Some(row), Some((version, bytes)), Some((id, len, receipt))) if version == row.body => {
            (row, bytes, id, len, receipt)
        }
        _ => return Err(ResumeError::BindingMismatch),
    };
    // RFC 8555 §§7.4.2 and 9.1. The fixture-only charset extension never enters storage.
    if receipt.status != 200
        || receipt.media_type != MediaType::PemChain
        || row.media_type != PEM_CHAIN
        || row.fetch != fetch
        || row.version != receipt.artifact
        || row.certificate != parent.version()
        || row.issuance != snapshot.budget.issuance()
        || row.collection != snapshot.budget.collection()
        || Some(row.target) != totals.target
        || row.observed_at != receipt.observed_at
        || row.size != size
        || body.len() != size
        || row.digest != receipt.digest
    {
        return Err(ResumeError::BindingMismatch);
    }
    distinct_ids(parent, snapshot, &row)?;
    utc::observation(row.observed_at)?;
    // The ledger already bounded size by the actual reservation and current limits.
    if crypto.sha256(body).map_err(|_| ResumeError::Crypto)? != row.digest {
        return Err(ResumeError::BindingMismatch);
    }
    let chain = pem::decode(body, limits).map_err(|_| ResumeError::InvalidRecord)?;
    Ok(Some(RecoveredPrimary {
        artifact: PrimaryArtifact {
            media_type: PEM_CHAIN,
            ..row
        },
        chain,
    }))
}

fn distinct_ids(
    parent: &CertificateRecord,
    snapshot: &CollectionSnapshot<'_>,
    row: &PrimaryArtifact<'_>,
) -> Result<(), ResumeError> {
    let existing = [
        parent.order.parent().id(),
        parent.parent().id(),
        parent.version().id(),
        snapshot.ledger.id(),
        row.issuance,
        row.collection,
    ];
    let artifact = row.version.id();
    let body = row.body.id();
    if artifact == body
        || existing.contains(&artifact)
        || existing.contains(&body)
        || row.acceptance.is_some_and(|version| {
            let id = version.id();
            existing.contains(&id) || id == body || id == artifact
        })
    {
        return Err(ResumeError::VersionMismatch);
    }
    Ok(())
}
