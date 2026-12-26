//! A committed fetch joins four independently authenticated references (design §10.1).
//! Preserve the supplied blob outside JSON. Reconstruct the ordered DER from that blob alone.

use std::time::SystemTime;

use crate::{
    Alternate, Crypto, Digest, Formats, Limits, MediaType, ObservationId, Primary, ReceiptMetadata,
    RecordId, RecordVersion, ResumeError, certificate::decode_chain, protocol::PEM_CHAIN,
    resume::utc,
};

use super::{CertificateRecord, CollectionSnapshot, Input, ledger::Totals};

/// Receipt fields from an authenticated fetch Attempt that committed a complete representation.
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

/// Protected metadata for a committed primary or alternate. The host authenticates the
/// complete row, every reference and any external acceptance decision in the same snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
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
    /// Prepare an unverified artifact and its matching fetch receipt for one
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
        if primary.formats() == Formats::LocalPebble {
            return Err(ResumeError::Unsupported);
        }
        parent
            .order
            .compare_observation(primary.order_observation())?;
        if primary.source() != parent.url()
            || primary.formats() != parent.policy()
            || primary.budget().issuance() != parent.issuance()
        {
            return Err(ResumeError::BindingMismatch);
        }
        Self::prepare(
            version,
            parent,
            body,
            primary.metadata(),
            (
                primary.observed_by(),
                primary.budget().collection(),
                primary.pem().len(),
                primary.digest(),
            ),
            crypto,
        )
    }

    /// Prepare a committed alternate using its actual destination, fetch and
    /// media type. Preserve the [advertising attempt](Alternate::advertised_by) separately
    /// in the immutable [source receipt](crate::PathReceipt).
    ///
    /// # Errors
    ///
    /// Rejects inconsistent order or issuance bindings, a primary destination, an
    /// unavailable digest or an unrepresentable response timestamp.
    pub fn from_alternate(
        version: RecordVersion,
        parent: &CertificateRecord,
        body: RecordVersion,
        alternate: &Alternate,
        crypto: &impl Crypto,
    ) -> Result<(Self, PrimaryReceipt), ResumeError> {
        parent
            .order
            .compare_observation(alternate.order_observation())?;
        if alternate.formats() == Formats::LocalPebble {
            return Err(ResumeError::Unsupported);
        }
        if alternate.source() == parent.url()
            || alternate.formats() != parent.policy()
            || alternate.budget().issuance() != parent.issuance()
        {
            return Err(ResumeError::BindingMismatch);
        }
        Self::prepare(
            version,
            parent,
            body,
            alternate.metadata(),
            (
                alternate.observed_by(),
                alternate.budget().collection(),
                alternate.pem().len(),
                alternate.digest(),
            ),
            crypto,
        )
    }

    fn prepare(
        version: RecordVersion,
        parent: &CertificateRecord,
        body: RecordVersion,
        head: &ReceiptMetadata,
        (fetch, collection, size, digest): (ObservationId, RecordId, usize, Digest),
        crypto: &impl Crypto,
    ) -> Result<(Self, PrimaryReceipt), ResumeError> {
        let observed_at = head.observed_at();
        utc::observation(observed_at)?;
        if head.status() != 200 || !parent.policy().permits(head.info()) {
            return Err(ResumeError::BindingMismatch);
        }
        let target = crypto
            .sha256(head.target().as_str().as_bytes())
            .map_err(|_| ResumeError::Crypto)?;
        let artifact = Self {
            version,
            certificate: parent.version(),
            issuance: parent.issuance(),
            collection,
            target,
            fetch,
            observed_at,
            media_type: media_name(head.info().media_type())?,
            size,
            digest,
            body,
            acceptance: None,
        };
        let receipt = PrimaryReceipt {
            artifact: version,
            status: head.status(),
            observed_at,
            media_type: head.info().media_type(),
            digest,
        };
        Ok((artifact, receipt))
    }
}

// RFC 8555 §9.1 and TAI-08 §§7.3–7.4. Store the actual type, never the Accept list.
pub(super) fn media_name(media: MediaType) -> Result<&'static str, ResumeError> {
    match media {
        MediaType::PemChain => Ok(PEM_CHAIN),
        #[cfg(feature = "mtc")]
        MediaType::PemChainWithProperties => Ok(crate::protocol::PEM_CHAIN_WITH_PROPERTIES),
        _ => Err(ResumeError::BindingMismatch),
    }
}

/// A historical primary reparsed from a protected, byte-exact body.
/// Always recheck the certificate, identity, trust and revocation before use.
pub struct RecoveredPrimary(pub(super) Material);

/// An unverified historical alternate. Ordinary links require the advertising source's
/// exact leaf. The caller verifies issuance identity independently for optional links.
pub struct RecoveredAlternate {
    pub(super) material: Material,
    pub(super) advertised_by: ObservationId,
}

pub(super) struct Material {
    pub(super) artifact: PrimaryArtifact<'static>,
    pub(super) url: crate::Target,
    pub(super) pem: Box<[u8]>,
    pub(super) chain: Vec<Vec<u8>>,
    #[cfg(feature = "mtc")]
    pub(super) properties: Option<crate::CertificateProperties>,
}

macro_rules! recovered {
    ($name:ident, $field:tt) => {
        redacted!($name);

        impl $name {
            /// Compared metadata including the past external decision reference, if any.
            #[must_use]
            pub const fn artifact(&self) -> &PrimaryArtifact<'static> {
                &self.$field.artifact
            }

            /// Exact URL that served this completed representation.
            #[must_use]
            pub const fn source(&self) -> &crate::Target {
                &self.$field.url
            }

            /// Original authenticated representation, with every delimiter and line ending.
            #[must_use]
            pub fn pem(&self) -> &[u8] {
                &self.$field.pem
            }

            /// The original DER blocks in response order. No path validation is implied.
            pub fn certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> {
                self.$field.chain.iter().map(Vec::as_slice)
            }

            /// Unverified selection hints from this exact path. Ordinary PEM has no list.
            /// An encoded empty list is present (TAI-08 §7.3).
            #[cfg(feature = "mtc")]
            #[must_use]
            pub const fn properties(&self) -> Option<&crate::CertificateProperties> {
                self.$field.properties.as_ref()
            }
        }
    };
}

recovered!(RecoveredPrimary, 0);
recovered!(RecoveredAlternate, material);

impl RecoveredAlternate {
    /// The particular advertising attempt selected for this fetch. Later incoming edges
    /// can reference the same completed destination without changing this attempt.
    #[must_use]
    pub const fn advertised_by(&self) -> ObservationId {
        self.advertised_by
    }
}

pub(super) struct Fetch {
    pub(super) id: ObservationId,
    pub(super) url: crate::Target,
    pub(super) target: Digest,
    pub(super) size: usize,
    pub(super) receipt: PrimaryReceipt,
}

pub(super) fn check(
    input: &Input<'_>,
    totals: &Totals,
    limits: &Limits,
    crypto: &impl Crypto,
) -> Result<Option<RecoveredPrimary>, ResumeError> {
    let snapshot = input.snapshot;
    match (snapshot.artifact.as_ref(), snapshot.body, &totals.primary) {
        (None, None, None) => Ok(None),
        (Some(row), Some(body), Some(fetch)) => recover(input, row, body, fetch, limits, crypto)
            .map(RecoveredPrimary)
            .map(Some),
        _ => Err(ResumeError::BindingMismatch),
    }
}

pub(super) fn recover(
    input: &Input<'_>,
    row: &PrimaryArtifact<'_>,
    (version, body): (RecordVersion, &[u8]),
    fetch: &Fetch,
    limits: &Limits,
    crypto: &impl Crypto,
) -> Result<Material, ResumeError> {
    let snapshot = input.snapshot;
    let receipt = fetch.receipt;
    // RFC 8555 §§7.4.2 and 9.1, TAI-08 §7.3. The fixture exception never enters storage.
    let media_type = media_name(receipt.media_type)?;
    if receipt.status != 200
        || row.media_type != media_type
        || !snapshot.formats.permits_media(receipt.media_type)
        || row.fetch != fetch.id
        || row.version != receipt.artifact
        || row.certificate != input.parent.version()
        || row.issuance != snapshot.budget.issuance()
        || row.collection != snapshot.budget.collection()
        || row.target != fetch.target
        || row.observed_at != receipt.observed_at
        || row.body != version
        || row.size != fetch.size
        || body.len() != fetch.size
        || row.digest != receipt.digest
    {
        return Err(ResumeError::BindingMismatch);
    }
    distinct_ids(input.parent, snapshot, row)?;
    utc::observation(row.observed_at)?;
    // The ledger already bounded size by the actual reservation and current limits.
    if crypto.sha256(body).map_err(|_| ResumeError::Crypto)? != row.digest {
        return Err(ResumeError::BindingMismatch);
    }
    let decoded =
        decode_chain(body, receipt.media_type, limits).map_err(|_| ResumeError::InvalidRecord)?;
    let mut pem = Vec::new();
    pem.try_reserve_exact(body.len())
        .map_err(|_| ResumeError::Capacity)?;
    pem.extend_from_slice(body);
    Ok(Material {
        artifact: PrimaryArtifact { media_type, ..*row },
        url: fetch.url.clone(),
        pem: pem.into_boxed_slice(),
        chain: decoded.chain,
        #[cfg(feature = "mtc")]
        properties: decoded.properties,
    })
}

pub(super) fn distinct_ids(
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
