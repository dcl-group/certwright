//! Comparison of independent verifier results. No trust store or proof verification is implied.

use crate::{CollectionRecord, Digest, FailureKind, KeyFingerprint, ObservationId, RecordDialect};

use super::{Alternate, Primary, properties::TrustAnchorId};

// MTC draft 09 §5.2. At most 2^48 - 1 entries, indexed from zero.
const MAX_ENTRIES: u64 = 0xffff_ffff_ffff;
// Trust Anchor IDs draft 08 §4 bounds the complete binary log ID (MTC draft 09 §5.2).
const MAX_LOG_ID_BYTES: usize = 32;

/// Issuance coordinates established by the caller's independent MTC verifier.
///
/// Equality compares the authenticated issuer, log, index, complete entry hash,
/// certified contents and key. Proof encodings and path-specific selection hints
/// can differ. This value alone never proves trust, freshness or non-revocation.
#[derive(Clone, Eq, PartialEq)]
pub struct MtcIdentity {
    ca: Box<[u8]>,
    log: u16,
    index: u64,
    entry: Digest,
    contents: Digest,
    key: KeyFingerprint,
}

redacted!(MtcIdentity);

impl MtcIdentity {
    /// Record the result of independent MTC draft 09 §7.2 verification with SHA-256.
    ///
    /// Supply the CA ID from the authenticated issuer in binary relative OID form,
    /// the log number and zero-based index, the reconstructed entry hash (including
    /// proof extensions), SHA-256 of the original DER `TBSCertificate` and the verified
    /// SPKI fingerprint. Do not derive the issuer from an advertised path hint.
    ///
    /// # Errors
    ///
    /// Rejects a malformed CA ID, an oversized derived log ID or impossible coordinates.
    /// The caller checks all inputs against the verifier and the expected leaf key.
    pub fn new(
        ca: &[u8],
        log: u16,
        index: u64,
        entry: Digest,
        contents: Digest,
        key: KeyFingerprint,
    ) -> Result<Self, FailureKind> {
        // MTC draft 09 §§5.1–5.2. Append the zero arc and a minimal base-128 log number.
        let suffix = match log {
            0 => return Err(FailureKind::InvalidInput),
            1..=127 => 2,
            128..=16_383 => 3,
            _ => 4,
        };
        if index >= MAX_ENTRIES
            || ca
                .len()
                .checked_add(suffix)
                .is_none_or(|n| n > MAX_LOG_ID_BYTES)
            || TrustAnchorId::parse(ca).is_err()
        {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self {
            ca: ca.into(),
            log,
            index,
            entry,
            contents,
            key,
        })
    }

    /// The independently established CA ID (MTC draft 09 §5.1).
    #[must_use]
    pub fn ca_id(&self) -> &[u8] {
        &self.ca
    }

    /// Log number within this particular CA.
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.log
    }

    /// Zero-based index within this particular log.
    #[must_use]
    pub const fn entry_index(&self) -> u64 {
        self.index
    }

    /// Reconstructed entry hash from MTC draft 09 §7.2, step 9.
    #[must_use]
    pub const fn entry_hash(&self) -> Digest {
        self.entry
    }

    /// SHA-256 of the certified DER `TBSCertificate`, independent of the outer proof.
    #[must_use]
    pub const fn contents_digest(&self) -> Digest {
        self.contents
    }

    /// Versioned SPKI identity independently matched to the reserved leaf key.
    #[must_use]
    pub const fn key(&self) -> KeyFingerprint {
        self.key
    }
}

/// Proof type determined by the external verifier (MTC draft 09 §§6.3–6.4).
/// The ACME link, media type and path hints cannot establish this classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MtcProof {
    /// Independently checked under the configured cosigner policy.
    Standalone,
    /// Independently checked against an authenticated, current, consistent subtree.
    LandmarkRelative,
}

/// Caller-supplied verification result bound to one original fetch and representation.
///
/// The caller is responsible for current trust, inclusion, consistency, cosigner and
/// revocation checks, DNS names, validity, usage and the reserved key. Authenticate
/// this entire result in the application's store. Never construct it from unverified
/// metadata. Certwright checks agreement only and grants no deployment authority.
#[derive(Clone)]
pub struct MtcVerification {
    fetch: ObservationId,
    digest: Digest,
    proof: MtcProof,
    identity: MtcIdentity,
}

redacted!(MtcVerification);

impl MtcVerification {
    /// Bind independent evidence to the exact fetch and SHA-256 of its full original
    /// PEM representation, including any properties. Use a separate result per path.
    #[must_use]
    pub const fn new(
        fetch: ObservationId,
        digest: Digest,
        proof: MtcProof,
        identity: MtcIdentity,
    ) -> Self {
        Self {
            fetch,
            digest,
            proof,
            identity,
        }
    }

    /// Fetch to which the verifier's report applies.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.fetch
    }

    /// SHA-256 of the precise representation that the verifier evaluated.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    /// The classification supplied by the verifier.
    #[must_use]
    pub const fn proof(&self) -> MtcProof {
        self.proof
    }

    /// The coordinates supplied by the verifier.
    #[must_use]
    pub const fn identity(&self) -> &MtcIdentity {
        &self.identity
    }

    fn compare(
        &self,
        primary: (ObservationId, Digest),
        other: &Self,
        alternate: (ObservationId, Digest),
    ) -> Result<(), FailureKind> {
        // MTC draft 09 §9.2. Only the primary's proof type is prescribed.
        if self.proof != MtcProof::Standalone
            || self.fetch == other.fetch
            || primary != (self.fetch, self.digest)
            || alternate != (other.fetch, other.digest)
            || self.identity != other.identity
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }
}

impl Primary {
    /// Compare independent verification results for two delivered paths (design §11.4).
    /// Recheck trust and policy before deployment. This comparison modifies neither path.
    ///
    /// # Errors
    ///
    /// Rejects a different collection, order or dialect, substituted fetch or body,
    /// a non-standalone primary or a different authenticated issuance.
    pub fn compare_mtc(
        &self,
        verified: &MtcVerification,
        alternate: &Alternate,
        other: &MtcVerification,
    ) -> Result<(), FailureKind> {
        if !self.formats().is_mtc()
            || self.formats() != alternate.formats()
            || self.budget() != alternate.budget()
            || self.observed_by() != alternate.primary_attempt()
            || !self.order().same_resource(alternate.order())
        {
            return Err(FailureKind::BindingMismatch);
        }
        verified.compare(
            (self.observed_by(), self.digest()),
            other,
            (alternate.observed_by(), alternate.digest()),
        )
    }
}

impl CollectionRecord {
    /// Compare fresh external verification of the restored primary and one additional path.
    /// Identify the alternate by its exact fetch. A historical acceptance alone is insufficient.
    ///
    /// # Errors
    ///
    /// Rejects a non-MTC record, missing artifact, substituted fetch, different content
    /// or any failure of the [live comparison](Primary::compare_mtc).
    pub fn compare_mtc(
        &self,
        verified: &MtcVerification,
        other: &MtcVerification,
    ) -> Result<(), FailureKind> {
        if self.dialect() != RecordDialect::Mtc09Tai08 {
            return Err(FailureKind::Unsupported);
        }
        let primary = self
            .primary()
            .ok_or(FailureKind::BindingMismatch)?
            .artifact();
        let alternate = self
            .alternates()
            .iter()
            .find(|row| row.artifact().fetch == other.fetch)
            .ok_or(FailureKind::BindingMismatch)?
            .artifact();
        verified.compare(
            (primary.fetch, primary.digest),
            other,
            (alternate.fetch, alternate.digest),
        )
    }
}
