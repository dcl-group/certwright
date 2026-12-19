//! A closed encoding profile for inventory comparisons (design §5.4).

use zeroize::Zeroizing;

use crate::AdapterResult;

use super::{Crypto, KeyError, KeyFingerprint};

/// Supported subject public keys. Only P-256 is available for account signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// Named P-256 with an uncompressed point (RFC 5480 §2).
    P256,
    /// Named P-384 with an uncompressed point (RFC 5480 §2).
    P384,
    /// ML-DSA-44 with absent parameters (RFC 9881 §§2–4).
    MlDsa44,
    /// ML-DSA-65 with absent parameters (RFC 9881 §§2–4).
    MlDsa65,
    /// ML-DSA-87 with absent parameters (RFC 9881 §§2–4).
    MlDsa87,
}

// RFC 5280 §4.1.2.7. Each profile has one possible DER prefix through the unused-bit
// count. Match the complete prefix and the exact remaining width before calling a provider
// that might also accept raw keys, compressed points or different parameter encodings.
struct Profile {
    algorithm: KeyAlgorithm,
    prefix: &'static [u8],
    width: usize,
}

// RFC 5480 §§2.1.1 and 2.2. id-ecPublicKey (1.2.840.10045.2.1) with mandatory
// secp256r1 (1.2.840.10045.3.1.7) or secp384r1 (1.3.132.0.34). No explicit parameters.
const P256: Profile = Profile {
    algorithm: KeyAlgorithm::P256,
    prefix: b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
              \x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00",
    width: 65,
};
const P384: Profile = Profile {
    algorithm: KeyAlgorithm::P384,
    prefix: b"\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
              \x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00",
    width: 97,
};

// RFC 9881 §§2 and 4, Appendix B and erratum 8699. OIDs 2.16.840.1.101.3.4.3.{17,18,19},
// absent parameters and the raw public key in the BIT STRING without another wrapper.
const ML_DSA_44: Profile = Profile {
    algorithm: KeyAlgorithm::MlDsa44,
    prefix: b"\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\
              \x03\x04\x03\x11\x03\x82\x05\x21\x00",
    width: 1_312,
};
const ML_DSA_65: Profile = Profile {
    algorithm: KeyAlgorithm::MlDsa65,
    prefix: b"\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\
              \x03\x04\x03\x12\x03\x82\x07\xa1\x00",
    width: 1_952,
};
const ML_DSA_87: Profile = Profile {
    algorithm: KeyAlgorithm::MlDsa87,
    prefix: b"\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\
              \x03\x04\x03\x13\x03\x82\x0a\x21\x00",
    width: 2_592,
};

/// A checked subject public key with its reconstructed canonical DER encoding.
///
/// Import requires a trusted [`Crypto`] implementation. An accepted key grants neither proof of
/// possession nor permission to use a key for a particular purpose.
#[derive(Eq, PartialEq)]
pub struct PublicKey {
    algorithm: KeyAlgorithm,
    der: Zeroizing<Vec<u8>>,
    offset: usize,
}

redacted!(PublicKey);

impl PublicKey {
    /// Validates one complete DER `SubjectPublicKeyInfo` under the five supported profiles.
    ///
    /// # Errors
    ///
    /// Rejects other encodings, unsupported algorithms, wrong parameters, nonzero unused bits,
    /// incorrect widths, invalid points, trailing bytes and allocation or validation failures.
    pub fn from_spki_der(der: &[u8], crypto: &impl Crypto) -> Result<Self, KeyError> {
        for profile in [P256, P384, ML_DSA_44, ML_DSA_65, ML_DSA_87] {
            if let Some(raw) = der.strip_prefix(profile.prefix) {
                return Self::checked(&profile, raw, crypto);
            }
        }
        Err(KeyError::InvalidSpki)
    }

    pub(super) fn account_spki(der: &[u8], crypto: &impl Crypto) -> Result<Self, KeyError> {
        let raw = der.strip_prefix(P256.prefix).ok_or(KeyError::InvalidSpki)?;
        Self::p256(raw, crypto)
    }

    pub(super) fn p256(point: &[u8], crypto: &impl Crypto) -> Result<Self, KeyError> {
        Self::checked(&P256, point, crypto)
    }

    fn checked(profile: &Profile, raw: &[u8], crypto: &impl Crypto) -> Result<Self, KeyError> {
        // RFC 5480 §2.2 permits compressed EC points. Design §5.4 accepts only 04 || X || Y.
        if raw.len() != profile.width
            || (matches!(profile.algorithm, KeyAlgorithm::P256 | KeyAlgorithm::P384)
                && raw.first() != Some(&0x04))
        {
            return Err(KeyError::InvalidSpki);
        }
        let offset = profile.prefix.len();
        let len = offset
            .checked_add(raw.len())
            .ok_or(KeyError::LimitExceeded)?;
        let mut der = Zeroizing::new(Vec::new());
        der.try_reserve_exact(len)
            .map_err(|_| KeyError::Allocation)?;
        der.extend_from_slice(profile.prefix);
        der.extend_from_slice(raw);
        // Keep the candidate private and non-Clone until the provider accepts the material.
        let key = Self {
            algorithm: profile.algorithm,
            der,
            offset,
        };
        crypto.validate_key(&key).map_err(KeyError::Validation)?;
        Ok(key)
    }

    /// The profile that fixed both the algorithm parameters and the key width.
    #[must_use]
    pub const fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Complete shortest-form DER, including the `AlgorithmIdentifier` and BIT STRING.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.der
    }

    /// The uncompressed EC point or raw ML-DSA public key, excluding the unused-bit count.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8] {
        // The private constructor always appends the checked key after this exact prefix.
        self.der.get(self.offset..).unwrap_or_default()
    }

    /// Computes the version 1 inventory identity from canonical SPKI bytes (design §5.4).
    ///
    /// # Errors
    ///
    /// Propagates failure to compute the SHA-256 digest.
    pub fn fingerprint(&self, crypto: &impl Crypto) -> AdapterResult<KeyFingerprint> {
        let digest = crypto.sha256(self.spki_der())?;
        Ok(KeyFingerprint::from_v1(*digest.as_bytes()))
    }
}
