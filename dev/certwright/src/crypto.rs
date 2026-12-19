//! Portable account signing and key identity. Private keys stay with the provisioner or signer.

use std::{error::Error, fmt, future::ready};

use zeroize::Zeroizing;

use crate::{AdapterError, AdapterResult};

// Design §12.3. Never delegate formatting to key material, identifiers or provider handles.
macro_rules! redacted {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

#[cfg(feature = "aws-lc-rs")]
mod aws_lc;
mod eab;
mod jwk;
mod spki;

#[cfg(feature = "aws-lc-rs")]
pub use aws_lc::{AwsLcCrypto, AwsLcSigner};
pub use eab::EabHandle;
pub use jwk::AccountKey;
pub use spki::{KeyAlgorithm, PublicKey};

/// A local key or credential check failed. No variant retains the input or a provider diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyError {
    /// The input did not match a supported canonical public key encoding.
    InvalidSpki,
    /// A public JWK had missing, duplicate, private, unsupported or malformed members.
    InvalidJwk,
    /// A key was provisioned for a different algorithm or signature encoding.
    WrongAlgorithm,
    /// The selected cryptography adapter could not validate the public key.
    Validation(AdapterError),
    /// A signature did not have the required fixed ES256 width.
    SignatureLength,
    /// The external account identifier was empty, too long or outside printable ASCII.
    ExternalId,
    /// The provisioner could not attest to at least 256 bits of decoded HS256 key material.
    ShortMacKey,
    /// A credential's scope, registration target or pending account key did not match.
    BindingMismatch,
    /// A local input exceeded the active size limit.
    LimitExceeded,
    /// The requested bounded storage was unavailable.
    Allocation,
}

impl fmt::Display for KeyError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidSpki => "invalid or unsupported public key encoding",
            Self::InvalidJwk => "invalid public account JWK",
            Self::WrongAlgorithm => "key algorithm or signature format mismatch",
            Self::Validation(_) => "public key validation failed",
            Self::SignatureLength => "invalid ES256 signature length",
            Self::ExternalId => "invalid external account identifier",
            Self::ShortMacKey => "insufficient decoded HS256 key length",
            Self::BindingMismatch => "external account binding mismatch",
            Self::LimitExceeded => "key or binding input exceeds the size limit",
            Self::Allocation => "key or binding storage unavailable",
        })
    }
}

impl Error for KeyError {}

/// A SHA-256 digest. Use the separate identity types for SPKI fingerprints and JWK thumbprints.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Digest([u8; 32]);

redacted!(Digest);

impl Digest {
    /// Wraps an adapter's complete SHA-256 output (FIPS 180-4 §6.2).
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the digest for explicit use or protected storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A versioned key identity for the shared account and certificate inventory (design §5.4).
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct KeyFingerprint {
    version: u8,
    digest: Digest,
}

redacted!(KeyFingerprint);

impl KeyFingerprint {
    /// Restores version 1 from authenticated storage. Reject any other stored version first.
    ///
    /// To establish a key's identity from its encoding, use [`PublicKey::fingerprint`].
    #[must_use]
    pub const fn from_v1(bytes: [u8; 32]) -> Self {
        Self {
            version: 1,
            digest: Digest::new(bytes),
        }
    }

    /// The comparison format. Store this separately from the digest.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// The 32 bytes of SHA-256 over the canonical DER `SubjectPublicKeyInfo` in version 1.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.digest.as_bytes()
    }
}

/// SHA-256 of a canonical account JWK (RFC 7638 §3), before base64url encoding.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct JwkThumbprint(Digest);

redacted!(JwkThumbprint);

impl JwkThumbprint {
    /// Borrow the digest to encode as unpadded base64url for RFC 8555 §8.1.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// A fixed-width ES256 candidate signature. The owned bytes are cleared on drop.
///
/// Construction checks only the width. Verify the signature over the exact original input with
/// [`Crypto::verify_es256`] before use. The provider and caller own any copies they make.
pub struct Signature(Zeroizing<[u8; 64]>);

redacted!(Signature);

impl Signature {
    /// Takes the 32-byte big-endian R followed by the 32-byte big-endian S (RFC 7518 §3.4).
    #[must_use]
    pub fn new(bytes: [u8; 64]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the fixed-width candidate for verification or JOSE encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = KeyError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let candidate: &[u8; 64] = bytes.try_into().map_err(|_| KeyError::SignatureLength)?;
        let mut signature = Self::new([0; 64]);
        signature.0.copy_from_slice(candidate);
        Ok(signature)
    }
}

/// A caller-authorized, dedicated ES256 account signer (design §5.1).
///
/// Pin one key version through dispatch. The caller owns custody, permission, randomness and
/// cancellation of any remote work. A public key alone confers no account authority.
pub trait Signer: Send + Sync {
    /// Borrows the stable validated public identity without signing or doing network I/O.
    ///
    /// # Errors
    ///
    /// Refuse if the pinned key or permission is unavailable or has changed.
    fn public(&self) -> AdapterResult<&AccountKey>;

    /// Signs these exact JWS signing input bytes once using the same key as [`Self::public`].
    ///
    /// # Errors
    ///
    /// Return a finite adapter error on denial, cancellation, key change or signing failure.
    ///
    /// # Cancellation
    ///
    /// The client may drop the future at any poll. Discard late results, wipe owned scratch
    /// buffers and never transmit a request or schedule another signature on the client's behalf.
    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send;
}

/// A trusted cryptography provider for checked public keys, ES256 and optional HS256.
///
/// Use established primitives. Synchronous methods must perform bounded local work. Return only
/// safe error categories and keep key material and signing inputs out of diagnostics.
pub trait Crypto: Send + Sync {
    /// Computes SHA-256 over the original bytes without a prefix or other transformation.
    ///
    /// # Errors
    ///
    /// Return an error if hashing is unavailable or the full digest cannot be produced.
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest>;

    /// Validates public material under the exact [`PublicKey::algorithm`] profile.
    ///
    /// The library checks DER, parameters, widths and EC point form before calling this method.
    /// The provider must validate the point or ML-DSA public key encoding. During import the
    /// borrowed candidate has not yet passed that check. This says nothing about key possession.
    ///
    /// # Errors
    ///
    /// Reject malformed material and unsupported algorithms without substitution.
    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()>;

    /// Verifies an original signing input against the pinned ES256 key (RFC 7518 §3.4).
    ///
    /// # Errors
    ///
    /// Reject invalid signatures, including other encodings, and fail closed on provider error.
    fn verify_es256(
        &self,
        key: &AccountKey,
        input: &[u8],
        signature: &Signature,
    ) -> AdapterResult<()>;

    /// Whether this provider can use this provisioned HS256 handle without importing raw keys.
    ///
    /// Make this a local capability check. The client must separately check [`EabHandle::check_binding`].
    fn supports_eab(&self, _handle: &EabHandle) -> bool {
        false
    }

    /// Computes the full HS256 MAC for the exact inner EAB signing input (RFC 8555 §7.3.4).
    ///
    /// Only call after a successful binding and capability check. The caller must put the result
    /// in wiping storage immediately and must never format the returned bytes.
    ///
    /// # Errors
    ///
    /// Refuse missing, unsupported or unauthorized handles and any MAC failure.
    ///
    /// # Cancellation
    ///
    /// The future may be dropped at any poll. Discard any late result and clear owned scratch
    /// buffers on success, error and cancellation. The default provider denies EAB locally.
    fn hs256(
        &self,
        _key: &EabHandle,
        _input: &[u8],
    ) -> impl Future<Output = AdapterResult<[u8; 32]>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

// The inputs are immutable and bounded by each format. Reserve once, before copying any part.
fn text(parts: &[&str]) -> Result<Zeroizing<String>, KeyError> {
    let len = parts
        .iter()
        .try_fold(0usize, |n, part| n.checked_add(part.len()))
        .ok_or(KeyError::LimitExceeded)?;
    bounded_text(parts, len)
}

fn bounded_text(parts: &[&str], mut remaining: usize) -> Result<Zeroizing<String>, KeyError> {
    let mut buffer = Zeroizing::new(String::new());
    buffer
        .try_reserve_exact(remaining)
        .map_err(|_| KeyError::Allocation)?;
    for part in parts {
        // The allocator may provide spare capacity. The logical allowance still wins.
        remaining = remaining
            .checked_sub(part.len())
            .ok_or(KeyError::LimitExceeded)?;
        buffer.push_str(part);
    }
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::{KeyError, Signature, bounded_text};

    #[test]
    fn text_rejects_allocation_refusal_and_a_short_allowance() {
        // Design §12.4. Simulate reservation failure without exhausting the allocator.
        let parts = ["one", "two"];
        assert_eq!(
            bounded_text(&parts, usize::MAX).unwrap_err(),
            KeyError::Allocation
        );
        assert_eq!(
            bounded_text(&parts, 5).unwrap_err(),
            KeyError::LimitExceeded
        );
        let text = bounded_text(&parts, 6).unwrap();
        assert_eq!(text.as_str(), "onetwo");
    }

    #[test]
    fn signature_storage_is_wiped_by_its_owner() {
        fn require_wiping<T: ZeroizeOnDrop>(_: &T) {}
        let mut result = Signature::try_from([1; 64].as_slice()).unwrap();
        require_wiping(&result.0);
        result.0.zeroize();
        assert!(result.as_bytes().iter().all(|&b| b == 0));
    }
}
