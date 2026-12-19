//! Bundled provider. No global installation, key generation, raw secret import or networking.

use aws_lc_rs::{
    digest,
    error::Unspecified,
    hmac,
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
        EcdsaKeyPair, KeyPair, ML_DSA_44, ML_DSA_65, ML_DSA_87, ParsedPublicKey,
        VerificationAlgorithm,
    },
};
use zeroize::Zeroizing;

use crate::{AdapterError, AdapterResult};

use super::{
    AccountKey, Crypto, Digest, EabHandle, KeyAlgorithm, KeyError, PublicKey, Signature, Signer,
};

/// Local AWS-LC operations for the supported public keys, ES256 and pre-provisioned HS256.
///
/// The async operations finish in one poll. The client must discard results after cancellation
/// or expiry. Provider-internal memory and the caller's copies remain outside this crate's control.
#[derive(Clone, Copy, Debug, Default)]
pub struct AwsLcCrypto;

impl Crypto for AwsLcCrypto {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest> {
        // AWS-LC's one-shot SHA-256 is infallible in its Rust API. Check the returned width.
        let output = digest::digest(&digest::SHA256, bytes);
        output
            .as_ref()
            .try_into()
            .map(Digest::new)
            .map_err(|_| AdapterError::Failed)
    }

    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()> {
        let algorithm: &'static dyn VerificationAlgorithm = match key.algorithm() {
            KeyAlgorithm::P256 => &ECDSA_P256_SHA256_FIXED,
            KeyAlgorithm::P384 => &ECDSA_P384_SHA384_FIXED,
            KeyAlgorithm::MlDsa44 => &ML_DSA_44,
            KeyAlgorithm::MlDsa65 => &ML_DSA_65,
            KeyAlgorithm::MlDsa87 => &ML_DSA_87,
        };
        // Pass a reconstructed SPKI, never an ambiguous caller encoding. Parsing checks
        // EC points and imports ML-DSA public keys. It does not verify a CSR signature.
        ParsedPublicKey::new(algorithm, key.spki_der())
            .map(|_| ())
            .map_err(|_| AdapterError::Failed)
    }

    fn verify_es256(
        &self,
        key: &AccountKey,
        input: &[u8],
        signature: &Signature,
    ) -> AdapterResult<()> {
        check_input(input)?;
        // RFC 7518 §3.4. Pin the curve, digest and R || S representation together.
        let parsed = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_key().spki_der())
            .map_err(|_| AdapterError::Failed)?;
        parsed
            .verify_sig(input, signature.as_bytes())
            .map_err(|_| AdapterError::Failed)
    }

    fn supports_eab(&self, handle: &EabHandle) -> bool {
        mac_key(handle).is_some()
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "defer key access until the first poll so unpolled work has no effect"
    )]
    async fn hs256(&self, handle: &EabHandle, input: &[u8]) -> AdapterResult<[u8; 32]> {
        check_input(input)?;
        let key = mac_key(handle).ok_or(AdapterError::PolicyDenied)?;
        // RFC 7518 §3.2 and design §5.5. No raw key import or infallible signing path.
        checked_mac(|output| hmac::sign_to_buffer(key, input, output))
    }
}

fn checked_mac(
    write: impl FnOnce(&mut [u8]) -> Result<&mut [u8], Unspecified>,
) -> AdapterResult<[u8; 32]> {
    let mut output = Zeroizing::new([0; 32]);
    let tag: &[u8] = write(&mut *output).map_err(|_| AdapterError::Failed)?;
    tag.try_into().map_err(|_| AdapterError::Failed)
}

fn mac_key(handle: &EabHandle) -> Option<&hmac::Key> {
    handle
        .key::<hmac::Key>()
        .filter(|key| key.algorithm() == hmac::HMAC_SHA256)
}

// An inner or outer JWS signing input cannot exceed the serialized request ceiling (design §4.3).
// The operation wrapper also enforces its potentially smaller, active budget before signing.
fn check_input(input: &[u8]) -> AdapterResult<()> {
    if input.len() > 1_048_576 {
        return Err(AdapterError::BudgetExhausted);
    }
    Ok(())
}

/// An immutable, caller-provisioned ES256 account signer.
///
/// This signer permits each call to [`Signer::sign`] with the dedicated account key. Keep it
/// behind the caller's authorization boundary. AWS-LC supplies the signing randomness.
///
/// ```
/// use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
/// use certwright::{AwsLcCrypto, AwsLcSigner, Signer};
///
/// // Ephemeral local demonstration. An application must retain its dedicated key for recovery.
/// let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).map_err(|_| "key generation")?;
/// let signer = AwsLcSigner::new(key)?;
/// let identity = signer.public()?.fingerprint(&AwsLcCrypto)?;
/// assert_eq!(identity.version(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct AwsLcSigner {
    key: EcdsaKeyPair,
    public: AccountKey,
}

redacted!(AwsLcSigner);

impl AwsLcSigner {
    /// Takes an existing key provisioned for `ECDSA_P256_SHA256_FIXED_SIGNING`.
    ///
    /// # Errors
    ///
    /// Rejects any other curve, digest or signature format. Fails if the public point cannot
    /// be validated or stored.
    pub fn new(key: EcdsaKeyPair) -> Result<Self, KeyError> {
        if key.algorithm() != &ECDSA_P256_SHA256_FIXED_SIGNING {
            return Err(KeyError::WrongAlgorithm);
        }
        let public = AccountKey::from_point(key.public_key().as_ref(), &AwsLcCrypto)?;
        Ok(Self { key, public })
    }
}

impl Signer for AwsLcSigner {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.public)
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "defer key access until the first poll so unpolled work has no effect"
    )]
    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        check_input(input)?;
        let candidate = self
            .key
            .sign(&SystemRandom::new(), input)
            .map_err(|_| AdapterError::Failed)?;
        let signature =
            Signature::try_from(candidate.as_ref()).map_err(|_| AdapterError::Failed)?;
        AwsLcCrypto.verify_es256(&self.public, input, &signature)?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::{AdapterError, Unspecified, checked_mac};

    #[test]
    fn a_partial_or_failed_provider_write_never_yields_a_mac() {
        // RFC 7518 §3.2 and design §12.4. Exercise errors after touching the output buffer.
        let failed = checked_mac(|buffer| {
            buffer.fill(1);
            Err(Unspecified)
        });
        assert_eq!(failed.unwrap_err(), AdapterError::Failed);
        let short = checked_mac(|buffer| {
            buffer.fill(1);
            Ok(&mut buffer[..31])
        });
        assert_eq!(short.unwrap_err(), AdapterError::Failed);
    }
}
