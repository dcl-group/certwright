//! Local PKCS #10 syntax, key identity and DNS comparison (design §§5.3–5.4 and 7.4).

use std::{error::Error, fmt};

use zeroize::Zeroizing;

use crate::{AdapterError, Crypto, Digest, DnsNames, KeyError, KeyFingerprint, Limits, PublicKey};

mod signature;
mod syntax;

use syntax::Request;

/// A local CSR preflight failed. Diagnostics never retain input bytes or parser messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CsrError {
    /// The original request exceeds [`Limits::csr_bytes`].
    TooLarge,
    /// The supplied order set exceeds the current [`Limits::identifiers`] ceiling.
    TooManyIdentifiers,
    /// The request, its subject, attributes or requested names are malformed or unsupported.
    InvalidRequest,
    /// The union of the DNS common names and alternative names differs from the order.
    NamesMismatch,
    /// The subject public key could not be imported and validated.
    Key(KeyError),
    /// The signature identifier or encoding is invalid for this public key.
    InvalidSignature,
    /// The provider failed to produce a digest.
    Crypto(AdapterError),
    /// The bounded request buffer could not be reserved.
    Allocation,
}

impl fmt::Display for CsrError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::TooLarge => "certificate request exceeds the DER size limit",
            Self::TooManyIdentifiers => "order exceeds the DNS identifier limit",
            Self::InvalidRequest => "invalid or unsupported PKCS #10 request",
            Self::NamesMismatch => "certificate request names differ from the order",
            Self::Key(_) => "certificate request public key validation failed",
            Self::InvalidSignature => "invalid certificate request signature encoding",
            Self::Crypto(_) => "certificate request digest unavailable",
            Self::Allocation => "certificate request storage unavailable",
        })
    }
}

impl Error for CsrError {}

/// One immutable, locally checked PKCS #10 request and the corresponding order names.
///
/// The caller must verify the request signature, key ownership, algorithm policy and
/// application-specific SAN requirements. The client must still exclude account keys and
/// obtain a current order authorization before submission. This type grants no authority.
pub struct CheckedCsr {
    der: Zeroizing<Vec<u8>>,
    public_key: PublicKey,
    names: DnsNames,
    digest: Digest,
    fingerprint: KeyFingerprint,
}

impl CheckedCsr {
    /// Copies and checks one complete DER request under the active limits.
    ///
    /// [RFC 8555 §7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4)
    /// requires the same DNS set as the order. The same identifier may occur once in each
    /// of the subject and SAN. Only DNS SANs are accepted. Each common name must decode
    /// to ASCII and meet the 64-character X.520 bound. Use SAN for longer identifiers.
    ///
    /// This operation is synchronous and local. It checks signature syntax only.
    /// The owned request copy is wiped on drop, including on an ordinary error.
    /// Caller and provider memory remain their owners' responsibility.
    ///
    /// # Errors
    ///
    /// Fails for excessive input, noncanonical or unsupported syntax, malformed or duplicate
    /// names, a different order set, an invalid key, incompatible signature encoding,
    /// unavailable storage or a provider failure.
    ///
    /// ```
    /// use certwright::{CheckedCsr, Crypto, CsrError, DnsNames, Limits};
    ///
    /// fn preflight(
    ///     verified_der: &[u8], order: &DnsNames, crypto: &impl Crypto, limits: &Limits,
    /// ) -> Result<CheckedCsr, CsrError> {
    ///     let request = CheckedCsr::from_der(verified_der, order, crypto, limits)?;
    ///     assert_eq!(request.der(), verified_der);
    ///     Ok(request)
    /// }
    /// ```
    pub fn from_der(
        bytes: &[u8],
        names: &DnsNames,
        crypto: &impl Crypto,
        limits: &Limits,
    ) -> Result<Self, CsrError> {
        if bytes.len() > limits.csr_bytes() {
            return Err(CsrError::TooLarge);
        }
        if names.len() > limits.identifiers() {
            return Err(CsrError::TooManyIdentifiers);
        }
        let mut der = Zeroizing::new(Vec::new());
        der.try_reserve_exact(bytes.len())
            .map_err(|_| CsrError::Allocation)?;
        der.extend_from_slice(bytes);

        let request =
            Request::parse(&der, limits.identifiers()).map_err(|_| CsrError::InvalidRequest)?;
        if names.len() != request.names.len()
            || names.iter().any(|name| !request.names.contains(name))
        {
            return Err(CsrError::NamesMismatch);
        }
        let public_key = PublicKey::from_spki_der(request.spki, crypto).map_err(CsrError::Key)?;
        signature::check(public_key.algorithm(), request.algorithm, request.signature)?;
        let fingerprint = public_key.fingerprint(crypto).map_err(CsrError::Crypto)?;
        let digest = crypto.sha256(&der).map_err(CsrError::Crypto)?;
        Ok(Self {
            der,
            public_key,
            names: names.clone(),
            digest,
            fingerprint,
        })
    }

    /// Borrows the exact original DER for an authorized submission or protected storage.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Borrows the validated leaf key for comparison with the account key and inventory.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Returns the matched identifiers in the supplied order's serialization order.
    #[must_use]
    pub const fn names(&self) -> &DnsNames {
        &self.names
    }

    /// Returns SHA-256 of the entire original DER, including the signature.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    /// Returns the versioned identity of the checked subject public key.
    #[must_use]
    pub const fn fingerprint(&self) -> KeyFingerprint {
        self.fingerprint
    }
}

impl fmt::Debug for CheckedCsr {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("CheckedCsr").finish_non_exhaustive()
    }
}
