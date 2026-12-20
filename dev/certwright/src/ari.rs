//! Local ACME Renewal Information data (RFC 9773 §§4.1–4.2). No scheduling or trust decisions.

use std::{error::Error, fmt};

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::certificate::der;

mod authority;
mod renewal;

pub use renewal::RenewalInfo;
pub(crate) use renewal::parse_renewal;

// Design §9.1 and RFC 5280 §4.1.2.2. Count the sign octet in the serial limit.
const KEY_BYTES: usize = 64;
const SERIAL_BYTES: usize = 20;
// RFC 4648 §§3.2 and 5. Unpadded output needs ceil(4n / 3) ASCII bytes per component.
const KEY_CHARS: usize = (4 * KEY_BYTES).div_ceil(3);
const SERIAL_CHARS: usize = (4 * SERIAL_BYTES).div_ceil(3);
pub(crate) const MAX_ID_CHARS: usize = KEY_CHARS + 1 + SERIAL_CHARS;

/// A local identifier check failed. The error retains no certificate or parser output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AriInputError {
    /// The input exceeds the size limit.
    TooLarge,
    /// The certificate is incomplete, malformed or contains duplicate extensions.
    InvalidCertificate,
    /// The authority key identifier is malformed or its key identifier is outside 1–64 bytes.
    InvalidAuthorityKeyIdentifier,
    /// The serial is outside the positive, minimal 1–20 octet profile.
    InvalidSerial,
}

impl fmt::Display for AriInputError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::TooLarge => "renewal input exceeds the size limit",
            Self::InvalidCertificate => "invalid certificate for renewal identification",
            Self::InvalidAuthorityKeyIdentifier => "invalid authority key identifier",
            Self::InvalidSerial => "invalid certificate serial number",
        })
    }
}

impl Error for AriInputError {}

/// A certificate identifier for renewal information (RFC 9773 §4.1).
///
/// It grants no authority to send a request or claim a predecessor.
#[derive(Clone, Eq, PartialEq)]
pub struct AriIdentifier(Zeroizing<String>);

impl fmt::Debug for AriIdentifier {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("AriIdentifier").finish_non_exhaustive()
    }
}

impl AriIdentifier {
    /// Derives the identifier from one complete DER leaf, retaining the serial's sign octet.
    ///
    /// An absent Authority Key Identifier extension or a well-formed one without
    /// `keyIdentifier` yields `Ok(None)`. The optional issuer and authority serial must
    /// occur together. Their structure is checked even when the key is absent.
    /// Apply any smaller caller limit first. This local operation checks envelope syntax only.
    /// The caller verifies the certificate and its association with the issuance.
    ///
    /// # Errors
    ///
    /// Rejects inputs over 1 MiB, invalid envelopes, malformed authority key identifiers,
    /// key identifiers outside 1–64 bytes and nonpositive or nonminimal serials or serials
    /// exceeding 20 content octets.
    pub fn from_leaf_der(leaf_der: &[u8]) -> Result<Option<Self>, AriInputError> {
        if leaf_der.len() > der::MAX_BYTES {
            return Err(AriInputError::TooLarge);
        }
        let fields = der::inspect(leaf_der).map_err(|_| AriInputError::InvalidCertificate)?;
        Self::from_fields(&fields)
    }

    pub(crate) fn from_fields(fields: &der::Fields<'_>) -> Result<Option<Self>, AriInputError> {
        let serial = serial_content(fields.serial)?;
        let Some(extension) = fields.authority_key_identifier else {
            return Ok(None);
        };
        authority::key_identifier(extension)
            .map_err(|_| AriInputError::InvalidAuthorityKeyIdentifier)?
            .map(|key| Self::encode(key, serial))
            .transpose()
    }

    /// The exact, unpadded path component. Keep it out of routine diagnostics.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    // RFC 9773 §§4.1 and 5, RFC 4648 §§3.5 and 5. Authenticate the order separately.
    // Re-encode both original octet strings to reject padding, aliases and extra separators.
    pub(crate) fn from_canonical(value: &str) -> Result<Self, AriInputError> {
        if value.len() > MAX_ID_CHARS {
            return Err(AriInputError::TooLarge);
        }
        let (key, serial) = value
            .split_once('.')
            .ok_or(AriInputError::InvalidCertificate)?;
        let mut key_bytes = Zeroizing::new([0; KEY_BYTES]);
        let mut serial_bytes = Zeroizing::new([0; SERIAL_BYTES]);
        let key = Base64UrlUnpadded::decode(key, &mut *key_bytes)
            .map_err(|_| AriInputError::InvalidAuthorityKeyIdentifier)?;
        let serial = Base64UrlUnpadded::decode(serial, &mut *serial_bytes)
            .map_err(|_| AriInputError::InvalidSerial)?;
        let id = Self::encode(key, serial_content(serial)?)?;
        if id.as_str() != value {
            return Err(AriInputError::InvalidCertificate);
        }
        Ok(id)
    }

    fn encode(key: &[u8], serial: &[u8]) -> Result<Self, AriInputError> {
        if !(1..=KEY_BYTES).contains(&key.len()) {
            return Err(AriInputError::InvalidAuthorityKeyIdentifier);
        }
        let mut left = Zeroizing::new([0; KEY_CHARS]);
        let mut right = Zeroizing::new([0; SERIAL_CHARS]);
        let key = Base64UrlUnpadded::encode(key, &mut *left)
            .map_err(|_| AriInputError::InvalidAuthorityKeyIdentifier)?;
        let serial = Base64UrlUnpadded::encode(serial, &mut *right)
            .map_err(|_| AriInputError::InvalidSerial)?;
        Ok(Self(Zeroizing::new([key, ".", serial].concat())))
    }
}

// X.690 §8.3 and RFC 5280 §4.1.2.2. A leading zero is required exactly when
// the following octet would otherwise indicate a negative INTEGER.
fn serial_content(bytes: &[u8]) -> Result<&[u8], AriInputError> {
    if bytes.len() <= SERIAL_BYTES && matches!(bytes, [1..=0x7f, ..] | [0, 0x80..=0xff, ..]) {
        Ok(bytes)
    } else {
        Err(AriInputError::InvalidSerial)
    }
}

#[cfg(test)]
mod tests;
