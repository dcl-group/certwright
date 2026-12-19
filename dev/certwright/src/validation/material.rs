//! DNS-01 material for one observed challenge (RFC 8555 §§8.1 and 8.4).

use std::io::Write;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{AccountKey, Crypto, FailureKind, JwkThumbprint, KeyFingerprint, Limits};

// RFC 8555 §§5 and 8.1. A SHA-256 digest occupies 43 unpadded base64url characters.
const DIGEST_CHARS: usize = 43;
// Design §§4.3 and 7.3. The hard token limit, one period and the encoded thumbprint.
const MAX_INPUT: usize = 256 + 1 + DIGEST_CHARS;

pub(super) fn valid_token(token: &str, limits: &Limits) -> bool {
    // RFC 8555 §8.4 and RFC 4648 §5. Twenty-one symbols cannot carry 128 bits.
    // Only the alphabet matters here. The literal token need not encode whole octets.
    (22..=limits.token_bytes()).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Check the current key against the bound SPKI identity before deriving any DNS material.
pub(crate) fn txt(
    key: &AccountKey,
    expected: KeyFingerprint,
    token: &str,
    crypto: &impl Crypto,
    limits: &Limits,
) -> Result<Zeroizing<String>, FailureKind> {
    if !valid_token(token, limits) {
        return Err(FailureKind::InvalidInput);
    }
    if key.fingerprint(crypto).map_err(|_| FailureKind::Crypto)? != expected {
        return Err(FailureKind::BindingMismatch);
    }

    // RFC 7638 §3 and RFC 8555 §8.1, erratum 7565. Use the fixed-width public JWK.
    let thumbprint = key.thumbprint(crypto).map_err(|_| FailureKind::Crypto)?;
    let mut buffer = Zeroizing::new([0; MAX_INPUT]);
    let input = key_authorization(token, &thumbprint, &mut *buffer)?;
    let digest = crypto.sha256(input).map_err(|_| FailureKind::Crypto)?;

    // RFC 8555 §8.4. The TXT value is the unpadded digest alone.
    let mut encoded = Zeroizing::new([0; DIGEST_CHARS]);
    let value = Base64UrlUnpadded::encode(digest.as_bytes(), &mut *encoded)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    copy_text(value)
}

fn key_authorization<'a>(
    token: &str,
    thumbprint: &JwkThumbprint,
    buffer: &'a mut [u8],
) -> Result<&'a [u8], FailureKind> {
    // RFC 8555 §8.1. Exclude unused capacity from the hash, even for a short token.
    let len = token
        .len()
        .checked_add(1 + DIGEST_CHARS)
        .ok_or(FailureKind::InvalidInput)?;
    let input = buffer.get_mut(..len).ok_or(FailureKind::BudgetExhausted)?;
    let mut out = &mut *input;
    out.write_all(token.as_bytes())
        .and_then(|()| out.write_all(b"."))
        .map_err(|_| FailureKind::BudgetExhausted)?;
    Base64UrlUnpadded::encode(thumbprint.as_bytes(), out)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    Ok(input)
}

// Design §12.4. Reserve once before copying exactly one bounded token or TXT string.
pub(super) fn copy_text(value: &str) -> Result<Zeroizing<String>, FailureKind> {
    let mut result = storage(value.len())?;
    result.push_str(value);
    Ok(result)
}

fn storage(len: usize) -> Result<Zeroizing<String>, FailureKind> {
    let mut result = Zeroizing::new(String::new());
    result
        .try_reserve_exact(len)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    Ok(result)
}

#[cfg(test)]
mod tests;
