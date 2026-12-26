//! Strict ACME certificate chains. Media negotiation precedes this reader.

use std::mem;

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::{FailureKind, FailureKind::InvalidResponse, Limits};

use super::der;

// RFC 7468 §§3 (Figure 3) and 5.1. RFC 4648 §4 maps each quartet to at most three bytes.
const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const END: &[u8] = b"-----END CERTIFICATE-----";
const WIDTH: usize = 64;
const FULL_LINE_BYTES: usize = WIDTH / 4 * 3;

/// Returns unverified certificates in wire order, preserving every DER octet.
/// Rejects the entire response on a syntax, size, count or allocation failure.
pub(crate) fn decode(bytes: &[u8], limits: &Limits) -> Result<Vec<Vec<u8>>, FailureKind> {
    if bytes.len() > limits.body_bytes() {
        return Err(InvalidResponse);
    }
    certificates(bytes, limits, true)
}

/// Trust Anchor IDs draft 08 §7.3, selected by MTC draft 09 §9.2.
/// Require a single property list and an adjacent, nonempty certificate chain.
#[cfg(feature = "mtc")]
pub(crate) fn decode_extended(
    bytes: &[u8],
    limits: &Limits,
) -> Result<(crate::CertificateProperties, Vec<Vec<u8>>), FailureKind> {
    // Trust Anchor IDs draft 08 §7.3. The list is mandatory even when empty.
    const BEGIN_PROPERTIES: &[u8] = b"-----BEGIN CERTIFICATE PROPERTIES-----";
    const END_PROPERTIES: &[u8] = b"-----END CERTIFICATE PROPERTIES-----";

    let mut rest = bytes;
    if bytes.len() > limits.body_bytes() || line(&mut rest)? != BEGIN_PROPERTIES {
        return Err(InvalidResponse);
    }
    let raw = block(&mut rest, END_PROPERTIES, super::properties::MAX_BYTES)?;
    let properties = crate::CertificateProperties::from_decoded(raw, limits)?;
    Ok((properties, certificates(rest, limits, false)?))
}

fn certificates(
    mut rest: &[u8],
    limits: &Limits,
    allow_gap: bool,
) -> Result<Vec<Vec<u8>>, FailureKind> {
    if rest.is_empty() {
        return Err(InvalidResponse);
    }

    // Keep even the successfully decoded prefix under a wiping owner until the last block.
    let mut chain = Zeroizing::new(Vec::new());
    chain
        .try_reserve_exact(limits.certificates())
        .map_err(|_| InvalidResponse)?;
    while !rest.is_empty() {
        if chain.len() >= limits.certificates() {
            return Err(InvalidResponse);
        }
        let mut label = line(&mut rest)?;
        // RFC 8555 §9.1, erratum 5983. Design §8.1 also permits the original grammar's
        // one empty line, only between ordinary certificates.
        if allow_gap && !chain.is_empty() && label.is_empty() {
            label = line(&mut rest)?;
        }
        if label != BEGIN {
            return Err(InvalidResponse);
        }
        let mut bytes = block(&mut rest, END, limits.body_bytes())?;
        der::check(&bytes)?;
        chain.push(mem::take(&mut *bytes));
    }
    Ok(mem::take(&mut *chain))
}

fn block(input: &mut &[u8], end: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    // A hyphen cannot occur in standard base64 (RFC 4648 §4). Size this allocation from
    // the current block and its limit, without trusting any decoded length.
    let boundary = input
        .iter()
        .position(|&b| b == b'-')
        .ok_or(InvalidResponse)?;
    let (mut text, mut rest) = input.split_at_checked(boundary).ok_or(InvalidResponse)?;
    if text.is_empty() || line(&mut rest)? != end {
        return Err(InvalidResponse);
    }
    let capacity = (text.len() / 4)
        .checked_mul(3)
        .ok_or(InvalidResponse)?
        .min(limit);
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| InvalidResponse)?;
    let mut scratch = Zeroizing::new([0; FULL_LINE_BYTES]);
    while !text.is_empty() {
        let row = line(&mut text)?;
        if row.is_empty() {
            return Err(InvalidResponse);
        }
        // Padded Base64 checks the final quartet, including unused bits (RFC 4648 §3.5).
        // Exactly 48 decoded bytes implies a full line with no padding.
        let decoded = Base64::decode(row, &mut *scratch).map_err(|_| InvalidResponse)?;
        if (!text.is_empty() && decoded.len() != FULL_LINE_BYTES)
            || bytes
                .len()
                .checked_add(decoded.len())
                .is_none_or(|n| n > capacity)
        {
            return Err(InvalidResponse);
        }
        bytes.extend_from_slice(decoded);
    }
    *input = rest;
    Ok(bytes)
}

// RFC 7468 §3. No line can exceed 64 columns. Consume CRLF as a single line ending,
// including on the final boundary.
fn line<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], FailureKind> {
    let n = input
        .iter()
        .take(WIDTH + 1)
        .position(|b| matches!(b, b'\r' | b'\n'))
        .ok_or(InvalidResponse)?;
    let (row, ending) = input.split_at_checked(n).ok_or(InvalidResponse)?;
    *input = match ending {
        [b'\r', b'\n', rest @ ..] | [b'\r' | b'\n', rest @ ..] => rest,
        _ => return Err(InvalidResponse),
    };
    Ok(row)
}

#[cfg(test)]
mod tests;
