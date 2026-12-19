//! Bounded serialization of the two ACME JWS shapes (design §§5.1 and 12.4).

use std::io::Write;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{AccountKey, FailureKind, Limits, Target};

// RFC 7515 §7.2.2 and RFC 8555 §6.2. Use the same three fields for either signature.
// The order also preserves the exact nested EAB spelling in the registration vectors.
const OPEN: &[u8] = br#"{"payload":""#;
const PROTECTED: &[u8] = br#"","protected":""#;
const SIGNATURE: &[u8] = br#"","signature":""#;
const CLOSE: &[u8] = br#""}"#;

// RFC 7518 §§3.4 and 3.2. ES256 is fixed-width R || S. HS256 uses the full tag.
const ES256: usize = 64;
const HS256: usize = 32;

pub(super) fn preflight(
    header: &[&[u8]],
    payload: usize,
    limits: &Limits,
) -> Result<(), FailureKind> {
    let worst = total(header, limits.nonce_bytes())?;
    sizes(worst, payload, ES256, limits).map(|_| ())
}

/// Reserve the signing input and the full envelope before invoking either signing adapter.
pub(super) struct Prepared<const WIDTH: usize> {
    input: Zeroizing<Vec<u8>>,
    body: Zeroizing<Vec<u8>>,
    protected_len: usize,
}

impl Prepared<ES256> {
    pub(super) fn outer(
        header: &[&[u8]],
        payload: &[u8],
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        Self::new(header, payload, limits)
    }
}

impl Prepared<HS256> {
    pub(super) fn binding(
        id: &str,
        target: &Target,
        key: &AccountKey,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        // RFC 8555 §7.3.4. The checked external identifier is printable ASCII.
        // Escape only quotation marks and reverse solidi (RFC 8259 §7).
        let extra = id.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
        let mut escaped = storage(add(id.len(), extra)?)?;
        let mut out = escaped.as_mut_slice();
        for byte in id.bytes() {
            if matches!(byte, b'"' | b'\\') {
                out = write(out, b"\\")?;
            }
            out = write(out, &[byte])?;
        }
        let parts: &[&[u8]] = &[
            br#"{"alg":"HS256","kid":""#,
            &escaped,
            br#"","url":""#,
            target.as_str().as_bytes(),
            CLOSE,
        ];
        Self::new(parts, key.jwk().as_bytes(), limits)
    }
}

impl<const WIDTH: usize> Prepared<WIDTH> {
    fn new(parts: &[&[u8]], payload: &[u8], limits: &Limits) -> Result<Self, FailureKind> {
        let header_len = total(parts, 0)?;
        let (input_len, body_len) = sizes(header_len, payload.len(), WIDTH, limits)?;
        let mut header = storage(header_len)?;
        let mut out = header.as_mut_slice();
        for part in parts {
            out = write(out, part)?;
        }

        // RFC 7515 §§2 and 5.1. The period is mandatory even for a zero-byte payload.
        let mut input = storage(input_len)?;
        let protected_len = encode(&header, &mut input)?;
        let tail = input
            .get_mut(protected_len..)
            .ok_or(FailureKind::InvalidInput)?;
        let segment = write(tail, b".")?;
        if encode(payload, segment)? != segment.len() {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self {
            input,
            body: storage(body_len)?,
            protected_len,
        })
    }

    pub(super) fn input(&self) -> &[u8] {
        &self.input
    }

    pub(super) fn finish(
        mut self,
        signature: &[u8; WIDTH],
    ) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
        // Copy the original signed segments. Never reserialize either value after signing.
        let (protected, rest) = self
            .input
            .split_at_checked(self.protected_len)
            .ok_or(FailureKind::InvalidInput)?;
        let payload = rest.strip_prefix(b".").ok_or(FailureKind::InvalidInput)?;
        let mut out = self.body.as_mut_slice();
        for part in [OPEN, payload, PROTECTED, protected, SIGNATURE] {
            out = write(out, part)?;
        }
        let written = encode(signature, out)?;
        let end = out.get_mut(written..).ok_or(FailureKind::InvalidInput)?;
        if !write(end, CLOSE)?.is_empty() {
            return Err(FailureKind::InvalidInput);
        }
        Ok(self.body)
    }
}

fn sizes(
    header: usize,
    payload: usize,
    signature: usize,
    limits: &Limits,
) -> Result<(usize, usize), FailureKind> {
    let segments = add(encoded_len(header)?, encoded_len(payload)?)?;
    let body = total(
        &[OPEN, PROTECTED, SIGNATURE, CLOSE],
        add(segments, encoded_len(signature)?)?,
    )?;
    if body > limits.request_body_bytes() {
        return Err(FailureKind::InvalidInput);
    }
    Ok((add(segments, 1)?, body))
}

// RFC 7515 §2 and RFC 4648 §5. No padding. Compute from lengths before allocating.
fn encoded_len(bytes: usize) -> Result<usize, FailureKind> {
    Ok(bytes
        .checked_mul(4)
        .ok_or(FailureKind::InvalidInput)?
        .div_ceil(3))
}

fn add(left: usize, right: usize) -> Result<usize, FailureKind> {
    left.checked_add(right).ok_or(FailureKind::InvalidInput)
}

fn total(parts: &[&[u8]], extra: usize) -> Result<usize, FailureKind> {
    parts
        .iter()
        .try_fold(extra, |len, part| add(len, part.len()))
}

fn storage(len: usize) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(len)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

// Only write through slices. Spare allocator capacity never extends a logical budget.
fn write<'a>(mut out: &'a mut [u8], bytes: &[u8]) -> Result<&'a mut [u8], FailureKind> {
    out.write_all(bytes)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    Ok(out)
}

fn encode(input: &[u8], out: &mut [u8]) -> Result<usize, FailureKind> {
    Base64UrlUnpadded::encode(input, out)
        .map(str::len)
        .map_err(|_| FailureKind::BudgetExhausted)
}

#[cfg(test)]
mod tests {
    use super::{FailureKind, add, encode, encoded_len, storage, write};

    #[test]
    fn checked_arithmetic_and_reservation_refusal_are_bounded_errors() {
        // Design §12.4. Simulate a capacity error without exhausting the allocator.
        assert_eq!(encoded_len(usize::MAX), Err(FailureKind::InvalidInput));
        assert_eq!(add(usize::MAX, 1), Err(FailureKind::InvalidInput));
        assert_eq!(storage(usize::MAX), Err(FailureKind::BudgetExhausted));
    }

    #[test]
    fn writers_cannot_use_an_extra_byte_beyond_the_allowed_slice() {
        // RFC 7515 §2, RFC 8555 §7.5.1 and design §12.4. Two bytes encode as three.
        let mut bytes = storage(3).unwrap();
        assert_eq!(
            write(&mut bytes[..2], b"e30"),
            Err(FailureKind::BudgetExhausted)
        );
        assert_eq!(
            encode(b"{}", &mut bytes[..2]),
            Err(FailureKind::BudgetExhausted)
        );
        assert_eq!(bytes[2], 0);
        assert_eq!(encode(b"{}", &mut bytes), Ok(3));
        assert!(bytes.as_slice() == b"e30");
    }
}
