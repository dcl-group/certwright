//! RFC 8555 §7.6. Encode the exact, bounded DER directly into the certificate field.

use std::io::Write;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{FailureKind, Limits, certificate};

use super::RevocationReason;

pub(super) fn encode(
    der: &[u8],
    reason: Option<RevocationReason>,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    // RFC 8555 §7.6 and RFC 7515 §2. An omitted reason contributes no field at all.
    const OPEN: &[u8] = br#"{"certificate":""#;
    const REASON: &[u8] = br#","reason":"#;
    if der.len() > limits.revocation_der_bytes() {
        return Err(FailureKind::InvalidInput);
    }
    certificate::check_der(der).map_err(|_| FailureKind::InvalidInput)?;
    let size = der
        .len()
        .checked_mul(4)
        .ok_or(FailureKind::InvalidInput)?
        .div_ceil(3);
    // RFC 5280 §5.3.1. All supported reason codes have one or two decimal digits.
    let extra = match reason {
        None => 0,
        Some(value) => REASON
            .len()
            .checked_add(if value.code() < 10 { 1 } else { 2 })
            .ok_or(FailureKind::InvalidInput)?,
    };
    let len = size
        .checked_add(OPEN.len())
        .and_then(|n| n.checked_add(extra))
        .and_then(|n| n.checked_add(2)) // closing quote and object
        .filter(|&n| n <= limits.request_body_bytes())
        .ok_or(FailureKind::InvalidInput)?;
    let mut body = Zeroizing::new(Vec::new());
    body.try_reserve_exact(len)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    body.resize(len, 0);
    let mut out = body.as_mut_slice();
    out.write_all(OPEN)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    let (segment, mut tail) = out
        .split_at_mut_checked(size)
        .ok_or(FailureKind::InvalidInput)?;
    if Base64UrlUnpadded::encode(der, segment)
        .map_err(|_| FailureKind::InvalidInput)?
        .len()
        != size
    {
        return Err(FailureKind::InvalidInput);
    }
    tail.write_all(b"\"")
        .map_err(|_| FailureKind::BudgetExhausted)?;
    if let Some(value) = reason {
        tail.write_all(REASON)
            .map_err(|_| FailureKind::BudgetExhausted)?;
        write!(tail, "{}", value.code()).map_err(|_| FailureKind::BudgetExhausted)?;
    }
    tail.write_all(b"}")
        .map_err(|_| FailureKind::BudgetExhausted)?;
    if !tail.is_empty() {
        return Err(FailureKind::InvalidInput);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base64ct::{Base64UrlUnpadded, Encoding};

    use crate::{FailureKind, Limits, RevocationReason};

    use super::encode;

    // RFC 5280 §4.1 and X.690 §§8.1.3, 8.6. A synthetic envelope with a variable-length
    // BIT STRING exercises only the syntax and size gates. No trust or signature claim.
    fn large_envelope(size: usize) -> Vec<u8> {
        fn long_header(tag: u8, len: usize) -> [u8; 5] {
            let [zero, high, middle, low] = u32::try_from(len).unwrap().to_be_bytes();
            assert!(zero == 0 && high != 0);
            [tag, 0x83, high, middle, low]
        }

        // Synthetic OID 1.2.3 and issuer CN=A. No extensions or algorithm-specific parsing.
        const ALGORITHM: &[u8] = b"\x30\x04\x06\x02\x2a\x03";
        const NAME: &[u8] = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
        const VALIDITY: &[u8] = b"\x30\x1e\x17\x0d300101000000Z\x17\x0d300201000000Z";
        let tbs = [
            b"\x02\x01\x01".as_slice(),
            ALGORITHM,
            NAME,
            VALIDITY,
            NAME,
            b"\x30\x0a",
            ALGORITHM,
            b"\x03\x02\x00\x01",
        ]
        .concat();
        let mut bytes = long_header(0x30, size.checked_sub(5).unwrap()).to_vec();
        bytes.extend([0x30, u8::try_from(tbs.len()).unwrap()]);
        bytes.extend(tbs);
        bytes.extend(ALGORITHM);
        let len = size
            .checked_sub(bytes.len())
            .unwrap()
            .checked_sub(5)
            .unwrap();
        bytes.extend(long_header(0x03, len));
        bytes.push(0);
        bytes.resize(size, 0x5a);
        bytes
    }

    #[test]
    fn exact_raw_and_serialized_boundaries_preserve_the_entire_leaf() {
        // Design §4.3, RFC 8555 §7.6 and RFC 7515 §2. Keep the two base64url expansions
        // independent. The signed executor checks the outer envelope before nonce use.
        let caps = Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let reason = Some(RevocationReason::AaCompromise);
        for size in [524_287, 524_288] {
            let bytes = large_envelope(size);
            let mut segment = vec![0; Base64UrlUnpadded::encoded_len(&bytes)];
            let encoded = Base64UrlUnpadded::encode(&bytes, &mut segment).unwrap();
            let expected = format!(r#"{{"certificate":"{encoded}","reason":10}}"#);
            let exact = caps
                .clone()
                .with_request_body_bytes(expected.len())
                .unwrap();
            assert!(
                encode(&bytes, reason, &exact)
                    .unwrap()
                    .as_slice()
                    .eq(expected.as_bytes())
            );
            let short = exact
                .with_request_body_bytes(expected.len().checked_sub(1).unwrap())
                .unwrap();
            assert!(matches!(
                encode(&bytes, reason, &short),
                Err(FailureKind::InvalidInput)
            ));
        }
        let over = large_envelope(524_289);
        crate::certificate::check_der(&over).unwrap();
        assert!(matches!(
            encode(&over, reason, &caps),
            Err(FailureKind::InvalidInput)
        ));
    }
}
