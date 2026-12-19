//! RFC 8555 §7.4. Produce the unsigned payload only. The signed executor separately
//! checks the expanded JWS with a maximum-size nonce before acquiring one.

use std::io::Write;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{CheckedCsr, DnsNames, FailureKind, Limits, protocol::valid_profile_name};

use super::valid_text;

/// The operation authorizes any advertised profile and eligible predecessor first.
pub(crate) fn creation(
    names: &DnsNames,
    profile: Option<&str>,
    replaces: Option<&str>,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    if names.len() > limits.identifiers()
        || profile.is_some_and(|name| !valid_profile_name(name, limits))
        || replaces.is_some_and(|value| !valid_text(value))
    {
        return Err(FailureKind::InvalidInput);
    }
    let order = Creation {
        names,
        profile,
        replaces,
    };
    // Measure the exact same delimiters and escaped bytes before allocating (design §12.4).
    let mut len = 0_usize;
    order.emit(|part| {
        len = len
            .checked_add(part.len())
            .ok_or(FailureKind::InvalidInput)?;
        Ok(())
    })?;
    let mut body = storage(len, limits.request_body_bytes())?;
    order.write_into(&mut body)?;
    Ok(body)
}

struct Creation<'a> {
    names: &'a DnsNames,
    profile: Option<&'a str>,
    replaces: Option<&'a str>,
}

impl Creation<'_> {
    fn write_into(&self, mut out: &mut [u8]) -> Result<(), FailureKind> {
        self.emit(|part| {
            out.write_all(part)
                .map_err(|_| FailureKind::BudgetExhausted)
        })?;
        if !out.is_empty() {
            return Err(FailureKind::InvalidInput);
        }
        Ok(())
    }

    fn emit(
        &self,
        mut put: impl FnMut(&[u8]) -> Result<(), FailureKind>,
    ) -> Result<(), FailureKind> {
        // RFC 8555 §§7.1.3 and 7.4. Validated ASCII DNS names need no JSON escapes.
        put(br#"{"identifiers":["#)?;
        for (index, name) in self.names.iter().enumerate() {
            if index != 0 {
                put(b",")?;
            }
            put(br#"{"type":"dns","value":""#)?;
            put(name.as_str().as_bytes())?;
            put(br#""}"#)?;
        }
        put(b"]")?;
        // ACME Profiles draft 03 §4 and RFC 9773 §5. Omit unrequested extensions.
        for (field, value) in [
            (br#","profile":""#.as_slice(), self.profile),
            (br#","replaces":""#.as_slice(), self.replaces),
        ] {
            if let Some(value) = value {
                put(field)?;
                // RFC 8259 §7. Both inputs already exclude Unicode control characters.
                for byte in value.bytes() {
                    if matches!(byte, b'"' | b'\\') {
                        put(b"\\")?;
                    }
                    put(&[byte])?;
                }
                put(b"\"")?;
            }
        }
        put(b"}")
    }
}

/// Recheck local limits even when the caller supplied a CSR checked under a different policy.
pub(crate) fn finalize(
    csr: &CheckedCsr,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    // RFC 8555 §7.4 and RFC 7515 §2. Encode the original DER directly into its unpadded
    // base64url slot. No PEM wrapper, regeneration or intermediate copy.
    const OPEN: &[u8] = br#"{"csr":""#;
    const CLOSE: &[u8] = br#""}"#;
    if csr.names().len() > limits.identifiers() || csr.der().len() > limits.csr_bytes() {
        return Err(FailureKind::InvalidInput);
    }
    let size = csr
        .der()
        .len()
        .checked_mul(4)
        .ok_or(FailureKind::InvalidInput)?
        .div_ceil(3);
    let len = size
        .checked_add(OPEN.len())
        .and_then(|n| n.checked_add(CLOSE.len()))
        .ok_or(FailureKind::InvalidInput)?;
    let mut body = storage(len, limits.request_body_bytes())?;
    let mut out = body.as_mut_slice();
    out.write_all(OPEN)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    let (segment, mut tail) = out
        .split_at_mut_checked(size)
        .ok_or(FailureKind::BudgetExhausted)?;
    let encoded =
        Base64UrlUnpadded::encode(csr.der(), segment).map_err(|_| FailureKind::BudgetExhausted)?;
    if encoded.len() != size {
        return Err(FailureKind::InvalidInput);
    }
    tail.write_all(CLOSE)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    Ok(body)
}

fn storage(len: usize, limit: usize) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    if len > limit {
        return Err(FailureKind::InvalidInput);
    }
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(len)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::{DnsNames, FailureKind, Limits};

    use super::{Creation, storage};

    #[test]
    fn refuse_allocation_failure_and_a_slice_one_byte_short() {
        // Design §12.4. Exercise refusal without exhausting the allocator.
        assert!(matches!(
            storage(usize::MAX, usize::MAX),
            Err(FailureKind::BudgetExhausted)
        ));
        let caps = Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap();
        let names = DnsNames::parse(["leaf.test"], &caps).unwrap();
        let input = Creation {
            names: &names,
            profile: None,
            replaces: None,
        };
        let expected = br#"{"identifiers":[{"type":"dns","value":"leaf.test"}]}"#;
        let mut bytes = storage(expected.len(), caps.request_body_bytes()).unwrap();
        let short = expected.len() - 1;
        assert_eq!(
            input.write_into(&mut bytes[..short]),
            Err(FailureKind::BudgetExhausted)
        );
        assert_eq!(bytes[short], 0);
        input.write_into(&mut bytes).unwrap();
        assert!(bytes.as_slice().eq(expected));
    }
}
