//! RFC 8555 §§7.3, 7.3.2 and 7.3.4. Emit one deterministic payload into wiping storage.

use std::io::Write;

use zeroize::Zeroizing;

use crate::{Contacts, FailureKind, Limits};

use super::Binding;

/// Omit empty contacts and absent consent. The operation supplies an already generated inner JWS.
pub(crate) fn registration(
    contacts: Option<&Contacts>,
    agreed: bool,
    eab: Option<&[u8]>,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    Payload {
        contacts: contacts.filter(|list| !list.as_slice().is_empty()),
        agreed,
        eab,
    }
    .encode(limits)
}

/// Send only the replacement list. The operation must separately authorize an empty list.
pub(crate) fn update(
    contacts: &Contacts,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    Payload {
        contacts: Some(contacts),
        agreed: false,
        eab: None,
    }
    .encode(limits)
}

struct Payload<'a> {
    contacts: Option<&'a Contacts>,
    agreed: bool,
    eab: Option<&'a [u8]>,
}

impl Payload<'_> {
    fn encode(&self, limits: &Limits) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
        if let Some(list) = self.contacts {
            list.check(limits).map_err(|error| error.failure_kind())?;
        }
        // Measure the exact same fragments first, including all escaping and delimiters.
        // Reject excess before allocating even the temporary binding comparison buffers.
        let mut len = 0usize;
        self.emit(|part| {
            len = len
                .checked_add(part.len())
                .filter(|&n| n <= limits.request_body_bytes())
                .ok_or(FailureKind::InvalidInput)?;
            Ok(())
        })?;
        if let Some(inner) = self.eab {
            Binding::local(inner, limits)?;
        }
        let mut body = storage(len)?;
        self.write_into(&mut body)?;
        Ok(body)
    }

    fn write_into(&self, mut output: &mut [u8]) -> Result<(), FailureKind> {
        // A slice cannot grow into spare allocator capacity (design §12.4).
        self.emit(|part| {
            output
                .write_all(part)
                .map_err(|_| FailureKind::BudgetExhausted)
        })?;
        if !output.is_empty() {
            return Err(FailureKind::InvalidInput);
        }
        Ok(())
    }

    fn emit(
        &self,
        mut write: impl FnMut(&[u8]) -> Result<(), FailureKind>,
    ) -> Result<(), FailureKind> {
        write(b"{")?;
        // RFC 8555 §§7.3 and 7.3.2. Preserve occurrence order, including duplicates.
        if let Some(list) = self.contacts {
            write(br#""contact":["#)?;
            for (index, value) in list.as_slice().iter().enumerate() {
                if index != 0 {
                    write(b",")?;
                }
                quoted(value, &mut write)?;
            }
            write(b"]")?;
        }
        // RFC 8555 §7.3. Only a positive approval has a wire representation here.
        if self.agreed {
            if self.contacts.is_some() {
                write(b",")?;
            }
            write(br#""termsOfServiceAgreed":true"#)?;
        }
        // RFC 8555 §7.3.4. Splice the checked object verbatim, without a second serialization.
        if let Some(inner) = self.eab {
            if self.contacts.is_some() || self.agreed {
                write(b",")?;
            }
            write(br#""externalAccountBinding":"#)?;
            write(inner)?;
        }
        write(b"}")
    }
}

fn quoted(
    value: &str,
    write: &mut impl FnMut(&[u8]) -> Result<(), FailureKind>,
) -> Result<(), FailureKind> {
    // RFC 8259 §7. As for the JOSE key identifier, controls are invalid input.
    write(b"\"")?;
    for byte in value.bytes() {
        if byte.is_ascii_control() {
            return Err(FailureKind::InvalidInput);
        }
        if matches!(byte, b'"' | b'\\') {
            write(b"\\")?;
        }
        write(&[byte])?;
    }
    write(b"\"")
}

fn storage(len: usize) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(len)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::{FailureKind, Payload, quoted, storage};

    #[test]
    fn no_write_past_a_short_slice_or_growth_after_reservation() {
        // RFC 8555 §7.3 and design §12.4. Simulate refusal without exhausting the allocator.
        assert!(matches!(
            storage(usize::MAX),
            Err(FailureKind::BudgetExhausted)
        ));
        let empty = Payload {
            contacts: None,
            agreed: false,
            eab: None,
        };
        let mut bytes = storage(3).unwrap();
        assert_eq!(
            empty.write_into(&mut bytes[..1]),
            Err(FailureKind::BudgetExhausted)
        );
        assert_eq!(bytes[1], 0);
        empty.write_into(&mut bytes[..2]).unwrap();
        assert!(bytes.as_slice() == b"{}\0");
    }

    #[test]
    fn escaping_matches_json_without_decoding_percent_escapes() {
        // RFC 8259 §7. Exercise the writer independently of the stricter URI grammar.
        for value in ["", "one", r#"a"/b\c%2F"#, "é"] {
            let mut out = Vec::new();
            quoted(value, &mut |part| {
                out.extend_from_slice(part);
                Ok(())
            })
            .unwrap();
            assert!(out == serde_json::to_vec(value).unwrap());
        }
        assert_eq!(
            quoted("a\n", &mut |_| Ok(())),
            Err(FailureKind::InvalidInput)
        );
    }
}
