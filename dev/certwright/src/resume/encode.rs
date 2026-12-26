//! Compact v1 JSON (design §§10.1 and 12.4). Measure the exact same fields and escaping
//! that will be written, then write once through a fixed slice of a wiping allocation.

use std::{
    fmt::{self, Write as _},
    io::Write as _,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use jiff::civil::DateTime;
use zeroize::Zeroizing;

use crate::Limits;

use super::{ACCOUNT, AccountRecord, HASH_CHARS, ResumeError, SCHEMA, utc};

pub(super) fn measure(record: &AccountRecord, limits: &Limits) -> Result<usize, ResumeError> {
    let mut size = Document::default();
    size.emit(record, utc::observation(record.observed_at())?)
        .map_err(|_| ResumeError::Capacity)?;
    // One root plus one scalar per field. The minimum configured depth is one (§14.2).
    if size.bytes > limits.resume_bytes()
        || size.members > limits.json_members()
        || size.members >= limits.json_values()
        || size.longest > limits.json_key_bytes()
        || size.keys > limits.json_total_key_bytes()
    {
        return Err(ResumeError::LimitExceeded);
    }
    Ok(size.bytes)
}

pub(super) fn account(record: &AccountRecord) -> Result<Zeroizing<Vec<u8>>, ResumeError> {
    let mut buffer = storage(record.encoded_len)?;
    let mut document = Document {
        output: Some(&mut buffer),
        ..Document::default()
    };
    document
        .emit(record, utc::observation(record.observed_at())?)
        .map_err(|_| ResumeError::Capacity)?;
    if document.bytes != record.encoded_len {
        return Err(ResumeError::Capacity);
    }
    Ok(buffer)
}

pub(super) fn storage(len: usize) -> Result<Zeroizing<Vec<u8>>, ResumeError> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(len)
        .map_err(|_| ResumeError::Capacity)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

#[derive(Default)]
pub(super) struct Document<'a> {
    pub(super) output: Option<&'a mut [u8]>,
    pub(super) bytes: usize,
    pub(super) members: usize,
    pub(super) longest: usize,
    pub(super) keys: usize,
}

impl fmt::Write for Document<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.bytes = self.bytes.checked_add(text.len()).ok_or(fmt::Error)?;
        if let Some(output) = &mut self.output {
            output.write_all(text.as_bytes()).map_err(|_| fmt::Error)?;
        }
        Ok(())
    }
}

impl Document<'_> {
    fn emit(&mut self, record: &AccountRecord, observed: DateTime) -> fmt::Result {
        let binding = record.reference();
        let scope = binding.scope();
        let fingerprint = binding.claim().fingerprint();
        // Design §10.1. A v1 account is a root. Only ordinary wall-clock time is portable.
        self.write_char('{')?;
        self.number("schema", SCHEMA.into())?;
        self.text("kind", ACCOUNT)?;
        self.binary("id", record.version().id().as_bytes())?;
        self.number("revision", record.version().revision())?;
        self.binary("scope", scope.provider().as_bytes())?;
        self.number("generation", scope.generation())?;
        self.text("directory", scope.directory().as_str())?;
        self.text("dialect", record.dialect().as_str())?;
        self.key("observed_at")?;
        // Civil Display uses the shortest lossless fraction, including before the epoch.
        write!(self, r#""{observed}Z""#)?;
        // Design §§5.4 and 10.1, RFC 8555 §§6.4 and 7.1.2. Preserve exact URL spelling.
        self.text("url", binding.url().as_str())?;
        self.number("fingerprint_version", fingerprint.version().into())?;
        self.binary("fingerprint", fingerprint.as_bytes())?;
        if let Some(orders) = record.orders() {
            self.text("orders", orders.as_str())?;
        }
        self.text("status", record.status())?;
        self.write_char('}')
    }

    pub(super) fn key(&mut self, name: &str) -> fmt::Result {
        if self.members != 0 {
            self.write_char(',')?;
        }
        self.members = self.members.checked_add(1).ok_or(fmt::Error)?;
        self.keys = self.keys.checked_add(name.len()).ok_or(fmt::Error)?;
        self.longest = self.longest.max(name.len());
        write!(self, r#""{name}":"#)
    }

    pub(super) fn number(&mut self, name: &str, value: u64) -> fmt::Result {
        self.key(name)?;
        write!(self, "{value}")
    }

    pub(super) fn binary(&mut self, name: &str, bytes: &[u8]) -> fmt::Result {
        // RFC 7515 §2 and RFC 4648 §5. A 32-byte digest needs at most 43 unpadded symbols.
        let mut buffer = Zeroizing::new([0; HASH_CHARS]);
        let text = Base64UrlUnpadded::encode(bytes, &mut *buffer).map_err(|_| fmt::Error)?;
        self.text(name, text)
    }

    pub(super) fn text(&mut self, name: &str, value: &str) -> fmt::Result {
        self.key(name)?;
        self.write_char('"')?;
        // RFC 8259 §7. Checked URLs and status text already exclude control characters.
        if value.contains(['"', '\\']) {
            for ch in value.chars() {
                if matches!(ch, '"' | '\\') {
                    self.write_char('\\')?;
                }
                self.write_char(ch)?;
            }
        } else {
            self.write_str(value)?;
        }
        self.write_char('"')
    }
}

#[cfg(test)]
mod tests {
    use super::{Document, ResumeError, storage};

    #[test]
    fn output_is_confined_to_the_measured_slice() {
        // Design §12.4. Simulate allocation failure and refuse a slice one byte too short.
        assert_eq!(storage(usize::MAX).unwrap_err(), ResumeError::Capacity);
        let mut bytes = storage(8).unwrap();
        let mut document = Document {
            output: Some(&mut bytes[..6]),
            ..Document::default()
        };
        assert!(document.text("a", "b").is_err());
        assert!(bytes[6..] == [0, 0]);
    }
}
