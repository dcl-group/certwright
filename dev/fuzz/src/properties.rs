//! Draft-ietf-tls-trust-anchor-ids-08 §§4, 5.3.1 and 7–7.2, design §§4.3 and 11.3.
//! Re-encode public views independently. Only the client interprets untrusted bytes.

use certwright::{CertificateProperties, FailureKind};

use crate::measured;

// The two-byte length in §7 excludes itself. Exercise one extra octet.
const MAX_LIST: usize = 2 + u16::MAX as usize;

/// Check a raw list, an arbitrary pattern with intact framing, and a generated mixed list.
///
/// # Panics
///
/// Signals a change in syntax, loss of a property, or an exceeded domain or allocation bound.
pub fn properties(input: &[u8]) {
    if input.len() > MAX_LIST + 1 {
        return;
    }
    let _ = parse(input);

    // Keep variable-length mutations inside the §7.2 pattern, including partial pairs.
    let pattern = &input[..input.len().min(255)];
    let mut list = Vec::new();
    field(&mut list, 1, &vector(&short(pattern)));
    let _ = parse(&vector(&list));

    let mut good = generated(input);
    let parsed = parse(&good).expect("generated property list refused");
    assert_eq!(parsed.trust_anchor_groups().count(), 1);
    assert_eq!(parsed.opaque_properties().count(), 2);
    assert!(parsed.trust_anchor_id().is_some());
    // §4 and X.690 §8.19.2. The first ID component must be minimal. Keep all lengths.
    good[6] = 0x80;
    assert!(parse(&good).is_none());
}

pub(crate) fn parse(bytes: &[u8]) -> Option<CertificateProperties> {
    match measured(|| CertificateProperties::parse(bytes)) {
        Ok(value) => {
            assert!(value.as_bytes() == bytes);
            compare(&value);
            Some(value)
        }
        Err(kind) => {
            assert_eq!(kind, FailureKind::InvalidResponse);
            None
        }
    }
}

// Trust Anchor IDs draft 08 §§7–7.2. All lengths are byte counts.
fn vector(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap().to_be_bytes();
    [len.as_slice(), data].concat()
}

fn short(data: &[u8]) -> Vec<u8> {
    let len = u8::try_from(data.len()).unwrap();
    [&[len], data].concat()
}

fn field(entries: &mut Vec<u8>, kind: u16, data: &[u8]) {
    entries.extend(kind.to_be_bytes());
    entries.extend(vector(data));
}

pub(crate) fn generated(input: &[u8]) -> Vec<u8> {
    // §4. One or more single-octet components, including zero.
    let mut entries = Vec::new();
    let mut id = vec![0];
    id.extend(input.iter().take(31).map(|b| b & 0x7f));
    field(&mut entries, 0, &id);

    // §5.3.1. The infinity sentinel consumes one byte. Follow it with an
    // equal pair that can be much wider than a machine integer.
    let mut bound = vec![0x81];
    bound.extend(input.iter().take(124).map(|b| b | 0x80));
    bound.push(0);
    let mut pattern = vec![0, 0x80];
    pattern.extend_from_slice(&bound);
    pattern.extend_from_slice(&bound);
    field(&mut entries, 1, &vector(&short(&pattern)));
    // §7. Preserve the reserved type and an unknown, empty final property.
    field(&mut entries, 2, &input[..input.len().min(1024)]);
    field(&mut entries, u16::MAX, &[]);
    vector(&entries)
}

// X.690 §8.19.2 and Trust Anchor IDs draft 08 §5.3.1. No integer narrowing.
fn component(bytes: &[u8]) {
    let (&last, rest) = bytes.split_last().unwrap();
    assert!(bytes[0] != 0x80 && last < 0x80 && rest.iter().all(|&b| b >= 0x80));
}

pub(crate) fn compare(value: &CertificateProperties) {
    assert!(value.as_bytes().len() <= MAX_LIST);
    let mut entries = Vec::new();
    let mut count = 0;
    if let Some(id) = value.trust_anchor_id() {
        assert!((1..=32).contains(&id.as_bytes().len()));
        let mut bytes = Vec::new();
        for part in id.components() {
            component(part);
            bytes.extend_from_slice(part);
        }
        assert!(bytes == id.as_bytes());
        field(&mut entries, 0, &bytes);
        count += 1;
    }

    let mut groups = Vec::new();
    for (index, group) in value.trust_anchor_groups().enumerate() {
        assert!(index < 256);
        let mut bytes = Vec::new();
        for range in group.ranges() {
            let lower = range.lower();
            component(lower);
            bytes.extend_from_slice(lower);
            if let Some(upper) = range.upper() {
                component(upper);
                assert!((lower.len(), lower) <= (upper.len(), upper));
                bytes.extend_from_slice(upper);
            } else {
                bytes.push(0x80);
            }
        }
        assert!(!bytes.is_empty() && bytes == group.as_bytes());
        groups.extend(short(&bytes));
    }
    if !groups.is_empty() {
        field(&mut entries, 1, &vector(&groups));
        count += 1;
    }

    let mut previous = 1;
    for property in value.opaque_properties() {
        let kind = property.property_type();
        assert!(kind > previous);
        previous = kind;
        field(&mut entries, kind, property.data());
        count += 1;
    }
    assert!(count <= 256);
    assert_eq!(value.is_empty(), count == 0);
    assert!(vector(&entries) == value.as_bytes());
}

#[cfg(test)]
mod tests;
