//! Borrowed readers for draft-ietf-tls-trust-anchor-ids-08. Every nested length is
//! checked against its enclosing slice before interpreting any of its contents.

use crate::{FailureKind, FailureKind::InvalidResponse};

use super::TrustAnchorRange;

// Trust Anchor IDs draft 08 §§7–7.2. Type 2 is reserved and has no semantics here.
pub(super) const ID: u16 = 0;
pub(super) const GROUPS: u16 = 1;
// Trust Anchor IDs draft 08 §4. The property carries the content octets directly.
pub(super) const MAX_ID_BYTES: usize = 32;
// Design §4.3. Independent ceilings in addition to the wire byte lengths.
const MAX_PROPERTIES: usize = 256;
const MAX_PATTERNS: usize = 256;

pub(super) fn validate(bytes: &[u8], limits: Option<&crate::Limits>) -> Result<(), FailureKind> {
    let mut fields = list(bytes).ok_or(InvalidResponse)?;
    let mut remaining = limits.map_or(MAX_PROPERTIES, crate::Limits::certificate_properties);
    let mut previous = None;
    while !fields.is_empty() {
        remaining = remaining.checked_sub(1).ok_or(InvalidResponse)?;
        let (kind, data) = entry(&mut fields).ok_or(InvalidResponse)?;
        if previous.is_some_and(|last| kind <= last) {
            return Err(InvalidResponse);
        }
        previous = Some(kind);
        match kind {
            ID => {
                super::TrustAnchorId::parse(data).map_err(|_| InvalidResponse)?;
            }
            GROUPS => groups(
                data,
                limits.map_or(MAX_PATTERNS, crate::Limits::trust_anchor_patterns),
            )?,
            _ => {}
        }
    }
    Ok(())
}

fn groups(data: &[u8], mut remaining: usize) -> Result<(), FailureKind> {
    let mut patterns = list(data)
        .filter(|v| !v.is_empty())
        .ok_or(InvalidResponse)?;
    while !patterns.is_empty() {
        remaining = remaining.checked_sub(1).ok_or(InvalidResponse)?;
        let mut pairs = pattern(&mut patterns).ok_or(InvalidResponse)?;
        // Local restriction in design §11.3. An empty pattern cannot match a nonempty ID.
        if pairs.is_empty() {
            return Err(InvalidResponse);
        }
        while !pairs.is_empty() {
            range(&mut pairs).ok_or(InvalidResponse)?;
        }
    }
    Ok(())
}

// Trust Anchor IDs draft 08 §§7 and 7.2. Both lists use exact uint16 byte lengths.
pub(super) fn list(mut bytes: &[u8]) -> Option<&[u8]> {
    let len = usize::from(word(&mut bytes)?);
    (len == bytes.len()).then_some(bytes)
}

pub(super) fn entry<'a>(input: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let kind = word(input)?;
    let len = usize::from(word(input)?);
    Some((kind, take(input, len)?))
}

fn word(input: &mut &[u8]) -> Option<u16> {
    let (bytes, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(u16::from_be_bytes(*bytes))
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

// Trust Anchor IDs draft 08 §7.2. Each pattern has its own uint8 byte length.
pub(super) fn pattern<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, rest) = input.split_first()?;
    *input = rest;
    take(input, usize::from(len))
}

// Trust Anchor IDs draft 08 §5.3.1. Only a leading 0x80 in upper position denotes
// infinity. Minimal encodings preserve unsigned order by length, then by octet.
pub(super) fn range<'a>(input: &mut &'a [u8]) -> Option<TrustAnchorRange<'a>> {
    let lower = integer(input)?;
    let upper = if let Some(rest) = input.strip_prefix(&[0x80]) {
        *input = rest;
        None
    } else {
        let bound = integer(input)?;
        if (bound.len(), bound) < (lower.len(), lower) {
            return None;
        }
        Some(bound)
    };
    Some(TrustAnchorRange { lower, upper })
}

// X.690 §8.19.2. Never narrow a component to a machine integer.
fn integer<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    if input.first() == Some(&0x80) {
        return None;
    }
    let end = input.iter().position(|byte| byte & 0x80 == 0)?;
    take(input, end.checked_add(1)?)
}
