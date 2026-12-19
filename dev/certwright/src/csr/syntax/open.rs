//! Structural DER checks on open values. Their application semantics remain caller policy.

use der::{
    Reader, SliceReader, Tag, Tagged,
    asn1::{
        AnyRef, BitStringRef, GeneralizedTime, Ia5StringRef, IntRef, Null, PrintableStringRef,
        TeletexStringRef, UtcTime, Utf8StringRef,
    },
};

use super::set_of;

// Local nesting bound for attributes and embedded extension values with unknown schemas.
// The outer request schema has a fixed depth and each child consumes original DER bytes.
const MAX_DEPTH: u8 = 32;

pub(super) fn check(field: AnyRef<'_>) -> der::Result<()> {
    check_value(field, MAX_DEPTH)
}

fn check_value(field: AnyRef<'_>, remaining: u8) -> der::Result<()> {
    let tag = field.tag();
    if tag.is_constructed() {
        let next = remaining.checked_sub(1).ok_or_else(|| tag.value_error())?;
        if tag == Tag::Set {
            return set_of(field.value(), |child| check_value(child, next));
        }
        let mut reader = SliceReader::new(field.value())?;
        while !reader.is_finished() {
            check_value(reader.decode()?, next)?;
        }
        return Ok(());
    }

    // X.690 §§8, 10 and 11. Validate universal primitive encodings even when no
    // supported DNS field uses the value. Implicit primitive types are opaque.
    let bytes = field.value();
    match tag {
        Tag::Boolean => field.decode_as::<bool>().map(drop),
        Tag::Integer | Tag::Enumerated => AnyRef::new(Tag::Integer, bytes)?
            .decode_as::<IntRef<'_>>()
            .map(drop),
        Tag::BitString => {
            let bits = field.decode_as::<BitStringRef<'_>>()?;
            if bits
                .raw_bytes()
                .last()
                .is_some_and(|last| last.trailing_zeros() < u32::from(bits.unused_bits()))
            {
                return Err(tag.non_canonical_error().into());
            }
            Ok(())
        }
        Tag::ObjectIdentifier | Tag::RelativeOid => {
            if bytes.is_empty()
                || bytes.last().is_some_and(|byte| byte & 0x80 != 0)
                || bytes
                    .split_inclusive(|byte| byte & 0x80 == 0)
                    .any(|arc| arc.first() == Some(&0x80))
            {
                return Err(tag.value_error().into());
            }
            Ok(())
        }
        Tag::Null => field.decode_as::<Null>().map(drop),
        Tag::Utf8String => field.decode_as::<Utf8StringRef<'_>>().map(drop),
        Tag::Ia5String => field.decode_as::<Ia5StringRef<'_>>().map(drop),
        Tag::PrintableString => field.decode_as::<PrintableStringRef<'_>>().map(drop),
        Tag::TeletexString => field.decode_as::<TeletexStringRef<'_>>().map(drop),
        Tag::UtcTime => field.decode_as::<UtcTime>().map(drop),
        Tag::GeneralizedTime => field.decode_as::<GeneralizedTime>().map(drop),
        Tag::BmpString => {
            let (units, rest) = bytes.as_chunks::<2>();
            if !rest.is_empty()
                || units
                    .iter()
                    .any(|unit| char::from_u32(u32::from(u16::from_be_bytes(*unit))).is_none())
            {
                return Err(tag.value_error().into());
            }
            Ok(())
        }
        Tag::NumericString if bytes.iter().all(|b| b.is_ascii_digit() || *b == b' ') => Ok(()),
        Tag::VisibleString if bytes.iter().all(|b| (0x20..=0x7e).contains(b)) => Ok(()),
        Tag::OctetString
        | Tag::Application { .. }
        | Tag::ContextSpecific { .. }
        | Tag::Private { .. } => Ok(()),
        _ => Err(tag.value_error().into()),
    }
}
