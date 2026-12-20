//! DER structure for attribute values, optional parameters and embedded extension values.

use der::{
    Length, Reader, SliceReader, Tag, Tagged,
    asn1::{AnyRef, BitStringRef, Ia5StringRef, IntRef, Null, PrintableStringRef, Utf8StringRef},
};
use jiff::civil::DateTime;

use super::value;

// Use the same local bound as the open values in a request (design §7.4). Each
// descent consumes a complete header. Primitive implicit values remain opaque.
const MAX_DEPTH: u8 = 32;

pub(crate) fn read(input: &mut SliceReader<'_>) -> der::Result<()> {
    read_value(input, MAX_DEPTH)
}

fn read_value(input: &mut SliceReader<'_>, remaining: u8) -> der::Result<()> {
    // RFC 5280 Appendix A.1, DirectoryString. UniversalString is absent from der's
    // tag enum. Still use its length and boundary checks (X.690 §§8.23 and 10.1).
    if input.peek_byte() == Some(0x1c) {
        input.read_byte()?;
        let length = input.decode::<Length>()?;
        return wide(input.read_slice(length)?, u32::from_be_bytes);
    }

    let field = input.decode::<AnyRef<'_>>()?;
    let tag = field.tag();
    let bytes = field.value();
    if tag.is_constructed() {
        let depth = remaining.checked_sub(1).ok_or_else(|| tag.value_error())?;
        let mut children = SliceReader::new(bytes)?;
        while !children.is_finished() {
            read_value(&mut children, depth)?;
        }
        return Ok(());
    }

    // X.690 §§8, 10 and 11. Check universal primitives independently of their
    // application-specific meaning. Do not interpret legacy character repertoires.
    match tag {
        Tag::Boolean => field.decode_as::<bool>().map(drop),
        Tag::Integer | Tag::Enumerated => AnyRef::new(Tag::Integer, bytes)?
            .decode_as::<IntRef<'_>>()
            .map(drop),
        Tag::BitString => bits(field.decode_as()?),
        Tag::Null => field.decode_as::<Null>().map(drop),
        Tag::ObjectIdentifier | Tag::RelativeOid => arcs(bytes),
        Tag::Utf8String => field.decode_as::<Utf8StringRef<'_>>().map(drop),
        Tag::Ia5String => field.decode_as::<Ia5StringRef<'_>>().map(drop),
        Tag::PrintableString => field.decode_as::<PrintableStringRef<'_>>().map(drop),
        Tag::BmpString => wide(bytes, |unit| u32::from(u16::from_be_bytes(unit))),
        Tag::NumericString if bytes.iter().all(|b| b.is_ascii_digit() || *b == b' ') => Ok(()),
        Tag::VisibleString if bytes.iter().all(|b| (0x20..=0x7e).contains(b)) => Ok(()),
        Tag::UtcTime | Tag::GeneralizedTime => time(field).map(drop),
        Tag::OctetString
        | Tag::TeletexString
        | Tag::VideotexString
        | Tag::GeneralString
        | Tag::Application { .. }
        | Tag::ContextSpecific { .. }
        | Tag::Private { .. } => Ok(()),
        _ => Err(tag.value_error().into()),
    }
}

fn wide<const N: usize>(bytes: &[u8], decode: impl Fn([u8; N]) -> u32) -> der::Result<()> {
    let (units, rest) = bytes.as_chunks::<N>();
    if !rest.is_empty()
        || units
            .iter()
            .any(|unit| char::from_u32(decode(*unit)).is_none())
    {
        return Err(Tag::Utf8String.value_error().into());
    }
    Ok(())
}

pub(crate) fn oid<'a>(input: &mut SliceReader<'a>) -> der::Result<&'a [u8]> {
    let id = value(input, Tag::ObjectIdentifier)?;
    arcs(id)?;
    Ok(id)
}

// X.690 §§8.19–8.20. Compare original minimal subidentifier encodings, avoiding a
// size or numeric range restriction on unfamiliar algorithm and extension IDs.
pub(crate) fn arcs(bytes: &[u8]) -> der::Result<()> {
    if bytes.is_empty()
        || bytes.last().is_some_and(|byte| byte & 0x80 != 0)
        || bytes
            .split_inclusive(|byte| byte & 0x80 == 0)
            .any(|arc| arc.first() == Some(&0x80))
    {
        return Err(Tag::ObjectIdentifier.value_error().into());
    }
    Ok(())
}

// X.690 §11.2. The reader checks the unused-bit count. DER also requires zero fill.
pub(super) fn bits(value: BitStringRef<'_>) -> der::Result<()> {
    if value
        .raw_bytes()
        .last()
        .is_some_and(|b| b.trailing_zeros() < u32::from(value.unused_bits()))
    {
        return Err(Tag::BitString.non_canonical_error().into());
    }
    Ok(())
}

// RFC 5280 §4.1.2.5. Both ends of the interval require whole seconds.
pub(super) fn validity(input: &mut SliceReader<'_>) -> der::Result<DateTime> {
    let mut bound = || {
        let field = input.decode::<AnyRef<'_>>()?;
        if field.tag() == Tag::GeneralizedTime && field.value().len() != 15 {
            return Err(Tag::GeneralizedTime.value_error().into());
        }
        time(field)
    };
    bound()?;
    // Preserve the actual notAfter for the renewal cutoff. This parser does not grant trust.
    bound()
}

fn time(field: AnyRef<'_>) -> der::Result<DateTime> {
    str::from_utf8(field.value())
        .ok()
        .and_then(|text| calendar(field.tag(), text))
        .ok_or_else(|| field.tag().value_error().into())
}

// RFC 5280 §§4.1.2.5.1–4.1.2.5.2. Check both Time choices as civil dates, including
// 1950–1969, without requiring an epoch conversion or consulting a clock.
fn calendar(tag: Tag, text: &str) -> Option<DateTime> {
    let mut digits = text.strip_suffix('Z')?;
    // X.690 §11.7 permits fractions in an open GeneralizedTime outside Validity.
    if tag == Tag::GeneralizedTime
        && let Some((whole, fraction)) = digits.split_once('.')
    {
        if fraction.is_empty()
            || fraction.ends_with('0')
            || !fraction.as_bytes().iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        digits = whole;
    }
    let year_width = match (tag, digits.len()) {
        (Tag::UtcTime, 12) => 2,
        (Tag::GeneralizedTime, 14) => 4,
        _ => return None,
    };
    if !digits.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    let (year, rest) = digits.split_at_checked(year_width)?;
    let mut year = year.parse::<i16>().ok()?;
    if tag == Tag::UtcTime {
        year = year.checked_add(if year < 50 { 2000 } else { 1900 })?;
    }
    let ([month, day, hour, minute, second], []) = rest.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let pair = |bytes: &[u8; 2]| str::from_utf8(bytes).ok()?.parse().ok();
    DateTime::new(
        year,
        pair(month)?,
        pair(day)?,
        pair(hour)?,
        pair(minute)?,
        pair(second)?,
        0,
    )
    .ok()
}
