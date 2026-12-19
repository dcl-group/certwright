//! X.501 Name and the DNS common names required by RFC 8555 §7.4.

use std::{borrow::Cow, collections::BTreeSet};

use der::{
    Length, Reader, SliceReader, Tag,
    asn1::{Ia5StringRef, ObjectIdentifier, PrintableStringRef, TeletexStringRef, Utf8StringRef},
};

use crate::DnsName;

use super::{add_name, oid, open, set_of, value};

// RFC 5280 Appendix A.1, naming attributes, DirectoryString and upper bounds.
const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
const COUNTRY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.6");
const LOCALITY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.7");
const STATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.8");
const ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const ORGANIZATIONAL_UNIT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");
const TITLE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.12");
const EMAIL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.1");
const DOMAIN_COMPONENT: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.9.2342.19200300.100.1.25");

pub(super) fn read(
    subject: &mut SliceReader<'_>,
    names: &mut BTreeSet<DnsName>,
    limit: usize,
) -> der::Result<()> {
    // RFC 5280 §4.1.2.4. The subject can be empty, but no RDN can be empty.
    while !subject.is_finished() {
        let rdn = value(subject, Tag::Set)?;
        if rdn.is_empty() {
            return Err(Tag::Set.value_error().into());
        }
        set_of(rdn, |attribute| {
            attribute.sequence(|pair| {
                let id = oid(pair)?;
                match id {
                    COMMON_NAME => add_name(names, limit, &directory_string(pair, 64)?),
                    ORGANIZATION | ORGANIZATIONAL_UNIT | TITLE => {
                        directory_string(pair, 64).map(drop)
                    }
                    STATE | LOCALITY => directory_string(pair, 128).map(drop),
                    COUNTRY | SERIAL_NUMBER => {
                        let text = pair.decode::<PrintableStringRef<'_>>()?;
                        let len = text.as_str().len();
                        if (id == COUNTRY && len != 2) || !(1..=64).contains(&len) {
                            return Err(Tag::PrintableString.value_error().into());
                        }
                        Ok(())
                    }
                    EMAIL | DOMAIN_COMPONENT => {
                        let text = pair.decode::<Ia5StringRef<'_>>()?;
                        let len = text.as_str().len();
                        if len == 0 || (id == EMAIL && len > 255) {
                            return Err(Tag::Ia5String.value_error().into());
                        }
                        Ok(())
                    }
                    _ => open::check(pair.decode()?),
                }
            })
        })?;
    }
    Ok(())
}

fn directory_string<'a>(input: &mut SliceReader<'a>, max: usize) -> der::Result<Cow<'a, str>> {
    // X.690 §8.23. The der tag enum does not include UniversalString (28).
    // Keep length decoding and consumption in the same bounded DER reader.
    if input.peek_byte() == Some(0x1c) {
        input.read_byte()?;
        let length = input.decode::<Length>()?;
        let bytes = input.read_slice(length)?;
        return wide_string(bytes, max, u32::from_be_bytes).map(Cow::Owned);
    }
    let text = match Tag::peek(input)? {
        Tag::Utf8String => input.decode::<Utf8StringRef<'_>>()?.as_str(),
        Tag::PrintableString => input.decode::<PrintableStringRef<'_>>()?.as_str(),
        // Restrict legacy TeletexString to its unambiguous ASCII subset.
        Tag::TeletexString => input.decode::<TeletexStringRef<'_>>()?.as_str(),
        Tag::BmpString => {
            let bytes = value(input, Tag::BmpString)?;
            return wide_string(bytes, max, |bytes| u32::from(u16::from_be_bytes(bytes)))
                .map(Cow::Owned);
        }
        tag => return Err(tag.value_error().into()),
    };
    if text.is_empty() || text.chars().count() > max {
        return Err(Tag::Utf8String.value_error().into());
    }
    Ok(Cow::Borrowed(text))
}

// BMPString is UCS-2, so a surrogate pair is invalid even if valid in UTF-16.
fn wide_string<const N: usize>(
    bytes: &[u8],
    max: usize,
    decode: impl Fn([u8; N]) -> u32,
) -> der::Result<String> {
    let (units, rest) = bytes.as_chunks::<N>();
    if !rest.is_empty() || !(1..=max).contains(&units.len()) {
        return Err(Tag::Utf8String.value_error().into());
    }
    units
        .iter()
        .map(|unit| {
            char::from_u32(decode(*unit)).ok_or_else(|| Tag::Utf8String.value_error().into())
        })
        .collect()
}
