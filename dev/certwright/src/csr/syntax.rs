//! Borrow from the original DER. Every constructed field must end exactly where declared.

use std::collections::BTreeSet;

use der::{
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
    asn1::{AnyRef, BitStringRef, Ia5StringRef, ObjectIdentifier, OctetStringRef},
};

use crate::DnsName;

mod open;
mod subject;

// RFC 2986 §4.1. The implicit SET OF is required even if it is empty.
const ATTRIBUTES: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};
// RFC 2985 §5.4.2 and Appendix A.
const EXTENSION_REQUEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.14");
// RFC 5280 §4.2.1.6. GeneralName.dNSName is an implicitly tagged IA5String.
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const DNS_NAME: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(2),
};

pub(super) struct Request<'a> {
    pub(super) spki: &'a [u8],
    pub(super) names: BTreeSet<DnsName>,
    pub(super) algorithm: ObjectIdentifier,
    pub(super) signature: &'a [u8],
}

impl<'a> Request<'a> {
    // RFC 2986 §§4.1–4.2. Neither the outermost sequence nor any nested sequence
    // may contain extra elements. The public key parser alone interprets the SPKI.
    pub(super) fn parse(der: &'a [u8], limit: usize) -> der::Result<Self> {
        AnyRef::from_der(der)?.sequence(|request| {
            let (spki, names) = request.sequence(|info| -> der::Result<_> {
                if info.decode::<u8>()? != 0 {
                    return Err(Tag::Integer.value_error().into());
                }
                let mut common = BTreeSet::new();
                info.sequence(|subject| subject::read(subject, &mut common, limit))?;
                let spki = info.tlv_bytes()?;
                let mut alternative = BTreeSet::new();
                attributes(value(info, ATTRIBUTES)?, &mut alternative, limit)?;
                // RFC 8555 §7.4. Deduplicate across sources only, after validating
                // all values within each source independently.
                common.append(&mut alternative);
                if common.len() > limit {
                    return Err(Tag::Set.value_error().into());
                }
                Ok((spki, common))
            })?;
            // RFC 5758 §3.2 and RFC 9881 §2 require absent parameters.
            let algorithm = request.sequence(oid)?;
            let signature = request
                .decode::<BitStringRef<'_>>()?
                .as_bytes()
                .ok_or_else(|| Tag::BitString.value_error())?;
            Ok(Self {
                spki,
                names,
                algorithm,
                signature,
            })
        })
    }
}

fn value<'a>(input: &mut SliceReader<'a>, expected: Tag) -> der::Result<&'a [u8]> {
    let field = input.decode::<AnyRef<'_>>()?;
    field.tag().assert_eq(expected)?;
    Ok(field.value())
}

fn oid(input: &mut SliceReader<'_>) -> der::Result<ObjectIdentifier> {
    let id = input.decode::<ObjectIdentifier>()?;
    // X.690 §8.19.2. A subidentifier must use the fewest base-128 octets.
    // In particular a nonminimal OID must not hide a second CN or extension.
    if id
        .as_bytes()
        .split_inclusive(|byte| byte & 0x80 == 0)
        .any(|arc| arc.first() == Some(&0x80))
    {
        return Err(Tag::ObjectIdentifier.non_canonical_error().into());
    }
    Ok(id)
}

// X.690 §11.6. Compare complete encodings before decoding members. A decoder
// that sorts a SET OF on import would lose evidence of a noncanonical input.
fn set_of<'a>(
    contents: &'a [u8],
    mut visit: impl FnMut(AnyRef<'a>) -> der::Result<()>,
) -> der::Result<()> {
    let mut reader = SliceReader::new(contents)?;
    let mut previous = None;
    while !reader.is_finished() {
        let bytes = reader.tlv_bytes()?;
        if previous.is_some_and(|prior| prior > bytes) {
            return Err(Tag::Set.non_canonical_error().into());
        }
        visit(AnyRef::from_der(bytes)?)?;
        previous = Some(bytes);
    }
    Ok(())
}

fn add_name(names: &mut BTreeSet<DnsName>, limit: usize, name: &str) -> der::Result<()> {
    if names.len() >= limit {
        return Err(Tag::Set.value_error().into());
    }
    let name = DnsName::parse(name).map_err(|_| Tag::Ia5String.value_error())?;
    if !names.insert(name) {
        return Err(Tag::Set.value_error().into());
    }
    Ok(())
}

fn attributes(bytes: &[u8], names: &mut BTreeSet<DnsName>, limit: usize) -> der::Result<()> {
    let mut requested = false;
    set_of(bytes, |attribute| {
        attribute.sequence(|attribute| {
            let id = oid(attribute)?;
            let values = value(attribute, Tag::Set)?;
            if values.is_empty() {
                return Err(Tag::Set.value_error().into());
            }
            if id == EXTENSION_REQUEST {
                // RFC 2985 §5.4.2 is single-valued. Also reject a repeated
                // attribute, even if its DER and requested names are identical.
                if requested {
                    return Err(Tag::Set.value_error().into());
                }
                requested = true;
                AnyRef::from_der(values)?.sequence(|list| extensions(list, names, limit))
            } else {
                set_of(values, open::check)
            }
        })
    })
}

fn extensions(
    list: &mut SliceReader<'_>,
    names: &mut BTreeSet<DnsName>,
    limit: usize,
) -> der::Result<()> {
    // RFC 5280 §§4.1 and 4.2. Each extnValue contains one DER value.
    if list.is_finished() {
        return Err(Tag::Sequence.value_error().into());
    }
    let mut seen = BTreeSet::new();
    while !list.is_finished() {
        list.sequence(|extension| -> der::Result<()> {
            let id = oid(extension)?;
            if !seen.insert(id) {
                return Err(Tag::ObjectIdentifier.value_error().into());
            }
            // X.690 §11.5. The DEFAULT FALSE must be omitted in DER.
            if Tag::peek(extension)? == Tag::Boolean && !extension.decode::<bool>()? {
                return Err(Tag::Boolean.non_canonical_error().into());
            }
            let bytes = extension.decode::<&OctetStringRef>()?.as_bytes();
            let inner = AnyRef::from_der(bytes)?;
            if id == SUBJECT_ALT_NAME {
                inner.sequence(|san| alternative_names(san, names, limit))
            } else {
                open::check(inner)
            }
        })?;
    }
    Ok(())
}

fn alternative_names(
    san: &mut SliceReader<'_>,
    names: &mut BTreeSet<DnsName>,
    limit: usize,
) -> der::Result<()> {
    // RFC 5280 §4.2.1.6 and design §7.4. Never skip a non-DNS alternative.
    if san.is_finished() {
        return Err(Tag::Sequence.value_error().into());
    }
    while !san.is_finished() {
        let encoded = value(san, DNS_NAME)?;
        let name = Ia5StringRef::new(encoded)?;
        add_name(names, limit, name.as_str())?;
    }
    Ok(())
}
