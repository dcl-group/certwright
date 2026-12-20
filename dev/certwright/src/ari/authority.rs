//! Extract only the Authority Key Identifier. The certificate reader already checked
//! nested DER lengths, primitive syntax, depth and extension uniqueness.

use der::{Decode, Length, Reader, SliceReader, Tag, TagNumber, Tagged, asn1::AnyRef};

use crate::certificate::der::{name as distinguished_name, open, value};

use super::serial_content;

mod x400;

// RFC 5280 §4.2.1.1 and Appendix A.2. These tags are implicit, in this order.
const KEY: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(0),
};
const ISSUER: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(1),
};
const SERIAL: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(2),
};

pub(super) fn key_identifier(extension: &[u8]) -> der::Result<Option<&[u8]>> {
    AnyRef::from_der(extension)?.sequence(|fields| {
        let key = if !fields.is_finished() && Tag::peek(fields)? == KEY {
            Some(value(fields, KEY)?)
        } else {
            None
        };
        // Appendix A.2 requires the issuer and its serial to occur together.
        // Neither one supplies the leaf serial or substitutes for an absent key.
        if !fields.is_finished() {
            issuer_names(value(fields, ISSUER)?)?;
            serial_content(value(fields, SERIAL)?).map_err(|_| SERIAL.value_error())?;
        }
        Ok(key)
    })
}

// RFC 5280 §4.2.1.6. GeneralNames contains at least one GeneralName. Check
// each choice's envelope without interpreting a name as an issuer identity.
fn issuer_names(bytes: &[u8]) -> der::Result<()> {
    let mut names = SliceReader::new(bytes)?;
    if names.is_finished() {
        return Err(ISSUER.value_error().into());
    }
    while !names.is_finished() {
        let name = names.decode::<AnyRef<'_>>()?;
        let Tag::ContextSpecific {
            constructed,
            number: TagNumber(number),
        } = name.tag()
        else {
            return Err(ISSUER.value_error().into());
        };
        let data = name.value();
        if data.is_empty() {
            return Err(ISSUER.value_error().into());
        }
        match (number, constructed) {
            (0, true) => other_name(data)?,
            (1 | 2 | 6, false) if data.is_ascii() => {}
            (3, true) => x400::address(data)?,
            // Name is itself a CHOICE. Its [4] wrapper contains the whole Name.
            (4, true) => AnyRef::from_der(data)?.sequence(distinguished_name)?,
            (5, true) => edi_party_name(data)?,
            (7, false) if matches!(data.len(), 4 | 16) => {}
            (8, false) => open::arcs(data)?,
            _ => return Err(ISSUER.value_error().into()),
        }
    }
    Ok(())
}

// RFC 5280 §4.2.1.6 and Appendix A.2. The outer [0] replaces the SEQUENCE
// tag. The inner [0] explicitly wraps one open value, even for an unknown OID.
fn other_name(bytes: &[u8]) -> der::Result<()> {
    let mut fields = SliceReader::new(bytes)?;
    open::oid(&mut fields)?;
    let mut inner = SliceReader::new(value(&mut fields, constructed(0))?)?;
    open::read(&mut inner)?;
    inner.finish()?;
    fields.finish()
}

// RFC 5280 §4.2.1.6 and Appendix A.2. Only nameAssigner is optional.
// Each DirectoryString is a CHOICE, so both context tags are explicit.
fn edi_party_name(bytes: &[u8]) -> der::Result<()> {
    let mut fields = SliceReader::new(bytes)?;
    if Tag::peek(&fields)? == constructed(0) {
        directory_string(value(&mut fields, constructed(0))?)?;
    }
    directory_string(value(&mut fields, constructed(1))?)?;
    fields.finish()
}

// RFC 5280 Appendix A.1 and X.690 §8.23. The open reader checked the primitive
// encodings. Check the five nonempty string choices, including UniversalString
// (0x1c), which der::Tag does not represent.
fn directory_string(bytes: &[u8]) -> der::Result<()> {
    let mut field = SliceReader::new(bytes)?;
    let tag = field.read_byte()?;
    let len = field.decode::<Length>()?;
    if !matches!(tag, 0x0c | 0x13 | 0x14 | 0x1c | 0x1e) || field.read_slice(len)?.is_empty() {
        return Err(ISSUER.value_error().into());
    }
    field.finish()
}

fn constructed(number: u32) -> Tag {
    Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(number),
    }
}
