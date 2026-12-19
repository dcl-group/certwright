//! Extract only the Authority Key Identifier. The certificate reader already checked
//! nested DER lengths, primitive syntax, depth and extension uniqueness.

use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged, asn1::AnyRef};

use crate::certificate::der::{name as distinguished_name, value};

use super::serial_content;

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

// RFC 5280 §4.2.1.6. GeneralNames contains at least one GeneralName. Check the
// choice and implicit tag form without interpreting any name as an issuer identity.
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
        let valid = match (number, constructed) {
            (1 | 2 | 6, false) => data.is_ascii(),
            (7, false) => matches!(data.len(), 4 | 16),
            // Name is itself a CHOICE. Its [4] wrapper contains the whole Name.
            (4, true) => AnyRef::from_der(data)?.sequence(distinguished_name).is_ok(),
            (8, false) | (0 | 3 | 5, true) => true,
            _ => false,
        };
        if !valid || data.is_empty() {
            return Err(ISSUER.value_error().into());
        }
    }
    Ok(())
}
