//! Borrowed X.509 envelope checks. No re-encoding, key profile or trust evaluation.

use der::{
    Decode, ErrorKind, Reader, SliceReader, Tag, TagNumber, Tagged,
    asn1::{AnyRef, BitStringRef, IntRef, OctetStringRef},
};

use crate::FailureKind;

mod open;

// Design §§4.3 and 8.1. A single DER object cannot exceed the entire response.
const MAX_BYTES: usize = 1_048_576;

// RFC 5280 §4.1, TBSCertificate. The version and extensions are explicit, the IDs implicit.
const VERSION: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};
const ISSUER_ID: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(1),
};
const SUBJECT_ID: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(2),
};
const EXTENSIONS: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(3),
};

/// Checks one complete DER Certificate. All failures collapse to a safe response error.
pub(crate) fn check(bytes: &[u8]) -> Result<(), FailureKind> {
    if bytes.len() > MAX_BYTES {
        return Err(FailureKind::InvalidResponse);
    }
    AnyRef::from_der(bytes)
        .and_then(|value| value.sequence(certificate))
        .map_err(|_| FailureKind::InvalidResponse)
}

fn certificate(input: &mut SliceReader<'_>) -> der::Result<()> {
    let signature = input.sequence(tbs)?;
    // RFC 5280 §§4.1.1.2 and 4.1.2.3. Match the entire checked identifier, parameters included.
    if input.decode::<AnyRef<'_>>()? != signature {
        return Err(Tag::Sequence.value_error().into());
    }
    key_or_signature(input)
}

fn tbs<'a>(input: &mut SliceReader<'a>) -> der::Result<AnyRef<'a>> {
    // RFC 5280 §4.1.2.1 and X.690 §11.5. The default v1 must be omitted.
    let version = if Tag::peek(input)? == VERSION {
        match u8::from_der(value(input, VERSION)?)? {
            v @ (1 | 2) => v,
            _ => return Err(VERSION.value_error().into()),
        }
    } else {
        0
    };

    // RFC 5280 §4.1.2.2. Check INTEGER syntax without normalizing the sign octet.
    // Issuer conformance and eligibility for renewal are separate decisions.
    input.decode::<IntRef<'_>>()?;
    let signature = input.decode::<AnyRef<'_>>()?;
    signature.sequence(algorithm)?;
    input.sequence(|issuer| {
        if issuer.is_finished() {
            return Err(Tag::Sequence.value_error().into());
        }
        name(issuer)
    })?;
    input.sequence(open::validity)?;
    input.sequence(name)?;
    input.sequence(|spki| {
        spki.sequence(algorithm)?;
        key_or_signature(spki)
    })?;

    // RFC 5280 §§4.1.2.8–4.1.2.9. Consume optional fields in order, at most once.
    if version != 0 {
        for tag in [ISSUER_ID, SUBJECT_ID] {
            if !input.is_finished() && Tag::peek(input)? == tag {
                let bits = AnyRef::new(Tag::BitString, value(input, tag)?)?;
                open::bits(bits.decode_as()?)?;
            }
        }
    }
    if version == 2 && !input.is_finished() {
        AnyRef::from_der(value(input, EXTENSIONS)?)?.sequence(extensions)?;
    }
    Ok(signature)
}

fn value<'a>(input: &mut SliceReader<'a>, expected: Tag) -> der::Result<&'a [u8]> {
    let field = input.decode::<AnyRef<'_>>()?;
    field.tag().assert_eq(expected)?;
    Ok(field.value())
}

// RFC 5280 §§4.1.1.2–4.1.1.3 and 4.1.2.7. The algorithm-specific encodings, key and
// signature mathematics belong to the verifier, even for an unfamiliar algorithm.
fn algorithm(input: &mut SliceReader<'_>) -> der::Result<()> {
    open::oid(input)?;
    if !input.is_finished() {
        open::read(input)?;
    }
    Ok(())
}

fn key_or_signature(input: &mut SliceReader<'_>) -> der::Result<()> {
    let bits = input.decode::<BitStringRef<'_>>()?;
    if bits.is_empty() {
        return Err(Tag::BitString.value_error().into());
    }
    open::bits(bits)
}

// RFC 5280 §§4.1.2.4 and 4.1.2.6. An empty subject is possible. Each RDN is a
// nonempty SET OF attribute pairs, sorted by complete DER encoding (X.690 §11.6).
fn name(input: &mut SliceReader<'_>) -> der::Result<()> {
    while !input.is_finished() {
        let mut rdn = SliceReader::new(value(input, Tag::Set)?)?;
        if rdn.is_finished() {
            return Err(Tag::Set.value_error().into());
        }
        let mut previous = None;
        while !rdn.is_finished() {
            let pair = rdn.tlv_bytes()?;
            if previous.is_some_and(|prior| prior > pair) {
                return Err(Tag::Set.non_canonical_error().into());
            }
            AnyRef::from_der(pair)?.sequence(|attribute| {
                open::oid(attribute)?;
                open::read(attribute)
            })?;
            previous = Some(pair);
        }
    }
    Ok(())
}

// RFC 5280 §§4.1 and 4.2. Each extension occurs once and contains one encoded value.
fn extensions(input: &mut SliceReader<'_>) -> der::Result<()> {
    if input.is_finished() {
        return Err(Tag::Sequence.value_error().into());
    }
    let mut ids = Vec::new();
    while !input.is_finished() {
        let id = input.sequence(|extension| -> der::Result<_> {
            let id = open::oid(extension)?;
            // X.690 §11.5. Omit the DEFAULT FALSE.
            if Tag::peek(extension)? == Tag::Boolean && !extension.decode::<bool>()? {
                return Err(Tag::Boolean.non_canonical_error().into());
            }
            let data = extension.decode::<&OctetStringRef>()?.as_bytes();
            let mut reader = SliceReader::new(data)?;
            open::read(&mut reader)?;
            reader.finish()?;
            Ok(id)
        })?;
        ids.try_reserve(1).map_err(|_| ErrorKind::Overflow)?;
        ids.push(id);
    }
    // Sort only borrowed identifiers. Repeated linear searches would make long lists quadratic.
    ids.sort_unstable();
    if !ids.is_sorted_by(|a, b| a < b) {
        return Err(Tag::ObjectIdentifier.value_error().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
