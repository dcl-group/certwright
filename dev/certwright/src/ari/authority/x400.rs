//! RFC 5280 Appendix A.1, `ORAddress` and the associated upper bounds.
//! Borrow fields from the checked DER. No interpretation of the address.

use der::{
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
    asn1::{AnyRef, PrintableStringRef},
};

use super::{constructed, open, value};

pub(super) fn address(bytes: &[u8]) -> der::Result<()> {
    let mut fields = SliceReader::new(bytes)?;
    fields.sequence(standard)?;
    if let Some(domains) = optional(&mut fields, Tag::Sequence)? {
        entries(domains, 4, |items| {
            items.sequence(|pair| {
                printable(value(pair, Tag::PrintableString)?, 8)?;
                printable(value(pair, Tag::PrintableString)?, 128)
            })
        })?;
    }
    if let Some(extensions) = optional(&mut fields, Tag::Set)? {
        // X.690 §11.6. Compare adjacent SET OF members in their original encoding.
        let mut previous = None;
        entries(extensions, 256, |items| {
            let member = items.tlv_bytes()?;
            if previous.is_some_and(|prior| prior > member) {
                return Err(Tag::Set.non_canonical_error().into());
            }
            AnyRef::from_der(member)?.sequence(extension)?;
            previous = Some(member);
            Ok(())
        })?;
    }
    fields.finish()
}

fn optional<'a>(input: &mut SliceReader<'a>, tag: Tag) -> der::Result<Option<&'a [u8]>> {
    if !input.is_finished() && Tag::peek(input)? == tag {
        return value(input, tag).map(Some);
    }
    Ok(None)
}

fn entries<'a>(
    bytes: &'a [u8],
    maximum: usize,
    mut entry: impl FnMut(&mut SliceReader<'a>) -> der::Result<()>,
) -> der::Result<()> {
    let mut items = SliceReader::new(bytes)?;
    for _ in 0..maximum {
        entry(&mut items)?;
        if items.is_finished() {
            return Ok(());
        }
    }
    Err(Tag::Sequence.value_error().into())
}

// RFC 5280 Appendix A.1, BuiltInStandardAttributes. All nine fields are optional.
// Only the two APPLICATION fields and the private domain retain a string choice.
fn standard(input: &mut SliceReader<'_>) -> der::Result<()> {
    for (number, name) in [(1, Name::Country), (2, Name::AdministrationDomain)] {
        let tag = Tag::Application {
            constructed: true,
            number: TagNumber(number),
        };
        if let Some(bytes) = optional(input, tag)? {
            string_choice(bytes, name)?;
        }
    }
    if let Some(bytes) = optional(input, primitive(0))? {
        numeric(bytes, 16)?;
    }
    if let Some(bytes) = optional(input, primitive(1))? {
        printable(bytes, 24)?;
    }
    if let Some(bytes) = optional(input, constructed(2))? {
        string_choice(bytes, Name::PrivateDomain)?;
    }
    if let Some(bytes) = optional(input, primitive(3))? {
        printable(bytes, 64)?;
    }
    if let Some(bytes) = optional(input, primitive(4))? {
        numeric(bytes, 32)?;
    }
    // PersonalName is an implicitly tagged SET ordered by tag (X.690 §10.3).
    if let Some(bytes) = optional(input, constructed(5))? {
        let mut name = SliceReader::new(bytes)?;
        printable(value(&mut name, primitive(0))?, 40)?;
        for (number, limit) in [(1, 16), (2, 5), (3, 3)] {
            if let Some(part) = optional(&mut name, primitive(number))? {
                printable(part, limit)?;
            }
        }
        name.finish()?;
    }
    if let Some(units) = optional(input, constructed(6))? {
        entries(units, 4, |list| {
            printable(value(list, Tag::PrintableString)?, 32)
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Name {
    Country,
    AdministrationDomain,
    PrivateDomain,
}

// The open reader has already checked these universal strings' alphabets.
fn string_choice(bytes: &[u8], name: Name) -> der::Result<()> {
    let field = AnyRef::from_der(bytes)?;
    let len = field.value().len();
    match (name, field.tag(), len) {
        (Name::Country, Tag::NumericString, 3)
        | (Name::Country, Tag::PrintableString, 2)
        | (Name::AdministrationDomain, Tag::NumericString | Tag::PrintableString, 0..=16)
        | (Name::PrivateDomain, Tag::NumericString | Tag::PrintableString, 1..=16) => Ok(()),
        _ => Err(field.tag().value_error().into()),
    }
}

fn numeric(bytes: &[u8], max: usize) -> der::Result<()> {
    if (1..=max).contains(&bytes.len()) && bytes.iter().all(|b| b.is_ascii_digit() || *b == b' ') {
        return Ok(());
    }
    Err(Tag::NumericString.value_error().into())
}

fn printable(bytes: &[u8], max: usize) -> der::Result<()> {
    if !(1..=max).contains(&bytes.len()) {
        return Err(Tag::PrintableString.value_error().into());
    }
    AnyRef::new(Tag::PrintableString, bytes)?
        .decode_as::<PrintableStringRef<'_>>()
        .map(drop)
}

// RFC 5280 Appendix A.1, ExtensionAttribute and X.690 §8.3. Accept exactly the
// minimal INTEGER encodings for 0..=256. Its open value has one explicit wrapper.
fn extension(input: &mut SliceReader<'_>) -> der::Result<()> {
    if !matches!(
        value(input, primitive(0))?,
        [0..=127] | [0, 128..=255] | [1, 0]
    ) {
        return Err(Tag::Integer.value_error().into());
    }
    let mut inner = SliceReader::new(value(input, constructed(1))?)?;
    open::read(&mut inner)?;
    inner.finish()
}

fn primitive(number: u32) -> Tag {
    Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(number),
    }
}
