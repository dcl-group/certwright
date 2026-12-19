//! Validate contact syntax without changing the bytes used for signing or comparison.

use std::borrow::Cow;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use iri_string::{
    percent_encode::decode::{DecodedFragment, decode_whatwg_bytes},
    types::UriStr,
};
use zeroize::Zeroize;

use super::{ContactError, storage};

#[derive(Clone, Copy)]
pub(super) enum Source {
    Caller,
    Server,
}

pub(super) fn check(value: &str, source: Source) -> Result<(), ContactError> {
    // RFC 3986 §§2–3 and 6.2.2.1. Validate ASCII and all escapes, then compare only
    // the scheme case-insensitively. Unknown server schemes have no navigation rights.
    let uri = UriStr::new(value).map_err(|_| ContactError::InvalidUri)?;
    // RFC 8555 §7.3 and design §6.2 restrict the initial caller profile to mailto.
    if !uri.scheme_str().eq_ignore_ascii_case("mailto") {
        return match source {
            Source::Caller => Err(ContactError::UnsupportedScheme),
            Source::Server => Ok(()),
        };
    }

    // RFC 8555 §7.3 and RFC 6068 §2. There is one addr-spec and no hfields.
    // Classify literal delimiters before decoding either side (RFC 3986 §2.4).
    let path = uri.path_str();
    if uri.authority_str().is_some()
        || uri.query_str().is_some()
        || uri.fragment_str().is_some()
        || path.contains([',', '/', '&', ';', '='])
    {
        return Err(ContactError::InvalidUri);
    }
    let (local, domain) = path
        .split_once('@')
        .filter(|(_, domain)| !domain.contains('@'))
        .ok_or(ContactError::InvalidUri)?;
    check_part(local, Part::Local)?;

    // RFC 6068 §2 items 1 and 4. Literal brackets must themselves be escaped.
    // A domain *name* permits escapes only for non-ASCII UTF-8.
    let literal = domain
        .strip_prefix("%5B")
        .or_else(|| domain.strip_prefix("%5b"))
        .and_then(|rest| {
            rest.strip_suffix("%5D")
                .or_else(|| rest.strip_suffix("%5d"))
        });
    match literal {
        Some(inner) => check_part(inner, Part::Literal),
        None => check_part(domain, Part::Name),
    }
}

#[derive(Clone, Copy)]
enum Part {
    Local,
    Name,
    Literal,
}

fn check_part(raw: &str, part: Part) -> Result<(), ContactError> {
    // Each triplet emits one octet. Reserve at most the checked component length
    // and wipe scratch on all exits. A decoded percent never starts another pass.
    let mut decoded;
    let text = if raw.contains('%') {
        decoded = storage(raw.len())?;
        for fragment in decode_whatwg_bytes(raw.as_bytes()).bytes_fragments() {
            match fragment {
                DecodedFragment::Direct(bytes) => decoded.extend_from_slice(bytes),
                DecodedFragment::DecodedByte(byte) => {
                    if matches!(part, Part::Name) && byte.is_ascii() {
                        return Err(ContactError::InvalidUri);
                    }
                    decoded.push(byte);
                }
                DecodedFragment::StrayPercent => return Err(ContactError::InvalidUri),
            }
        }
        str::from_utf8(&decoded).map_err(|_| ContactError::InvalidUri)?
    } else {
        raw
    };
    // RFC 6068 §2 items 2–5 and design §6.2. Exclude controls even in quoted pairs.
    if text
        .chars()
        .any(|c| c.is_control() || (!c.is_ascii() && c.is_whitespace()))
    {
        return Err(ContactError::InvalidUri);
    }
    let valid = match part {
        Part::Local => local_part(text),
        Part::Name => domain_name(text),
        // RFC 6068 §2 dtext-no-obs, with a locally required nonempty literal.
        Part::Literal => !text.is_empty() && text.bytes().all(|b| matches!(b, 33..=90 | 94..=126)),
    };
    if valid {
        Ok(())
    } else {
        Err(ContactError::InvalidUri)
    }
}

// Use the DNS form of RFC 5322 §3.4.1. UTS #46 §4.2 can produce a temporary
// ASCII spelling. Wipe any owned result and never substitute it into the URI.
fn domain_name(text: &str) -> bool {
    let Ok(ascii) = Uts46::new().to_ascii(
        text.as_bytes(),
        AsciiDenyList::STD3,
        Hyphens::Check,
        DnsLength::Verify,
    ) else {
        return false;
    };
    if let Cow::Owned(mut name) = ascii {
        name.zeroize();
    }
    true
}

fn local_part(text: &str) -> bool {
    // RFC 5322 §§3.2.1, 3.2.4 with RFC 6068 §§2, 6.2. A quoted pair may
    // represent a space. Unescaped whitespace, comments and folding are excluded.
    if let Some(inner) = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let Some(_) = chars.next() else { return false };
                }
                '"' | ' ' => return false,
                _ => {}
            }
        }
        return true;
    }

    // RFC 5322 §3.2.3 dot-atom-text and RFC 6532 §3.2 UTF-8 atext and qtext.
    text.split('.').all(|atom| {
        !atom.is_empty()
            && atom.chars().all(|c| {
                !c.is_ascii() || c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c)
            })
    })
}
