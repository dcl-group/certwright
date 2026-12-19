//! Inspect bounded Cache-Control fields for the newNonce diagnostic (RFC 8555 §7.2).

use crate::protocol::{ows, tchar};

/// RFC 9111 §§5.2, 5.2.2.5. Only a bare directive counts. Treat a malformed list as
/// inconclusive even when another occurrence appears to contain the directive.
pub(crate) fn no_store<'a>(values: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut found = false;
    for field in values {
        let Some(present) = directives(ows(field)) else {
            return false;
        };
        found |= present;
    }
    found
}

// RFC 9110 §§5.6.1–3. Empty list elements are ignored within the transport's field budget.
fn directives(mut field: &[u8]) -> Option<bool> {
    let mut found = false;
    while !field.is_empty() {
        if let Some(rest) = field.strip_prefix(b",") {
            field = ows(rest);
            continue;
        }
        let (name, rest) = token(field)?;
        field = if let Some(argument) = rest.strip_prefix(b"=") {
            if let Some(quoted) = argument.strip_prefix(b"\"") {
                after_quote(quoted)?
            } else {
                token(argument)?.1
            }
        } else {
            found |= name.eq_ignore_ascii_case(b"no-store");
            rest
        };
        field = ows(field);
        if !field.is_empty() {
            field = ows(field.strip_prefix(b",")?);
        }
    }
    Some(found)
}

fn token(field: &[u8]) -> Option<(&[u8], &[u8])> {
    let size = field.iter().take_while(|&&byte| tchar(byte)).count();
    field
        .split_at_checked(size)
        .filter(|(name, _)| !name.is_empty())
}

// RFC 9110 §5.6.4. Skip a quoted-string without allocating or interpreting its contents.
// A quoted-pair consumes even a quote or backslash. Neither can start a new directive.
fn after_quote(mut field: &[u8]) -> Option<&[u8]> {
    loop {
        let (&byte, rest) = field.split_first()?;
        let (content, rest) = match byte {
            b'"' => return Some(rest),
            b'\\' => {
                let (&escaped, tail) = rest.split_first()?;
                (escaped, tail)
            }
            other => (other, rest),
        };
        if !matches!(content, b'\t' | b' '..=b'~' | 0x80..=0xff) {
            return None;
        }
        field = rest;
    }
}
