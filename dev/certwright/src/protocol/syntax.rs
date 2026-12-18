//! Shared octet grammar for received fields. Never reinterpret HTTP framing here.

use std::borrow::Cow;

// RFC 9110 §5.6.3. In particular, do not accept LF, CR or Unicode whitespace.
pub(super) fn ows(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// One forward pass through a field bounded by the transport's aggregate byte limit.
pub(super) struct Cursor<'a>(pub &'a [u8]);

impl<'a> Cursor<'a> {
    pub fn skip_space(&mut self) {
        while let [b' ' | b'\t', rest @ ..] = self.0 {
            self.0 = rest;
        }
    }

    pub fn eat(&mut self, byte: u8) -> bool {
        if let Some(rest) = self.0.strip_prefix(&[byte]) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    // RFC 9110 §5.6.2.
    pub fn token(&mut self) -> Option<&'a [u8]> {
        let n = self
            .0
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
            .count();
        let (token, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        (!token.is_empty()).then_some(token)
    }

    // RFC 9110 §§5.6.4 and 5.6.6. The transport already excluded controls except HTAB.
    // Allocate only for quoted-pairs. A comma or semicolon inside quotes is ordinary data.
    pub fn value(&mut self) -> Option<Cow<'a, [u8]>> {
        if !self.eat(b'"') {
            return self.token().map(Cow::Borrowed);
        }
        let mut decoded = Vec::new();
        loop {
            let at = self.0.iter().position(|&b| matches!(b, b'"' | b'\\'))?;
            let (part, tail) = self.0.split_at_checked(at)?;
            let (&separator, rest) = tail.split_first()?;
            self.0 = rest;
            if separator == b'"' && decoded.is_empty() {
                return Some(Cow::Borrowed(part));
            }
            decoded.extend_from_slice(part);
            if separator == b'"' {
                return Some(Cow::Owned(decoded));
            }
            let (&escaped, rest) = self.0.split_first()?;
            decoded.push(escaped);
            self.0 = rest;
        }
    }
}
