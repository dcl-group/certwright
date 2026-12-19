//! Check decoded field occurrences without trying to recover the original wire framing.

use std::fmt;

use zeroize::Zeroizing;

use crate::protocol::{ows, tchar};
use crate::{AdapterError, AdapterResult, Limits, Method};

// RFC 9112 §6.3, step 1. Only for a final head. Hypothetical GET metadata
// affects neither permission to read nor the settled body charge.
pub(crate) fn bodyless(method: Method, status: u16) -> bool {
    method == Method::Head || matches!(status, 204 | 304)
}

// The caller must enforce the field or payload limit before requesting storage.
pub(crate) fn transient(value: &[u8]) -> AdapterResult<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(value.len())
        .map_err(|_| AdapterError::BudgetExhausted)?;
    bytes.extend_from_slice(value);
    Ok(bytes)
}

/// A single, unparsed date or delay within the aggregate field budget.
pub(crate) struct BoundedRetryField(Zeroizing<Vec<u8>>);

impl BoundedRetryField {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) enum RetryField {
    Missing,
    Multiple,
    One(BoundedRetryField),
}

impl RetryField {
    fn record(&mut self, value: &[u8]) -> AdapterResult<()> {
        *self = match self {
            Self::Missing => Self::One(BoundedRetryField(transient(value)?)),
            Self::Multiple | Self::One(_) => Self::Multiple,
        };
        Ok(())
    }
}

pub(crate) enum RetryEvidence {
    Unavailable,
    Fields {
        retry_after: RetryField,
        date: RetryField,
    },
}

/// Only interpreted fields survive projection. Charge every occurrence before filtering.
pub(crate) struct ResponseFields(Vec<Field>);

type Field = (Box<str>, Zeroizing<Vec<u8>>);

impl fmt::Debug for ResponseFields {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ResponseFields").finish_non_exhaustive()
    }
}

impl ResponseFields {
    pub(crate) fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.0.iter().filter_map(move |(key, value)| {
            key.eq_ignore_ascii_case(name).then_some(value.as_slice())
        })
    }

    /// Transfer the already charged storage to the nonce parser without another allocation.
    pub(crate) fn into_nonces(self) -> impl Iterator<Item = Zeroizing<Vec<u8>>> {
        self.0
            .into_iter()
            .filter_map(|(key, value)| key.eq_ignore_ascii_case("replay-nonce").then_some(value))
    }

    pub(crate) fn project<'a>(
        fields: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        limits: &Limits,
    ) -> AdapterResult<(Self, RetryEvidence)> {
        let mut budget = limits.header_bytes();
        let mut values = Vec::new();
        let mut retry_after = RetryField::Missing;
        let mut date = RetryField::Missing;
        for (index, (name, value)) in fields.into_iter().enumerate() {
            // Independent lower bound. Only the transport sees the wire bytes, interim heads,
            // status lines and any decoder read-ahead, which it must charge separately.
            budget = budget
                .checked_sub(name.len())
                .and_then(|b| b.checked_sub(value.len()))
                .and_then(|b| b.checked_sub(2)) // colon and at least LF
                .ok_or(AdapterError::InvalidResponse)?;
            if index >= limits.header_fields() || !valid_field(name, value) {
                return Err(AdapterError::InvalidResponse);
            }
            match name.to_ascii_lowercase().as_str() {
                "retry-after" => retry_after.record(value)?,
                "date" => date.record(value)?,
                // RFC 9110 §5.5. Exclude OWS only after charging the full field. A checked
                // nonce keeps this buffer for the lifetime of the reservation or cache entry.
                "replay-nonce" => values.push((name.into(), transient(ows(value))?)),
                "connection" | "content-length" | "content-type" | "content-encoding"
                | "transfer-encoding" | "location" | "link" | "trailer" | "upgrade"
                | "cache-control" => {
                    values.push((name.into(), transient(value)?));
                }
                _ => {}
            }
        }
        Ok((Self(values), RetryEvidence::Fields { retry_after, date }))
    }

    fn has(&self, name: &str) -> bool {
        self.values(name).next().is_some()
    }

    /// Check only field occurrences the authoritative decoder exposes (RFC 9112 §6.3).
    pub(super) fn framing(&self, method: Method, status: u16) -> Result<Framing, Refusal> {
        let mut codings = self.values("transfer-encoding");
        let coding = codings.next();
        if coding.is_some() && self.has("content-length") {
            return Err(Refusal::DiscardFields);
        }
        let length = self.length()?;
        if status == 204 && (coding.is_some() || length.is_some()) {
            return Err(Refusal::Local);
        }
        if self.has("trailer")
            || self.has("upgrade")
            || self.values("connection").any(|field| {
                field
                    .split(|b| *b == b',')
                    .any(|s| ows(s).eq_ignore_ascii_case(b"upgrade"))
            })
            || codings.next().is_some()
            || coding.is_some_and(|field| !ows(field).eq_ignore_ascii_case(b"chunked"))
        {
            return Err(Refusal::Local);
        }
        // RFC 9110 §8.6 and RFC 9112 §6.1. On HEAD and 304, framing describes a hypothetical GET.
        if bodyless(method, status) {
            return Ok(Framing::Bodyless);
        }
        Ok(match length {
            None => Framing::Stream,
            Some(digits) => digits
                .iter()
                .try_fold(0_usize, |n, b| {
                    n.checked_mul(10)?
                        .checked_add(usize::from(b.checked_sub(b'0')?))
                })
                .map_or(Framing::Oversize, Framing::Fixed),
        })
    }

    fn length(&self) -> Result<Option<&[u8]>, Refusal> {
        // RFC 9112 §6.3 step 5 distinguishes equal values in a list from an
        // unrecoverable framing error. Both fail our single-field policy. Only
        // the former can preserve independently trustworthy Retry-After advice.
        let mut lengths = self
            .values("content-length")
            .flat_map(|field| field.split(|b| *b == b','))
            .map(|part| {
                let digits = ows(part);
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return Err(Refusal::DiscardFields);
                }
                // Compare without integer conversion, including very large decimals.
                let mut canonical = digits;
                while let [b'0', rest @ ..] = canonical {
                    canonical = rest;
                }
                Ok(canonical)
            });
        let Some(first) = lengths.next().transpose()? else {
            return Ok(None);
        };
        let mut repeated = false;
        for other in lengths {
            if other? != first {
                return Err(Refusal::DiscardFields);
            }
            repeated = true;
        }
        if repeated {
            return Err(Refusal::Local);
        }
        Ok(Some(first))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    /// A valid message under the decoder's policy violated an additional local restriction.
    Local,
    /// RFC 9112 §6.3 or invalid framing requires dropping potentially ambiguous evidence.
    DiscardFields,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Framing {
    Bodyless,
    Stream,
    Fixed(usize),
    Oversize,
}

// RFC 9110 §§5.1, 5.5 and 5.6.2. The HTTP decoder is responsible for line syntax.
fn valid_field(name: &str, value: &[u8]) -> bool {
    !name.is_empty()
        && name.bytes().all(tchar)
        && value
            .iter()
            .all(|b| *b == b'\t' || (*b >= b' ' && *b != 127))
}

#[cfg(test)]
mod tests;
