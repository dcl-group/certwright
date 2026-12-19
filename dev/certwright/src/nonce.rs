//! Single-use ACME nonces. The client owns the scope and the operation owns its reservations.

use std::{
    fmt,
    hash::{Hash, Hasher},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::Limits;

mod cache_control;
mod pool;

pub(crate) use cache_control::no_store;
pub(crate) use pool::{Freshness, Partition, Pool, Session};

/// A Replay-Nonce field observation (RFC 8555 §6.5.1), independent of freshness and use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NonceStatus {
    /// No field was received.
    Missing,
    /// More than one field was received, even if identical.
    Multiple,
    /// The single value was unusable under the active syntax and size limits.
    Invalid,
    /// One canonical, unpadded base64url value. This does not authorize a retry.
    Valid,
}

#[derive(Eq, PartialEq)]
pub(crate) struct Nonce(Zeroizing<Vec<u8>>);

impl fmt::Debug for Nonce {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Nonce").finish_non_exhaustive()
    }
}

impl Hash for Nonce {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl Nonce {
    // RFC 8555 §§6.5.1–2 and RFC 4648 §§3.5, 5. Design §§4.3, 5.2 cap the encoded
    // length at 512, so at most 384 octets fit. Preserve the exact canonical spelling.
    fn checked(value: Zeroizing<Vec<u8>>, limits: &Limits) -> Option<Self> {
        if value.is_empty() || value.len() > limits.nonce_bytes() {
            return None;
        }
        let mut bytes = Zeroizing::new([0; 384]);
        let decoded = Base64UrlUnpadded::decode(&value, &mut *bytes).ok()?;
        let mut encoded = Zeroizing::new([0; 512]);
        let canonical = Base64UrlUnpadded::encode(decoded, &mut *encoded).ok()?;
        (canonical.as_bytes() == value.as_slice()).then_some(Self(value))
    }
}

/// Inspect the final field occurrences separately. A comma never separates nonce values.
pub(crate) fn from_fields(
    mut values: impl Iterator<Item = Zeroizing<Vec<u8>>>,
    limits: &Limits,
) -> (NonceStatus, Option<Nonce>) {
    let Some(value) = values.next() else {
        return (NonceStatus::Missing, None);
    };
    if values.next().is_some() {
        return (NonceStatus::Multiple, None);
    }
    match Nonce::checked(value, limits) {
        Some(nonce) => (NonceStatus::Valid, Some(nonce)),
        None => (NonceStatus::Invalid, None),
    }
}

#[cfg(test)]
pub(crate) fn parse<'a>(
    values: impl Iterator<Item = &'a [u8]>,
    limits: &Limits,
) -> (NonceStatus, Option<Nonce>) {
    from_fields(
        values.map(|raw| Zeroizing::new(crate::protocol::ows(raw).to_vec())),
        limits,
    )
}

#[cfg(test)]
mod tests;
