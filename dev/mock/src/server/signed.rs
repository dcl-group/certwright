//! An independent verifier for the exact bytes received by one scripted POST.

mod wire;

use aws_lc_rs::{
    error::Unspecified,
    hmac,
    signature::{ECDSA_P256_SHA256_FIXED, ParsedPublicKey},
};
use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use super::{
    MockError, Nonces, Outcome, nonce,
    request::MAX_BODY,
    step::{Bytes, MAX_FIELD, copy},
};

use wire::{Envelope, Jwk, Object, Protected, Registration, parse};

struct Binding {
    id: Bytes,
    key: hmac::Key,
}

pub(super) struct Signed {
    url: Bytes,
    key: ParsedPublicKey,
    kid: Option<Bytes>,
    nonce: Bytes,
    payload: Bytes,
    eab: Option<Binding>,
}

impl Signed {
    pub(super) fn new(
        url: &str,
        point: &[u8],
        kid: Option<&str>,
        nonce: &str,
        payload: &[u8],
    ) -> Result<Self, MockError> {
        if url.len() > MAX_FIELD || kid.is_some_and(|id| id.len() > MAX_FIELD) {
            return Err(MockError::Limit);
        }
        // RFC 5480 §2.2, RFC 7518 §§3.4 and 6.2.1. Pin an uncompressed
        // P-256 point before the worker sees any client-supplied key.
        if point.len() != 65
            || point.first() != Some(&4)
            || kid.is_some_and(|id| https_parts(id.as_bytes()).is_none())
        {
            return Err(MockError::Invalid);
        }
        Ok(Self {
            url: copy(url.as_bytes(), MAX_FIELD)?,
            key: ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .map_err(|_| MockError::Invalid)?,
            kid: kid.map(|id| copy(id.as_bytes(), MAX_FIELD)).transpose()?,
            nonce: nonce::checked(nonce)?,
            payload: copy(payload, MAX_BODY)?,
            eab: None,
        })
    }

    pub(super) fn require_eab(
        &mut self,
        id: &str,
        key: hmac::Key,
        decoded_key_bytes: usize,
    ) -> Result<(), MockError> {
        // RFC 8555 §7.3.4 and RFC 7518 §3.2. The printable range and
        // identifier length are stricter local limits (design §5.1).
        if id.len() > 1_024 {
            return Err(MockError::Limit);
        }
        if self.kid.is_some()
            || self.eab.is_some()
            || id.is_empty()
            || !id.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || key.algorithm() != hmac::HMAC_SHA256
            || decoded_key_bytes < 32
        {
            return Err(MockError::Invalid);
        }
        self.eab = Some(Binding {
            id: copy(id.as_bytes(), 1_024)?,
            key,
        });
        Ok(())
    }

    pub(super) fn cost(&self) -> Result<usize, MockError> {
        [&self.url, &self.nonce, &self.payload]
            .into_iter()
            .chain(self.kid.iter())
            .chain(self.eab.iter().map(|binding| &binding.id))
            .try_fold(self.key.as_ref().len(), |n, bytes| {
                n.checked_add(bytes.len()).ok_or(MockError::Limit)
            })
    }

    pub(super) fn matches_target(&self, host: &[u8], target: &[u8]) -> bool {
        // RFC 8555 §6.4 and RFC 9112 §3.2.1. Only an absent absolute
        // path gains a slash on the wire, never in the protected string.
        let Some((authority, path)) = https_parts(&self.url) else {
            return false;
        };
        authority == host
            && if path.starts_with(b"/") {
                target == path
            } else {
                target.strip_prefix(b"/") == Some(path)
            }
    }

    pub(super) fn matches_media_type(fields: &[httparse::Header<'_>]) -> bool {
        // RFC 8555 §6.2 and RFC 9110 §§8.3–4. Expect the original JWS
        // representation, without parameters or a content coding.
        let mut types = fields
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("content-type"));
        types
            .next()
            .is_some_and(|h| h.value.eq_ignore_ascii_case(b"application/jose+json"))
            && types.next().is_none()
            && !fields
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("content-encoding"))
    }

    pub(super) fn verify(self, raw: &[u8], nonces: &mut Nonces) -> Result<(), Outcome> {
        let parsed = parse::<Envelope>(raw).and_then(|envelope| {
            let header = envelope.header()?;
            Ok((envelope, header))
        });
        // RFC 8555 §6.5. Spend the actual presented grant before checking
        // the rest of the request. If the envelope is ambiguous, conservatively
        // retire the scripted grant so the step cannot be replayed.
        let presented = parsed.as_ref().ok().and_then(|(_, h)| h.nonce.as_deref());
        nonces.consume(presented.unwrap_or(&self.nonce))?;
        if presented != Some(&self.nonce) {
            return Err(Outcome::Mismatch);
        }
        let (envelope, header) = parsed?;
        // RFC 8555 §§6.2 and 6.4. The received JWK never selects the verifier.
        if header.alg.as_deref() != Some(b"ES256") || header.url.as_deref() != Some(&self.url) {
            return Err(Outcome::Mismatch);
        }
        match (&self.kid, header.kid.as_deref(), header.jwk) {
            (None, None, Some(Object(jwk))) => jwk.check(self.key.as_ref())?,
            (Some(expected), Some(actual), None) if expected.as_slice() == actual => {}
            _ => return Err(Outcome::Mismatch),
        }
        // RFC 7518 §3.4. Two 32-byte integers in order, never DER.
        envelope.authenticate::<64>(|input, signature| self.key.verify_sig(input, signature))?;
        let payload = envelope.decoded_payload()?;
        // Authenticate a nested tag through the provider before the ordinary
        // byte comparison of a payload that includes it.
        if let Some(binding) = self.eab {
            binding.verify(&payload, &self.url, self.key.as_ref())?;
        }
        if payload != self.payload {
            return Err(Outcome::Mismatch);
        }
        Ok(())
    }
}

impl Binding {
    fn verify(self, payload: &[u8], url: &[u8], point: &[u8]) -> Result<(), Outcome> {
        // RFC 8555 §7.3.4. An inner MAC covers this registration URL and
        // the same public key, with the external identifier and no nonce.
        let Object(envelope) = parse::<Registration>(payload)?
            .binding
            .ok_or(Outcome::Mismatch)?;
        let header = envelope.header()?;
        if header.alg.as_deref() != Some(b"HS256")
            || header.kid.as_deref() != Some(&self.id)
            || header.url.as_deref() != Some(url)
            || header.nonce.is_some()
            || header.jwk.is_some()
        {
            return Err(Outcome::Mismatch);
        }
        parse::<Jwk>(&envelope.decoded_payload()?)?.check(point)?;
        // RFC 7518 §3.2. Delegate the constant-time comparison to the provider.
        envelope.authenticate::<32>(|input, tag| hmac::verify(&self.key, input, tag))
    }
}

impl Envelope {
    fn header(&self) -> Result<Protected, Outcome> {
        parse(&decode(
            self.protected.as_deref().ok_or(Outcome::Mismatch)?,
        )?)
    }

    fn decoded_payload(&self) -> Result<Bytes, Outcome> {
        decode(self.payload.as_deref().ok_or(Outcome::Mismatch)?)
    }

    fn authenticate<const WIDTH: usize>(
        &self,
        verify: impl FnOnce(&[u8], &[u8]) -> Result<(), Unspecified>,
    ) -> Result<(), Outcome> {
        // RFC 7515 §§2 and 5.2. Preserve the two received encoded segments,
        // including the trailing period for an empty POST-as-GET payload.
        let protected = self.protected.as_deref().ok_or(Outcome::Mismatch)?;
        let payload = self.payload.as_deref().ok_or(Outcome::Mismatch)?;
        let signature = fixed::<WIDTH>(self.signature.as_deref().ok_or(Outcome::Mismatch)?)?;
        let len = protected
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(payload.len()))
            .filter(|&n| n <= MAX_BODY)
            .ok_or(Outcome::Mismatch)?;
        let mut input = buffer(len)?;
        input.extend_from_slice(protected);
        input.push(b'.');
        input.extend_from_slice(payload);
        verify(&input, signature.as_slice()).map_err(|_| Outcome::Mismatch)
    }
}

impl Jwk {
    fn check(&self, point: &[u8]) -> Result<(), Outcome> {
        // RFC 7518 §§6.2.1.1–3. Preserve all leading coordinate zeroes.
        if self.kty.as_deref() != Some(b"EC") || self.crv.as_deref() != Some(b"P-256") {
            return Err(Outcome::Mismatch);
        }
        let x = fixed::<32>(self.x.as_deref().ok_or(Outcome::Mismatch)?)?;
        let y = fixed::<32>(self.y.as_deref().ok_or(Outcome::Mismatch)?)?;
        if point.get(1..33) != Some(x.as_slice()) || point.get(33..) != Some(y.as_slice()) {
            return Err(Outcome::Mismatch);
        }
        Ok(())
    }
}

fn buffer(len: usize) -> Result<Bytes, Outcome> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(len)
        .map_err(|_| Outcome::ResourceLimit)?;
    Ok(bytes)
}

// RFC 7515 §2 and RFC 4648 §3.5. Decode with canonical final bits.
fn decode(encoded: &[u8]) -> Result<Bytes, Outcome> {
    let mut bytes = buffer(encoded.len())?;
    bytes.resize(encoded.len(), 0);
    let len = Base64UrlUnpadded::decode(encoded, &mut bytes)
        .map_err(|_| Outcome::Mismatch)?
        .len();
    bytes.truncate(len);
    Ok(bytes)
}

fn fixed<const N: usize>(encoded: &[u8]) -> Result<Zeroizing<[u8; N]>, Outcome> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    if Base64UrlUnpadded::decode(encoded, &mut *bytes)
        .map_err(|_| Outcome::Mismatch)?
        .len()
        != N
    {
        return Err(Outcome::Mismatch);
    }
    Ok(bytes)
}

// RFC 3986 §§3 and 6.2.2.1. Split a caller-approved synthetic URL only to
// check the wire mapping. Do not normalize its authority, path or query.
fn https_parts(url: &[u8]) -> Option<(&[u8], &[u8])> {
    let (scheme, rest) = url.split_at_checked(8)?;
    if !scheme.eq_ignore_ascii_case(b"https://")
        || rest
            .iter()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b'#' | b'\\' | b'"'))
    {
        return None;
    }
    let split = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?'))
        .unwrap_or(rest.len());
    let (authority, path) = rest.split_at_checked(split)?;
    (!authority.is_empty() && !authority.contains(&b'@')).then_some((authority, path))
}

#[cfg(test)]
mod tests;
