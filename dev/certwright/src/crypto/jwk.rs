//! Strict P-256 account key import and the RFC 7638 §3 public representation.

use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, Visitor};
use zeroize::Zeroizing;

use crate::AdapterResult;

use super::{Crypto, JwkThumbprint, KeyError, KeyFingerprint, PublicKey, text};

/// A validated public ES256 account identity, independent of any signing or registry authority.
#[derive(Eq, PartialEq)]
pub struct AccountKey {
    public: PublicKey,
    jwk: Zeroizing<String>,
}

redacted!(AccountKey);

impl AccountKey {
    /// Validates one original public P-256 JWK, preserving all 32 octets of each coordinate.
    ///
    /// Pass the original JSON, before conversion to a map that could discard duplicate members.
    /// Member order, JSON whitespace and equivalent string escapes do not affect the result.
    ///
    /// # Errors
    ///
    /// Rejects inputs over 1 KiB, trailing values, duplicate or additional members (including
    /// private fields), noncanonical coordinates, invalid points and allocation or provider errors.
    pub fn from_jwk(json: &str, crypto: &impl Crypto) -> Result<Self, KeyError> {
        // Local bound for a single four-string key. Even escaping each ASCII character of
        // the names and values as a six-byte JSON escape fits within this limit.
        if json.len() > 1_024 {
            return Err(KeyError::LimitExceeded);
        }
        let mut parser = serde_json::Deserializer::from_str(json);
        let point = parser
            .deserialize_map(Point)
            .map_err(|_| KeyError::InvalidJwk)?;
        parser.end().map_err(|_| KeyError::InvalidJwk)?;
        Self::from_point(&*point, crypto)
    }

    /// Imports a public P-256 `SubjectPublicKeyInfo` under the same rules as [`PublicKey`].
    ///
    /// # Errors
    ///
    /// Rejects non-P-256 encodings, invalid points and allocation or provider failures.
    pub fn from_spki_der(der: &[u8], crypto: &impl Crypto) -> Result<Self, KeyError> {
        Self::from_public(PublicKey::account_spki(der, crypto)?)
    }

    pub(super) fn from_point(point: &[u8], crypto: &impl Crypto) -> Result<Self, KeyError> {
        Self::from_public(PublicKey::p256(point, crypto)?)
    }

    fn from_public(public: PublicKey) -> Result<Self, KeyError> {
        // RFC 5480 §2.2, RFC 7518 §§6.2.1.2–3 and RFC 8555 erratum 7565.
        let [0x04, coordinates @ ..] = public.key_bytes() else {
            return Err(KeyError::InvalidSpki);
        };
        let ([x, y], []) = coordinates.as_chunks::<32>() else {
            return Err(KeyError::InvalidSpki);
        };
        let mut x_buf = Zeroizing::new([0; 43]);
        let mut y_buf = Zeroizing::new([0; 43]);
        let x = Base64UrlUnpadded::encode(x, &mut *x_buf).map_err(|_| KeyError::InvalidJwk)?;
        let y = Base64UrlUnpadded::encode(y, &mut *y_buf).map_err(|_| KeyError::InvalidJwk)?;
        // RFC 7638 §§3 and 3.2. Only these four members, sorted and without extra whitespace.
        // Encoded coordinates use only the RFC 4648 §5 alphabet and need no JSON escaping.
        let jwk = text(&[
            r#"{"crv":"P-256","kty":"EC","x":""#,
            x,
            r#"","y":""#,
            y,
            r#""}"#,
        ])?;
        Ok(Self { public, jwk })
    }

    /// The checked P-256 key, also suitable for comparison with a leaf public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The exact compact four-member public JWK to use for both registration and EAB.
    #[must_use]
    pub fn jwk(&self) -> &str {
        &self.jwk
    }

    /// Computes the version 1 SPKI identity for the shared inventory (design §5.4).
    ///
    /// # Errors
    ///
    /// Propagates failure to compute SHA-256.
    pub fn fingerprint(&self, crypto: &impl Crypto) -> AdapterResult<KeyFingerprint> {
        self.public.fingerprint(crypto)
    }

    /// Computes the JWK thumbprint for key authorization (RFC 7638 §3 and RFC 8555 §8.1).
    ///
    /// # Errors
    ///
    /// Propagates failure to compute SHA-256.
    pub fn thumbprint(&self, crypto: &impl Crypto) -> AdapterResult<JwkThumbprint> {
        crypto.sha256(self.jwk().as_bytes()).map(JwkThumbprint)
    }
}

// Decode transient JSON strings in place. No arbitrary map, owned field strings or private
// key values need to be retained. Serde's own string scratch is bounded by the input limit.
struct Read<T>(fn(&str) -> Option<T>);

impl<'de, T> DeserializeSeed<'de> for Read<T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<T, D::Error> {
        parser.deserialize_str(self)
    }
}

impl<T> Visitor<'_> for Read<T> {
    type Value = T;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a public JWK string")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<T, E> {
        self.0(value).ok_or_else(|| E::custom("invalid public JWK string"))
    }
}

enum Member {
    Curve,
    Kind,
    X,
    Y,
}

fn member(name: &str) -> Option<Member> {
    match name {
        "crv" => Some(Member::Curve),
        "kty" => Some(Member::Kind),
        "x" => Some(Member::X),
        "y" => Some(Member::Y),
        _ => None,
    }
}

fn coordinate(value: &str) -> Option<Zeroizing<[u8; 32]>> {
    // RFC 7518 §§6.2.1.2–3. Exactly 32 bytes encode to 43 unpadded base64url symbols.
    // Require canonical pad bits too (RFC 4648 §3.5).
    if value.len() != 43 {
        return None;
    }
    let mut bytes = Zeroizing::new([0; 32]);
    let decoded = Base64UrlUnpadded::decode(value, &mut *bytes).ok()?;
    let mut encoded = Zeroizing::new([0; 43]);
    if decoded.len() != 32 || Base64UrlUnpadded::encode(decoded, &mut *encoded).ok()? != value {
        return None;
    }
    Some(bytes)
}

struct Point;

impl<'de> Visitor<'de> for Point {
    type Value = Zeroizing<[u8; 65]>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a public P-256 JWK")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let (mut curve, mut kind, mut x, mut y) = (false, false, None, None);
        // RFC 7517 §4 and RFC 7518 §6.2.1. Reject duplicates after JSON unescaping, before
        // reading a repeated or unknown value. No other types or nested objects are allowed.
        while let Some(field) = map.next_key_seed(Read(member))? {
            match field {
                Member::Curve if !curve => {
                    map.next_value_seed(Read(|s| (s == "P-256").then_some(())))?;
                    curve = true;
                }
                Member::Kind if !kind => {
                    map.next_value_seed(Read(|s| (s == "EC").then_some(())))?;
                    kind = true;
                }
                Member::X if x.is_none() => x = Some(map.next_value_seed(Read(coordinate))?),
                Member::Y if y.is_none() => y = Some(map.next_value_seed(Read(coordinate))?),
                _ => return Err(M::Error::custom("duplicate public JWK member")),
            }
        }
        let (true, true, Some(x), Some(y)) = (curve, kind, x, y) else {
            return Err(M::Error::custom("missing public JWK member"));
        };
        let mut point = Zeroizing::new([0; 65]);
        let [tag, bytes @ ..] = &mut *point;
        *tag = 0x04; // RFC 5480 §2.2, uncompressed form.
        let ([first, second], []) = bytes.as_chunks_mut::<32>() else {
            return Err(M::Error::custom("invalid public point width"));
        };
        first.copy_from_slice(&*x);
        second.copy_from_slice(&*y);
        Ok(point)
    }
}
