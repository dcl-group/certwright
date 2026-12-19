//! RFC 8555 §7.3.4 and RFC 7515 §7.2.2. Compare the three original base64url strings,
//! independently of JSON escaping, whitespace and member order. The signer owns their contents.

use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, Visitor};
use zeroize::Zeroizing;

use crate::{
    FailureKind, Limits,
    protocol::json::{self, Object},
};

#[derive(Eq, PartialEq)]
pub(super) struct Binding {
    protected: Zeroizing<String>,
    payload: Zeroizing<String>,
    signature: Zeroizing<String>,
}

impl Binding {
    pub(super) fn local(bytes: &[u8], limits: &Limits) -> Result<Self, FailureKind> {
        json::decode(bytes, limits.request_body_bytes(), limits)
            .map_err(|_| FailureKind::InvalidInput)
    }
}

impl Object for Binding {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        let (mut protected, mut payload, mut signature) = (None, None, None);
        // RFC 8555 §§6.2 and 7.3.4. The local flattened profile also excludes extensions.
        // The shared structural pass rejects duplicates before reaching this visitor.
        while let Some(key) = map.next_key::<String>()? {
            let slot = match key.as_str() {
                "protected" => &mut protected,
                "payload" => &mut payload,
                "signature" => &mut signature,
                _ => return Err(M::Error::custom("unexpected external binding field")),
            };
            *slot = Some(map.next_value_seed(Segment)?);
        }
        let (Some(protected), Some(payload), Some(signature)) = (protected, payload, signature)
        else {
            return Err(M::Error::custom("incomplete external binding"));
        };
        Ok(Self {
            protected,
            payload,
            signature,
        })
    }
}

struct Segment;

impl<'de> DeserializeSeed<'de> for Segment {
    type Value = Zeroizing<String>;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<Self::Value, D::Error> {
        parser.deserialize_str(self)
    }
}

impl Visitor<'_> for Segment {
    type Value = Zeroizing<String>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a nonempty base64url segment")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        // RFC 8555 §6.1 and RFC 7515 §2. Validate in whole groups of four symbols so
        // only the last chunk can have a partial group. Never reinterpret the signed data.
        let mut scratch = Zeroizing::new([0; 192]);
        if value.is_empty()
            || value
                .as_bytes()
                .chunks(256)
                .any(|chunk| Base64UrlUnpadded::decode(chunk, &mut *scratch).is_err())
        {
            return Err(E::custom("invalid external binding segment"));
        }
        // Both enclosing documents are byte-limited before parsing. Keep only the original
        // encoded strings in fixed-capacity wiping storage for the duration of comparison.
        let mut segment = Zeroizing::new(String::new());
        segment
            .try_reserve_exact(value.len())
            .map_err(|_| E::custom("external binding storage exhausted"))?;
        segment.push_str(value);
        Ok(segment)
    }
}
