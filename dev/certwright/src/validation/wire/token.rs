//! RFC 8555 §§8 and 8.4. The challenge type can follow the token. Retain only a
//! possible DNS-01 value until the type is known, without imposing its schema on other types.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use zeroize::Zeroizing;

use crate::{Limits, validation::material};

pub(super) struct Token<'a>(pub(super) &'a Limits);

impl<'de> DeserializeSeed<'de> for Token<'_> {
    type Value = Option<Zeroizing<String>>;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<Self::Value, D::Error> {
        parser.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Token<'_> {
    type Value = Option<Zeroizing<String>>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("challenge data")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        if !material::valid_token(value, self.0) {
            return Ok(None);
        }
        material::copy_text(value)
            .map(Some)
            .map_err(|_| E::custom("challenge storage unavailable"))
    }

    // The complete document, including these subtrees, already passed structural validation.
    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
        IgnoredAny.visit_map(map)?;
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, array: A) -> Result<Self::Value, A::Error> {
        IgnoredAny.visit_seq(array)?;
        Ok(None)
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
}
