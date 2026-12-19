//! RFC 8555 §§7.1.2–7.1.2.1 require an orders URL. Design §6.2 keeps an otherwise
//! valid account usable even when the listing is absent or unusable.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::OrdersField;

pub(super) struct Orders(pub(super) usize);

impl<'de> DeserializeSeed<'de> for Orders {
    type Value = OrdersField;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<Self::Value, D::Error> {
        parser.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Orders {
    type Value = OrdersField;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("account listing metadata")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        if value.is_empty() || value.len() > self.0 || value.chars().any(char::is_control) {
            return Ok(OrdersField::Malformed);
        }
        Ok(OrdersField::Reference(value.to_owned()))
    }

    // The complete subtree has already passed the shared structural budget.
    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
        IgnoredAny.visit_map(map)?;
        Ok(OrdersField::Malformed)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, array: A) -> Result<Self::Value, A::Error> {
        IgnoredAny.visit_seq(array)?;
        Ok(OrdersField::Malformed)
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(OrdersField::Malformed)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(OrdersField::Malformed)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(OrdersField::Malformed)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(OrdersField::Malformed)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(OrdersField::Malformed)
    }
}
