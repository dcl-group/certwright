//! RFC 8259 §§2–8. Validate one complete document, including all ignored data, before
//! decoding the operation-specific representation from the very same immutable bytes.

use std::{collections::BTreeSet, fmt, marker::PhantomData};

use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::{FailureKind, Limits};

pub(crate) fn decode<T: Object>(
    bytes: &[u8],
    byte_limit: usize,
    limits: &Limits,
) -> Result<T, FailureKind> {
    if bytes.len() > byte_limit {
        return Err(FailureKind::InvalidResponse);
    }
    let mut budget = Budget {
        limits,
        values: limits.json_values(),
        key_bytes: limits.json_total_key_bytes(),
    };
    let root = Value {
        budget: &mut budget,
        depth: limits.json_depth(),
    };
    read(bytes, root)?;
    read(bytes, object(limits))
}

fn read<'de, S: DeserializeSeed<'de>>(bytes: &'de [u8], seed: S) -> Result<S::Value, FailureKind> {
    // Keep serde_json's independent recursion guard. deserialize_any visits strings as UTF-8,
    // including unknown values, and end rejects trailing non-JSON whitespace or a second value.
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = seed
        .deserialize(&mut parser)
        .map_err(|_| FailureKind::InvalidResponse)?;
    parser.end().map_err(|_| FailureKind::InvalidResponse)?;
    Ok(value)
}

struct Budget<'a> {
    limits: &'a Limits,
    values: usize,
    key_bytes: usize,
}

struct Value<'a, 'b> {
    budget: &'a mut Budget<'b>,
    depth: usize,
}

fn exceeded<E: Error>() -> E {
    E::custom("JSON limit exceeded")
}

impl<'de> DeserializeSeed<'de> for Value<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<(), D::Error> {
        self.budget.values = self.budget.values.checked_sub(1).ok_or_else(exceeded)?;
        parser.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Value<'_, '_> {
    type Value = ();

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a bounded JSON value")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut names = BTreeSet::new();
        // Compare decoded scalar sequences exactly (RFC 8259 §§4 and 8.3). No normalization.
        loop {
            let item = map.next_key_seed(Key {
                depth: self.depth,
                budget: self.budget,
                names: &mut names,
            })?;
            if matches!(item, Some(Entry::Number)) {
                // A scalar has already spent one value. It has no name, child or object depth.
                let text = map.next_value::<String>()?;
                if !names.is_empty()
                    || map.next_key::<IgnoredAny>()?.is_some()
                    || !serde_json::from_str::<f64>(&text).is_ok_and(f64::is_finite)
                {
                    return Err(M::Error::custom("invalid JSON number"));
                }
                return Ok(());
            }
            let depth = self.depth.checked_sub(1).ok_or_else(exceeded)?;
            if item.is_none() {
                return Ok(());
            }
            map.next_value_seed(Value {
                budget: self.budget,
                depth,
            })?;
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut array: A) -> Result<(), A::Error> {
        let depth = self.depth.checked_sub(1).ok_or_else(exceeded)?;
        while array
            .next_element_seed(Value {
                budget: self.budget,
                depth,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }
}

struct Key<'a, 'b> {
    depth: usize,
    budget: &'a mut Budget<'b>,
    names: &'a mut BTreeSet<Box<str>>,
}

enum Entry {
    Member,
    Number,
}

// Another dependency can enable serde_json's arbitrary_precision. Its deserialize_any
// represents some numbers as a synthetic one-entry map. A real JSON key always visits Some,
// while the number adapter hands the visitor a string directly. Never identify this case by
// spelling. A peer can put any string, including a serializer's private marker, in a real key.
struct KeyForm<'a, 'b>(Key<'a, 'b>);

impl<'de> DeserializeSeed<'de> for Key<'_, '_> {
    type Value = Entry;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<Entry, D::Error> {
        parser.deserialize_option(KeyForm(self))
    }
}

impl<'de> Visitor<'de> for KeyForm<'_, '_> {
    type Value = Entry;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a JSON object member or a numeric scalar")
    }

    fn visit_some<D: Deserializer<'de>>(self, parser: D) -> Result<Entry, D::Error> {
        if self.0.depth == 0 || self.0.names.len() >= self.0.budget.limits.json_members() {
            return Err(exceeded());
        }
        parser.deserialize_str(self.0)?;
        Ok(Entry::Member)
    }

    fn visit_borrowed_str<E: Error>(self, _: &'de str) -> Result<Entry, E> {
        Ok(Entry::Number)
    }
}

impl Visitor<'_> for Key<'_, '_> {
    type Value = ();

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a unique bounded JSON key")
    }

    fn visit_str<E: Error>(self, name: &str) -> Result<(), E> {
        let limits = self.budget.limits;
        if name.len() > limits.json_key_bytes() {
            return Err(exceeded());
        }
        self.budget.key_bytes = self
            .budget
            .key_bytes
            .checked_sub(name.len())
            .ok_or_else(exceeded)?;
        if !self.names.insert(name.into()) {
            return Err(E::custom("duplicate JSON key"));
        }
        Ok(())
    }
}

// Use map-only visitors for the typed pass. A positional array cannot stand in for an ACME
// object. Callers explicitly handle absence, so present nulls never silently select a default.
pub(crate) trait Object: Sized {
    fn read<'de, M: MapAccess<'de>>(map: M, limits: &Limits) -> Result<Self, M::Error>;
}

pub(crate) fn object<'de, T: Object>(limits: &Limits) -> impl DeserializeSeed<'de, Value = T> {
    ObjectSeed(limits, PhantomData)
}

struct ObjectSeed<'a, T>(&'a Limits, PhantomData<T>);

impl<'de, T: Object> DeserializeSeed<'de> for ObjectSeed<'_, T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<T, D::Error> {
        parser.deserialize_map(self)
    }
}

impl<'de, T: Object> Visitor<'de> for ObjectSeed<'_, T> {
    type Value = T;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a JSON object")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
        T::read(map, self.0)
    }
}

/// Check the decoded length before copying even a borrowed input into typed storage.
/// Escaped input can still use parser scratch space up to the document byte limit.
pub(crate) struct Text(pub usize);

impl<'de> DeserializeSeed<'de> for Text {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<String, D::Error> {
        parser.deserialize_str(self)
    }
}

impl Visitor<'_> for Text {
    type Value = String;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a bounded JSON string")
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<String, E> {
        if value.len() > self.0 {
            return Err(exceeded());
        }
        Ok(value.to_owned())
    }
}

/// Apply domain counts while decoding a typed array, before retaining any excess item.
pub(crate) struct Array<F>(pub usize, pub F);

impl<'de, F, S> DeserializeSeed<'de> for Array<F>
where
    F: Fn() -> S,
    S: DeserializeSeed<'de>,
{
    type Value = Vec<S::Value>;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<Self::Value, D::Error> {
        parser.deserialize_seq(self)
    }
}

impl<'de, F, S> Visitor<'de> for Array<F>
where
    F: Fn() -> S,
    S: DeserializeSeed<'de>,
{
    type Value = Vec<S::Value>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a bounded JSON array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut array: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while values.len() < self.0 {
            let Some(value) = array.next_element_seed(self.1())? else {
                return Ok(values);
            };
            values.push(value);
        }
        if array.next_element::<IgnoredAny>()?.is_some() {
            return Err(exceeded());
        }
        Ok(values)
    }
}
