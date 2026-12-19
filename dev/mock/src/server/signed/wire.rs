//! Strict JSON objects (RFC 8259 §4). Decode member names before dispatch.
//! Each supported shape has a fixed number of fields and a fixed depth.
//! Never deserialize an untrusted object through a last-member-wins map.

use std::fmt;

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};

use crate::server::{
    Outcome,
    request::MAX_BODY,
    step::{Bytes, copy},
};

pub(super) fn parse<T: Fields>(raw: &[u8]) -> Result<T, Outcome> {
    serde_json::from_slice::<Object<T>>(raw)
        .map(|object| object.0)
        .map_err(|_| Outcome::Mismatch)
}

// The input has already passed the HTTP body limit. Hold decoded strings
// under the same wiping ownership, including those with JSON escapes.
pub(super) struct Text(pub(super) Bytes);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StringValue;
        impl Visitor<'_> for StringValue {
            type Value = Text;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded string")
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Text, E> {
                copy(value.as_bytes(), MAX_BODY)
                    .map(Text)
                    .map_err(|_| E::custom("string storage limit"))
            }
        }
        deserializer.deserialize_str(StringValue)
    }
}

pub(super) trait Fields: Default {
    fn read<'de, M: MapAccess<'de>>(&mut self, name: &[u8], map: &mut M) -> Result<(), M::Error>;
}

pub(super) struct Object<T>(pub(super) T);

impl<'de, T: Fields> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // deserialize_map excludes sequence representations of structures.
        deserializer.deserialize_map(Self(T::default()))
    }
}

impl<'de, T: Fields> Visitor<'de> for Object<T> {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a signed request object")
    }

    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<Self, M::Error> {
        while let Some(Text(name)) = map.next_key()? {
            self.0.read(&name, &mut map)?;
        }
        Ok(self)
    }
}

fn once<'de, T: Deserialize<'de>, M: MapAccess<'de>>(
    field: &mut Option<T>,
    map: &mut M,
) -> Result<(), M::Error> {
    if field.is_some() {
        return Err(M::Error::custom("duplicate member"));
    }
    *field = Some(map.next_value()?);
    Ok(())
}

// RFC 7515 §7.2.2 as restricted by RFC 8555 §6.2.
#[derive(Default)]
pub(super) struct Envelope {
    pub(super) protected: Option<Text>,
    pub(super) payload: Option<Text>,
    pub(super) signature: Option<Text>,
}

impl Fields for Envelope {
    fn read<'de, M: MapAccess<'de>>(&mut self, name: &[u8], map: &mut M) -> Result<(), M::Error> {
        match name {
            b"protected" => once(&mut self.protected, map),
            b"payload" => once(&mut self.payload, map),
            b"signature" => once(&mut self.signature, map),
            _ => Err(M::Error::custom("unexpected envelope member")),
        }
    }
}

// RFC 8555 §§6.2, 6.4, 6.5 and 7.3.4. The verifier requires different
// combinations for outer JWK, outer kid and inner MAC headers.
#[derive(Default)]
pub(super) struct Protected {
    pub(super) alg: Option<Text>,
    pub(super) url: Option<Text>,
    pub(super) nonce: Option<Text>,
    pub(super) kid: Option<Text>,
    pub(super) jwk: Option<Object<Jwk>>,
}

impl Fields for Protected {
    fn read<'de, M: MapAccess<'de>>(&mut self, name: &[u8], map: &mut M) -> Result<(), M::Error> {
        match name {
            b"alg" => once(&mut self.alg, map),
            b"url" => once(&mut self.url, map),
            b"nonce" => once(&mut self.nonce, map),
            b"kid" => once(&mut self.kid, map),
            b"jwk" => once(&mut self.jwk, map),
            _ => Err(M::Error::custom("unexpected protected member")),
        }
    }
}

// RFC 7518 §6.2.1 and RFC 7638 §3.2. Only public, required members.
#[derive(Default)]
pub(super) struct Jwk {
    pub(super) kty: Option<Text>,
    pub(super) crv: Option<Text>,
    pub(super) x: Option<Text>,
    pub(super) y: Option<Text>,
}

impl Fields for Jwk {
    fn read<'de, M: MapAccess<'de>>(&mut self, name: &[u8], map: &mut M) -> Result<(), M::Error> {
        match name {
            b"kty" => once(&mut self.kty, map),
            b"crv" => once(&mut self.crv, map),
            b"x" => once(&mut self.x, map),
            b"y" => once(&mut self.y, map),
            _ => Err(M::Error::custom("unexpected public key member")),
        }
    }
}

// RFC 8555 §§7.3 and 7.3.4. Only inspect the registration object when
// verifying EAB. The entire payload must also match the caller's bytes.
#[derive(Default)]
pub(super) struct Registration {
    pub(super) binding: Option<Object<Envelope>>,
    terms: Option<bool>,
    contacts: Option<Contacts>,
}

impl Fields for Registration {
    fn read<'de, M: MapAccess<'de>>(&mut self, name: &[u8], map: &mut M) -> Result<(), M::Error> {
        match name {
            b"externalAccountBinding" => once(&mut self.binding, map),
            b"termsOfServiceAgreed" => once(&mut self.terms, map),
            b"contact" => once(&mut self.contacts, map),
            _ => Err(M::Error::custom("unexpected registration member")),
        }
    }
}

struct Contacts;

impl<'de> Deserialize<'de> for Contacts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(Self)
    }
}

impl<'de> Visitor<'de> for Contacts {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded contact list")
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut values: S) -> Result<Self, S::Error> {
        // Local design §4.3 limits. Do not retain a second contact list.
        for index in 0..=16 {
            let Some(Text(value)) = values.next_element()? else {
                return Ok(self);
            };
            if index == 16 || value.len() > 2_048 {
                break;
            }
        }
        Err(S::Error::custom("contact limit"))
    }
}

impl std::ops::Deref for Text {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
