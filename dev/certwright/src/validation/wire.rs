//! Bounded authorization and challenge observations (RFC 8555 §§7.1.4–7.1.6 and 8).
//! The caller checks order membership, current status, expiry and permission to use a target.

use std::{fmt, time::SystemTime};

use serde::de::{Error, IgnoredAny, MapAccess};
use zeroize::Zeroizing;

use crate::{
    DnsName, FailureKind, Limits, Problem, Target,
    protocol::{
        json::{self, Array, Object, Text},
        timestamp,
    },
};

use self::token::Token;

mod token;

// RFC 8555 §§7.1.4, 8 and 8.4. Compare decoded field values without case folding.
const VALID: &str = "valid";
const DNS_01: &str = "dns-01";

pub(crate) struct Authorization {
    pub(crate) status: String,
    pub(crate) name: DnsName,
    pub(crate) expires: Option<SystemTime>,
    pub(crate) challenges: Vec<Challenge>,
}

pub(crate) struct Challenge {
    pub(crate) kind: String,
    pub(crate) url: Target,
    pub(crate) status: String,
    pub(crate) token: Option<Zeroizing<String>>,
    pub(crate) validated: Option<SystemTime>,
    pub(crate) error: Option<Problem>,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Authorization").finish_non_exhaustive()
    }
}

impl fmt::Debug for Challenge {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Challenge").finish_non_exhaustive()
    }
}

pub(crate) fn authorization(bytes: &[u8], limits: &Limits) -> Result<Authorization, FailureKind> {
    json::decode(bytes, limits.body_bytes(), limits)
}

pub(crate) fn challenge(bytes: &[u8], limits: &Limits) -> Result<Challenge, FailureKind> {
    json::decode(bytes, limits.body_bytes(), limits)
}

/// Identify one DNS-01 observation, including a failed one. Never choose by status or
/// substitute another challenge. A shared URL would also leave the response target ambiguous.
pub(super) fn dns_index(authorization: &Authorization) -> Result<usize, FailureKind> {
    // RFC 8555 §§7.5.1 and 8.4. The single-choice policy is local (design §7.2).
    let mut choices = authorization
        .challenges
        .iter()
        .enumerate()
        .filter(|(_, c)| c.kind == DNS_01);
    let (index, selected) = choices.next().ok_or(FailureKind::Unsupported)?;
    if choices.next().is_some()
        || authorization
            .challenges
            .iter()
            .any(|c| c.kind != DNS_01 && c.url == selected.url)
    {
        return Err(FailureKind::InvalidResponse);
    }
    Ok(index)
}

fn text<'de, M: MapAccess<'de>>(map: &mut M) -> Result<String, M::Error> {
    // Design §10.1 bounds observed status and type strings, even for unknown values.
    let value = map.next_value_seed(Text(256))?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(M::Error::custom("invalid ACME status or type"));
    }
    Ok(value)
}

fn time<'de, M: MapAccess<'de>>(map: &mut M) -> Result<SystemTime, M::Error> {
    // RFC 3339 §5.6 and design §10.1. At most 19 bytes, a dot and nine digits, and ±HH:MM.
    let value = map.next_value_seed(Text(35))?;
    timestamp(&value).map_err(|_| M::Error::custom("invalid ACME timestamp"))
}

struct Base(String);

impl Object for Base {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        let (mut kind, mut value) = (None, None);
        // RFC 8555 §7.1.4. The base must fit the DNS-01 owner (RFC 1035 §2.3.4, design §7.1).
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "type" => kind = Some(text(&mut map)?),
                "value" => value = Some(map.next_value_seed(Text(237))?),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some("dns"), Some(value)) = (kind.as_deref(), value) else {
            return Err(M::Error::custom("missing or unsupported DNS identifier"));
        };
        if value.contains('*') {
            return Err(M::Error::custom(
                "unexpected wildcard in authorization base",
            ));
        }
        Ok(Self(value))
    }
}

impl Object for Authorization {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let (mut status, mut base, mut expires, mut challenges) = (None, None, None, None);
        // RFC 8555 §7.1.4, erratum 6364. Absent and false both identify an ordinary name.
        let mut wildcard = false;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "identifier" => base = Some(map.next_value_seed(json::object(limits))?),
                "wildcard" => wildcard = map.next_value::<bool>()?,
                "status" => status = Some(text(&mut map)?),
                "expires" => expires = Some(time(&mut map)?),
                "challenges" => {
                    challenges =
                        Some(map.next_value_seed(Array(limits.challenges(), || {
                            json::object(limits)
                        }))?);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(status), Some(Base(mut name)), Some(challenges)) = (status, base, challenges)
        else {
            return Err(M::Error::custom("incomplete authorization"));
        };
        if status == VALID && expires.is_none() {
            return Err(M::Error::custom("missing authorization expiry"));
        }
        if wildcard {
            name.insert_str(0, "*.");
        }
        let name = DnsName::parse(&name).map_err(|_| M::Error::custom("invalid DNS identifier"))?;
        Ok(Self {
            status,
            name,
            expires,
            challenges,
        })
    }
}

impl Object for Challenge {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let (mut kind, mut url, mut status) = (None, None, None);
        let (mut token, mut validated, mut error) = (None, None, None);
        // RFC 8555 §§7.5 and 8, erratum 8883. Require the common fields on every challenge.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "type" => kind = Some(text(&mut map)?),
                "url" => {
                    let value = map.next_value_seed(Text(limits.url_bytes()))?;
                    url = Some(
                        Target::parse(&value, limits)
                            .map_err(|_| M::Error::custom("invalid challenge URL"))?,
                    );
                }
                "status" => status = Some(text(&mut map)?),
                "token" => token = map.next_value_seed(Token(limits))?,
                "validated" => validated = Some(time(&mut map)?),
                // RFC 8555 §§6.7 and 8.2. A nested problem is never an exchange decision.
                "error" => error = Some(map.next_value_seed(json::object::<Problem>(limits))?),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(kind), Some(url), Some(status)) = (kind, url, status) else {
            return Err(M::Error::custom("incomplete challenge"));
        };
        if status == VALID && validated.is_none() {
            return Err(M::Error::custom("missing challenge validation time"));
        }
        // RFC 8555 §8, erratum 5732. Processing can carry a failed validation attempt.
        if error.is_some() && !matches!(status.as_str(), "processing" | "invalid") {
            return Err(M::Error::custom("inconsistent challenge error"));
        }
        // The token grammar belongs only to DNS-01 (RFC 8555 §8.4).
        if kind != DNS_01 {
            token = None;
        } else if token.is_none() {
            return Err(M::Error::custom("missing or invalid DNS-01 token"));
        }
        Ok(Self {
            kind,
            url,
            status,
            token,
            validated,
            error,
        })
    }
}

#[cfg(test)]
mod tests;
