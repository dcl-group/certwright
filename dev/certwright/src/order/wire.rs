//! RFC 8555 §§7.1.3 and 7.4. One complete order observation, including listed orders.
//! The operation checks bindings, routing, expiry and eligibility before acting on it.

use std::{collections::BTreeSet, fmt, time::SystemTime};

use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess};

use crate::{
    DnsName, DnsNames, FailureKind, Limits, Problem, Target,
    protocol::{
        json::{self, Array, Object, Text},
        timestamp, valid_profile_name,
    },
};

mod payload;

pub(crate) use payload::{creation, finalize};

// Design §10.1. Even an unknown status or an unrequested replacement echo must fit
// the stored text profile. An observed value grants no authority over a predecessor.
const TEXT_BYTES: usize = 256;

/// Keep validated names independent of optional echoes for the operation's conflict check.
pub(crate) struct Document {
    pub(crate) status: String,
    pub(crate) expires: Option<SystemTime>,
    pub(crate) not_before: Option<SystemTime>,
    pub(crate) not_after: Option<SystemTime>,
    pub(crate) identifiers: DnsNames,
    pub(crate) authorizations: Vec<Target>,
    pub(crate) finalize: Target,
    pub(crate) certificate: Option<Target>,
    pub(crate) profile: Option<String>,
    pub(crate) replaces: Option<String>,
    pub(crate) error: Option<Problem>,
}

impl Document {
    pub(crate) fn into_parts(
        self,
    ) -> (
        DnsNames,
        super::OrderDetails,
        Option<String>,
        Option<Problem>,
    ) {
        let details = super::OrderDetails {
            status: super::OrderStatus::observed(self.status),
            expires: self.expires,
            not_before: self.not_before,
            not_after: self.not_after,
            profile: self.profile,
            finalize: self.finalize,
            authorizations: self.authorizations,
            certificate: self.certificate,
        };
        (self.identifiers, details, self.replaces, self.error)
    }
}

impl fmt::Debug for Document {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Document").finish_non_exhaustive()
    }
}

pub(crate) fn decode(bytes: &[u8], limits: &Limits) -> Result<Document, FailureKind> {
    json::decode(bytes, limits.body_bytes(), limits)
}

impl Object for Document {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let (mut status, mut expires, mut not_before, mut not_after) = (None, None, None, None);
        let (mut identifiers, mut authorizations, mut finalize) = (None, None, None);
        let (mut certificate, mut profile, mut replaces, mut error) = (None, None, None, None);
        // RFC 8555 §7.1.3. The structural pass checked every decoded key and subtree.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "status" => status = Some(text(&mut map)?),
                "expires" => expires = Some(time(&mut map)?),
                "notBefore" => not_before = Some(time(&mut map)?),
                "notAfter" => not_after = Some(time(&mut map)?),
                "identifiers" => {
                    let names = map.next_value_seed(Array(limits.identifiers(), || {
                        json::object::<Identifier>(limits)
                    }))?;
                    identifiers = Some(
                        DnsNames::new(names.into_iter().map(|name| name.0), limits)
                            .map_err(|_| M::Error::custom("invalid order identifier set"))?,
                    );
                }
                "authorizations" => {
                    // Counts are independent of identifiers. Preserve the observed order
                    // and compare only exact decoded URL spellings (RFC 8555 §§6.4 and 7.4).
                    let urls =
                        map.next_value_seed(Array(limits.authorizations(), || Url(limits)))?;
                    let mut seen = BTreeSet::new();
                    if !urls.iter().all(|url| seen.insert(url.as_str())) {
                        return Err(M::Error::custom("duplicate authorization URL"));
                    }
                    authorizations = Some(urls);
                }
                "finalize" => finalize = Some(map.next_value_seed(Url(limits))?),
                "certificate" => certificate = Some(map.next_value_seed(Url(limits))?),
                // ACME Profiles draft 03 §4. Retain even a server-selected default exactly.
                "profile" => {
                    let max = limits.profile_name_bytes().min(limits.json_key_bytes());
                    let name = map.next_value_seed(Text(max))?;
                    if !valid_profile_name(&name, limits) {
                        return Err(M::Error::custom("invalid order profile"));
                    }
                    profile = Some(name);
                }
                // RFC 9773 §5. The operation compares any required echo independently.
                "replaces" => replaces = Some(text(&mut map)?),
                // RFC 8555 §§6.7 and 7.1.3. An embedded problem is diagnostic only.
                "error" => error = Some(map.next_value_seed(json::object::<Problem>(limits))?),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(status), Some(identifiers), Some(authorizations), Some(finalize)) =
            (status, identifiers, authorizations, finalize)
        else {
            return Err(M::Error::custom("missing required order field"));
        };
        // RFC 8555 §§7.1.3 and 7.4 and design §7.2. Preserve unknown states verbatim.
        if matches!(status.as_str(), "pending" | "valid") && expires.is_none() {
            return Err(M::Error::custom("missing order expiry"));
        }
        if status == "valid" && certificate.is_none() {
            return Err(M::Error::custom("missing issued certificate URL"));
        }
        // A malformed interval cannot upgrade a partial discrepancy to quarantine.
        if !super::details::valid_interval(not_before, not_after) {
            return Err(M::Error::custom("invalid order validity interval"));
        }
        Ok(Self {
            status,
            expires,
            not_before,
            not_after,
            identifiers,
            authorizations,
            finalize,
            certificate,
            profile,
            replaces,
            error,
        })
    }
}

struct Identifier(DnsName);

impl Object for Identifier {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        let (mut dns, mut value) = (false, None);
        // RFC 8555 §7.1.3 and design §7.1. The 237-byte base permits a two-byte wildcard.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "type" => dns = map.next_value_seed(Text("dns".len()))? == "dns",
                "value" => value = Some(map.next_value_seed(Text(239))?),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (true, Some(name)) = (dns, value) else {
            return Err(M::Error::custom("expected a DNS identifier"));
        };
        DnsName::parse(&name)
            .map(Self)
            .map_err(|_| M::Error::custom("invalid order name"))
    }
}

pub(crate) struct Url<'a>(pub(crate) &'a Limits);

impl<'de> DeserializeSeed<'de> for Url<'_> {
    type Value = Target;

    fn deserialize<D: Deserializer<'de>>(self, parser: D) -> Result<Target, D::Error> {
        let value = Text(self.0.url_bytes()).deserialize(parser)?;
        Target::parse(&value, self.0).map_err(|_| D::Error::custom("invalid order URL"))
    }
}

fn time<'de, M: MapAccess<'de>>(map: &mut M) -> Result<SystemTime, M::Error> {
    // RFC 3339 §5.6 and design §10.1. Include the longest fraction and numeric offset.
    timestamp(&map.next_value_seed(Text(35))?).map_err(M::Error::custom)
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= TEXT_BYTES && !value.chars().any(char::is_control)
}

fn text<'de, M: MapAccess<'de>>(map: &mut M) -> Result<String, M::Error> {
    let value = map.next_value_seed(Text(TEXT_BYTES))?;
    if !valid_text(&value) {
        return Err(M::Error::custom("invalid order text"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
