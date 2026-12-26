//! Strict v1 objects. Reuse the account envelope and the shared JSON boundary (design
//! §§10.1 and 14.2). Check the parent revision and any required independent URL.

use std::{collections::BTreeSet, time::SystemTime};

use serde::de::MapAccess;
use zeroize::Zeroizing;

use crate::{
    DnsName, Limits, OrderDetails, OrderIntent, OrderStatus, RecordId, RoutingPolicy, Target,
    protocol::json::{self, Array, Object, Text},
    resume::{
        ID_CHARS, TEXT_BYTES,
        decode::{Header, matches_binary, required, text},
        utc,
    },
};

use super::{AuthorizationRecordFields, Kind, RecordVersion, ResumeError, children::DNS_01};

// RFC 1035 §2.3.4, RFC 8555 §8.4 and design §7.1. Leave room for the service label.
// Only order identifiers can include the two extra wildcard bytes.
const BASE_BYTES: usize = 237;
const NAME_BYTES: usize = 239;

type StoredText = Zeroizing<String>;

#[expect(
    clippy::too_many_arguments,
    reason = "the independent parent supplies the expected dialect"
)]
pub(super) fn read_for<T: Fields>(
    bytes: &[u8],
    kind: Kind,
    version: RecordVersion,
    parent: RecordVersion,
    trusted_url: Option<&Target>,
    routing: &RoutingPolicy,
    limits: &Limits,
    selection: impl Into<crate::RecordDialect>,
) -> Result<(SystemTime, T), ResumeError> {
    let cap = kind.limit(limits);
    if bytes.len() > cap {
        return Err(ResumeError::LimitExceeded);
    }
    let saved: Row<T> = json::decode(bytes, cap, limits).map_err(|_| ResumeError::InvalidRecord)?;
    let observed_at = saved
        .header
        .check(kind.tag(), version, routing.scope(), selection.into())?;
    if !matches_binary(&required(saved.parent_id)?, parent.id().as_bytes())
        || required(saved.parent_revision)? != parent.revision()
    {
        return Err(ResumeError::VersionMismatch);
    }
    // RFC 8555 §6.4 and design §3.1. Never adopt the resource URL from the document.
    match (trusted_url, saved.url) {
        (Some(url), Some(value)) if value.as_str() == url.as_str() => {}
        (None, None) => {}
        (Some(_), Some(_)) => return Err(ResumeError::BindingMismatch),
        _ => return Err(ResumeError::InvalidRecord),
    }
    Ok((observed_at, saved.fields))
}

#[derive(Default)]
struct Row<T> {
    header: Header,
    parent_id: Option<StoredText>,
    parent_revision: Option<u64>,
    url: Option<StoredText>,
    fields: T,
}

impl<T: Fields> Object for Row<T> {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut row = Self::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "parent_id" => row.parent_id = Some(text(&mut map, ID_CHARS)?),
                "parent_revision" => row.parent_revision = Some(map.next_value()?),
                "url" => row.url = Some(text(&mut map, limits.url_bytes())?),
                _ => row.fields.member(&mut row.header, &key, &mut map, limits)?,
            }
        }
        Ok(row)
    }
}

// The shared header rejects every unrecognized member. Each kind adds only its own fields.
// No nullable values, positional arrays, untyped JSON numbers or ignored extensions.
pub(super) trait Fields: Default {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error>;
}

#[derive(Default)]
pub(super) struct Request {
    intent: Option<StoredText>,
    creation_journal: Option<StoredText>,
    creation_attempt: Option<StoredText>,
    expected_names: Option<Zeroizing<Vec<String>>>,
    requested_profile: Option<StoredText>,
    #[cfg(feature = "mtc")]
    mtc_algorithm: Option<StoredText>,
    #[cfg(feature = "mtc")]
    mtc_formats: Option<Vec<String>>,
    replaces: Option<StoredText>,
}

impl Fields for Request {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        // Design §10.1, ACME Profiles draft 03 §§3–4 and RFC 9773 §5.
        match key {
            "intent" => self.intent = Some(text(map, ID_CHARS)?),
            "creation_journal" => self.creation_journal = Some(text(map, ID_CHARS)?),
            "creation_attempt" => self.creation_attempt = Some(text(map, ID_CHARS)?),
            "expected_names" => {
                let names =
                    map.next_value_seed(Array(limits.identifiers(), || Text(NAME_BYTES)))?;
                self.expected_names = Some(Zeroizing::new(names));
            }
            "requested_profile" => {
                self.requested_profile = Some(text(map, limits.profile_name_bytes())?);
            }
            #[cfg(feature = "mtc")]
            "mtc_algorithm" => self.mtc_algorithm = Some(text(map, TEXT_BYTES)?),
            #[cfg(feature = "mtc")]
            "mtc_formats" => {
                self.mtc_formats = Some(map.next_value_seed(Array(2, || Text(TEXT_BYTES)))?);
            }
            // RFC 9773 §4.1 and design §9.1. 64 and 20 octets encode to 86 and 27
            // unpadded characters, with a single period between them.
            "replaces" => self.replaces = Some(text(map, crate::ari::MAX_ID_CHARS)?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}

impl Request {
    pub(super) fn check(self, trusted: &OrderIntent) -> Result<(), ResumeError> {
        #[cfg(feature = "mtc")]
        match trusted.mtc() {
            None if self.mtc_algorithm.is_some() || self.mtc_formats.is_some() => {
                return Err(ResumeError::InvalidRecord);
            }
            Some(capability) => {
                if required(self.mtc_algorithm)?.as_str() != capability.algorithm_name()
                    || required(self.mtc_formats)? != capability.formats().media_types()
                {
                    return Err(ResumeError::BindingMismatch);
                }
            }
            None => {}
        }
        let creation = trusted.creation();
        let predecessor = self
            .replaces
            .as_ref()
            .map(|wire| crate::AriIdentifier::from_canonical(wire.as_str()))
            .transpose()
            .map_err(|_| ResumeError::InvalidRecord)?;
        if !matches_binary(&required(self.intent)?, trusted.operation().as_bytes())
            || !matches_binary(
                &required(self.creation_journal)?,
                creation.journal().as_bytes(),
            )
            || !matches_binary(
                &required(self.creation_attempt)?,
                creation.attempt().as_bytes(),
            )
            || self.requested_profile.as_ref().map(|value| value.as_str())
                != trusted.requested_profile()
            || predecessor.as_ref() != trusted.predecessor().map(crate::Predecessor::identifier)
        {
            return Err(ResumeError::BindingMismatch);
        }
        // RFC 8555 §§7.1.3 and 7.4. The trusted set is nonempty, canonical and distinct.
        // Equal length and inclusion of every trusted name also exclude duplicate entries.
        // Compare the decoded spelling directly so uppercase input cannot be normalized away.
        let names = required(self.expected_names)?;
        let saved: BTreeSet<_> = names.iter().map(String::as_str).collect();
        if names.len() != trusted.names().len()
            || trusted
                .names()
                .iter()
                .any(|name| !saved.contains(name.as_str()))
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Order {
    request: Request,
    status: Option<String>,
    finalize: Option<StoredText>,
    authorizations: Option<Zeroizing<Vec<String>>>,
    selected_profile: Option<String>,
    expires: Option<StoredText>,
    not_before: Option<StoredText>,
    not_after: Option<StoredText>,
    certificate: Option<StoredText>,
}

impl Fields for Order {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        // RFC 8555 §7.1.3 and design §10.1. The identifiers appear only in the request binding.
        match key {
            "status" => self.status = Some(map.next_value_seed(Text(TEXT_BYTES))?),
            "finalize" => self.finalize = Some(text(map, limits.url_bytes())?),
            "authorizations" => {
                let urls = map
                    .next_value_seed(Array(limits.authorizations(), || Text(limits.url_bytes())))?;
                self.authorizations = Some(Zeroizing::new(urls));
            }
            "selected_profile" => {
                self.selected_profile =
                    Some(map.next_value_seed(Text(limits.profile_name_bytes()))?);
            }
            "expires" => self.expires = Some(text(map, utc::MAX_BYTES)?),
            "not_before" => self.not_before = Some(text(map, utc::MAX_BYTES)?),
            "not_after" => self.not_after = Some(text(map, utc::MAX_BYTES)?),
            "certificate" => self.certificate = Some(text(map, limits.url_bytes())?),
            _ => self.request.member(header, key, map, limits)?,
        }
        Ok(())
    }
}

impl Order {
    pub(super) fn details(
        self,
        trusted: &OrderIntent,
        limits: &Limits,
    ) -> Result<OrderDetails, ResumeError> {
        self.request.check(trusted)?;
        let target = |url: &str| Target::parse(url, limits).map_err(|_| ResumeError::InvalidRecord);
        // Only v1 UTC timestamps may enter an order record. Wire offsets are handled at the
        // response boundary. The caller runs OrderDetails::check before exposing these fields.
        Ok(OrderDetails {
            status: OrderStatus::observed(required(self.status)?),
            finalize: target(&required(self.finalize)?)?,
            authorizations: required(self.authorizations)?
                .iter()
                .map(|url| target(url))
                .collect::<Result<_, _>>()?,
            profile: self.selected_profile,
            expires: instant(self.expires.as_ref())?,
            not_before: instant(self.not_before.as_ref())?,
            not_after: instant(self.not_after.as_ref())?,
            certificate: self
                .certificate
                .as_ref()
                .map(|url| target(url))
                .transpose()?,
        })
    }
}

fn instant(value: Option<&StoredText>) -> Result<Option<SystemTime>, ResumeError> {
    value.map(|time| utc::parse(time)).transpose()
}

#[derive(Default)]
pub(super) struct Authorization {
    base: Option<StoredText>,
    wildcard: Option<bool>,
    status: Option<StoredText>,
    expires: Option<StoredText>,
}

impl Fields for Authorization {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        // RFC 8555 §7.1.4 and design §10.1. In storage wildcard is always explicit.
        match key {
            "base" => self.base = Some(text(map, BASE_BYTES)?),
            "wildcard" => self.wildcard = Some(map.next_value()?),
            "status" => self.status = Some(text(map, TEXT_BYTES)?),
            "expires" => self.expires = Some(text(map, utc::MAX_BYTES)?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}

impl Authorization {
    pub(super) fn fields<'a>(
        &'a self,
        name: &'a DnsName,
    ) -> Result<AuthorizationRecordFields<'a>, ResumeError> {
        if required(self.base.as_ref())?.as_str() != name.base()
            || required(self.wildcard)? != name.is_wildcard()
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(AuthorizationRecordFields {
            name,
            status: required(self.status.as_ref())?,
            expires: instant(self.expires.as_ref())?,
        })
    }
}

#[derive(Default)]
pub(super) struct Challenge {
    kind: Option<StoredText>,
    status: Option<StoredText>,
}

impl Fields for Challenge {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        // RFC 8555 §§7.5.1 and 8.4. The token and every other challenge field are excluded.
        match key {
            "type" => self.kind = Some(text(map, TEXT_BYTES)?),
            "status" => self.status = Some(text(map, TEXT_BYTES)?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}

impl Challenge {
    pub(super) fn status(&self) -> Result<&str, ResumeError> {
        if required(self.kind.as_ref())?.as_str() != DNS_01 {
            return Err(ResumeError::Unsupported);
        }
        Ok(required(self.status.as_ref())?)
    }
}

#[derive(Default)]
pub(super) struct Certificate {
    issuance: Option<StoredText>,
    formats: Option<Vec<String>>,
}

impl Fields for Certificate {
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        header: &mut Header,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        // RFC 8555 §7.4.2 and MTC draft 09 §9.2. Check exact order against the parent.
        match key {
            "issuance" => self.issuance = Some(text(map, ID_CHARS)?),
            "formats" => self.formats = Some(map.next_value_seed(Array(2, || Text(TEXT_BYTES)))?),
            _ => header.member(key, map, limits)?,
        }
        Ok(())
    }
}

impl Certificate {
    pub(super) fn check(
        self,
        issuance: RecordId,
        expected: crate::Formats,
    ) -> Result<(), ResumeError> {
        if required(self.formats)? != expected.media_types() {
            return Err(ResumeError::Unsupported);
        }
        if !matches_binary(&required(self.issuance)?, issuance.as_bytes()) {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }
}
