//! Strict, flat account projection. The common envelope and the account share one
//! structural check and one typed pass over the same immutable bytes (design §14.2).

use std::time::SystemTime;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::{Error, MapAccess};
use zeroize::Zeroizing;

use crate::{
    AccountReference, Limits, RoutingPolicy, Scope, Target,
    protocol::json::{self, Object, Text},
};

use super::{
    ACCOUNT, AccountRecord, FINGERPRINT_VERSION, HASH_CHARS, ID_CHARS, RecordDialect,
    RecordVersion, ResumeError, SCHEMA, TEXT_BYTES, utc,
};

pub(super) fn account(
    bytes: &[u8],
    expected: RecordVersion,
    trusted: &AccountReference,
    routing: &RoutingPolicy,
    limits: &Limits,
    dialect: RecordDialect,
) -> Result<AccountRecord, ResumeError> {
    if bytes.len() > limits.resume_bytes() {
        return Err(ResumeError::LimitExceeded);
    }
    let saved: Account = json::decode(bytes, limits.resume_bytes(), limits)
        .map_err(|_| ResumeError::InvalidRecord)?;
    let observed = saved
        .header
        .check(ACCOUNT, expected, routing.scope(), dialect)?;
    let fingerprint = trusted.claim().fingerprint();
    // Design §5.4. Never interpret a digest under a different inventory version.
    let version = required(saved.fingerprint_version)?;
    if version != FINGERPRINT_VERSION || version != fingerprint.version() {
        return Err(ResumeError::Unsupported);
    }
    if !matches_binary(&required(saved.fingerprint)?, fingerprint.as_bytes())
        || required(saved.url)?.as_str() != trusted.url().as_str()
    {
        return Err(ResumeError::BindingMismatch);
    }
    let orders = saved
        .orders
        .map(|url| Target::parse(&url, limits).map_err(|_| ResumeError::InvalidRecord))
        .transpose()?;
    // Keep only the independent reference, including its registry and any caller evidence.
    AccountRecord::checked(
        expected,
        trusted,
        observed,
        required(saved.status)?,
        orders,
        routing,
        limits,
        dialect,
    )
}

pub(super) fn required<T>(field: Option<T>) -> Result<T, ResumeError> {
    field.ok_or(ResumeError::InvalidRecord)
}

// Encode the independently trusted bytes. Exact equality checks both identity and canonical
// spelling, including unused pad bits, without importing an ID or digest from the document.
pub(super) fn matches_binary(saved: &str, trusted: &[u8]) -> bool {
    let mut buffer = Zeroizing::new([0; HASH_CHARS]);
    Base64UrlUnpadded::encode(trusted, &mut *buffer).is_ok_and(|text| text == saved)
}

pub(super) fn text<'de, M: MapAccess<'de>>(
    map: &mut M,
    limit: usize,
) -> Result<Zeroizing<String>, M::Error> {
    map.next_value_seed(Text(limit)).map(Zeroizing::new)
}

#[derive(Default)]
pub(super) struct Header {
    schema: Option<u8>,
    kind: Option<Zeroizing<String>>,
    id: Option<Zeroizing<String>>,
    revision: Option<u64>,
    scope: Option<Zeroizing<String>>,
    generation: Option<u64>,
    directory: Option<Zeroizing<String>>,
    dialect: Option<Zeroizing<String>>,
    observed_at: Option<Zeroizing<String>>,
}

impl Header {
    pub(super) fn member<'de, M: MapAccess<'de>>(
        &mut self,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        // Design §10.1 and RFC 8259 §6. Read unsigned fields directly from the parser.
        // An intermediate JSON value can change number handling under feature unification.
        match key {
            "schema" => self.schema = Some(map.next_value()?),
            "kind" => self.kind = Some(text(map, TEXT_BYTES)?),
            "id" => self.id = Some(text(map, ID_CHARS)?),
            "revision" => self.revision = Some(map.next_value()?),
            "scope" => self.scope = Some(text(map, ID_CHARS)?),
            "generation" => self.generation = Some(map.next_value()?),
            "directory" => self.directory = Some(text(map, limits.directory_url_bytes())?),
            "dialect" => self.dialect = Some(text(map, TEXT_BYTES)?),
            "observed_at" => self.observed_at = Some(text(map, utc::MAX_BYTES)?),
            _ => return Err(M::Error::custom("unexpected resume field")),
        }
        Ok(())
    }

    pub(super) fn check(
        self,
        kind: &str,
        expected: RecordVersion,
        scope: &Scope,
        dialect: RecordDialect,
    ) -> Result<SystemTime, ResumeError> {
        if required(self.schema)? != SCHEMA
            || required(self.kind)?.as_str() != kind
            || required(self.dialect)?.as_str() != dialect.as_str()
        {
            return Err(ResumeError::Unsupported);
        }
        if !matches_binary(&required(self.id)?, expected.id().as_bytes())
            || required(self.revision)? != expected.revision()
        {
            return Err(ResumeError::VersionMismatch);
        }
        if !matches_binary(&required(self.scope)?, scope.provider().as_bytes())
            || required(self.generation)? != scope.generation()
            || required(self.directory)?.as_str() != scope.directory().as_str()
        {
            return Err(ResumeError::BindingMismatch);
        }
        utc::parse(&required(self.observed_at)?)
    }
}

#[derive(Default)]
struct Account {
    header: Header,
    url: Option<Zeroizing<String>>,
    fingerprint_version: Option<u8>,
    fingerprint: Option<Zeroizing<String>>,
    orders: Option<Zeroizing<String>>,
    status: Option<Zeroizing<String>>,
}

impl Object for Account {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut saved = Self::default();
        // RFC 8555 §7.1.2 and design §10.1. Only orders may be absent. A present null
        // never supplies a value, and no root accepts parent fields or extensions.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "url" => saved.url = Some(text(&mut map, limits.url_bytes())?),
                "fingerprint_version" => saved.fingerprint_version = Some(map.next_value()?),
                "fingerprint" => saved.fingerprint = Some(text(&mut map, HASH_CHARS)?),
                "orders" => saved.orders = Some(text(&mut map, limits.url_bytes())?),
                "status" => saved.status = Some(text(&mut map, TEXT_BYTES)?),
                _ => saved.header.member(&key, &mut map, limits)?,
            }
        }
        Ok(saved)
    }
}
