//! Directory discovery (RFC 8555 §7.1.1, RFC 9773 §3 and ACME Profiles draft 03 §3).

use iri_string::types::UriStr;
use serde::de::{Error, IgnoredAny, MapAccess};

use crate::{FailureKind, Limits, Purpose, RoutingPolicy, Target};

use super::{
    DisplayReference,
    json::{self, Array, Object, Text},
};

/// A checked directory observation. Its snapshot supplies the scope, time and revision.
///
/// The caller must separately authorize each operation. Unsupported endpoints, terms,
/// profile descriptions and unknown capabilities never select a request target.
pub struct DirectoryData {
    endpoints: Endpoints,
    key_change: Option<Target>,
    new_authz: Option<Target>,
    meta: Metadata,
    unknown: Vec<String>,
}

redacted!(DirectoryData);

// Only executable endpoints define the revision. Keep both presence and exact spelling.
#[derive(Eq, PartialEq)]
struct Endpoints {
    nonce: Target,
    account: Target,
    order: Target,
    revoke: Option<Target>,
    renewal: Option<Target>,
}

#[derive(Default)]
struct Metadata {
    terms: Option<DisplayReference>,
    website: Option<DisplayReference>,
    external_account_required: bool,
    caa_identities: Vec<String>,
    profiles: Profiles,
    unknown: Vec<String>,
}

#[derive(Default)]
struct Profiles(Vec<Profile>);

/// One advertised profile and its inert, untrusted description (ACME Profiles draft 03 §3).
pub struct Profile {
    name: String,
    descriptor: String,
    legacy: bool,
}

redacted!(Profile);

impl Profile {
    /// Exact decoded identifier. Compare without trimming, case folding or normalization.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Untrusted text, potentially a data URL. Never fetch or render it automatically.
    #[must_use]
    pub fn descriptor(&self) -> &str {
        &self.descriptor
    }

    /// Whether the descriptor used the local plain-text compatibility exception.
    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        self.legacy
    }
}

impl DirectoryData {
    pub(crate) fn same_endpoints(&self, other: &Self) -> bool {
        self.endpoints == other.endpoints
    }

    /// The advertised replay nonce endpoint (RFC 8555 §7.2).
    #[must_use]
    pub fn new_nonce(&self) -> &Target {
        &self.endpoints.nonce
    }

    /// The account creation and lookup endpoint (RFC 8555 §7.3).
    #[must_use]
    pub fn new_account(&self) -> &Target {
        &self.endpoints.account
    }

    /// The order creation endpoint (RFC 8555 §7.4).
    #[must_use]
    pub fn new_order(&self) -> &Target {
        &self.endpoints.order
    }

    /// The revocation endpoint, if advertised (RFC 8555 §7.6).
    #[must_use]
    pub fn revoke_cert(&self) -> Option<&Target> {
        self.endpoints.revoke.as_ref()
    }

    /// The exact renewal information base, including any trailing slash (RFC 9773 §4.1).
    #[must_use]
    pub fn renewal_info(&self) -> Option<&Target> {
        self.endpoints.renewal.as_ref()
    }

    /// Whether the directory omits the RFC 8555 §7.1.1 key change resource.
    ///
    /// This deviation does not prevent discovery. Account key rollover is unsupported.
    #[must_use]
    pub const fn missing_key_change(&self) -> bool {
        self.key_change.is_none()
    }

    /// The unsupported key change URL, if present. No routing grant was requested.
    #[must_use]
    pub fn unsupported_key_change(&self) -> Option<&str> {
        self.key_change.as_ref().map(Target::as_str)
    }

    /// The unsupported preauthorization URL, if present. No routing grant was requested.
    #[must_use]
    pub fn unsupported_new_authz(&self) -> Option<&str> {
        self.new_authz.as_ref().map(Target::as_str)
    }

    /// Advertised terms, including any inert reference. Discovery never records consent.
    #[must_use]
    pub fn terms_of_service(&self) -> Option<&DisplayReference> {
        self.meta.terms.as_ref()
    }

    /// Advertised website, including any inert reference.
    #[must_use]
    pub fn website(&self) -> Option<&DisplayReference> {
        self.meta.website.as_ref()
    }

    /// Whether the directory explicitly requires external account binding.
    #[must_use]
    pub const fn external_account_required(&self) -> bool {
        self.meta.external_account_required
    }

    /// Advertised CAA issuer domain names in their original ASCII spelling.
    #[must_use]
    pub fn caa_identities(&self) -> &[String] {
        &self.meta.caa_identities
    }

    /// The advertised profiles, in document order.
    #[must_use]
    pub fn profiles(&self) -> &[Profile] {
        &self.meta.profiles.0
    }

    /// Untrusted names of unknown directory members. Their values were discarded.
    #[must_use]
    pub fn unknown_capabilities(&self) -> &[String] {
        &self.unknown
    }

    /// Untrusted names of unknown metadata members. Their values were discarded.
    #[must_use]
    pub fn unknown_metadata(&self) -> &[String] {
        &self.meta.unknown
    }
}

pub(crate) fn directory(
    bytes: &[u8],
    routing: &RoutingPolicy,
    limits: &Limits,
) -> Result<DirectoryData, FailureKind> {
    let data: DirectoryData = json::decode(bytes, limits.directory_body_bytes(), limits)?;
    let endpoints = [
        (Purpose::NewNonce, Some(data.new_nonce())),
        (Purpose::NewAccount, Some(data.new_account())),
        (Purpose::NewOrder, Some(data.new_order())),
        (Purpose::RevokeCert, data.revoke_cert()),
        (Purpose::RenewalInfo, data.renewal_info()),
    ];
    for (purpose, endpoint) in endpoints {
        if let Some(target) = endpoint {
            routing
                .authorize(purpose, target, limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
        }
    }
    Ok(data)
}

// RFC 9773 §§3 and 4.1. The certificate ID is appended to the path. Reject
// even a trailing empty query. Target parsing already excludes fragments.
pub(crate) fn valid_renewal_target(target: &Target) -> bool {
    !target.as_str().contains('?')
}

fn endpoint<'de, M: MapAccess<'de>>(map: &mut M, limits: &Limits) -> Result<Target, M::Error> {
    Target::parse(&map.next_value_seed(Text(limits.url_bytes()))?, limits)
        .map_err(|_| M::Error::custom("invalid endpoint"))
}

impl Object for DirectoryData {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let (mut nonce, mut account, mut order) = (None, None, None);
        let (mut revoke, mut renewal, mut key_change, mut new_authz) = (None, None, None, None);
        let mut meta = Metadata::default();
        let mut unknown = Vec::new();
        // RFC 8555 §§7.1–7.1.1. Unknown members cannot supply a missing capability.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "newNonce" => nonce = Some(endpoint(&mut map, limits)?),
                "newAccount" => account = Some(endpoint(&mut map, limits)?),
                "newOrder" => order = Some(endpoint(&mut map, limits)?),
                "revokeCert" => revoke = Some(endpoint(&mut map, limits)?),
                "keyChange" => key_change = Some(endpoint(&mut map, limits)?),
                "newAuthz" => new_authz = Some(endpoint(&mut map, limits)?),
                // RFC 9773 §§3 and 4.1 concatenate a path suffix to the exact base.
                "renewalInfo" => {
                    let base = endpoint(&mut map, limits)?;
                    if !valid_renewal_target(&base) {
                        return Err(M::Error::custom("invalid renewal base"));
                    }
                    renewal = Some(base);
                }
                "meta" => meta = map.next_value_seed(json::object(limits))?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    unknown.push(key);
                }
            }
        }
        let (Some(nonce), Some(account), Some(order)) = (nonce, account, order) else {
            return Err(M::Error::custom("missing mandatory endpoint"));
        };
        if nonce == account || nonce == order || account == order {
            return Err(M::Error::custom("duplicate mandatory endpoint"));
        }
        Ok(Self {
            endpoints: Endpoints {
                nonce,
                account,
                order,
                revoke,
                renewal,
            },
            key_change,
            new_authz,
            meta,
            unknown,
        })
    }
}

impl Object for Metadata {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut meta = Self::default();
        // RFC 8555 §7.1.1. A supplied null is not an omitted field.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "termsOfService" | "website" => {
                    let reference = DisplayReference::new(
                        map.next_value_seed(Text(limits.url_bytes()))?,
                        limits,
                    )
                    .map_err(|_| M::Error::custom("oversized display reference"))?;
                    if key == "website" {
                        meta.website = Some(reference);
                    } else {
                        meta.terms = Some(reference);
                    }
                }
                "externalAccountRequired" => meta.external_account_required = map.next_value()?,
                "caaIdentities" => {
                    meta.caa_identities = map
                        .next_value_seed(Array(limits.caa_identities(), || {
                            Text(MAX_ISSUER_NAME)
                        }))?;
                    if !meta.caa_identities.iter().all(|name| caa_identity(name)) {
                        return Err(M::Error::custom("invalid CAA identity"));
                    }
                }
                // ACME Profiles draft 03 §3.
                "profiles" => meta.profiles = map.next_value_seed(json::object(limits))?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    meta.unknown.push(key);
                }
            }
        }
        Ok(meta)
    }
}

// RFC 8555 §7.1.1 requires exact ASCII issuer hostnames. RFC 8659 §4.2 and RFC 1035
// §2.3.4 constrain issuer labels and their total DNS wire length.
const MAX_ISSUER_NAME: usize = 253;

fn caa_identity(name: &str) -> bool {
    name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

// ACME Profiles draft 03 §§3–4 leaves the size unspecified. Design §§4.3 and 6.1
// apply both per-name ceilings to the decoded spelling at every boundary.
pub(crate) fn valid_profile_name(name: &str, limits: &Limits) -> bool {
    !name.is_empty()
        && name.len() <= limits.profile_name_bytes().min(limits.json_key_bytes())
        && !name.chars().any(char::is_control)
}

impl Object for Profiles {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut profiles = Vec::new();
        while let Some(name) = map.next_key_seed(Text(limits.profile_name_bytes()))? {
            // Local name profile (design §6.1), in addition to the generic JSON key budget.
            if profiles.len() >= limits.profiles() || !valid_profile_name(&name, limits) {
                return Err(M::Error::custom("invalid profile list or name"));
            }
            let descriptor = map.next_value_seed(Text(limits.profile_descriptor_bytes()))?;
            // ACME Profiles draft 03 §3 includes data URLs and fragment-bearing descriptions.
            let legacy = UriStr::new(&descriptor).is_err();
            profiles.push(Profile {
                name,
                descriptor,
                legacy,
            });
        }
        Ok(Self(profiles))
    }
}
