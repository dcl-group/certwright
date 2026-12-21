//! RFC 8555 sections 6.6, 6.7.1 and 7.1.1, RFC 7807 §3.1 and design sections 3.2 and 6.1.
//! Inspect accepted documents through the public result and a separate JSON value tree.
//! Both use Serde for syntax. The tree alone cannot detect repeated member names.

use std::collections::BTreeSet;

use certwright::{DirectoryData, DisplayReference, FailureKind, Problem, Target};
use iri_string::types::{UriReferenceStr, UriStr};
use serde_json::{Map, Value};

use crate::{limits, sample};

type Object = Map<String, Value>;

fn text<'a>(fields: &'a Object, key: &str) -> Option<&'a str> {
    fields.get(key).map(|v| v.as_str().unwrap())
}

// Avoid printing decoded fields in failure messages.
#[track_caller]
pub(crate) fn exact(actual: Option<&str>, expected: Option<&str>) {
    assert!(actual == expected, "different decoded text or presence");
}

fn display(value: Option<&DisplayReference>, expected: Option<&str>) {
    exact(value.map(DisplayReference::as_str), expected);
    if let Some(value) = value {
        let wire = value.as_str();
        assert!(wire.len() <= 8192);
        let displayable = Target::parse(wire, &limits()).is_ok();
        exact(value.display_url(), displayable.then_some(wire));
    }
}

fn unknown(names: &[String], object: &Object, known: &[&str]) {
    let extra: BTreeSet<_> = object
        .keys()
        .filter(|s| !known.contains(&s.as_str()))
        .collect();
    assert_eq!(names.len(), extra.len());
    assert!(names.iter().all(|n| n.len() <= 1024));
    assert!(names.iter().collect::<BTreeSet<_>>().into_iter().eq(extra));
}

fn metadata(data: &DirectoryData, fields: &Object) {
    display(data.terms_of_service(), text(fields, "termsOfService"));
    display(data.website(), text(fields, "website"));
    assert_eq!(
        data.external_account_required(),
        fields
            .get("externalAccountRequired")
            .is_some_and(|v| v.as_bool().unwrap())
    );
    // RFC 8659 §4.2 and RFC 1035 §2.3.4. CAA names retain the original case and ordering.
    let caa = fields
        .get("caaIdentities")
        .map_or(&[][..], |v| v.as_array().unwrap().as_slice());
    assert!(caa.len() <= 128);
    assert_eq!(data.caa_identities().len(), caa.len());
    for (name, value) in data.caa_identities().iter().zip(caa) {
        exact(value.as_str(), Some(name.as_str()));
        assert!(name.len() <= 253);
        for label in name.split('.') {
            assert!((1..=63).contains(&label.len()));
            assert!(!label.starts_with('-') && !label.ends_with('-'));
            assert!(
                label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            );
        }
    }

    // ACME Profiles draft 03 §3. Exact names are decoded, never normalized.
    let empty = Object::new();
    let profiles = fields
        .get("profiles")
        .map_or(&empty, |v| v.as_object().unwrap());
    assert_eq!(profiles.len(), data.profiles().len());
    assert!(profiles.len() <= 128);
    let mut keys = BTreeSet::new();
    for profile in data.profiles() {
        let name = profile.name();
        let description = profile.descriptor();
        assert!(keys.insert(name) && (1..=256).contains(&name.len()));
        assert!(!name.chars().any(char::is_control));
        assert!(description.len() <= 4096);
        exact(text(profiles, name), Some(description));
        assert_eq!(profile.is_legacy(), UriStr::new(description).is_err());
    }
    unknown(
        data.unknown_metadata(),
        fields,
        &[
            "termsOfService",
            "website",
            "externalAccountRequired",
            "caaIdentities",
            "profiles",
        ],
    );
}

fn directory(data: &DirectoryData, source: &Object) {
    let required = [data.new_nonce(), data.new_account(), data.new_order()];
    let spellings: BTreeSet<_> = required.map(Target::as_str).into_iter().collect();
    assert_eq!(spellings.len(), 3);
    for (name, endpoint) in [
        ("newNonce", Some(data.new_nonce())),
        ("newAccount", Some(data.new_account())),
        ("newOrder", Some(data.new_order())),
        ("revokeCert", data.revoke_cert()),
        ("renewalInfo", data.renewal_info()),
    ] {
        exact(endpoint.map(Target::as_str), text(source, name));
        if let Some(target) = endpoint {
            assert!(target.as_str().len() <= 8192);
            assert!(target.host().eq_ignore_ascii_case("ca.example"));
            assert_eq!(target.port(), 443);
        }
    }
    // RFC 9773 §4.1. The suffix is appended to the exact renewal base.
    assert!(
        data.renewal_info()
            .is_none_or(|t| !t.as_str().contains('?'))
    );
    assert_eq!(data.missing_key_change(), !source.contains_key("keyChange"));
    for (key, value) in [
        ("keyChange", data.unsupported_key_change()),
        ("newAuthz", data.unsupported_new_authz()),
    ] {
        exact(value, text(source, key));
        if let Some(raw) = value {
            assert!(raw.len() <= 8192 && Target::parse(raw, &limits()).is_ok());
        }
    }
    let empty = Object::new();
    metadata(
        data,
        source
            .get("meta")
            .map_or(&empty, |v| v.as_object().unwrap()),
    );
    unknown(
        data.unknown_capabilities(),
        source,
        &[
            "newNonce",
            "newAccount",
            "newOrder",
            "revokeCert",
            "renewalInfo",
            "keyChange",
            "newAuthz",
            "meta",
        ],
    );
}

fn details(
    source: &Object,
    kind: &str,
    status: Option<u16>,
    title: Option<&str>,
    detail: Option<&str>,
    instance: Option<&DisplayReference>,
) {
    exact(text(source, "type"), Some(kind));
    assert!((1..=2048).contains(&kind.len()) && UriReferenceStr::new(kind).is_ok());
    assert!(title == text(source, "title") && title.is_none_or(|s| s.len() <= 1024));
    assert!(detail == text(source, "detail") && detail.is_none_or(|s| s.len() <= 4096));
    let expected = source.get("status").map(|v| v.as_u64().unwrap());
    assert_eq!(status.map(u64::from), expected);
    assert!(status.is_none_or(|v| (100..=599).contains(&v)));
    display(instance, text(source, "instance"));
}

// RFC 8555 §§6.7 and 6.7.1. Use the independent tree's exact type, including for children.
fn category(source: &Object) -> certwright::ValidationProblemKind {
    use certwright::ValidationProblemKind as Kind;
    match text(source, "type")
        .unwrap()
        .strip_prefix("urn:ietf:params:acme:error:")
    {
        Some("caa") => Kind::Caa,
        Some("connection") => Kind::Connection,
        Some("dns") => Kind::Dns,
        Some("incorrectResponse") => Kind::IncorrectResponse,
        Some("rejectedIdentifier") => Kind::RejectedIdentifier,
        Some("tls") => Kind::Tls,
        Some("unauthorized") => Kind::Unauthorized,
        _ => Kind::Other,
    }
}

pub(crate) fn problem(problem: &Problem, source: &Object) -> bool {
    assert!(!source.contains_key("identifier"));
    assert_eq!(problem.validation_kind(), category(source));
    details(
        source,
        problem.problem_type(),
        problem.status(),
        problem.title(),
        problem.detail(),
        problem.instance(),
    );
    let nested = source
        .get("subproblems")
        .map_or(&[][..], |v| v.as_array().unwrap().as_slice());
    assert!(nested.len() <= 64);
    assert_eq!(nested.len(), problem.subproblems().len());
    for (raw, child) in nested.iter().zip(problem.subproblems()) {
        let fields = raw.as_object().unwrap();
        assert!(!fields.contains_key("subproblems"));
        assert_eq!(child.validation_kind(), category(fields));
        details(
            fields,
            child.problem_type(),
            child.status(),
            child.title(),
            child.detail(),
            child.instance(),
        );
        assert_eq!(
            child.identifier().is_some(),
            fields.contains_key("identifier")
        );
        if let Some(id) = child.identifier() {
            let item = fields["identifier"].as_object().unwrap();
            assert!(!id.kind().is_empty() && !id.value().is_empty());
            exact(text(item, "type"), Some(id.kind()));
            exact(text(item, "value"), Some(id.value()));
        }
    }
    // The top-level type and HTTP status alone authorize the rate-limit observation.
    let agrees = problem.status().is_none_or(|code| code == 403);
    let limited = agrees && problem.problem_type() == "urn:ietf:params:acme:error:rateLimited";
    assert_eq!(problem.status_matches(403), agrees);
    assert_eq!(problem.is_rate_limited(403), limited);
    limited
}

/// Check the same bytes as a directory and an error, comparing every exposed field with the input.
///
/// # Panics
///
/// Reports inconsistent decoded observations, invalid attribution or a limit violation.
pub fn json(input: &[u8]) {
    let success = sample(200, &[("Content-Type", b"application/json")], input);
    let failed = sample(403, &[("Content-Type", b"application/problem+json")], input)
        .outcome
        .unwrap_err();
    if input.len() > 65_536 || str::from_utf8(input).is_err() {
        assert!(success.outcome.is_err() && failed.problem.is_none());
    }
    let attempt = failed.evidence.decisive_attempt().unwrap();
    if success.outcome.is_err() && failed.problem.is_none() {
        assert!(!attempt.body_limit_recorded);
        return;
    }
    // Only materialize the reference tree for an accepted, structurally bounded input.
    // The two public exchanges measure their own allocation before this separate comparison.
    let tree: Value = serde_json::from_slice(input).unwrap();
    let root = tree.as_object().unwrap();
    if let Ok(value) = success.outcome {
        directory(value.value.data(), root);
    }
    if let Some(remote) = failed.problem {
        let limited = problem(&remote, root);
        assert_eq!(attempt.body_limit_recorded, limited);
        assert_eq!(
            failed.kind,
            if limited {
                FailureKind::RateLimited
            } else {
                FailureKind::Acme
            }
        );
    } else {
        assert!(!attempt.body_limit_recorded);
    }
}

#[cfg(test)]
mod tests {
    use super::{json, sample};
    use crate::DIRECTORY;

    #[test]
    fn exact_metadata_and_optional_capabilities_survive_decoding() {
        // RFC 8555 §7.1.1, Profiles draft 03 §3 and RFC 9773 §4.1.
        let input = br#"{
            "newNonce":"https://ca.example/n","newAccount":"https://ca.example/a",
            "newOrder":"https://ca.example/o","revokeCert":"https://ca.example/r",
            "renewalInfo":"https://ca.example/i/","newAuthz":"https://else.example/z",
            "keyChange":"https://else.example/k","unrecognized":42,
            "meta":{"termsOfService":"https://terms.example/","website":"opaque text",
            "externalAccountRequired":true,"caaIdentities":["Ca.Example","issuer.example"],
            "profiles":{"second":"data:,desc","f\u0069rst":"legacy text"},"extra":false}
        }"#;
        json(input);
        json(DIRECTORY);
        let response = sample(200, &[("Content-Type", b"application/json")], input)
            .outcome
            .unwrap();
        let profiles = response.value.data().profiles();
        assert_eq!(profiles[0].name(), "second");
        assert_eq!(profiles[1].name(), "first");
        assert!(!profiles[0].is_legacy() && profiles[1].is_legacy());
        assert!(response.value.data().external_account_required());
    }

    #[test]
    fn subproblem_identity_is_exact_and_cannot_supply_a_top_level_hold() {
        // RFC 8555 sections 6.6–6.7.1 and RFC 7807 §3.1. An error identifier may be invalid.
        let input = br#"{"type":"urn:test","status":403,"title":"Denied","detail":"test",
            "instance":"ref","subproblems":[{"type":"urn:ietf:params:acme:error:rateLimited",
            "title":"sub","detail":"d","instance":"https://ca.example/path","status":429,
            "identifier":{"type":"dns","value":"Bad\u0020NAME!"}},{"type":"urn:other"}]}"#;
        json(input);
        let fields = [("Content-Type", b"application/problem+json".as_slice())];
        let failure = sample(403, &fields, input).outcome.unwrap_err();
        let remote = failure.problem.unwrap();
        assert_eq!(
            remote.subproblems()[0].identifier().unwrap().value(),
            "Bad NAME!"
        );
        assert!(!remote.is_rate_limited(403));
        for raw in [
            br#"{"type":"urn:x","identifier":{"type":"dns","value":"x"}}"#.as_slice(),
            br#"{"type":"urn:x","subproblems":[{"type":"urn:y","identifier":{"type":"","value":"x"}}]}"#,
            br#"{"type":"urn:x","subproblems":[{"type":"urn:y","subproblems":[]}]}"#,
            br#"{"type":"urn:x","subproblems":[{"type":"urn:y","t\u0079pe":"urn:z"}]}"#,
        ] {
            json(raw);
            assert!(sample(403,&fields,raw).outcome.unwrap_err().problem.is_none());
        }
    }
}
