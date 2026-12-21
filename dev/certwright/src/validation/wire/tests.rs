//! Synthetic RFC 8555 §§7.1.4–7.1.6, 7.5 and 8 observations. No resource is contacted.

use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};
use zeroize::ZeroizeOnDrop;

use crate::{FailureKind, Limits};

use super::{authorization, challenge, dns_index};

mod bounds;

// RFC 8555 §§6.4 and 8.4. Preserve both the query spelling and a 25-character token.
const URL: &str = "https://CA.example:443/a%41b?x=%2F&x=%2f";
const TOKEN: &str = "aBcd0123-xyz_XYZabcdeFGhz";

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn dns() -> Value {
    json!({"status":"pending", "type":"dns-01", "url":URL, "token":TOKEN})
}

fn offered(challenges: &[Value]) -> Value {
    json!({
        "identifier": {"type":"dns", "value":"LeAf.Example"},
        "status":"pending",
        "challenges":challenges,
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn reject_authorization(value: &Value) {
    assert_eq!(
        authorization(&bytes(value), &limits()).err(),
        Some(FailureKind::InvalidResponse)
    );
}

fn reject_challenge(value: &Value) {
    // RFC 8555 §§7.1.5 and 8. Apply the same schema inside an authorization and on a read.
    assert_eq!(
        challenge(&bytes(value), &limits()).err(),
        Some(FailureKind::InvalidResponse)
    );
    reject_authorization(&offered(std::slice::from_ref(value)));
}

#[test]
fn the_wildcard_bit_is_explicit_and_never_comes_from_the_base() {
    // RFC 8555 §7.1.4, erratum 6364 and design §7.2. Identical owners do not imply identity.
    let mut document = offered(&[dns()]);
    let ordinary = authorization(&bytes(&document), &limits()).unwrap();
    assert!(ordinary.name.as_str().eq("leaf.example"));
    assert!(!ordinary.name.is_wildcard());
    document["wildcard"] = json!(false);
    let explicit = authorization(&bytes(&document), &limits()).unwrap();
    assert_eq!(ordinary.name, explicit.name);
    document["wildcard"] = json!(true);
    let wildcard = authorization(&bytes(&document), &limits()).unwrap();
    assert!(wildcard.name.as_str().eq("*.leaf.example"));
    assert!(wildcard.name.is_wildcard());
    assert_ne!(ordinary.name, wildcard.name);
    assert!(wildcard.name.dns01_owner().eq(&ordinary.name.dns01_owner()));

    for member in [Value::Null, json!(1), json!("false"), json!([]), json!({})] {
        document["wildcard"] = member;
        reject_authorization(&document);
    }
    for value in [
        "*.leaf.example",
        "other.*.example",
        "",
        "leaf.",
        "127.0.0.1",
        "é.example",
        "xn--a",
    ] {
        let mut document = offered(&[]);
        document["identifier"]["value"] = json!(value);
        reject_authorization(&document);
        document["wildcard"] = json!(true);
        reject_authorization(&document);
    }
}

#[test]
fn typed_members_are_required_and_null_does_not_mean_absent() {
    // RFC 8555 §§7.1.4, 7.5 and 8, erratum 8883. Unknown fields cannot replace required ones.
    for field in ["identifier", "status", "challenges"] {
        let mut document = offered(&[]);
        document.as_object_mut().unwrap().remove(field);
        reject_authorization(&document);
        document[field] = Value::Null;
        reject_authorization(&document);
    }
    for identifier in [
        json!([]),
        json!({}),
        json!({"value":"leaf.example"}),
        json!({"type":"dns"}),
        json!({"type":"ip", "value":"leaf.example"}),
        json!({"type":"DNS", "value":"leaf.example"}),
        json!({"type":"dns", "value":false}),
        json!({"type":null, "value":"leaf.example"}),
    ] {
        let mut document = offered(&[]);
        document["identifier"] = identifier;
        reject_authorization(&document);
    }
    for field in ["type", "status", "url", "token"] {
        let mut entry = dns();
        entry.as_object_mut().unwrap().remove(field);
        reject_challenge(&entry);
        entry[field] = Value::Null;
        reject_challenge(&entry);
    }
    for invalid in [Value::Null, json!([]), json!(false), json!(1), json!({})] {
        reject_challenge(&invalid);
    }
    for url in [
        "",
        "/relative",
        "http://ca.example/path",
        "https://ca.example/a%2Fb",
        "https://ca.example/c#part",
        "https://é.example/",
    ] {
        let mut entry = dns();
        entry["url"] = json!(url);
        reject_challenge(&entry);
    }
}

#[test]
fn valid_resources_require_their_own_time_even_when_no_dns_work_remains() {
    // RFC 8555 §§7.1.4 and 8, RFC 3339 §5.6. A prior instant remains an observation.
    let mut document = offered(&[]);
    document["status"] = json!("valid");
    reject_authorization(&document);
    document["expires"] = json!("1969-12-31T23:00:00-01:00");
    let valid = authorization(&bytes(&document), &limits()).unwrap();
    assert_eq!(valid.expires, Some(UNIX_EPOCH));
    assert!(valid.challenges.is_empty());
    assert_eq!(dns_index(&valid).err(), Some(FailureKind::Unsupported));

    let mut entry = dns();
    entry["status"] = json!("valid");
    reject_challenge(&entry);
    entry["validated"] = json!("1970-01-01T04:30:00.500000000+04:30");
    let observed = challenge(&bytes(&entry), &limits()).unwrap();
    assert_eq!(
        observed.validated,
        UNIX_EPOCH.checked_add(Duration::from_millis(500))
    );

    for invalid in [
        Value::Null,
        json!(0),
        json!(""),
        json!("1970-02-30T00:00:00Z"),
        json!("1970-01-01T00:00:60Z"),
        json!("1970-01-01T00:00:00.0000000000+00:00"),
    ] {
        let mut document = offered(&[]);
        document["expires"] = invalid.clone();
        reject_authorization(&document);
        let mut entry = dns();
        entry["validated"] = invalid;
        reject_challenge(&entry);
    }
}

#[test]
fn retain_blocked_authorizations_and_nested_diagnostics_without_substitution() {
    // RFC 8555 §§6.7.1, 7.1.6, 8 and 8.2, erratum 5732. Nested errors remain inert.
    let mut entry = dns();
    entry["error"] = json!({
        "type":"urn:ietf:params:acme:error:badNonce",
        "status":400, "detail":"synthetic detail",
        "subproblems":[{"type":"urn:ietf:params:acme:error:rateLimited",
            "identifier":{"type":"dns", "value":"inert.example"}}]
    });
    for status in ["pending", "valid", "other"] {
        entry["status"] = json!(status);
        entry["validated"] = json!("1970-01-01T00:00:00Z");
        reject_challenge(&entry);
    }
    entry.as_object_mut().unwrap().remove("validated");
    for status in ["processing", "invalid"] {
        entry["status"] = json!(status);
        let mut document = offered(&[entry.clone()]);
        for state in [
            "pending",
            "invalid",
            "expired",
            "deactivated",
            "revoked",
            "Future State ",
        ] {
            document["status"] = json!(state);
            let observed = authorization(&bytes(&document), &limits()).unwrap();
            assert!(observed.status.eq(state));
            let selected = &observed.challenges[dns_index(&observed).unwrap()];
            assert!(selected.status.eq(status));
            let problem = selected.error.as_ref().unwrap();
            assert!(
                problem
                    .problem_type()
                    .eq("urn:ietf:params:acme:error:badNonce")
            );
            assert_eq!(problem.status(), Some(400));
            assert!(problem.detail().eq(&Some("synthetic detail")));
            let [subproblem] = problem.subproblems() else {
                panic!("expected one subproblem");
            };
            assert!(subproblem.identifier().unwrap().value().eq("inert.example"));
            assert!(format!("{observed:?}").eq("Authorization { .. }"));
            assert!(format!("{selected:?}").eq("Challenge { .. }"));
            assert!(
                format!("{selected:#?}")
                    .split_whitespace()
                    .eq(["Challenge", "{", "..", "}"])
            );
        }
    }
    for invalid in [
        Value::Null,
        json!([]),
        json!({}),
        json!({"type":"invalid type"}),
        json!({"type":"urn:example", "subproblems":[{"type":"urn:other","subproblems":[]}]}),
    ] {
        entry["error"] = invalid;
        reject_challenge(&entry);
    }
}

#[test]
fn select_only_one_exact_dns_binding_even_across_states_and_other_types() {
    // RFC 8555 §§7.5.1 and 8.4, design §7.2. Never fall back to another method or status.
    let mut other = dns();
    other["type"] = json!("DNS-01");
    other["url"] = json!("https://ca.example/unrelated");
    let unsupported = authorization(&bytes(&offered(&[other.clone()])), &limits()).unwrap();
    assert_eq!(
        dns_index(&unsupported).err(),
        Some(FailureKind::Unsupported)
    );

    let mut entry = dns();
    entry["status"] = json!("Future State ");
    let doc = offered(&[other.clone(), entry.clone()]);
    let observed = authorization(&bytes(&doc), &limits()).unwrap();
    let selected = &observed.challenges[dns_index(&observed).unwrap()];
    assert!(selected.url.as_str().eq(URL));
    assert!(selected.status.eq("Future State "));
    assert!(observed.challenges[0].token.is_none());
    assert!(selected.token.as_ref().unwrap().as_str().eq(TOKEN));

    other["url"] = json!(URL);
    let mut second = dns();
    second["url"] = json!("https://ca.example/second");
    second["status"] = json!("invalid");
    for peer in [other, second, dns()] {
        let doc = offered(&[dns(), peer]);
        let observed = authorization(&bytes(&doc), &limits()).unwrap();
        assert_eq!(
            dns_index(&observed).err(),
            Some(FailureKind::InvalidResponse)
        );
    }
}

#[test]
fn unrelated_token_fields_are_inert_in_any_member_order() {
    // RFC 8555 §8. The base challenge schema has no token grammar.
    for token in [
        r#""short""#,
        "null",
        "-2",
        "2",
        "1.5",
        "false",
        "{}",
        "[1]",
        r#"{"x":[1]}"#,
    ] {
        let common = r#""status":"pending","url":"https://ca.example/other""#;
        for body in [
            format!(r#"{{"token":{token},"type":"future",{common}}}"#),
            format!(r#"{{"type":"future",{common},"token":{token}}}"#),
        ] {
            let other = challenge(body.as_bytes(), &limits()).unwrap();
            assert!(other.kind == "future" && other.token.is_none());
            let wrong = body.replace("future", "dns-01");
            assert_eq!(
                challenge(wrong.as_bytes(), &limits()).err(),
                Some(FailureKind::InvalidResponse)
            );
        }
    }
}

#[test]
fn escaped_member_names_and_tokens_keep_their_decoded_spelling() {
    // RFC 8259 §7, RFC 8555 §8.4. JSON decoding is the only transformation.
    fn wiping<T: ZeroizeOnDrop>(_: &T) {}

    let body = br#"{"to\u006ben":"aBcd0123\u002dxyz\u005fXYZabcdeFGhz","url":"https://ca.example/a","status":"pending","t\u0079pe":"dns-\u00301"}"#;
    let entry = challenge(body, &limits()).unwrap();
    let token = entry.token.as_ref().unwrap();
    wiping(token);
    assert!(token.as_str().eq(TOKEN));
    assert_eq!(token.len(), 25);
}
