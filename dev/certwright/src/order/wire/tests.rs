//! RFC 8555 §§7.1.3, 7.1.6 and 7.4. Synthetic orders with no network or routing authority.

use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::{DnsNames, FailureKind, Limits};

use super::{Document, decode};

mod bounds;
mod requests;

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

fn ready() -> Value {
    json!({
        "status": "ready",
        "identifiers": [{"type": "dns", "value": "leaf.example"}],
        "authorizations": [],
        "finalize": "https://ca.example/f",
    })
}

fn read(value: &Value, caps: &Limits) -> Result<Document, FailureKind> {
    decode(&serde_json::to_vec(value).unwrap(), caps)
}

fn rejected(value: &Value, caps: &Limits) {
    assert!(matches!(
        read(value, caps),
        Err(FailureKind::InvalidResponse)
    ));
}

#[test]
fn complete_order_preserves_targets_and_separate_binding_evidence() {
    // RFC 8555 §§6.4, 7.1.3 and 7.4, Profiles draft 03 §4, RFC 9773 §5.
    // The operation must see the whole normalized set even when both echoes disagree.
    let bytes = br#"{
        "profile":" server\u0020Choice ", "replaces":"AQ.Ag",
        "authorizations":["https:\/\/CA.example:443/a/%7e?q=%2f&q=2"],
        "finalize":"https://ca.example/finalize/%7E?",
        "certificate":"https://ca.example/cert?x=%2F",
        "identifiers":[
            {"value":"*.EXAMPLE.ORG","extension":[null],"type":"d\u006es"},
            {"type":"dns","value":"Example.ORG"}
        ],
        "expires":"2016-01-20T14:09:07.99Z",
        "notBefore":"2016-01-01T00:04:00+04:00",
        "notAfter":"2016-01-08T00:04:00+04:00",
        "st\u0061tus":"val\u0069d","unknown":{"status":null}
    }"#;
    let caps = limits();
    let order = decode(bytes, &caps).unwrap();
    assert!(order.status.eq("valid"));
    assert!(matches!(order.profile.as_deref(), Some(" server Choice ")));
    assert!(matches!(order.replaces.as_deref(), Some("AQ.Ag")));
    let observed = DnsNames::parse(["example.org", "*.example.org"], &caps).unwrap();
    let requested = DnsNames::parse(["leaf.example"], &caps).unwrap();
    assert_eq!(order.identifiers, observed);
    assert_ne!(order.identifiers, requested);
    assert!(order.identifiers.iter().next().unwrap().is_wildcard());
    assert_eq!(order.authorizations.len(), 1);
    assert!(
        order.authorizations[0]
            .as_str()
            .eq("https://CA.example:443/a/%7e?q=%2f&q=2")
    );
    assert!(
        order
            .finalize
            .as_str()
            .eq("https://ca.example/finalize/%7E?")
    );
    assert!(
        order
            .certificate
            .unwrap()
            .as_str()
            .eq("https://ca.example/cert?x=%2F")
    );
    assert_eq!(
        order.expires,
        UNIX_EPOCH.checked_add(Duration::new(1_453_298_947, 990_000_000))
    );
    assert_eq!(
        order.not_before,
        UNIX_EPOCH.checked_add(Duration::from_mins(24_193_204))
    );
    assert_eq!(
        order.not_after,
        UNIX_EPOCH.checked_add(Duration::from_mins(24_203_284))
    );
    assert!(order.error.is_none());
}

#[test]
fn required_fields_follow_the_exact_observed_status() {
    // RFC 8555 §§7.1.3 and 7.4 and design §7.2. An unknown spelling stays inert.
    let caps = limits();
    for status in [
        "pending",
        "ready",
        "processing",
        "valid",
        "invalid",
        "Valid",
        " New ",
    ] {
        for expiry in [false, true] {
            for certificate in [false, true] {
                let mut value = ready();
                value["status"] = json!(status);
                if expiry {
                    value["expires"] = json!("1970-01-01T00:00:00Z");
                }
                if certificate {
                    value["certificate"] = json!("https://ca.example/c");
                }
                if (!expiry && matches!(status, "pending" | "valid"))
                    || (!certificate && status == "valid")
                {
                    rejected(&value, &caps);
                } else {
                    let order = read(&value, &caps).unwrap();
                    assert!(order.status.eq(status));
                    assert_eq!(order.expires, expiry.then_some(UNIX_EPOCH));
                    assert_eq!(order.certificate.is_some(), certificate);
                    assert!(order.not_before.is_none() && order.not_after.is_none());
                    assert!(order.profile.is_none() && order.replaces.is_none());
                    assert_eq!(order.authorizations.len(), 0);
                }
            }
        }
    }
}

#[test]
fn malformed_members_cannot_establish_a_different_identity() {
    // RFC 8555 §7.1.3 and design §3.2. Nulls, partial documents and malformed
    // extensions cannot produce a document, even with well-formed unexpected names.
    let caps = limits();
    for key in ["status", "identifiers", "authorizations", "finalize"] {
        let mut body = ready();
        body.as_object_mut().unwrap().remove(key);
        rejected(&body, &caps);
    }
    for key in [
        "status",
        "identifiers",
        "authorizations",
        "finalize",
        "expires",
        "notBefore",
        "notAfter",
        "certificate",
        "profile",
        "replaces",
        "error",
    ] {
        for wrong in [Value::Null, json!(false), json!(1), json!({}), json!("")] {
            let mut body = ready();
            body[key] = wrong;
            rejected(&body, &caps);
        }
    }
    for key in ["notBefore", "notAfter", "expires"] {
        let mut body = ready();
        body[key] = json!("2026-02-29T00:00:00Z");
        rejected(&body, &caps);
        body[key] = json!("2024-02-29t23:59:59.999999900-23:59");
        assert!(read(&body, &caps).is_ok());
    }
}

#[test]
fn dns_only_identifiers_are_nonempty_unique_and_complete() {
    // RFC 8555 §7.1.3 and design §7.1. Compare case-insensitively with wildcard identity.
    let caps = limits();
    for entries in [
        json!([]),
        json!([null]),
        json!([["dns", "leaf.example"]]),
        json!([{"type":"dns"}]),
        json!([{"value":"leaf.example"}]),
        json!([{"type":"DNS","value":"leaf.example"}]),
        json!([{"type":"ip","value":"leaf.example"}]),
        json!([{"type":"dns","value":false}]),
        json!([{"type":"dns","value":"*.a.*.example"}]),
        json!([{"type":"dns","value":"127.0.0.1"}]),
        json!([{"type":"dns","value":"invalid.example."}]),
        json!([{"type":"dns","value":"é.example"}]),
        json!([{"type":"dns","value":"*.leaf.example"},{"type":"dns","value":"*.LEAF.example"}]),
    ] {
        let mut body = ready();
        body["identifiers"] = entries;
        rejected(&body, &caps);
    }
}

#[test]
fn require_absolute_targets_and_distinct_decoded_authorization_urls() {
    // RFC 8555 §§6.1, 6.4 and 7.1.3 and design §4.2. No base inference or URL rewriting.
    let caps = limits();
    for url in [
        "/relative",
        "http://ca.example/auth",
        "https://user@ca.example/",
        "https://ca.example/%2e",
        "https://ca.example/#part",
        "https://ca.example/é",
    ] {
        for field in ["finalize", "certificate", "authorizations"] {
            let mut body = ready();
            body[field] = if field == "authorizations" {
                json!([url])
            } else {
                json!(url)
            };
            rejected(&body, &caps);
        }
    }
    let mut body = ready();
    body["authorizations"] = json!(["https://ca.example/%7e", "https://ca.example/%7E"]);
    let order = read(&body, &caps).unwrap();
    assert_eq!(order.authorizations.len(), 2);
    assert!(order.authorizations[0].as_str().ends_with("%7e"));
    assert!(order.authorizations[1].as_str().ends_with("%7E"));
    let repeated = body.to_string().replace("%7E", r"%7\u0065");
    assert!(matches!(
        decode(repeated.as_bytes(), &caps),
        Err(FailureKind::InvalidResponse)
    ));
    body["authorizations"] = json!([null]);
    rejected(&body, &caps);
}

#[test]
fn reject_duplicate_decoded_keys_and_incomplete_extensions() {
    // RFC 8259 §§2–8, RFC 8555 §7.1.3 and design §14.2. Also inspect ignored subtrees.
    let caps = limits();
    let complete = ready().to_string();
    for end in 0..complete.len() {
        assert!(matches!(
            decode(&complete.as_bytes()[..end], &caps),
            Err(FailureKind::InvalidResponse)
        ));
    }
    let suffix = complete.strip_prefix('{').unwrap();
    for extra in [
        r#""st\u0061tus":"valid""#,
        r#""profile":"first","pr\u006ffile":"second""#,
        r#""unknown":{"a":1,"\u0061":2}"#,
        r#""error":{"type":"urn:test","t\u0079pe":"urn:other"}"#,
        r#""ext":[0,]"#,
        r#""ext":"\uD800""#,
        r#""ext":1e309"#,
    ] {
        let text = format!("{{{extra},{suffix}");
        assert!(matches!(
            decode(text.as_bytes(), &caps),
            Err(FailureKind::InvalidResponse)
        ));
    }
    let duplicate = complete.replace(r#""dns""#, r#""dns","t\u0079pe":"dns""#);
    for bytes in [
        duplicate.into_bytes(),
        [complete.as_bytes(), b"{}"].concat(),
        [b"{\"ext\":\"\xff\",".as_slice(), suffix.as_bytes()].concat(),
        format!("[{complete}]").into_bytes(),
    ] {
        assert!(matches!(
            decode(&bytes, &caps),
            Err(FailureKind::InvalidResponse)
        ));
    }
}

#[test]
fn an_embedded_problem_is_bounded_redacted_diagnostic_data() {
    // RFC 8555 §§6.7.1 and 7.1.3 and design §§3.2 and 12.3.
    let mut body = ready();
    body["status"] = json!("invalid");
    body["error"] = json!({
        "type":"urn:ietf:params:acme:error:badNonce",
        "status":400, "detail":"private",
        "subproblems":[{"type":"urn:example:diagnostic", "identifier":{"type":"dns","value":"leaf.example"}}]
    });
    let caps = limits()
        .with_problem_detail_bytes(7)
        .unwrap()
        .with_subproblems(1)
        .unwrap();
    let order = read(&body, &caps).unwrap();
    assert_eq!(format!("{order:?}"), "Document { .. }");
    assert!(!format!("{order:#?}").contains("private"));
    let problem = order.error.unwrap();
    assert!(
        problem
            .problem_type()
            .eq("urn:ietf:params:acme:error:badNonce")
    );
    assert_eq!(problem.status(), Some(400));
    assert!(matches!(problem.detail(), Some("private")));
    assert!(
        problem.subproblems()[0]
            .identifier()
            .unwrap()
            .value()
            .eq("leaf.example")
    );
    rejected(&body, &caps.clone().with_problem_detail_bytes(6).unwrap());
    body["error"]["subproblems"][0]["subproblems"] = json!([]);
    rejected(&body, &caps);
    body["error"]["subproblems"] = json!([{"type":"a"},{"type":"b"}]);
    rejected(&body, &caps);
}

// RFC 3339 §5.6 and design §7.1. Compare instants even across different offsets.
#[test]
fn both_validity_fields_must_define_a_positive_interval() {
    let caps = limits();
    let mut body = ready();
    body["notBefore"] = json!("2030-01-01T03:00:00+03:00");
    for end in ["2029-12-31T23:59:59Z", "2030-01-01T00:00:00Z"] {
        body["notAfter"] = json!(end);
        rejected(&body, &caps);
    }
    body["notAfter"] = json!("2029-12-31T19:00:00.001-05:00");
    assert!(read(&body, &caps).is_ok());
}
