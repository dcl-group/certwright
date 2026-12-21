//! RFC 8555 §§6.6–6.7.1, RFC 7807 §3.1 and design §3.2.

use crate::{FailureKind, protocol::problem};

use super::limits;

const RATE: &str = "urn:ietf:params:acme:error:rateLimited";

// RFC 8555 §§6.7–6.7.1. A nested cause never supplies the type for the enclosing problem.
#[test]
fn validation_categories_use_only_the_exact_decoded_type_at_each_level() {
    use crate::protocol::ValidationProblemKind as Kind;
    for (suffix, expected) in [
        ("caa", Kind::Caa),
        ("connection", Kind::Connection),
        (r"d\u006es", Kind::Dns),
        ("incorrectResponse", Kind::IncorrectResponse),
        ("rejectedIdentifier", Kind::RejectedIdentifier),
        ("tls", Kind::Tls),
        ("unauthorized", Kind::Unauthorized),
        ("DNS", Kind::Other),
        ("caaExtra", Kind::Other),
        ("badNonce", Kind::Other),
        ("rateLimited", Kind::Other),
    ] {
        let body = format!(
            r#"{{"type":"urn:ietf:params:acme:error:{suffix}","detail":"dns","subproblems":[{{"type":"urn:ietf:params:acme:error:caa"}}]}}"#
        );
        let parsed = problem(body.as_bytes(), &limits()).unwrap();
        assert_eq!(parsed.validation_kind(), expected);
        assert_eq!(parsed.subproblems()[0].validation_kind(), Kind::Caa);
    }
    let other = problem(br#"{"type":"urn:example:dns"}"#, &limits()).unwrap();
    assert_eq!(other.validation_kind(), Kind::Other);
}

#[test]
fn only_an_exact_top_level_type_and_consistent_http_error_can_drive_a_body_hold() {
    let caps = limits();
    let data = problem(
        br#"{"t\u0079pe":"urn:ietf:params:acme:error:rate\u004cimited"}"#,
        &caps,
    )
    .unwrap();
    assert_eq!(data.problem_type(), RATE);
    assert_eq!(data.status(), None);
    for status in [400, 403, 429, 500, 503, 599] {
        assert!(data.is_rate_limited(status));
    }
    for status in [0, 100, 200, 201, 302, 399, 600] {
        assert!(!data.is_rate_limited(status));
    }
    let text = format!(r#"{{"type":"{RATE}","status":403}}"#);
    let status = problem(text.as_bytes(), &caps).unwrap();
    assert!(status.is_rate_limited(403));
    assert!(!status.is_rate_limited(429));
    assert!(!status.status_matches(503));
    for kind in [
        "urn:ietf:params:acme:error:ratelimited",
        "urn:ietf:params:acme:error:rateLimitedX",
        "urn:ietf:params:acme:error:badNonce",
        "urn:ietf:params:acme:error:accountDoesNotExist",
        "urn:ietf:params:acme:error:alreadyRevoked",
        "urn:unknown:rateLimited",
    ] {
        let doc = format!(r#"{{"type":"{kind}","subproblems":[{{"type":"{RATE}"}}]}}"#);
        let other = problem(doc.as_bytes(), &caps).unwrap();
        assert_eq!(other.subproblems()[0].problem_type(), RATE);
        assert!(!other.is_rate_limited(400));
    }
}

#[test]
fn unknown_problem_and_affected_identifier_are_explicit_and_redacted() {
    let data = problem(
        br#"{
        "type":"urn:private-MARKER","title":"private-MARKER","detail":"private-MARKER",
        "instance":"data:text/plain,private-MARKER","status":403,
        "subproblems":[{"type":"urn:private-MARKER","status":409,
            "title":"private-MARKER","detail":"private-MARKER",
            "instance":"https://ca.example/private-MARKER",
            "identifier":{"type":"private-MARKER","value":"private-MARKER"}
        }]
    }"#,
        &limits(),
    )
    .unwrap();
    let sub = &data.subproblems()[0];
    let id = sub.identifier().unwrap();
    assert_eq!(data.problem_type(), "urn:private-MARKER");
    assert_eq!(data.status(), Some(403));
    assert_eq!(data.title(), Some("private-MARKER"));
    assert_eq!(data.detail(), Some("private-MARKER"));
    assert_eq!(data.instance().unwrap().display_url(), None);
    assert_eq!(sub.status(), Some(409));
    assert_eq!(sub.title(), data.title());
    assert_eq!(sub.detail(), data.detail());
    assert_eq!(
        sub.instance().unwrap().display_url(),
        Some("https://ca.example/private-MARKER")
    );
    assert_eq!(id.kind(), "private-MARKER");
    assert_eq!(id.value(), "private-MARKER");
    assert!(
        !format!(
            "{data:#?} {sub:?} {id:#?} {:?} {:?}",
            data.instance(),
            sub.instance()
        )
        .contains("private-MARKER")
    );
}

#[test]
fn reject_forbidden_positions_nulls_untyped_fields_and_escaped_duplicates() {
    let caps = limits();
    for document in [
        "{}",
        r#"{"type":null}"#,
        r#"{"type":""}"#,
        r#"{"type":"not a URI"}"#,
        r#"{"type":"urn:x","identifier":null}"#,
        r#"{"type":"urn:x","identifier":{"type":"dns","value":"example.test"}}"#,
        r#"{"type":"urn:x","subproblems":null}"#,
        r#"{"type":"urn:x","subproblems":[null]}"#,
        r#"{"type":"urn:x","subproblems":[{}]}"#,
        r#"{"type":"urn:x","subproblems":[{"type":""}]}"#,
        r#"{"type":"urn:ietf:params:acme:error:rateLimited","subproblems":[{"title":"missing type"}]}"#,
        r#"{"type":"urn:x","subproblems":[[]]}"#,
        r#"{"type":"urn:x","subproblems":[{"type":"urn:y","subproblems":[]}]}"#,
        r#"{"type":"urn:x","subproblems":[{"type":"urn:y","identifier":{}}]}"#,
        r#"{"type":"urn:x","subproblems":[{"type":"urn:y","identifier":null}]}"#,
        r#"{"type":"urn:x","subproblems":[{"type":"urn:y","identifier":{"value":"x"}}]}"#,
        r#"{"type":"urn:x","subproblems":[{"type":"urn:y","t\u0079pe":"urn:z"}]}"#,
        r#"{"type":"urn:x","title":null}"#,
        r#"{"type":"urn:x","instance":[]}"#,
        r#"{"type":"urn:x","detail":true}"#,
        r#"{"type":"urn:x","status":null}"#,
        r#"{"type":"urn:x","status":400,"st\u0061tus":403}"#,
        r#"{"type":"urn:x","status":"400"}"#,
        r#"{"type":"urn:x","status":400.0}"#,
        r#"{"type":"urn:x","status":99}"#,
        r#"{"type":"urn:x","status":600}"#,
    ] {
        assert_eq!(
            problem(document.as_bytes(), &caps).unwrap_err(),
            FailureKind::InvalidResponse
        );
    }
}

#[test]
fn enforce_every_problem_field_limit_for_both_levels_after_decoding() {
    let caps = limits();
    for (name, boundary) in [
        ("type", 2048_usize),
        ("title", 1024),
        ("detail", 4096),
        ("instance", 8192),
    ] {
        for (size, ok) in [
            (boundary.checked_sub(1).unwrap(), true),
            (boundary, true),
            (boundary.checked_add(1).unwrap(), false),
        ] {
            let prefix = if name == "type" {
                ""
            } else {
                r#""type":"urn:x","#
            };
            let value = r"\u0078".repeat(size);
            let one = format!(r#"{{{prefix}"{name}":"{value}"}}"#);
            let nested = format!(r#"{{"type":"urn:x","subproblems":[{one}]}}"#);
            for input in [one, nested] {
                assert_eq!(problem(input.as_bytes(), &caps).is_ok(), ok);
            }
        }
    }
    let small = caps
        .with_problem_type_bytes(3)
        .unwrap()
        .with_problem_title_bytes(1)
        .unwrap()
        .with_problem_detail_bytes(1)
        .unwrap()
        .with_problem_instance_bytes(1)
        .unwrap();
    for doc in [
        r#"{"type":"too-long"}"#,
        r#"{"type":"x","title":"xx"}"#,
        r#"{"type":"x","detail":"\u00e9"}"#,
        r#"{"type":"x","instance":"xx"}"#,
    ] {
        assert!(problem(doc.as_bytes(), &small).is_err());
    }
}

#[test]
fn cap_subproblems_without_truncation_or_promotion() {
    let caps = limits();
    for (n, ok) in [(63, true), (64, true), (65, false)] {
        let list = vec![r#"{"type":"urn:unrecognized"}"#; n].join(",");
        let body = format!(r#"{{"type":"urn:x","subproblems":[{list}]}}"#);
        let decoded = problem(body.as_bytes(), &caps);
        assert_eq!(decoded.is_ok(), ok);
        if let Ok(data) = decoded {
            assert_eq!(data.subproblems().len(), n);
        }
    }
    let small = caps.with_subproblems(1).unwrap();
    assert!(
        problem(
            br#"{"type":"x","subproblems":[{"type":"a"},{"type":"b"}]}"#,
            &small
        )
        .is_err()
    );
}
