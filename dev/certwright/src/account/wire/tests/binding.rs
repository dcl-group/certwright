//! RFC 8555 §§6.1–6.2 and 7.3.4, RFC 7515 §§2 and 7.2.2. Synthetic envelope checks only.

use std::error::Error;

use super::{FailureKind, INNER, decode, limits, registration};

fn account(inner: &str) -> String {
    format!(r#"{{"status":"valid","externalAccountBinding":{inner}}}"#)
}

#[test]
fn require_an_expectation_and_exact_decoded_strings_in_any_member_order() {
    let caps = limits();
    let expected = Some(INNER.as_bytes());
    let missing = decode(br#"{"status":"valid"}"#, expected, &caps).unwrap();
    assert!(!missing.reflected);
    for inner in [
        INNER,
        r#" { "signature":"Yw", "protec\u0074ed" : "Yg","payload":"\u0059Q" } "#,
    ] {
        let body = account(inner);
        assert!(decode(body.as_bytes(), expected, &caps).unwrap().reflected);
        assert!(!decode(body.as_bytes(), None, &caps).unwrap().reflected);
    }
    for altered in [
        INNER.replace("YQ", "ZQ"),
        INNER.replace("Yg", "Zg"),
        INNER.replace("Yw", "Zw"),
        r#"{"payload":"Yg","protected":"YQ","signature":"Yw"}"#.to_owned(),
    ] {
        let body = account(&altered);
        assert!(!decode(body.as_bytes(), expected, &caps).unwrap().reflected);
    }
}

#[test]
fn reject_ambiguous_malformed_and_unprotected_bindings_at_both_boundaries() {
    let caps = limits();
    for malformed in [
        "null",
        "false",
        "[]",
        "{}",
        r#""opaque""#,
        r#"{"payload":"YQ","protected":"Yg"}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":null}"#,
        r#"{"payload":[],"protected":"Yg","signature":"Yw"}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":""}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Yw=="}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Y!"}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Y"}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Yx"}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Yw","header":{}}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Yw","extra":0}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Yw","signatures":[]}"#,
        r#"{"payload":"YQ","protected":"Yg","signature":"Yw","\u0073ignature":"Yw"}"#,
    ] {
        let body = account(malformed);
        for expected in [None, Some(INNER.as_bytes())] {
            assert!(matches!(
                decode(body.as_bytes(), expected, &caps),
                Err(FailureKind::InvalidResponse)
            ));
        }
        let malformed = Some(malformed.as_bytes());
        assert!(matches!(
            registration(None, false, malformed, &caps),
            Err(FailureKind::InvalidInput)
        ));
        assert!(matches!(
            decode(account(INNER).as_bytes(), malformed, &caps),
            Err(FailureKind::InvalidInput)
        ));
    }
    let duplicate = format!(
        r#"{{"status":"valid","externalAccountBinding":{INNER},"external\u0041ccountBinding":{INNER}}}"#
    );
    assert!(matches!(
        decode(duplicate.as_bytes(), Some(INNER.as_bytes()), &caps),
        Err(FailureKind::InvalidResponse)
    ));
    for suffix in ["{}", r#","contact":[]"#, "\0"] {
        let injection = format!("{INNER}{suffix}");
        assert!(matches!(
            registration(None, false, Some(injection.as_bytes()), &caps),
            Err(FailureKind::InvalidInput)
        ));
    }
}

#[test]
fn binding_segments_cross_scratch_boundaries_without_truncation() {
    // RFC 7515 Appendix C. Every full quartet is independent of the final partial group.
    let caps = limits();
    for (count, allowed) in [
        (255, true),
        (256, true),
        (257, false),
        (258, true),
        (1024, true),
    ] {
        let inner = INNER.replace("Yg", &"A".repeat(count));
        let body = account(&inner);
        let expected = Some(inner.as_bytes());
        assert_eq!(registration(None, false, expected, &caps).is_ok(), allowed);
        let result = decode(body.as_bytes(), expected, &caps);
        assert_eq!(result.is_ok_and(|value| value.reflected), allowed);
    }
    let caps = caps.with_json_members(2).unwrap();
    assert!(matches!(
        registration(None, false, Some(INNER.as_bytes()), &caps),
        Err(FailureKind::InvalidInput)
    ));
    assert!(matches!(
        decode(account(INNER).as_bytes(), None, &caps),
        Err(FailureKind::InvalidResponse)
    ));
}

#[test]
fn formatting_and_errors_do_not_disclose_account_or_binding_data() {
    // Design §§12.3–12.4. Exercise successful observations and both failure directions.
    let caps = limits();
    let body = format!(
        r#"{{"status":"private-status","contact":["mailto:private@example.invalid"],"orders":"https://ca.invalid/private","externalAccountBinding":{INNER}}}"#
    );
    let value = decode(body.as_bytes(), Some(INNER.as_bytes()), &caps).unwrap();
    assert!(format!("{value:?}").eq("AccountDocument { .. }"));
    assert!(format!("{:?}", value.orders).eq("OrdersField { .. }"));
    let malformed = body.replace("Yw", "private-malformed!");
    let remote = decode(malformed.as_bytes(), None, &caps).unwrap_err();
    let local = registration(None, false, Some(malformed.as_bytes()), &caps)
        .err()
        .unwrap();
    for error in [remote, local] {
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("private"));
        assert!(error.source().is_none());
    }
}
