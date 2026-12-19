//! RFC 9773 §§4.1–4.2 and 5, RFC 4648 §§3.5 and 5, and design §§4.3, 6.1 and 9.1.

use std::time::{Duration, UNIX_EPOCH};

use crate::{FailureKind, Limits};

use super::{AriIdentifier, AriInputError, parse_renewal};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

#[test]
fn stored_identifier_preserves_each_canonical_component() {
    // RFC 9773 §4.1 and Appendix A, plus the synthetic predecessor in flow.json.
    for value in [
        "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE",
        "6Shd3grhDe0nuGUQE22priOdG0s.AIdlQyE",
        "AA.AQ",
        "-_8.AIA",
        "_w.fw",
        &format!("{}.AICAgICAgICAgICAgICAgICAgIA", "AQEB".repeat(21) + "AQ"),
    ] {
        let id = AriIdentifier::from_canonical(value).unwrap();
        assert!(id.as_str().eq(value));
        assert_eq!(id, AriIdentifier::from_canonical(id.as_str()).unwrap());
    }
}

#[test]
fn stored_identifier_rejects_aliases_bad_serials_and_overflow_on_either_side() {
    for value in [
        "",
        ".",
        "..",
        ".AQ",
        "AQ.",
        "AQ",
        "AA..AQ",
        "AA.AQ.AA",
        "AA=.AQ",
        "AA.AQ==",
        "AA==.AQ",
        "AB.AQ",
        "AA.AR",
        "AA.AIB",
        "+/8.AQ",
        "A/.AQ",
        "AA.+w",
        "AA.AQ\n",
        "\0AA.AQ",
        "A A.AQ",
        " AA.AQ",
        "AA.é",
        "AA.%41Q",
        "AA.AQ?",
        "AA.AQ#x",
        "AA.AQ/",
        "A.AQ",
        "AA.A",
        "AA.AA",
        "AA.gA",
        "AA._w",
        "AA.AAE",
        "AA.AAA",
        "AA.h2VDIQ",
        "AA.AQEBAQEBAQEBAQEBAQEBAQEBAQEB",
        "AA.AICAgICAgICAgICAgICAgICAgICA",
        &format!("{}.AQ", "A".repeat(87)),
    ] {
        assert!(AriIdentifier::from_canonical(value).is_err());
    }
    assert_eq!(
        AriIdentifier::from_canonical(&"A".repeat(115)),
        Err(AriInputError::TooLarge)
    );
}

const START: &str = "2025-01-02T04:00:00Z";
const END: &str = "2025-01-03T04:00:00Z";
const WINDOW: &str =
    r#""suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"}"#;

fn reject(bytes: &[u8]) {
    assert_eq!(
        parse_renewal(bytes, &limits()).unwrap_err(),
        FailureKind::InvalidResponse
    );
}

#[test]
fn published_window_and_exact_explanation_without_polling_advice() {
    // RFC 9773 §4.2. Verify against independent Unix timestamps.
    let bytes = format!(r#"{{{WINDOW},"explanationURL":"https://acme.example.com/docs/ari"}}"#);
    let value = parse_renewal(bytes.as_bytes(), &limits()).unwrap();
    assert_eq!(
        value.start(),
        UNIX_EPOCH
            .checked_add(Duration::from_hours(482_164))
            .unwrap()
    );
    assert_eq!(
        value.end(),
        UNIX_EPOCH
            .checked_add(Duration::from_hours(482_188))
            .unwrap()
    );
    let explanation = value.explanation_url().unwrap();
    assert!(explanation.as_str().eq("https://acme.example.com/docs/ari"));
    assert!(
        explanation
            .display_url()
            .is_some_and(|url| url.eq(explanation.as_str()))
    );
    assert_eq!(format!("{value:?}"), "RenewalInfo { .. }");

    let bytes = br#"{"suggested\u0057indow":{"end":"1970-01-01t00:00:00.01-00:00","st\u0061rt":"1970-01-01T23:59:00+23:59","ignored":{}},"retryAfter":null,"explanationUrl":false}"#;
    let value = parse_renewal(bytes, &limits()).unwrap();
    assert_eq!(value.start(), UNIX_EPOCH);
    assert_eq!(
        value.end(),
        UNIX_EPOCH.checked_add(Duration::from_millis(10)).unwrap()
    );
    assert!(value.explanation_url().is_none());
}

#[test]
fn compare_instants_after_offsets_and_reject_bad_timestamps() {
    // RFC 3339 §§4.2–4.3 and 5.6. A later wall time may describe an earlier instant.
    let bytes = br#"{"suggestedWindow":{"end":"1969-12-31t23:59:59.500000000-00:01","start":"1970-01-01T00:01:00+00:01"}}"#;
    let info = parse_renewal(bytes, &limits()).unwrap();
    assert_eq!(info.start(), UNIX_EPOCH);
    assert_eq!(
        info.end(),
        UNIX_EPOCH
            .checked_add(Duration::from_millis(59_500))
            .unwrap()
    );

    for (start, end) in [
        (START, START),
        (END, START),
        (START, "2025-01-02T05:00:00+01:00"),
        (START, "2025-01-02T05:00:00+01:01"),
        ("2001-02-29T04:00:00Z", END),
        ("0000-01-01T00:00:00Z", END),
        ("2025-01-02T04:00:00+24:00", END),
        (START, "2025-01-03T04:00:00-01:60"),
        (START, "2025-01-03T04:00:60Z"),
        (START, "2025-01-03 04:00:00Z"),
        (START, "2025-01-03T04:00:00"),
        (START, "2025-01-03T04:00:00.1234567890Z"),
        (START, "9999-12-31T23:59:59-00:01"),
        (START, r"2025-01-03T04:00:00Z\u0000"),
    ] {
        reject(format!(r#"{{"suggestedWindow":{{"start":"{start}","end":"{end}"}}}}"#).as_bytes());
    }
}

#[test]
fn require_complete_objects_and_unique_decoded_keys_at_every_level() {
    for value in [
        "",
        "{}",
        "[]",
        "true",
        "null",
        r#"{"start":1,"end":2}"#,
        r#"{"suggestedWindow":null}"#,
        r#"{"suggestedWindow":{}}"#,
        r#"{"suggestedWindow":["2025-01-02T04:00:00Z","2025-01-03T04:00:00Z"]}"#,
        r#"{"suggestedWindow":{"start":"2025-01-02T04:00:00Z"}}"#,
        r#"{"suggestedWindow":{"end":"2025-01-03T04:00:00Z"}}"#,
        r#"{"suggestedWindow":{"start":false,"end":"2025-01-03T04:00:00Z"}}"#,
        r#"{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":null}}"#,
        r#"{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","st\u0061rt":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"}}"#,
        &format!("{{{WINDOW},{WINDOW}}}"),
        &format!(r#"{{{WINDOW},"explanationURL":null}}"#),
        &format!(r#"{{{WINDOW},"explanationURL":{{}}}}"#),
        &format!(r#"{{{WINDOW},"explanationURL":"a","explanation\u0055RL":"b"}}"#),
        &format!(r#"{{{WINDOW},"x":[{{"abc":1,"ab\u0063":false}}]}}"#),
        &format!(r#"{{{WINDOW},"x":1e999}}"#),
        &format!("{{{WINDOW}}}{{}}"),
    ] {
        reject(value.as_bytes());
    }
    let bytes = [format!(r#"{{{WINDOW},"x":""#).as_bytes(), b"\xff\"}"].concat();
    reject(&bytes);
}

#[test]
fn unsafe_explanations_remain_inert_and_redacted_without_losing_the_window() {
    // Design §6.1 applies the same human-reference policy as for terms and websites.
    for text in [
        "",
        "../MARKER",
        "data:text/html,MARKER",
        "http://ca.example/MARKER",
        "https://user@ca.example/MARKER",
        "https://ca.example/MARKER#fragment",
        "https://ca.example/%ZZ",
        "https://ca.example/\0MARKER",
        "https://ca.example/\r\nMARKER",
        "https://ca.example/\u{85}MARKER",
    ] {
        let wire = serde_json::to_string(text).unwrap();
        let body = format!(r#"{{"explanationURL":{wire},{WINDOW}}}"#);
        let info = parse_renewal(body.as_bytes(), &limits()).unwrap();
        let reference = info.explanation_url().unwrap();
        assert!(reference.as_str().eq(text));
        assert!(reference.display_url().is_none());
        assert!(!format!("{info:#?} {reference:?}").contains("MARKER"));
    }
    let body =
        format!(r#"{{"explanationURL":"https://EXAMPLE.test:443/a\u003Fb=%2f&b=%2F",{WINDOW}}}"#);
    let info = parse_renewal(body.as_bytes(), &limits()).unwrap();
    let shown = info.explanation_url().unwrap().display_url().unwrap();
    assert!(shown.eq("https://EXAMPLE.test:443/a?b=%2f&b=%2F"));
}

#[test]
fn enforce_active_body_and_decoded_url_ceilings() {
    let mut body = format!("{{{WINDOW}}}").into_bytes();
    for (n, accepted) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        body.resize(n, b' ');
        assert_eq!(parse_renewal(&body, &limits()).is_ok(), accepted);
    }
    let smaller = limits().with_body_bytes(128).unwrap();
    for (n, accepted) in [(127, true), (128, true), (129, false)] {
        body.resize(n, b' ');
        assert_eq!(parse_renewal(&body, &smaller).is_ok(), accepted);
    }

    let smaller = limits().with_url_bytes(4).unwrap();
    for (escaped, accepted) in [
        (r"\u00e9a", true),
        (r"\u00e9\u00e9", true),
        (r"\u00e9\u00e9a", false),
    ] {
        let text = format!(r#"{{{WINDOW},"explanationURL":"{escaped}"}}"#);
        assert_eq!(parse_renewal(text.as_bytes(), &smaller).is_ok(), accepted);
    }
    for (n, accepted) in [(8191, true), (8192, true), (8193, false)] {
        let text = format!(r#"{{{WINDOW},"explanationURL":"{}"}}"#, "x".repeat(n));
        assert_eq!(parse_renewal(text.as_bytes(), &limits()).is_ok(), accepted);
    }
}

#[test]
fn validate_unknown_subtrees_before_ignoring_their_values() {
    // Design §14.2. Depth three, nine values, three members in the inner
    // object and 15 + 5 + 3 + 1 + 1 + 1 + 1 decoded key bytes in the document.
    let bytes = format!(r#"{{{WINDOW},"x":[{{"A":true,"a":null,"\u0062":1}}]}}"#);
    let exact = limits()
        .with_json_depth(3)
        .unwrap()
        .with_json_values(9)
        .unwrap()
        .with_json_members(3)
        .unwrap()
        .with_json_key_bytes(15)
        .unwrap()
        .with_json_total_key_bytes(27)
        .unwrap();
    assert!(parse_renewal(bytes.as_bytes(), &exact).is_ok());
    for caps in [
        limits().with_json_depth(2).unwrap(),
        limits().with_json_values(8).unwrap(),
        limits().with_json_members(2).unwrap(),
        limits().with_json_key_bytes(14).unwrap(),
        limits().with_json_total_key_bytes(26).unwrap(),
    ] {
        assert_eq!(
            parse_renewal(bytes.as_bytes(), &caps).unwrap_err(),
            FailureKind::InvalidResponse
        );
    }
    for (nested, accepted) in [(30, true), (31, true), (32, false)] {
        let body = format!(
            r#"{{{WINDOW},"x":{}null{}}}"#,
            "[".repeat(nested),
            "]".repeat(nested)
        );
        assert_eq!(parse_renewal(body.as_bytes(), &limits()).is_ok(), accepted);
    }
}
