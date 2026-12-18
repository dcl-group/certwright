//! RFC 8259 §§2–8, design §§4.3 and 14.2. Include ignored values in every budget.

use crate::{FailureKind, Limits, protocol::problem};

use super::limits;

fn accepts(document: &str, limits: &Limits) -> bool {
    problem(document.as_bytes(), limits).is_ok()
}

#[test]
fn only_one_complete_utf8_object_including_ignored_values() {
    let caps = limits();
    for invalid in [
        b"".as_slice(),
        b"null",
        b"[]",
        br#"["urn:problem",400]"#,
        b"\xef\xbb\xbf{\"type\":\"urn:x\"}",
        b"{\"type\":\"urn:x\",\"ignored\":\"\xff\"}",
        b"{\"type\":\"urn:x\",\"ignored\":{\"\xff\":null}}",
        br#"{"type":"urn:x","ignored":"\uDFFF"}"#,
        br#"{"type":"urn:x","ignored":{"\uD800":1}}"#,
        br#"{"type":"urn:x"} {}"#,
        br#"{"type":"urn:x"} false"#,
        br#"{"type":"urn:x","ignored":[1,]}"#,
        br#"{"type":"urn:x","ignored":{"value":true}"#,
        b"{\"type\":\"urn:x\"}\x00",
    ] {
        assert_eq!(
            problem(invalid, &caps).unwrap_err(),
            FailureKind::InvalidResponse
        );
    }
    assert!(accepts(
        " \t{ \"type\": \"urn:x\", \"u\": [true, null, 2.5, -12, {}] }\r\n",
        &caps
    ));
}

#[test]
fn duplicates_compare_decoded_scalars_at_every_depth() {
    let caps = limits();
    for text in [
        r#"{"type":"urn:x","t\u0079pe":"urn:y"}"#,
        r#"{"type":"urn:x","x":1,"\u0078":2}"#,
        r#"{"type":"urn:x","u":[{"n":{"é":0,"\u00e9":1}}]}"#,
        r#"{"type":"urn:x","u":[{"🔐":0,"\uD83D\uDD10":1}]}"#,
        r#"{"type":"urn:x","u":{"":0,"":null}}"#,
    ] {
        assert!(!accepts(text, &caps));
    }
    assert!(accepts(
        r#"{"type":"urn:x","u":[{"e\u0301":true,"é":null,"É":1},{"é":2}]}"#,
        &caps
    ));
}

#[test]
fn depth_applies_to_the_root_and_to_empty_ignored_containers() {
    let caps = limits();
    for (count, allowed) in [(30, true), (31, true), (32, false)] {
        for (start, end) in [("[", "]"), (r#"{"a":"#, "}")] {
            let input = format!(
                r#"{{"type":"urn:x","u":{}null{}}}"#,
                start.repeat(count),
                end.repeat(count)
            );
            assert_eq!(accepts(&input, &caps), allowed);
        }
    }
    let one = caps.with_json_depth(1).unwrap();
    assert!(accepts(r#"{"type":"urn:x","ignored":true}"#, &one));
    for input in [
        r#"{"type":"urn:x","ignored":[]}"#,
        r#"{"type":"urn:x","ignored":{}}"#,
    ] {
        assert!(!accepts(input, &one));
    }
}

#[test]
fn value_budget_counts_scalars_and_containers_but_not_keys() {
    let caps = limits();
    for (items, allowed) in [(32_764, true), (32_765, true), (32_766, false)] {
        // Root, type, ignored array and its elements.
        let values = vec!["0"; items].join(",");
        let input = format!(r#"{{"type":"urn:x","u":[{values}]}}"#);
        assert_eq!(accepts(&input, &caps), allowed);
    }
    let two = caps.with_json_values(2).unwrap();
    assert!(accepts(r#"{"type":"urn:x"}"#, &two));
    assert!(!accepts(r#"{"type":"urn:x","u":null}"#, &two));
}

#[test]
fn object_members_are_counted_per_map_and_before_unknowns_are_skipped() {
    let caps = limits();
    for (count, allowed) in [(1_023, true), (1_024, true), (1_025, false)] {
        let fields = (0..count)
            .map(|i| format!(r#""k{i}":0"#))
            .collect::<Vec<_>>()
            .join(",");
        let input = format!(r#"{{"type":"urn:x","extra":{{{fields}}}}}"#);
        assert_eq!(accepts(&input, &caps), allowed);
    }
    let two = caps.with_json_members(2).unwrap();
    assert!(accepts(r#"{"type":"urn:x","u":{"x":1,"y":2}}"#, &two));
    assert!(!accepts(
        r#"{"type":"urn:x","u":{"x":1,"y":2,"z":3}}"#,
        &two
    ));
}

#[test]
fn key_budgets_measure_unescaped_utf8_and_include_prior_objects() {
    let caps = limits();
    for (suffix, allowed) in [("a", true), ("ab", true), ("abc", false)] {
        let key = format!("{}{suffix}", r"\u00E9".repeat(511));
        let input = format!(r#"{{"type":"urn:x","{key}":null}}"#);
        assert_eq!(accepts(&input, &caps), allowed);
    }
    let mut input = String::from(r#"{"type":"urn:x","u":["#);
    let repeated = format!(r#"{{"{}":0}},"#, "a".repeat(1_024));
    input.push_str(&repeated.repeat(127));
    // "type" and "u" already used five decoded bytes. Exactly 1,019 remain.
    for (last, allowed) in [(1_018, true), (1_019, true), (1_020, false)] {
        let document = format!(r#"{input}{{"{}":0}}]}}"#, "x".repeat(last));
        assert_eq!(accepts(&document, &caps), allowed);
    }
    let small = caps
        .with_json_key_bytes(4)
        .unwrap()
        .with_json_total_key_bytes(6)
        .unwrap();
    assert!(accepts(r#"{"type":"urn:x","\u00e9":0}"#, &small));
    assert!(!accepts(r#"{"type":"urn:x","\u00e9a":0}"#, &small));
}

#[test]
fn problem_body_applies_both_default_and_tightened_byte_ceilings() {
    let caps = limits();
    let mut text = br#"{"type":"urn:x"}"#.to_vec();
    for (size, allowed) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        text.resize(size, b' ');
        assert_eq!(problem(&text, &caps).is_ok(), allowed);
    }
    let tiny = caps.with_body_bytes(16).unwrap();
    assert!(problem(br#"{"type":"urn:x"}"#, &tiny).is_ok());
    assert!(problem(br#"{"type":"urn:x"} "#, &tiny).is_err());
}

#[test]
fn decimal_scalars_and_real_objects_keep_their_own_budgets() {
    // Also exercised with arbitrary_precision enabled by a downstream dependency.
    let flat = limits()
        .with_json_depth(1)
        .unwrap()
        .with_json_values(3)
        .unwrap()
        .with_json_total_key_bytes(5)
        .unwrap();
    for number in ["1.25", "0e+5", "-0", "999999999999999999999999", "-1.0e-5"] {
        let doc = format!(r#"{{"type":"urn:x","n":{number}}}"#);
        assert!(accepts(&doc, &flat), "scalar {number}");
        assert!(!accepts(&doc, &flat.clone().with_json_values(2).unwrap()));
    }
    assert!(!accepts(r#"{"type":"urn:x","n":1e309}"#, &limits()));
    for object in [
        r#"{"type":"urn:x","n":{}}"#,
        r#"{"type":"urn:x","n":{"$serde_json::private::Number":"1"}}"#,
        r#"{"type":"urn:x","n":{"$serde_json::private::Number":1}}"#,
    ] {
        assert!(!accepts(object, &limits().with_json_depth(1).unwrap()));
        assert!(accepts(object, &limits()));
    }
    let duplicate = r#"{"type":"urn:x","n":{"$serde_json::private::Number":"1","$serde_json::private::Number":"1"}}"#;
    assert!(!accepts(duplicate, &limits()));
}

#[test]
fn large_arrays_of_numbers_do_not_consume_object_key_storage() {
    let caps = limits()
        .with_json_depth(2)
        .unwrap()
        .with_json_total_key_bytes(5)
        .unwrap();
    for count in [4_680, 4_681] {
        let numbers = vec!["0.1"; count].join(",");
        let document = format!(r#"{{"type":"urn:x","n":[{numbers}]}}"#);
        assert!(accepts(&document, &caps));
        assert!(!accepts(
            &document,
            &caps.clone().with_json_values(count + 2).unwrap()
        ));
    }
}
