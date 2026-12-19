//! RFC 9773 §§4.1 and 5 and design §§9.2 and 10.1.

use super::*;

#[test]
fn generated_echoes_use_original_history_after_withdrawal() {
    for flags in [0, 8, 16, 24, 128, 152] {
        for change in 0..=3 {
            replacement(&[flags | change]);
        }
    }
    replacement(b"");
}

// RFC 8259 §8.3. Decoded duplicates must fail before any map comparison.
fn duplicate(body: &[u8]) -> Vec<u8> {
    let mut bytes = br#"{"r\u0065places":"AQID.AIA","#.to_vec();
    bytes.extend_from_slice(&body[1..]);
    bytes
}

#[test]
fn creation_distinguishes_invalid_text_provisional_echo_and_quarantine() {
    let provisional = Err((
        FailureKind::BindingMismatch,
        Some(BindingConflict::Provisional),
    ));
    let invalid = Err((FailureKind::InvalidResponse, None));
    let mut wire = document("pending");
    assert_eq!(creation(&to_vec(&wire).unwrap()), provisional);
    for value in [json!("AQID.AIE"), json!("AQID.AIB"), json!("x".repeat(256))] {
        wire["replaces"] = value;
        assert_eq!(creation(&to_vec(&wire).unwrap()), provisional);
    }
    for value in [Value::Null, json!(""), json!(1), json!("x".repeat(257))] {
        wire["replaces"] = value;
        assert_eq!(creation(&to_vec(&wire).unwrap()), invalid);
    }
    wire["replaces"] = json!(ID);
    let valid = to_vec(&wire).unwrap();
    creation(&valid).unwrap();
    assert_eq!(creation(&duplicate(&valid)), invalid);
    let escaped = String::from_utf8(valid)
        .unwrap()
        .replace(ID, r"AQID\u002eAIA");
    creation(escaped.as_bytes()).unwrap();
    wire["identifiers"][0]["value"] = json!("*.other.example");
    wire.as_object_mut().unwrap().remove("replaces");
    assert_eq!(
        creation(&to_vec(&wire).unwrap()),
        Err((
            FailureKind::BindingMismatch,
            Some(BindingConflict::Confirmed)
        ))
    );
}

// Design §10.1 and RFC 4648 §5. Independent spellings for the script's protected
// coordinates. The newOrder attempt is allocated fourth, before its nonce child.
fn records() -> [Value; 2] {
    let provisional = json!({
        "schema": 1, "kind":"provisional_order", "id":"W1tbW1tbW1tbW1tbW1tbWw", "revision":6,
        "parent_id":"WlpaWlpaWlpaWlpaWlpaWg", "parent_revision":5,
        "scope":"-_v7-_v7-_v7-_v7-_v7-w", "generation":9,
        "directory":"https://CA.example:443/directory?x=%2f", "dialect":"classic",
        "observed_at":"1969-12-31T23:59:59.5000Z", "intent":"BwcHBwcHBwcHBwcHBwcHBw",
        "creation_journal":"AwMDAwMDAwMDAwMDAwMDAw", "creation_attempt":"AAAAAAAAAAAAAAAAAAAABA",
        "url":"https://CA.example:443/order?x=%2f&x=%2F",
        "expected_names":["*.unit.example","unit.example"], "replaces":"AQID.AIA",
    });
    let mut complete = provisional.clone();
    complete["kind"] = json!("order");
    complete["revision"] = json!(7);
    complete["status"] = json!("valid");
    complete["finalize"] = json!("https://ca.example/finish?");
    complete["authorizations"] = json!([OTHER, AUTH]);
    complete["expires"] = json!("2026-12-19T00:00:00.000Z");
    complete["certificate"] = json!(CERTIFICATE);
    complete["selected_profile"] = json!("Default-Case");
    complete["not_before"] = json!("2026-12-18T00:00:00.5Z");
    complete["not_after"] = json!("2027-01-18T00:00:00Z");
    [provisional, complete]
}

#[test]
fn both_record_kinds_require_canonical_echo_and_independent_original_intent() {
    for (index, record) in records().into_iter().enumerate() {
        let bytes = to_vec(&record).unwrap();
        let outcomes = generated(&bytes);
        outcomes[index].unwrap();
        assert!(outcomes[1 - index].is_err());
        assert_eq!(
            generated(&duplicate(&bytes))[index],
            Err(ResumeError::InvalidRecord)
        );
        let mut changed = record;
        changed.as_object_mut().unwrap().remove("replaces");
        let check = |value: &Value| generated(&to_vec(value).unwrap())[index];
        assert_eq!(check(&changed), Err(ResumeError::BindingMismatch));
        for other in ["AQID.AIE", MAX_ID] {
            changed["replaces"] = json!(other);
            assert_eq!(check(&changed), Err(ResumeError::BindingMismatch));
        }
        assert_eq!(MAX_ID.len(), 114);
        changed["replaces"] = json!(format!("_{MAX_ID}"));
        assert_eq!(check(&changed), Err(ResumeError::InvalidRecord));
        // RFC 9773 §4.1 and RFC 4648 §§3.5 and 5. Noncanonical pad bits,
        // missing sign, nonminimal zero, padding, empty key and an extra segment.
        for other in [
            "AQID.AIB",
            "AQID.gA",
            "AQID.AAA",
            "AQID.AIA=",
            ".AIA",
            "AQID.AIA.",
        ] {
            changed["replaces"] = json!(other);
            assert_eq!(check(&changed), Err(ResumeError::InvalidRecord));
        }
    }
}

#[test]
fn record_coordinates_and_kinds_cannot_be_substituted() {
    for (index, record) in records().into_iter().enumerate() {
        for (field, value, expected) in [
            ("revision", json!(0), ResumeError::VersionMismatch),
            ("parent_revision", json!(6), ResumeError::VersionMismatch),
            (
                "intent",
                json!("CAgICAgICAgICAgICAgICA"),
                ResumeError::BindingMismatch,
            ),
            (
                "creation_journal",
                json!("CAgICAgICAgICAgICAgICA"),
                ResumeError::BindingMismatch,
            ),
            (
                "creation_attempt",
                json!("AAAAAAAAAAAAAAAAAAAABQ"),
                ResumeError::BindingMismatch,
            ),
            ("generation", json!(10), ResumeError::BindingMismatch),
            (
                "requested_profile",
                json!("Default-Case"),
                ResumeError::BindingMismatch,
            ),
            (
                "url",
                json!("https://CA.example:443/order?x=%2F&x=%2F"),
                ResumeError::BindingMismatch,
            ),
            (
                "expected_names",
                json!(["unit.example", "UNIT.example"]),
                ResumeError::BindingMismatch,
            ),
            ("dialect", json!("unknown"), ResumeError::Unsupported),
            (
                "observed_at",
                json!("2026-12-18T00:00:00+00:00"),
                ResumeError::InvalidTime,
            ),
            ("digest", json!("inert"), ResumeError::InvalidRecord),
            ("replaces", Value::Null, ResumeError::InvalidRecord),
        ] {
            let mut changed = record.clone();
            changed[field] = value;
            assert_eq!(
                generated(&to_vec(&changed).unwrap())[index],
                Err(expected),
                "{field}"
            );
        }
    }
}

#[test]
fn body_and_both_record_ceilings_include_whitespace() {
    let mut wire = document("ready");
    wire["replaces"] = json!(ID);
    for size in [MAX_INPUT - 1, MAX_INPUT, MAX_INPUT + 1] {
        let mut bytes = to_vec(&wire).unwrap();
        bytes.resize(size, b' ');
        assert_eq!(creation(&bytes).is_ok(), size <= MAX_INPUT);
        for (index, record) in records().into_iter().enumerate() {
            let mut bytes = to_vec(&record).unwrap();
            bytes.resize(size, b' ');
            let expected = (size <= MAX_INPUT)
                .then_some(())
                .ok_or(ResumeError::LimitExceeded);
            assert_eq!(generated(&bytes)[index], expected);
        }
    }
}
