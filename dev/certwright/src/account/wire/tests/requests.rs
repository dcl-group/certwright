//! RFC 8555 §§7.3–7.3.2 and 7.3.4. Fixed bytes and separately assembled JSON objects.

use serde_json::{Value, json};

use super::{Contacts, FailureKind, INNER, LOOKUP, Limits, limits, registration, update};

#[test]
fn fixed_payloads_separate_lookup_registration_replacement_and_clear() {
    let caps = limits();
    let empty = Contacts::new(&[], &caps).unwrap();
    let list = Contacts::new(
        &["mailto:A%3fB@example.invalid", "mailto:c@example.invalid"],
        &caps,
    )
    .unwrap();
    assert!(LOOKUP == br#"{"onlyReturnExisting":true}"#);
    for contacts in [None, Some(&empty)] {
        let absent = registration(contacts, false, None, &caps).unwrap();
        assert!(absent.as_slice() == b"{}");
        let agreed = registration(contacts, true, None, &caps).unwrap();
        assert!(agreed.as_slice() == br#"{"termsOfServiceAgreed":true}"#);
    }
    let clear = update(&empty, &caps).unwrap();
    assert!(clear.as_slice() == br#"{"contact":[]}"#);
    let replacement = update(&list, &caps).unwrap();
    let expected = br#"{"contact":["mailto:A%3fB@example.invalid","mailto:c@example.invalid"]}"#;
    assert!(replacement.as_slice() == expected);
    let binding = format!(" \t{INNER}\n");
    let full = registration(Some(&list), true, Some(binding.as_bytes()), &caps).unwrap();
    assert!(format!("{full:?}").eq("Zeroizing { .. }"));
    let expected = format!(
        r#"{{"contact":["mailto:A%3fB@example.invalid","mailto:c@example.invalid"],"termsOfServiceAgreed":true,"externalAccountBinding":{binding}}}"#
    );
    assert!(full.as_slice() == expected.as_bytes());
}

#[test]
fn independently_composed_members_and_tight_request_limits() {
    let caps = limits();
    for count in [0, 1, 2, 15, 16] {
        let entries = vec!["mailto:ops@example.invalid"; count];
        let list = Contacts::new(&entries, &caps).unwrap();
        for agreed in [false, true] {
            for binding in [None, Some(INNER.as_bytes())] {
                let mut expected = json!({});
                if !entries.is_empty() {
                    expected["contact"] = json!(entries);
                }
                if agreed {
                    expected["termsOfServiceAgreed"] = json!(true);
                }
                if let Some(inner) = binding {
                    expected["externalAccountBinding"] = serde_json::from_slice(inner).unwrap();
                }
                let encode = |active: &Limits| registration(Some(&list), agreed, binding, active);
                let bytes = encode(&caps).unwrap();
                assert!(
                    serde_json::from_slice::<Value>(&bytes)
                        .unwrap()
                        .eq(&expected)
                );
                let exact = caps.clone().with_request_body_bytes(bytes.len()).unwrap();
                assert!(encode(&exact).unwrap() == bytes);
                let short = exact.with_request_body_bytes(bytes.len() - 1).unwrap();
                assert!(matches!(encode(&short), Err(FailureKind::InvalidInput)));
            }
        }
        let bytes = update(&list, &caps).unwrap();
        assert!(
            serde_json::from_slice::<Value>(&bytes)
                .unwrap()
                .eq(&json!({"contact":entries}))
        );
        let exact = caps.clone().with_request_body_bytes(bytes.len()).unwrap();
        assert!(update(&list, &exact).unwrap() == bytes);
        let short = exact.with_request_body_bytes(bytes.len() - 1).unwrap();
        assert!(matches!(
            update(&list, &short),
            Err(FailureKind::InvalidInput)
        ));
    }
}

#[test]
fn both_writers_recheck_the_active_contact_limits() {
    // Design §4.3. A list can have been constructed under a different client's limits.
    let caps = limits();
    let uri = "mailto:a@example.invalid";
    let list = Contacts::new(&[uri, uri], &caps).unwrap();
    for smaller in [
        caps.clone().with_contacts(1).unwrap(),
        caps.clone().with_url_bytes(uri.len() - 1).unwrap(),
        caps.with_contact_bytes(uri.len() - 1).unwrap(),
    ] {
        let expected = list.check(&smaller).unwrap_err().failure_kind();
        assert!(
            matches!(registration(Some(&list), false, None, &smaller), Err(kind) if kind == expected)
        );
        assert!(matches!(update(&list, &smaller), Err(kind) if kind == expected));
    }
}

#[test]
fn count_whitespace_inside_the_exact_nested_object_against_the_payload_limit() {
    // RFC 8259 §2, RFC 8555 §7.3.4 and design §4.3. Exercise the payload ceiling
    // independently of the wrapper's separate, stricter check on the complete JWS.
    let caps = limits();
    let overhead = br#"{"externalAccountBinding":}"#.len();
    let mut inner = INNER.as_bytes().to_vec();
    for (size, allowed) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        inner.resize(size - overhead, b' ');
        let result = registration(None, false, Some(&inner), &caps);
        assert_eq!(result.is_ok(), allowed);
        if let Ok(bytes) = result {
            assert_eq!(bytes.len(), size);
            assert!(bytes.ends_with(b" }"));
        }
    }
}
