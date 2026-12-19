//! Synthetic account documents (RFC 8555 §§7.1.2 and 7.3). No signing, routing or I/O.

use std::time::Duration;

use crate::{Contacts, FailureKind, Limits};

use super::{LOOKUP, OrdersField, decode, registration, update};

mod binding;
mod requests;

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

// RFC 7515 §7.2.2 and RFC 8555 §7.3.4. Distinct opaque encoded segments for envelope
// comparison only. The signer and its tests own the protected header, JWK and MAC.
const INNER: &str = r#"{"payload":"YQ","protected":"Yg","signature":"Yw"}"#;

fn rejected(body: &[u8], caps: &Limits) {
    assert!(matches!(
        decode(body, None, caps),
        Err(FailureKind::InvalidResponse)
    ));
}

#[test]
fn require_one_complete_object_and_check_optional_types() {
    // RFC 8259 §§2–8, RFC 8555 §§7.1.2 and 7.3. The lookup flag is request-only.
    let caps = limits();
    for body in [
        b"".as_slice(),
        b"null",
        br#"["valid",[]]"#,
        b"{}",
        br#"{"status":"valid"}{}"#,
        br#"{"status":"valid","extension":[1,]}"#,
        br#"{"status":"valid","extension":"\uD800"}"#,
        b"{\"status\":\"valid\",\"extension\":\"\xff\"}",
        br#"{"status":null}"#,
        br#"{"status":12}"#,
        br#"{"status":["valid"]}"#,
        br#"{"status":""}"#,
        br#"{"status":"valid\u0000"}"#,
        br#"{"status":"unknown\u0085"}"#,
        br#"{"status":"valid","contact":null}"#,
        br#"{"status":"valid","contact":"mailto:a@example.invalid"}"#,
        br#"{"status":"valid","contact":[null]}"#,
        br#"{"status":"valid","contact":[false]}"#,
        br#"{"status":"valid","contact":["relative"]}"#,
        br#"{"status":"valid","termsOfServiceAgreed":null}"#,
        br#"{"status":"valid","termsOfServiceAgreed":"true"}"#,
        br#"{"status":"valid","onlyReturnExisting":false}"#,
    ] {
        rejected(body, &caps);
    }
    for status in ["valid", "revoked", "deactivated", "Exact New Value "] {
        let body = format!(r#"{{"termsOfServiceAgreed":false,"status":"{status}"}}"#);
        let account = decode(body.as_bytes(), None, &caps).unwrap();
        assert!(account.status.eq(status));
        assert!(account.contacts.is_none());
        assert!(matches!(account.orders, OrdersField::Missing));
        assert!(!account.reflected);
    }
}

#[test]
fn status_and_contacts_use_decoded_byte_and_occurrence_limits() {
    // RFC 8555 §7.1.2 and design §§4.3, 10.1. Accept an inert unknown status unchanged.
    let caps = limits();
    for (tail, allowed) in [("a", true), ("ab", true), ("abc", false)] {
        let value = format!("{}{tail}", r"\u00e9".repeat(127));
        let body = format!(r#"{{"status":"{value}"}}"#);
        let result = decode(body.as_bytes(), None, &caps);
        assert_eq!(result.is_ok(), allowed);
        if let Ok(account) = result {
            assert!(account.status.eq(&format!("{}{tail}", "é".repeat(127))));
        }
    }
    let one = "mailto:a@example.invalid";
    let url_limit = caps.clone().with_url_bytes(one.len() - 1).unwrap();
    rejected(
        br#"{"status":"valid","contact":["mailto:a@example.invalid"]}"#,
        &url_limit,
    );
    let caps = caps
        .with_contacts(2)
        .unwrap()
        .with_contact_bytes(one.len())
        .unwrap();
    for (local, allowed) in [(r"\u0061", true), (r"\u0061b", false)] {
        let body = format!(r#"{{"status":"valid","contact":["mailto:{local}@example.invalid"]}}"#);
        assert_eq!(decode(body.as_bytes(), None, &caps).is_ok(), allowed);
    }
    for (count, allowed) in [(0, true), (1, true), (2, true), (3, false)] {
        let entries = vec![one; count];
        let body =
            serde_json::to_vec(&serde_json::json!({"status":"valid", "contact":entries})).unwrap();
        let result = decode(&body, None, &caps);
        assert_eq!(result.is_ok(), allowed);
        if let Ok(account) = result {
            assert!(account.contacts.unwrap().as_slice().eq(&entries));
        }
    }
}

#[test]
fn default_contact_and_response_ceilings_are_inclusive() {
    // RFC 8555 §7.1.2 and design §4.3. Use an inert URI to isolate the byte limit.
    let caps = limits();
    for (size, count, allowed) in [
        (2_047, 15, true),
        (2_048, 16, true),
        (2_049, 16, false),
        (2_048, 17, false),
    ] {
        let uri = format!("{:x<width$}", "urn:example:", width = size);
        let body = serde_json::to_vec(&serde_json::json!({
            "status": "valid",
            "contact": vec![uri; count],
        }))
        .unwrap();
        assert_eq!(decode(&body, None, &caps).is_ok(), allowed);
    }
    let mut body = br#"{"status":"valid"}"#.to_vec();
    for (size, allowed) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        body.resize(size, b' ');
        assert_eq!(decode(&body, None, &caps).is_ok(), allowed);
    }
}

#[test]
fn observations_preserve_inert_schemes_duplicates_and_uri_spelling() {
    // RFC 8555 §§7.1.2 and 7.3.2. No normalization or substitution of requested contacts.
    let body = br#"{"contact":["urn:example:inert","mailto:A%3fB@example.invalid","urn:example:inert"],"status":"valid"}"#;
    let account = decode(body, None, &limits()).unwrap();
    let contacts = account.contacts.unwrap();
    assert!(contacts.as_slice().eq(&[
        "urn:example:inert",
        "mailto:A%3fB@example.invalid",
        "urn:example:inert",
    ]));
}

#[test]
fn listing_defects_do_not_hide_an_otherwise_valid_account() {
    // RFC 8555 §§7.1.2–7.1.2.1 and design §6.2. Consume malformed values completely.
    let exact = "https://ca.invalid/%2a??x=1&x=2";
    let caps = limits().with_url_bytes(exact.len()).unwrap();
    for value in [
        "null",
        "true",
        "-1",
        "5",
        "1.25",
        "999999999999999999999999999",
        r#"[{"nested":"ignored"}]"#,
        r#"{"list":[null,4]}"#,
        r#""""#,
        r#""a\u0000b""#,
        r#""https://ca.invalid/%2a??x=1&x=20""#,
    ] {
        let body = format!(r#"{{"orders":{value},"status":"valid"}}"#);
        let account = decode(body.as_bytes(), None, &caps).unwrap();
        assert!(matches!(account.orders, OrdersField::Malformed));
    }
    for reference in [exact, "/relative", "https://elsewhere.invalid/"] {
        let encoded = reference.replace('/', r"\/");
        let body = format!(r#"{{"orders":"{encoded}","status":"valid"}}"#);
        let account = decode(body.as_bytes(), None, &caps).unwrap();
        assert!(matches!(account.orders, OrdersField::Reference(url) if url == reference));
    }
}

#[test]
fn structural_budget_precedes_interpretation_even_for_ignored_values() {
    // RFC 8259 §§4 and 8.3, design §14.2. Include escaped names and numeric adapters.
    let caps = limits();
    for body in [
        r#"{"status":"valid","st\u0061tus":"valid"}"#,
        r#"{"status":"valid","contact":[],"c\u006fntact":[]}"#,
        r#"{"status":"valid","orders":null,"ord\u0065rs":"other"}"#,
        r#"{"status":"valid","orders":[{"x":0,"\u0078":1}]}"#,
        r#"{"status":"valid","ignored":{"x":0,"\u0078":1}}"#,
        r#"{"status":"valid","ignored":1e309}"#,
    ] {
        rejected(body.as_bytes(), &caps);
    }
    let body = br#"{"status":"valid","n":[1.25]}"#;
    let exact = caps
        .with_body_bytes(body.len())
        .unwrap()
        .with_json_depth(2)
        .unwrap()
        .with_json_values(4)
        .unwrap()
        .with_json_members(2)
        .unwrap()
        .with_json_key_bytes(6)
        .unwrap()
        .with_json_total_key_bytes(7)
        .unwrap();
    assert!(decode(body, None, &exact).is_ok());
    for limit in [
        exact.clone().with_body_bytes(body.len() - 1).unwrap(),
        exact.clone().with_json_depth(1).unwrap(),
        exact.clone().with_json_values(3).unwrap(),
        exact.clone().with_json_members(1).unwrap(),
        exact.clone().with_json_key_bytes(5).unwrap(),
        exact.with_json_total_key_bytes(6).unwrap(),
    ] {
        rejected(body, &limit);
    }
}
