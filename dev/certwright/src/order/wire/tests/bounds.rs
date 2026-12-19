//! RFC 8555 §7.1.3 and design §§4.3, 7.1, 10.1 and 14.2. Every caller limit is independent.

use serde_json::json;

use crate::{FailureKind, order::wire::decode};

use super::{limits, read, ready, rejected};

#[test]
fn structural_limits_include_the_whole_object() {
    // RFC 8259 §§2–8. The base object has eight values and 48 decoded key bytes.
    // An ignored numeric extension still spends three values and one key byte.
    let mut body = ready();
    body["x"] = json!([[1.25]]);
    let bytes = serde_json::to_vec(&body).unwrap();
    let exact = limits()
        .with_body_bytes(bytes.len())
        .unwrap()
        .with_json_depth(3)
        .unwrap()
        .with_json_values(11)
        .unwrap()
        .with_json_members(5)
        .unwrap()
        .with_json_total_key_bytes(49)
        .unwrap()
        .with_json_key_bytes(14)
        .unwrap();
    assert!(decode(&bytes, &exact).is_ok());
    for lowered in [
        exact.clone().with_body_bytes(bytes.len() - 1).unwrap(),
        exact.clone().with_json_depth(2).unwrap(),
        exact.clone().with_json_values(10).unwrap(),
        exact.clone().with_json_members(4).unwrap(),
        exact.clone().with_json_total_key_bytes(48).unwrap(),
        exact.with_json_key_bytes(13).unwrap(),
    ] {
        assert!(matches!(
            decode(&bytes, &lowered),
            Err(FailureKind::InvalidResponse)
        ));
    }
}

#[test]
fn status_profile_and_replacement_use_decoded_utf8_budgets() {
    // Profiles draft 03 §4, RFC 9773 §5 and design §§6.1 and 10.1. Preserve exact
    // observations, including server defaults, without interpreting a predecessor.
    let caps = limits();
    for field in ["status", "profile", "replaces"] {
        for suffix in ["A", "AB", "ABC"] {
            let mut body = ready();
            let text = format!("{}{suffix}", "é".repeat(127));
            body[field] = json!(text);
            let escaped = body.to_string().replace('é', r"\u00e9");
            let result = decode(escaped.as_bytes(), &caps);
            if text.len() > 256 {
                assert!(matches!(result, Err(FailureKind::InvalidResponse)));
            } else {
                let order = result.unwrap();
                let observed = match field {
                    "profile" => order.profile.unwrap(),
                    "replaces" => order.replaces.unwrap(),
                    _ => order.status,
                };
                assert!(observed.eq(&text));
            }
        }
        for invalid in ["", "a\0", "\n", "a\u{007f}", "\u{0085}", "\u{009f}"] {
            let mut body = ready();
            body[field] = json!(invalid);
            rejected(&body, &caps);
        }
    }
    let mut body = ready();
    body["profile"] = json!("é".repeat(8));
    let exact = caps
        .with_profile_name_bytes(16)
        .unwrap()
        .with_json_key_bytes(16)
        .unwrap();
    assert!(read(&body, &exact).is_ok());
    rejected(&body, &exact.clone().with_profile_name_bytes(15).unwrap());
    rejected(&body, &exact.with_json_key_bytes(15).unwrap());
}

#[test]
fn authorization_and_identifier_ceilings_are_independent() {
    // RFC 8555 §§7.1.3 and 7.4. No relationship between the two array lengths is assumed.
    let mut body = ready();
    let caps = limits()
        .with_identifiers(2)
        .unwrap()
        .with_authorizations(3)
        .unwrap();
    body["identifiers"] = json!([
        {"type":"dns","value":"leaf.example"},
        {"type":"dns","value":"*.leaf.example"}
    ]);
    body["authorizations"] = json!([
        "https://a.example/",
        "https://b.example/",
        "https://c.example/"
    ]);
    assert!(read(&body, &caps).is_ok());
    rejected(&body, &caps.clone().with_identifiers(1).unwrap());
    rejected(&body, &caps.with_authorizations(2).unwrap());

    let caps = limits();
    body["identifiers"] = json!(
        (0..129)
            .map(|i| json!({"type":"dns","value":format!("n{i}.example")}))
            .collect::<Vec<_>>()
    );
    rejected(&body, &caps);
    let mut body = ready();
    body["authorizations"] = json!(
        (0..129)
            .map(|i| format!("https://ca.example/a/{i}"))
            .collect::<Vec<_>>()
    );
    rejected(&body, &caps);
}

#[test]
fn check_the_complete_name_and_each_observed_url() {
    // RFC 1035 §2.3.4, RFC 8555 §§6.4 and 8.4 and design §§4.2–4.3 and 7.1.
    let caps = limits();
    let mut body = ready();
    let name = format!(
        "*.{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(45)
    );
    assert_eq!(name.len(), 239);
    body["identifiers"][0]["value"] = json!(name);
    assert!(read(&body, &caps).is_ok());
    body["identifiers"][0]["value"] = json!(format!("{name}a"));
    rejected(&body, &caps);

    let shorter = caps.clone().with_url_bytes(8_191).unwrap();
    for field in ["authorizations", "finalize", "certificate"] {
        for len in [8_192, 8_193] {
            let mut body = ready();
            let url = format!("{:a<len$}", "https://ca.example/");
            body[field] = if field == "authorizations" {
                json!([url])
            } else {
                json!(url)
            };
            assert_eq!(read(&body, &caps).is_ok(), len == 8_192);
            rejected(&body, &shorter);
        }
    }
}

#[test]
fn maximum_lists_fit_the_independent_http_body_example() {
    // RFC 8555 §§7.1.3 and 7.4. Mirror the independent wire size in docs/vectors/boundaries.mjs.
    let caps = limits();
    let names = (0..128)
        .map(|i| json!({"type":"dns","value":format!("n{i}.example")}))
        .collect::<Vec<_>>();
    let urls = (0..128)
        .map(|i| format!("{:a<8150}", format!("https://ca.example/a{i}/")))
        .collect::<Vec<_>>();
    let mut bytes = serde_json::to_vec(&json!({
        "status":"pending", "expires":"2027-01-01T00:00:00Z",
        "identifiers":names, "authorizations":urls,
        "finalize":format!("{:a<40}", "https://ca.example/finalize/"),
    }))
    .unwrap();
    assert_eq!(bytes.len(), 1_048_480);
    let order = decode(&bytes, &caps).unwrap();
    assert_eq!(order.identifiers.len(), 128);
    assert_eq!(order.authorizations.len(), 128);
    for (index, name) in order.identifiers.iter().enumerate() {
        assert!(name.as_str().eq(&format!("n{index}.example")));
        assert!(order.authorizations[index].as_str().eq(&urls[index]));
    }
    bytes.resize(1_048_576, b' ');
    assert!(decode(&bytes, &caps).is_ok());
    bytes.push(b' ');
    assert!(matches!(
        decode(&bytes, &caps),
        Err(FailureKind::InvalidResponse)
    ));
}
