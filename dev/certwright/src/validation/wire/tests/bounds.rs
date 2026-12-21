//! RFC 8259 §§2–8, RFC 8555 §§7.1.4 and 8.4. Exercise lowered limits and hard ceilings.

use serde_json::json;

use crate::FailureKind;

use super::{authorization, bytes, challenge, dns, dns_index, limits, offered, reject_challenge};

#[test]
fn literal_token_boundaries_are_independent_of_encoded_nonces() {
    // RFC 8555 §§6.5.1 and 8.4, design §7.3. All residues and nonzero low bits are literal.
    let mut entry = dns();
    let caps = limits().with_nonce_bytes(1).unwrap();
    for size in [0, 1, 21, 22, 23, 24, 25, 26, 255, 256, 257] {
        let token = "_".repeat(size);
        entry["token"] = json!(token);
        let result = challenge(&bytes(&entry), &caps);
        assert_eq!(result.is_ok(), (22..=256).contains(&size));
        if let Ok(entry) = result {
            assert!(entry.token.unwrap().as_str().eq(&token));
        }
    }
    for cap in [1, 21, 22, 25] {
        let caps = limits().with_token_bytes(cap).unwrap();
        for size in [21, 22, 24, 25, 26] {
            entry["token"] = json!("A".repeat(size));
            assert_eq!(
                challenge(&bytes(&entry), &caps).is_ok(),
                (22..=cap).contains(&size)
            );
        }
    }
}

#[test]
fn literal_token_alphabet_after_json_decoding() {
    // RFC 4648 §5 and RFC 8555 §8.4. Include controls, padding, punctuation and whitespace.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut entry = dns();
    for c in (0..=127u8)
        .map(char::from)
        .chain(['é', 'α', 'Ｏ', '\u{200b}'])
    {
        entry["token"] = json!(format!("{}{c}", "x".repeat(21)));
        assert_eq!(
            challenge(&bytes(&entry), &limits()).is_ok(),
            alphabet.contains(c)
        );
    }
}

#[test]
fn authorization_count_includes_inert_choices_before_and_after_dns() {
    // Design §§4.3 and 7.2. Count occurrences before choosing a supported method.
    for cap in [2, 32] {
        let caps = limits().with_challenges(cap).unwrap();
        for count in [1, 2, 3, 31, 32, 33] {
            let mut entries: Vec<_> = (0..count)
                .map(|index| json!({"status":"pending","url":format!("https://ca.example/{index}"),"type":"unknown"}))
                .collect();
            entries[count / 2] = dns();
            let result = authorization(&bytes(&offered(&entries)), &caps);
            assert_eq!(result.is_ok(), count <= cap);
            if let Ok(observation) = result {
                assert_eq!(observation.challenges.len(), count);
                assert!(dns_index(&observation).is_ok());
            }
        }
    }
}

#[test]
fn statuses_and_types_are_bounded_by_decoded_utf8_bytes() {
    // Design §10.1. Reject Unicode controls but keep unfamiliar case, spaces and UTF-8.
    let caps = limits().with_json_key_bytes(12).unwrap();
    for (value, allowed) in [
        (String::new(), false),
        (String::from("unknown\u{0085}"), false),
        (String::from("x\0"), false),
        (format!("{} ", "é".repeat(127)), true),
        ("é".repeat(128), true),
        (format!("{} ", "é".repeat(128)), false),
    ] {
        let mut document = offered(&[]);
        document["status"] = json!(value);
        let result = authorization(&bytes(&document), &caps);
        assert_eq!(result.is_ok(), allowed);
        if let Ok(observation) = result {
            assert!(observation.status.eq(&value));
        }
        for field in ["type", "status"] {
            let mut entry = dns();
            entry[field] = json!(value);
            let result = challenge(&bytes(&entry), &caps);
            assert_eq!(result.is_ok(), allowed);
            if let Ok(observation) = result {
                assert!(observation.kind == value || observation.status == value);
            }
        }
    }
}

#[test]
fn dns_owner_and_exact_absolute_url_ceiling_are_inclusive() {
    // RFC 1035 §2.3.4 and design §7.1. An owner adds 16 bytes to the base.
    for (tail, allowed) in [(44, true), (45, true), (46, false)] {
        let mut document = offered(&[]);
        let base = format!(
            "{}{}",
            format!("{}.", "a".repeat(63)).repeat(3),
            "b".repeat(tail)
        );
        document["identifier"]["value"] = json!(base);
        for wildcard in [false, true] {
            document["wildcard"] = json!(wildcard);
            assert_eq!(authorization(&bytes(&document), &limits()).is_ok(), allowed);
        }
    }
    // RFC 8555 §§6.1 and 6.4 and design §4.3. Measure decoded URL bytes.
    for cap in [64, 8_192] {
        let caps = limits().with_url_bytes(cap).unwrap();
        for size in [63, 64, 65, 8_191, 8_192, 8_193] {
            let mut entry = dns();
            let url = format!("{:x<width$}", "https://ca.example/", width = size);
            entry["url"] = json!(url);
            assert_eq!(challenge(&bytes(&entry), &caps).is_ok(), size <= cap);
        }
    }
}

#[test]
fn body_and_shared_json_budgets_cover_ignored_data() {
    // Design §§4.3 and 14.2. Count the root, nested arrays, maps and unknown members.
    for cap in [256, 1_048_576] {
        let caps = limits().with_body_bytes(cap).unwrap();
        let mut auth = bytes(&offered(&[]));
        let mut direct = bytes(&dns());
        for size in [255, 256, 257, 1_048_575, 1_048_576, 1_048_577] {
            auth.resize(size, b' ');
            direct.resize(size, b' ');
            assert_eq!(authorization(&auth, &caps).is_ok(), size <= cap);
            assert_eq!(challenge(&direct, &caps).is_ok(), size <= cap);
        }
    }
    let mut document = offered(&[dns()]);
    document["extra"] = json!([{"x":[]}]);
    let input = bytes(&document);
    for (depth, allowed) in [(3, false), (4, true), (5, true)] {
        assert_eq!(
            authorization(&input, &limits().with_json_depth(depth).unwrap()).is_ok(),
            allowed
        );
    }
    for (total, allowed) in [(4, false), (5, true), (6, true)] {
        assert_eq!(
            challenge(&bytes(&dns()), &limits().with_json_values(total).unwrap()).is_ok(),
            allowed
        );
    }
}

#[test]
fn reject_duplicate_fields_in_known_and_unrelated_subtrees() {
    // RFC 8259 §§2, 4 and 8.3. Require a single JSON document with unique decoded keys.
    for extra in [
        r#""status":"pending""#,
        r#""sta\u0074us":"invalid""#,
        r#""extension":{"a":1,"\u0061":2}"#,
        r#""extension":[{"k":true,"k":false}]"#,
        r#""extension":"\uD800""#,
        r#""extension":[1,]"#,
        r#""extension":1e9999"#,
    ] {
        for value in [offered(&[]), dns()] {
            let input = value.to_string().replacen('{', &format!("{{{extra},"), 1);
            let invalid = if value.get("identifier").is_some() {
                authorization(input.as_bytes(), &limits()).err()
            } else {
                challenge(input.as_bytes(), &limits()).err()
            };
            assert_eq!(invalid, Some(FailureKind::InvalidResponse));
        }
    }
    let unrelated = br#"{"type":"future","url":"https://ca.example/","status":"pending","token":{"a":1,"\u0061":2}}"#;
    assert_eq!(
        challenge(unrelated, &limits()).err(),
        Some(FailureKind::InvalidResponse)
    );
    let mut input = bytes(&dns());
    input.extend_from_slice(b"{}");
    assert_eq!(
        challenge(&input, &limits()).err(),
        Some(FailureKind::InvalidResponse)
    );
    let mut malformed = bytes(&offered(&[]));
    malformed.push(0xff);
    assert_eq!(
        authorization(&malformed, &limits()).err(),
        Some(FailureKind::InvalidResponse)
    );
}

#[test]
fn embedded_problem_uses_the_same_limits_as_a_direct_problem() {
    // RFC 8555 §§6.7.1 and 8.2, design §4.3. Count and bound nested diagnostic data.
    let mut entry = dns();
    entry["status"] = json!("processing");
    for count in [0, 1, 2] {
        entry["error"] = json!({"type":"urn:example", "detail":"abc",
            "subproblems":vec![json!({"type":"urn:other"}); count]});
        for size in [2, 3, 4] {
            let caps = limits()
                .with_subproblems(1)
                .unwrap()
                .with_problem_detail_bytes(size)
                .unwrap();
            let doc = bytes(&offered(&[entry.clone()]));
            assert_eq!(authorization(&doc, &caps).is_ok(), count <= 1 && size >= 3);
            assert_eq!(
                challenge(&bytes(&entry), &caps).is_ok(),
                count <= 1 && size >= 3
            );
        }
    }
    entry["error"]["subproblems"] = json!([{"type":"urn:other","status":null}]);
    reject_challenge(&entry);
}
