//! RFC 8555 §§7.1.3 and 7.4, design §§4.3, 10.1 and 15.2.
//! Mirrors docs/vectors/boundaries.mjs checkOrderSize using public client types.
//! The maximal local projection excludes the unsupported replacement extension.

use certwright::{DnsNames, Limits, OrderRecord, RecordVersion, ResumeError};
use serde_json::{Value, json, to_vec};

use super::{IDS, account, id, limits, reference, routing, target};

fn url(prefix: &str, len: usize) -> String {
    let mut value = format!("https://ca.example/{prefix}/");
    value.push_str(&"a".repeat(len.checked_sub(value.len()).unwrap()));
    value
}

fn name(i: usize, maximal: bool) -> String {
    if !maximal {
        return format!("n{i}.example");
    }
    let first = format!("n{i}");
    let name = format!(
        "*.{first:a<63}.{}.{}.{}",
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(45),
    );
    assert_eq!(name.len(), 239);
    name
}

fn document(maximal: bool) -> Value {
    let names: Vec<_> = (0..128).map(|i| name(i, maximal)).collect();
    let width = if maximal { 8_192 } else { 8_150 };
    let urls: Vec<_> = (0..128).map(|i| url(&format!("a{i}"), width)).collect();
    let mut order = json!({
        "schema": 1, "kind": "order", "id": IDS[1], "revision": 1,
        "scope": IDS[2], "generation": 1, "directory": url("d", 34),
        "dialect": "classic", "observed_at": "2026-12-18T00:00:00Z",
        "parent_id": IDS[3], "parent_revision": 1, "intent": IDS[4],
        "creation_attempt": IDS[5], "creation_journal": IDS[6],
        "expected_names": names, "url": url("o", 8192),
        "status": "pending", "authorizations": urls, "finalize": url("finalize", 40),
        "expires": "2027-01-01T00:00:00Z",
    });
    if maximal {
        order["status"] = json!("valid");
        order["directory"] = json!(url("d", 512));
        order["finalize"] = json!(url("f", 8_192));
        order["certificate"] = json!(url("c", 8_192));
        order["requested_profile"] = json!("\"".repeat(256));
        order["selected_profile"] = json!("\"".repeat(256));
        order["not_before"] = json!("2026-12-18T00:00:00Z");
        order["not_after"] = json!("2027-03-18T00:00:00Z");
    } else {
        // The 8 KiB Location was outside the successful HTTP response body.
        let identifiers: Vec<_> = names
            .iter()
            .map(|name| json!({"type":"dns","value":name}))
            .collect();
        let body = json!({
            "status":"pending", "authorizations":urls, "finalize":url("finalize", 40),
            "expires":"2027-01-01T00:00:00Z", "identifiers":identifiers,
        });
        assert_eq!(to_vec(&body).unwrap().len(), 1_048_480);
    }
    order
}

#[test]
fn full_wire_example_and_joint_local_maxima_keep_all_fields_and_exact_bytes() {
    for maximal in [false, true] {
        let doc = document(maximal);
        let bytes = to_vec(&doc).unwrap();
        assert!(bytes.len() > 1_048_576 && bytes.len() <= 1_114_496);
        if !maximal {
            assert_eq!(bytes.len(), 1_054_142);
        }
        let directory = if maximal { url("d", 512) } else { url("d", 34) };
        let routes = routing(&directory, 1);
        let parent = account(
            &routes,
            RecordVersion::new(id(3), 1),
            "https://ca.example/k",
            13,
        );
        let names = DnsNames::parse((0..128).map(|i| name(i, maximal)), &limits()).unwrap();
        let profile = maximal.then(|| "\"".repeat(256));
        let trusted = reference(
            &parent,
            names,
            profile.as_deref(),
            &url("o", 8_192),
            &routes,
        );
        let version = RecordVersion::new(id(1), 1);
        let decode = |bytes: &[u8], caps: &Limits| {
            OrderRecord::decode(bytes, version, &parent, &trusted, &routes, caps)
        };
        let exact = limits().with_order_resume_bytes(bytes.len()).unwrap();
        let record = decode(&bytes, &exact).unwrap();
        let restored = record.reference();
        assert_eq!(record.parent(), parent.version());
        assert_eq!(restored.url(), &target(&url("o", 8_192)));
        assert_eq!(restored.intent().names(), trusted.intent().names());
        assert_eq!(restored.intent().creation(), trusted.intent().creation());
        assert_eq!(restored.intent().requested_profile(), profile.as_deref());
        let details = restored.details().unwrap();
        assert_eq!(details.authorizations().len(), 128);
        for (i, item) in details.authorizations().iter().enumerate() {
            assert!(
                item.as_str()
                    .eq(&url(&format!("a{i}"), if maximal { 8_192 } else { 8_150 }))
            );
        }
        let project = |caps: &Limits| {
            OrderRecord::new(
                version,
                &parent,
                restored,
                record.observed_at(),
                &routes,
                caps,
            )
        };
        let encoded = project(&exact).unwrap().encode().unwrap();
        assert_eq!(encoded.as_bytes().len(), bytes.len());
        let values: Value = serde_json::from_slice(encoded.as_bytes()).unwrap();
        assert!(values.eq(&doc));
        let saved = OrderRecord::decode(
            encoded.as_bytes(),
            version,
            &parent,
            restored,
            &routes,
            &exact,
        )
        .unwrap();
        assert!(saved.encode().unwrap().as_bytes() == encoded.as_bytes());
        let short = limits()
            .with_order_resume_bytes(bytes.len().checked_sub(1).unwrap())
            .unwrap();
        assert_eq!(project(&short).unwrap_err(), ResumeError::LimitExceeded);
        assert_eq!(
            decode(&bytes, &short).unwrap_err(),
            ResumeError::LimitExceeded
        );
        for cap in [
            limits().with_authorizations(127).unwrap(),
            limits().with_identifiers(127).unwrap(),
            limits().with_url_bytes(8_191).unwrap(),
        ] {
            assert!(project(&cap).is_err());
            assert!(decode(&bytes, &cap).is_err());
        }
    }
}

#[test]
fn reject_excess_array_entries_url_bytes_and_unsupported_replacements() {
    let mut doc = document(true);
    let routes = routing(&url("d", 512), 1);
    let parent = account(
        &routes,
        RecordVersion::new(id(3), 1),
        "https://ca.example/k",
        13,
    );
    let names = DnsNames::parse((0..128).map(|i| name(i, true)), &limits()).unwrap();
    let trusted = reference(
        &parent,
        names,
        Some(&"\"".repeat(256)),
        &url("o", 8_192),
        &routes,
    );
    let reject = |doc: &Value| {
        let bytes = to_vec(doc).unwrap();
        assert!(bytes.len() < limits().order_resume_bytes());
        assert_eq!(
            OrderRecord::decode(
                &bytes,
                RecordVersion::new(id(1), 1),
                &parent,
                &trusted,
                &routes,
                &limits(),
            )
            .unwrap_err(),
            ResumeError::InvalidRecord
        );
    };
    for (field, extra) in [
        ("expected_names", json!(name(128, true))),
        ("authorizations", json!(url("extra", 8_192))),
    ] {
        doc[field].as_array_mut().unwrap().push(extra);
        reject(&doc);
        doc[field].as_array_mut().unwrap().pop();
    }
    for field in ["url", "finalize", "certificate"] {
        let original = doc[field].take();
        doc[field] = json!(url("extra", 8_193));
        reject(&doc);
        doc[field] = original;
    }
    doc["authorizations"][0] = json!(url("too-long", 8_193));
    reject(&doc);
    doc["authorizations"][0] = json!(url("a0", 8_192));
    doc["replaces"] = json!(format!("{}.AQ", IDS[7]));
    reject(&doc);
}
