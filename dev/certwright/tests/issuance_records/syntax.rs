//! RFC 8259 §§2–8, RFC 4648 §§3.5 and 5, design §§10.1, 12.3 and 14.2.
//! Exercise these same vectors with independent and unified `serde_json` features.

use std::{error::Error, time::UNIX_EPOCH};

use certwright::{ProvisionalOrderRecord, RecordVersion, ResumeError};
use serde_json::{Value, json, to_string, to_vec};

use super::{ALL, Context, IDS, account, id, limits, reference, version};

fn extra(document: &str, name: &str, literal: &str) -> String {
    format!(
        r#"{{"{name}":{literal},{}"#,
        document.strip_prefix('{').unwrap()
    )
}

#[test]
fn only_the_exact_members_of_one_utf8_object_are_accepted() {
    let cx = Context::new();
    for kind in ALL {
        let doc = kind.document();
        for bad in [
            format!("[{doc}]"),
            format!("{doc} null"),
            format!("{doc}{doc}"),
            format!("{doc}\0"),
            format!("\u{feff}{doc}"),
            format!("{doc}\u{a0}"),
            extra(&doc, r"\u0075rl", r#""private-marker""#),
            extra(&doc, r"parent_\u0069d", r#""private-marker""#),
        ] {
            assert!(cx.decode(kind, bad.as_bytes()).is_err());
        }
        let mut invalid_utf8 = doc.clone().into_bytes();
        invalid_utf8[doc.find("https").unwrap()] = 0xff;
        assert!(cx.decode(kind, &invalid_utf8).is_err());
        let fields = kind.fields();
        for (name, value) in &fields {
            let mut missing = fields.clone();
            missing.remove(name);
            // Both order validity bounds may be absent. The trusted request explicitly
            // selected a profile, and the complete order and authorization here are valid.
            let optional = matches!(name.as_str(), "not_before" | "not_after");
            assert_eq!(
                cx.decode(kind, &to_vec(&missing).unwrap()).is_ok(),
                optional,
                "{kind:?} {name}"
            );
            assert!(cx.decode(kind, &kind.changed(name, Value::Null)).is_err());
            assert!(cx.decode(kind, &kind.changed(name, json!(""))).is_err());
            let duplicate = extra(&doc, name, &to_string(value).unwrap());
            assert!(cx.decode(kind, duplicate.as_bytes()).is_err());
        }
    }
}

#[test]
fn no_cross_kind_members_or_secret_payloads_and_no_error_reflection() {
    let cx = Context::new();
    for kind in ALL {
        let fields = kind.fields();
        for name in [
            "replaces",
            "profile",
            "identifiers",
            "status",
            "expires",
            "type",
            "token",
            "challenges",
            "txt",
            "approval",
            "guard",
            "authorization",
            "authorizations",
            "challenge",
            "certificate",
            "formats",
            "issuance",
            "collection",
            "paths",
            "csr",
            "notBefore",
            "contacts",
            "nonce",
            "jws",
            "der",
            "key",
            "externalAccountBinding",
            "$serde_json::private::Number",
            "$serde_json::private::RawValue",
            "unexpected",
        ] {
            if fields.contains_key(name) {
                continue;
            }
            let doc = extra(&kind.document(), name, r#""private-marker""#);
            let error = cx.decode(kind, doc.as_bytes()).unwrap_err();
            assert_eq!(error, ResumeError::InvalidRecord);
            let display = format!("{error} {error:?} {error:#?}");
            assert!(!display.contains("private-marker") && !display.contains("example"));
            assert!(error.source().is_none());
        }
        for other in ALL {
            if kind != other {
                assert!(cx.decode(kind, other.document().as_bytes()).is_err());
            }
        }
        for (key, value) in [
            ("schema", json!(2)),
            ("kind", json!("Order")),
            ("dialect", json!("mtc-09+tai-08")),
            ("dialect", json!("Classic")),
        ] {
            assert_eq!(
                cx.decode(kind, &kind.changed(key, value)).unwrap_err(),
                ResumeError::Unsupported
            );
        }
    }
}

#[test]
fn private_serde_keys_cannot_supply_a_number_or_hide_duplicate_keys() {
    let cx = Context::new();
    for kind in ALL {
        for name in ["schema", "parent_revision", "generation", "revision"] {
            for marker in [
                "$serde_json::private::Number",
                "$serde_json::private::RawValue",
            ] {
                let wrapped = json!({ (marker): kind.fields()[name].to_string() });
                assert!(cx.decode(kind, &kind.changed(name, wrapped)).is_err());
            }
            let mut fields = kind.fields();
            fields.remove(name);
            for bad in [
                "-1",
                "+0",
                "00",
                "01",
                "1.0",
                "1e0",
                "1e-500",
                "1e309",
                "256",
                "18446744073709551614",
                "18446744073709551615.0",
                "18446744073709551615E0",
                "18446744073709551616",
                "18446744073709551617",
                r#""18446744073709551615""#,
                "true",
                "[]",
                "{}",
            ] {
                let doc = extra(&to_string(&fields).unwrap(), name, bad);
                assert!(cx.decode(kind, doc.as_bytes()).is_err());
            }
        }
    }
}

#[test]
fn exact_zero_and_large_parent_revisions_reject_nearest_neighbors() {
    let cx = Context::new();
    for revision in [0, 9_007_199_254_740_993, u64::MAX] {
        let parent = account(
            &cx.routes,
            RecordVersion::new(id(3), revision),
            "https://ca.example/account",
            13,
        );
        let trusted = reference(
            &parent,
            cx.trusted.intent().names().clone(),
            None,
            super::LOCATION,
            &cx.routes,
        );
        let saved = ProvisionalOrderRecord::new(
            version(1),
            &parent,
            &trusted,
            UNIX_EPOCH,
            &cx.routes,
            &limits(),
        )
        .unwrap()
        .encode()
        .unwrap();
        let decode = |bytes: &[u8]| {
            ProvisionalOrderRecord::decode(
                bytes,
                version(1),
                &parent,
                &trusted,
                &cx.routes,
                &limits(),
            )
        };
        assert_eq!(
            decode(saved.as_bytes()).unwrap().parent().revision(),
            revision
        );
        let document = str::from_utf8(saved.as_bytes()).unwrap();
        let key = format!(r#""parent_revision":{revision}"#);
        for bad in [
            "-0".to_owned(),
            (revision ^ 1).to_string(),
            format!("{revision}e0"),
        ] {
            let changed = document.replace(&key, &format!(r#""parent_revision":{bad}"#));
            assert!(decode(changed.as_bytes()).is_err());
        }
    }
}

#[test]
fn binary_ids_require_canonical_unpadded_spelling_and_the_trusted_bytes() {
    let cx = Context::new();
    for kind in ALL {
        let fields = kind.fields();
        for name in [
            "id",
            "scope",
            "parent_id",
            "intent",
            "creation_journal",
            "creation_attempt",
            "issuance",
        ] {
            let Some(value) = fields.get(name) else {
                continue;
            };
            let valid = value.as_str().unwrap();
            let (prefix, last) = valid.split_at(21);
            // Each alias changes only an unused low bit in the last sextet.
            let alias = match last {
                "A" => "B",
                "Q" => "R",
                "g" => "h",
                "w" => "x",
                _ => panic!("unexpected synthetic identifier"),
            };
            for bad in [
                format!("{prefix}{alias}"),
                format!("{valid}="),
                format!("{valid}=="),
                prefix.to_owned(),
                IDS[0].to_owned(),
                IDS[10].to_owned(),
                " ".repeat(22),
            ] {
                if bad != valid {
                    assert!(cx.decode(kind, &kind.changed(name, json!(bad))).is_err());
                }
            }
        }
    }
}
