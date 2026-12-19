//! RFC 8259 §§2–8, RFC 4648 §§3.5 and 5, and the stricter local schema in design §10.1.

use std::time::UNIX_EPOCH;

use certwright::{RecordVersion, ResumeError, RoutingPolicy, Scope};

use super::{Context, FIELDS, changed, object, reference};

#[test]
fn exactly_one_utf8_object_with_only_the_permitted_fields() {
    let context = Context::new();
    let document = object(&FIELDS);
    for bad in ["", "null", "false", "42", "{}", "[]", r#"["account",1]"#] {
        assert!(context.restore(bad).is_err());
    }
    for (before, after) in [
        ("\u{feff}", ""),
        ("", " null"),
        ("", "{}"),
        ("", "\0"),
        ("[", "]"),
        ("", "\u{a0}"),
    ] {
        assert!(
            context
                .restore(format!("{before}{document}{after}"))
                .is_err()
        );
    }
    let mut invalid_utf8 = document.as_bytes().to_vec();
    let offset = document.find("valid").unwrap();
    invalid_utf8[offset] = 0xff;
    assert!(context.restore(invalid_utf8).is_err());
    for (i, (name, value)) in FIELDS.iter().copied().enumerate() {
        let mut fields = FIELDS.to_vec();
        fields.remove(i);
        assert_eq!(context.restore(object(&fields)).is_ok(), name == "orders");
        assert!(context.restore(changed(name, "null")).is_err());
        assert!(context.restore(changed(name, r#""""#)).is_err());
        let mut duplicates = FIELDS.to_vec();
        duplicates.push((name, value));
        assert!(context.restore(object(&duplicates)).is_err());
    }
    for name in [
        "parent_id",
        "parent_revision",
        "registry",
        "claim",
        "account",
        "contact",
        "termsOfServiceAgreed",
        "externalAccountBinding",
        "association",
        "nonce",
        "key",
        "jws",
        "expires",
        "permissions",
        "creation_attempt",
        "Status",
        "extra",
        "observedAt",
    ] {
        let mut fields = FIELDS.to_vec();
        fields.push((name, "true"));
        assert!(context.restore(object(&fields)).is_err());
    }
}

#[test]
fn compare_decoded_keys_and_values_without_normalizing_urls_or_text() {
    let context = Context::new();
    let mut fields = FIELDS;
    fields.reverse();
    let document = object(&fields)
        .replace("status", r"st\u0061tus")
        .replace("valid", r"v\u0061lid")
        .replace("account%41", r"acc\u006funt%41")
        .replace("https://", r"https:\/\/")
        .replace("-fn5", r"\u002dfn5");
    let restored = context.restore(format!(" \t{document}\r\n")).unwrap();
    assert!(restored.encode().unwrap().as_slice() == object(&FIELDS).as_bytes());
    for extra in [
        r"st\u0061tus",
        r"\u0069d",
        r"fingerpr\u0069nt",
        r"\u006frders",
    ] {
        let mut fields = FIELDS.to_vec();
        fields.insert(0, (extra, r#""ignored""#));
        assert!(context.restore(object(&fields)).is_err());
    }
    for status in [r#""\uDFFF""#, r#""\uD800""#, r#""\uD800other""#] {
        assert!(context.restore(changed("status", status)).is_err());
    }
    let restored = context
        .restore(changed("status", r#""\uD83D\uDD12""#))
        .unwrap();
    assert!(restored.status().eq("🔒"));
}

#[test]
fn the_account_root_accepts_only_supported_versions_and_dialect() {
    let context = Context::new();
    for (key, value) in [
        ("schema", "0"),
        ("schema", "2"),
        ("kind", r#""order""#),
        ("kind", r#""Account""#),
        ("dialect", r#""mtc-09+tai-08""#),
        ("dialect", r#""Classic""#),
        ("fingerprint_version", "0"),
        ("fingerprint_version", "255"),
    ] {
        assert_eq!(
            context.restore(changed(key, value)).unwrap_err(),
            ResumeError::Unsupported
        );
    }
    // The fingerprint version must be checked before interpreting the digest (design §5.4).
    let wrong = changed("fingerprint_version", "2").replace("-fn5", "!!!!");
    assert_eq!(
        context.restore(wrong).unwrap_err(),
        ResumeError::Unsupported
    );
}

#[test]
fn reject_noncanonical_binary_values_even_when_the_payload_bits_match() {
    let context = Context::new();
    for (name, raw) in FIELDS
        .into_iter()
        .filter(|(k, _)| matches!(*k, "id" | "scope" | "fingerprint"))
    {
        let value = raw.trim_matches('"');
        let (prefix, _) = value.split_at(value.len() - 1);
        let alias = if name == "fingerprint" { 'l' } else { 'x' };
        for invalid in [
            format!("{prefix}{alias}"),
            format!("{value}="),
            format!("{value}=="),
            format!("{value} "),
            format!(" {value}"),
            prefix.to_owned(),
            value.replace('_', "/").replace('-', "+"),
            "A".repeat(value.len()),
        ] {
            let literal = serde_json::to_string(&invalid).unwrap();
            assert!(context.restore(changed(name, &literal)).is_err());
        }
    }
}

#[test]
fn exact_unsigned_decimals_reject_negative_zero_exponents_and_overflow() {
    let context = Context::new();
    for (name, correct) in [
        ("revision", "0"),
        ("generation", "9"),
        ("schema", "1"),
        ("fingerprint_version", "1"),
    ] {
        for bad in [
            "-0",
            "-1",
            "+0",
            "00",
            "01",
            "0.0",
            "0e0",
            "-0e100",
            "9.0",
            "9e+0",
            "90e-1",
            "1.0",
            "1E0",
            "1.00000000000000000001",
            "1e-500",
            "1e309",
            "256",
            "257",
            "18446744073709551616",
            "18446744073709551617",
            "true",
            "[]",
            "{}",
        ] {
            assert!(context.restore(changed(name, bad)).is_err());
        }
        assert!(
            context
                .restore(changed(name, &format!(r#""{correct}""#)))
                .is_err()
        );
    }
}

#[test]
fn large_revisions_and_generations_remain_distinct_above_binary64_precision() {
    let mut context = Context::new();
    for n in [0, 1, 9_007_199_254_740_993, u64::MAX] {
        context.version = RecordVersion::new(context.version.id(), n);
        let old = context.routing.scope();
        context.routing =
            RoutingPolicy::new(Scope::new(old.provider(), n, old.directory().clone()));
        context.trusted = reference(&context.routing, context.trusted.url(), 0xf9);
        let doc = changed("revision", &n.to_string())
            .replace(r#""generation":9"#, &format!(r#""generation":{n}"#));
        let restored = context.restore(&doc).unwrap();
        assert_eq!(restored.version().revision(), n);
        assert_eq!(restored.reference().scope().generation(), n);
        assert!(
            context
                .project(UNIX_EPOCH, "valid")
                .unwrap()
                .encode()
                .unwrap()
                .as_slice()
                == doc.as_bytes()
        );
        for key in ["generation", "revision"] {
            let changed = doc.replace(&format!(r#""{key}":{n}"#), &format!(r#""{key}":{}"#, n ^ 1));
            assert!(context.restore(changed).is_err());
        }
    }
}

#[test]
fn private_serde_names_never_supply_scalars_or_hide_siblings() {
    // Design §14.2. Also run with arbitrary_precision, raw_value and float_roundtrip together.
    let context = Context::new();
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
        "$serde_json::private::RawValue",
        r"\u0024serde_json::private::RawValue",
    ] {
        let payload = serde_json::to_string(&object(&FIELDS)).unwrap();
        assert!(context.restore(object(&[(key, &payload)])).is_err());
        for (name, expected) in FIELDS {
            let quoted = serde_json::to_string(expected).unwrap();
            let nested = object(&[(key, &quoted)]);
            assert!(context.restore(changed(name, &nested)).is_err());
            let extra = object(&[(key, &quoted), ("other", "0")]);
            assert!(context.restore(changed(name, &extra)).is_err());
        }
        for position in [0, FIELDS.len()] {
            let mut fields = FIELDS.to_vec();
            fields.insert(position, (key, r#""0""#));
            assert!(context.restore(object(&fields)).is_err());
        }
    }
}

#[test]
fn an_unusable_saved_listing_cannot_silently_become_an_omission() {
    // RFC 3986 §§2–4 and design §4.2. List references are absolute and independently authorized.
    let context = Context::new();
    for bad in [
        "/orders",
        "http://ca.example/orders",
        "https://u@ca.example/orders",
        "https://ca.example/#",
        "https://ca.example/a/%2e%2e/b",
        "https://ca.example/a%2Fb",
        "https://ca.example/%",
        "https://ca.example/é",
        "https://other.example/orders",
        "https://127.0.0.1/list",
    ] {
        let literal = serde_json::to_string(bad).unwrap();
        assert!(context.restore(changed("orders", &literal)).is_err());
    }
}
