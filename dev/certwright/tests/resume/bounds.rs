//! Design §§4.3, 10.1 and 14.2. Enforce the caller's independent storage, key and URL limits
//! on both submission of a local observation and restoration of a serialized one.

use std::time::UNIX_EPOCH;

use certwright::{DirectoryUrl, ResumeError, RoutingPolicy, Scope, Target};

use super::{Context, FIELDS, changed, limits, object, reference};

#[test]
fn count_whitespace_before_parsing_independently_of_all_http_limits() {
    let mut context = Context::new();
    context.limits = limits()
        .with_body_bytes(1)
        .unwrap()
        .with_directory_body_bytes(1)
        .unwrap()
        .with_request_body_bytes(1)
        .unwrap();
    assert_eq!(context.limits.resume_bytes(), 1_048_576);
    assert!(limits().with_resume_bytes(0).is_err());
    assert!(limits().with_resume_bytes(1_048_577).is_err());
    assert!(context.project(UNIX_EPOCH, "valid").is_ok());
    let mut bytes = object(&FIELDS).into_bytes();
    for (size, accepted) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        bytes.resize(size, b' ');
        assert_eq!(context.restore(&bytes).is_ok(), accepted);
    }
    bytes.fill(0xff);
    assert_eq!(
        context.restore(&bytes).unwrap_err(),
        ResumeError::LimitExceeded
    );
}

#[test]
fn exact_output_size_includes_required_escaping_and_omits_absent_fields() {
    // RFC 8259 §7. Every quote and backslash adds a byte. A slash needs no escape.
    for present in [true, false] {
        let mut context = Context::new();
        if !present {
            context.orders = None;
        }
        let status = "\"\\/é".repeat(51);
        let encoded = context
            .project(UNIX_EPOCH, &status)
            .unwrap()
            .encode()
            .unwrap();
        let encoded = encoded.as_bytes();
        for size in [encoded.len() - 1, encoded.len(), encoded.len() + 1] {
            context.limits = limits().with_resume_bytes(size).unwrap();
            let fits = size >= encoded.len();
            assert_eq!(context.project(UNIX_EPOCH, &status).is_ok(), fits);
            assert_eq!(context.restore(encoded).is_ok(), fits);
            let mut spaced = encoded.to_vec();
            spaced.push(b' ');
            assert_eq!(context.restore(&spaced).is_ok(), size > encoded.len());
        }
    }
}

#[test]
fn local_output_must_fit_the_same_json_structure_as_the_input() {
    for (present, members, key_bytes) in [(true, 14, 107), (false, 13, 101)] {
        let mut context = Context::new();
        if !present {
            context.orders = None;
        }
        let encoded = context
            .project(UNIX_EPOCH, "valid")
            .unwrap()
            .encode()
            .unwrap();
        // One root and one scalar per key. The longest key is fingerprint_version.
        context.limits = limits()
            .with_json_depth(1)
            .unwrap()
            .with_json_members(members)
            .unwrap()
            .with_json_values(members + 1)
            .unwrap()
            .with_json_key_bytes(19)
            .unwrap()
            .with_json_total_key_bytes(key_bytes)
            .unwrap();
        assert!(context.project(UNIX_EPOCH, "valid").is_ok());
        assert!(context.restore(&encoded).is_ok());
        let escaped = str::from_utf8(encoded.as_bytes())
            .unwrap()
            .replace("fingerprint_version", r"fingerpr\u0069nt_version");
        assert!(context.restore(&escaped).is_ok());
        for cap in [
            limits().with_json_members(members - 1).unwrap(),
            limits().with_json_values(members).unwrap(),
            limits().with_json_key_bytes(18).unwrap(),
            limits().with_json_total_key_bytes(key_bytes - 1).unwrap(),
        ] {
            context.limits = cap;
            assert_eq!(
                context.project(UNIX_EPOCH, "valid").unwrap_err(),
                ResumeError::LimitExceeded
            );
            assert!(context.restore(&encoded).is_err());
            assert!(context.restore(&escaped).is_err());
        }
    }
}

#[test]
fn validate_decoded_status_bytes_and_unicode_control_characters() {
    let context = Context::new();
    for (suffix, accepted) in [("a", true), ("ab", true), ("abc", false)] {
        let status = "é".repeat(127) + suffix;
        let escaped = format!(r#""{}{suffix}""#, r"\u00e9".repeat(127));
        assert_eq!(context.project(UNIX_EPOCH, &status).is_ok(), accepted);
        assert_eq!(
            context.restore(changed("status", &escaped)).is_ok(),
            accepted
        );
    }
    for bad in [
        "", "\0", "a\nb", "\t", "\u{1f}", "\u{7f}", "\u{80}", "\u{85}", "\u{9f}",
    ] {
        assert!(context.project(UNIX_EPOCH, bad).is_err());
        assert!(
            context
                .restore(changed("status", &serde_json::to_string(bad).unwrap()))
                .is_err()
        );
    }
    // Profile and contact policies govern different fields.
    let mut context = context;
    context.limits = limits()
        .with_profile_name_bytes(1)
        .unwrap()
        .with_contact_bytes(1)
        .unwrap();
    let status = "\\".repeat(256);
    let bytes = context
        .project(UNIX_EPOCH, &status)
        .unwrap()
        .encode()
        .unwrap();
    assert!(context.restore(&bytes).unwrap().status().eq(&status));
}

fn url(size: usize) -> String {
    let base = "https://ca.example/";
    format!(
        "{base}{}",
        "x".repeat(size.checked_sub(base.len()).unwrap())
    )
}

#[test]
fn maximum_directory_account_and_listing_lengths_and_tighter_current_limits() {
    let mut context = Context::new();
    let directory = DirectoryUrl::new(&url(512), &context.limits).unwrap();
    let scope = Scope::new(context.routing.scope().provider(), 9, directory);
    context.routing = RoutingPolicy::new(scope);
    let account = Target::parse(&url(8_192), &context.limits).unwrap();
    context.trusted = reference(&context.routing, &account, 0xf9);
    context.orders = Some(Target::parse(&(url(8_191) + "?"), &context.limits).unwrap());
    let saved = context
        .project(UNIX_EPOCH, "valid")
        .unwrap()
        .encode()
        .unwrap();
    let restored = context.restore(&saved).unwrap();
    assert_eq!(restored.reference().url(), &account);
    assert_eq!(restored.orders(), context.orders.as_ref());
    for cap in [
        limits().with_directory_url_bytes(511).unwrap(),
        limits().with_url_bytes(8_191).unwrap(),
    ] {
        context.limits = cap;
        assert_eq!(
            context.project(UNIX_EPOCH, "valid").unwrap_err(),
            ResumeError::LimitExceeded
        );
        assert!(context.restore(&saved).is_err());
    }
    // Isolate the listing limit with a shorter account URL.
    context = Context::new();
    for (n, accepted) in [(8_191, true), (8_192, true), (8_193, false)] {
        let document = changed("orders", &format!(r#""{}""#, url(n)));
        assert_eq!(context.restore(&document).is_ok(), accepted);
    }
    context.orders = Some(account);
    context.limits = limits().with_url_bytes(8_191).unwrap();
    assert_eq!(
        context.project(UNIX_EPOCH, "valid").unwrap_err(),
        ResumeError::LimitExceeded
    );
    assert!(
        context
            .restore(changed("orders", &format!(r#""{}""#, url(8_192))))
            .is_err()
    );
}

// Design §§10.1 and 14.2. The JSON boundary deliberately discards individual parser
// errors. The caller can distinguish a full document limit before parsing.
#[test]
fn whole_document_and_local_limits_are_distinct_from_decoder_failures() {
    let mut context = Context::new();
    let status = "a".repeat(257);
    let doc = changed("status", &format!(r#""{status}""#));
    assert_eq!(
        context.project(UNIX_EPOCH, &status).unwrap_err(),
        ResumeError::LimitExceeded
    );
    assert_eq!(
        context.restore(&doc).unwrap_err(),
        ResumeError::InvalidRecord
    );
    context.limits = limits().with_resume_bytes(doc.len() - 1).unwrap();
    assert_eq!(
        context.restore(&doc).unwrap_err(),
        ResumeError::LimitExceeded
    );

    let valid = object(&FIELDS);
    context.limits = limits().with_json_members(FIELDS.len() - 1).unwrap();
    assert_eq!(
        context.restore(&valid).unwrap_err(),
        ResumeError::InvalidRecord
    );
    assert_eq!(
        context.project(UNIX_EPOCH, "valid").unwrap_err(),
        ResumeError::LimitExceeded
    );
}
