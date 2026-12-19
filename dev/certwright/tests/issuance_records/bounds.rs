//! Design §§4.3, 10.1 and 14.2. Charge the complete plaintext independently of HTTP.
//! Both projections and restored documents must fit the current policy.

use std::time::{Duration, UNIX_EPOCH};

use certwright::{
    AuthorizationRecord, AuthorizationRecordFields, ChallengeRecord, Limits, ResumeError,
};
use serde_json::{Value, json, to_vec};

use super::{
    ALL, AUTH, CHALLENGE, Context, LOCATION, Resource, limits, observed, reference, target, version,
};

fn ceiling(kind: Resource, cap: usize) -> Limits {
    let limits = limits()
        .with_body_bytes(1)
        .unwrap()
        .with_directory_body_bytes(1)
        .unwrap();
    if kind == Resource::Order {
        limits
            .with_order_resume_bytes(cap)
            .unwrap()
            .with_resume_bytes(1)
            .unwrap()
    } else {
        limits
            .with_resume_bytes(cap)
            .unwrap()
            .with_order_resume_bytes(1)
            .unwrap()
    }
}

#[test]
fn count_whitespace_before_parsing_and_never_raise_the_other_ceiling() {
    let mut cx = Context::new();
    for kind in ALL {
        let cap = if kind == Resource::Order {
            1_179_648
        } else {
            1_048_576
        };
        cx.limits = ceiling(kind, cap);
        let mut bytes = kind.document().into_bytes();
        bytes.resize(cap, b' ');
        assert!(cx.decode(kind, &bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(
            cx.decode(kind, &bytes).unwrap_err(),
            ResumeError::LimitExceeded
        );
        bytes.fill(0xff);
        assert_eq!(
            cx.decode(kind, &bytes).unwrap_err(),
            ResumeError::LimitExceeded
        );
        let compact = kind.document();
        cx.limits = ceiling(kind, compact.len());
        assert!(cx.project(kind, observed()).is_ok());
        assert!(cx.decode(kind, compact.as_bytes()).is_ok());
        cx.limits = ceiling(kind, compact.len().checked_sub(1).unwrap());
        assert_eq!(
            cx.project(kind, observed()).unwrap_err(),
            ResumeError::LimitExceeded
        );
        assert_eq!(
            cx.decode(kind, compact.as_bytes()).unwrap_err(),
            ResumeError::LimitExceeded
        );
    }
}

#[test]
fn exact_json_cost_counts_root_arrays_and_elements_on_both_paths() {
    let mut cx = Context::new();
    for kind in ALL {
        let fields = kind.fields();
        let members = fields.len();
        let longest = fields.keys().map(String::len).max().unwrap();
        let total: usize = fields.keys().map(String::len).sum();
        let elements: usize = fields
            .values()
            .filter_map(Value::as_array)
            .map(Vec::len)
            .sum();
        let values = members
            .checked_add(elements)
            .unwrap()
            .checked_add(1)
            .unwrap();
        let depth = if elements == 0 { 1 } else { 2 };
        cx.limits = limits()
            .with_json_members(members)
            .unwrap()
            .with_json_values(values)
            .unwrap()
            .with_json_depth(depth)
            .unwrap()
            .with_json_key_bytes(longest)
            .unwrap()
            .with_json_total_key_bytes(total)
            .unwrap();
        let doc = kind
            .document()
            .replace("parent_revision", r"parent_revis\u0069on");
        assert!(cx.project(kind, observed()).is_ok());
        assert!(cx.decode(kind, doc.as_bytes()).is_ok());
        let mut reduced = vec![
            limits()
                .with_json_members(members.checked_sub(1).unwrap())
                .unwrap(),
            limits()
                .with_json_values(values.checked_sub(1).unwrap())
                .unwrap(),
            limits()
                .with_json_key_bytes(longest.checked_sub(1).unwrap())
                .unwrap(),
            limits()
                .with_json_total_key_bytes(total.checked_sub(1).unwrap())
                .unwrap(),
        ];
        if depth == 2 {
            reduced.push(limits().with_json_depth(1).unwrap());
        }
        for policy in reduced {
            cx.limits = policy;
            assert_eq!(
                cx.project(kind, observed()).unwrap_err(),
                ResumeError::LimitExceeded
            );
            assert_eq!(
                cx.decode(kind, doc.as_bytes()).unwrap_err(),
                ResumeError::InvalidRecord
            );
        }
    }
}

#[test]
fn reduced_limits_revalidate_parent_targets_names_and_profiles() {
    let mut cx = Context::new();
    for policy in [
        limits().with_identifiers(1).unwrap(),
        limits().with_profile_name_bytes(2).unwrap(),
        limits().with_directory_url_bytes(10).unwrap(),
        limits().with_url_bytes(12).unwrap(),
        limits().with_authorizations(1).unwrap(),
    ] {
        cx.limits = policy;
        for kind in ALL {
            let allowed = kind == Resource::Provisional && cx.limits.authorizations() == 1;
            assert_eq!(cx.project(kind, observed()).is_ok(), allowed);
            assert_eq!(cx.decode(kind, kind.document().as_bytes()).is_ok(), allowed);
        }
    }
}

// ACME Profiles draft 03 §§3–4. Design §6.1 applies the same byte ceiling to a requested
// name and a server-selected default after JSON unescaping, in addition to the key limit.
#[test]
fn profile_limits_count_utf8_bytes_and_preserve_exact_selection() {
    let cx = Context::new();
    let names = cx.trusted.intent().names().clone();
    let default = reference(&cx.account, names.clone(), None, LOCATION, &cx.routes);
    for suffix in ["a", "ab", "abc", "\"\\"] {
        let profile = "é".repeat(127) + suffix;
        let mut fields = Resource::Order.fields();
        fields.remove("requested_profile");
        fields.insert("selected_profile".to_owned(), json!(profile));
        let escaped = serde_json::to_string(&fields)
            .unwrap()
            .replace('é', r"\u00e9");
        let supported = profile.len() <= 256;
        assert_eq!(
            cx.restore_order(escaped.as_bytes(), &default).is_ok(),
            supported
        );
        if !supported {
            continue;
        }
        let trusted = reference(
            &cx.account,
            names.clone(),
            Some(&profile),
            LOCATION,
            &cx.routes,
        );
        fields.insert("requested_profile".to_owned(), json!(profile));
        let decoded = cx
            .restore_order(&to_vec(&fields).unwrap(), &trusted)
            .unwrap();
        let encoded = decoded.encode().unwrap();
        let round_trip = cx
            .restore_order(encoded.as_bytes(), decoded.reference())
            .unwrap();
        assert_eq!(
            round_trip.reference().intent().requested_profile(),
            Some(profile.as_str())
        );
        for policy in [
            limits().with_profile_name_bytes(254).unwrap(),
            limits().with_json_key_bytes(254).unwrap(),
        ] {
            assert!(
                certwright::OrderRecord::new(
                    version(1),
                    &cx.account,
                    decoded.reference(),
                    observed(),
                    &cx.routes,
                    &policy,
                )
                .is_err()
            );
            assert!(
                certwright::OrderRecord::decode(
                    escaped.as_bytes(),
                    version(1),
                    &cx.account,
                    &default,
                    &cx.routes,
                    &policy,
                )
                .is_err()
            );
        }
    }
}

// RFC 8555 §§7.1.3–7.1.6 and design §10.1. Preserve exact bounded unknown text and
// reject Unicode category Cc without trimming, case folding or normalization.
#[test]
fn unknown_status_text_is_bounded_even_on_local_input() {
    let cx = Context::new();
    let auth = |status: &str| {
        AuthorizationRecord::new(
            version(7),
            &cx.order,
            &target(AUTH),
            AuthorizationRecordFields {
                name: cx.authorization.name(),
                status,
                expires: None,
            },
            observed(),
            &cx.routes,
            &cx.limits,
        )
    };
    let challenge = |status: &str| {
        ChallengeRecord::new(
            version(8),
            &cx.authorization,
            &target(CHALLENGE),
            status,
            observed(),
            &cx.routes,
            &cx.limits,
        )
    };
    for (status, valid) in [
        ("", false),
        ("\u{0085}", false),
        ("x\n", false),
        ("\0", false),
        ("\u{007f}", false),
        (&"é".repeat(128), true),
        (&"é".repeat(129), false),
        (&"\\".repeat(256), true),
        (&"\"".repeat(257), false),
        (" Unknown/é\"\\ \u{200d}", true),
    ] {
        assert_eq!(auth(status).is_ok(), valid);
        assert_eq!(challenge(status).is_ok(), valid);
        for kind in [
            Resource::Order,
            Resource::Authorization,
            Resource::Challenge,
        ] {
            let bytes = kind.changed("status", json!(status));
            let result = cx.decode(kind, &bytes);
            assert_eq!(result.is_ok(), valid);
            if let Ok(encoded) = result {
                let restored: Value = serde_json::from_slice(encoded.as_bytes()).unwrap();
                assert!(restored["status"].as_str().is_some_and(|s| s == status));
            }
        }
    }
}

// RFC 3339 §§5.6–5.7 and the narrower year, UTC and precision grammar in design §10.1.
#[test]
fn no_offset_leap_second_or_rounding_on_any_stored_instant() {
    let cx = Context::new();
    for kind in ALL {
        let fields = kind.fields();
        for key in ["observed_at", "expires", "not_before", "not_after"] {
            if !fields.contains_key(key) {
                continue;
            }
            for bad in [
                "0000-01-01T00:00:00Z",
                "2023-02-29T00:00:00Z",
                "2024-01-01T24:00:00Z",
                "2024-01-01T00:00:60Z",
                "2024-01-01T00:00:00+00:00",
                "2024-01-01T00:00:00-03:30",
                "2024-01-01T00:00:00.1234567890Z",
                "2024-01-01T00:00:00z",
            ] {
                assert!(
                    cx.decode(kind, &kind.changed(key, json!(bad))).is_err(),
                    "{kind:?} {key}"
                );
            }
        }
        if let Some(outside) = UNIX_EPOCH.checked_add(Duration::from_hours(70_389_528)) {
            assert_eq!(
                cx.project(kind, outside).unwrap_err(),
                ResumeError::InvalidTime
            );
        }
        let delta = Duration::from_nanos(1);
        let exact = UNIX_EPOCH
            .checked_add(delta)
            .filter(|t| t.duration_since(UNIX_EPOCH).ok() == Some(delta));
        let literal = "1970-01-01T00:00:00.000000001Z";
        let result = cx.decode(kind, &kind.changed("observed_at", json!(literal)));
        if let Some(instant) = exact {
            assert!(result.unwrap().as_bytes() == cx.project(kind, instant).unwrap().as_bytes());
        } else {
            assert_eq!(result.unwrap_err(), ResumeError::InvalidTime);
        }
    }
}
