//! Order/account joins and immutable echoes. RFC 8555 §§6.4, 7.1.3, 7.4,
//! ACME Profiles draft 03 §§3–4 and design §§3.1, 6.1, 7.1 and 10.1.

use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, KeyFingerprint, OrderRecord,
    OrderStatus, ProvisionalOrderRecord, RecordVersion, RegistryId, ResumeError,
};
use serde_json::{json, to_vec};

use super::{
    ALL, AUTH, Context, DIRECTORY, IDS, LOCATION, PROFILE, Resource, account, observed, reference,
    routing, version,
};

#[test]
fn no_downgrade_and_no_complete_order_without_details() {
    let cx = Context::new();
    let full = cx.order.reference();
    assert!(
        ProvisionalOrderRecord::new(
            version(1),
            &cx.account,
            full,
            observed(),
            &cx.routes,
            &cx.limits,
        )
        .is_err()
    );
    assert!(
        ProvisionalOrderRecord::decode(
            Resource::Provisional.document().as_bytes(),
            version(1),
            &cx.account,
            full,
            &cx.routes,
            &cx.limits,
        )
        .is_err()
    );
    assert!(
        OrderRecord::new(
            version(1),
            &cx.account,
            &cx.trusted,
            observed(),
            &cx.routes,
            &cx.limits,
        )
        .is_err()
    );
    for id in [
        cx.account.version(),
        RecordVersion::new(cx.account.version().id(), 0),
    ] {
        assert_eq!(
            OrderRecord::new(id, &cx.account, full, observed(), &cx.routes, &cx.limits,)
                .unwrap_err(),
            ResumeError::VersionMismatch
        );
    }
}

#[test]
fn same_host_does_not_authorize_another_claim_account_or_generation() {
    let mut cx = Context::new();
    let account_url = cx.account.reference().url().clone();
    let changed = |registry: u8, local: u8| {
        let claim = AccountClaim::new(
            RegistryId::new([registry; 16]).unwrap(),
            cx.routes.scope(),
            AccountId::new([local; 16]).unwrap(),
            KeyFingerprint::from_v1([13; 32]),
        );
        let trusted =
            AccountReference::from_trusted(&cx.routes, &claim, &account_url, &cx.limits).unwrap();
        AccountRecord::new(
            version(3),
            &trusted,
            observed(),
            "valid",
            None,
            &cx.routes,
            &cx.limits,
        )
        .unwrap()
    };
    for foreign in [
        changed(20, 12),
        changed(11, 20),
        account(&cx.routes, version(3), account_url.as_str(), 17),
        account(&cx.routes, version(3), "https://CA.example/account", 13),
        account(&routing(DIRECTORY, 0), version(3), account_url.as_str(), 13),
        account(
            &routing("https://ca.example/d?x=%2F", u64::MAX),
            version(3),
            account_url.as_str(),
            13,
        ),
    ] {
        cx.account = foreign;
        for kind in [Resource::Provisional, Resource::Order] {
            assert_eq!(
                cx.project(kind, observed()).unwrap_err(),
                ResumeError::BindingMismatch
            );
            assert_eq!(
                cx.decode(kind, kind.document().as_bytes()).unwrap_err(),
                ResumeError::BindingMismatch
            );
        }
    }
}

#[test]
fn every_kind_pins_scope_parent_version_and_exact_target() {
    let mut cx = Context::new();
    for kind in ALL {
        let fields = kind.fields();
        let original = fields["url"].as_str().unwrap();
        for (key, value, reason) in [
            ("id", json!(IDS[10]), ResumeError::VersionMismatch),
            ("revision", json!(0), ResumeError::VersionMismatch),
            ("parent_id", json!(IDS[10]), ResumeError::VersionMismatch),
            ("parent_revision", json!(0), ResumeError::VersionMismatch),
            ("generation", json!(0), ResumeError::BindingMismatch),
            ("scope", json!(IDS[10]), ResumeError::BindingMismatch),
            (
                "directory",
                json!(DIRECTORY.replace("%2f", "%2F")),
                ResumeError::BindingMismatch,
            ),
            (
                "url",
                json!(original.replace("https:", "HTTPS:")),
                ResumeError::BindingMismatch,
            ),
        ] {
            assert_eq!(
                cx.decode(kind, &kind.changed(key, value)).unwrap_err(),
                reason
            );
        }
    }
    cx.routes = routing(DIRECTORY, 0);
    for kind in ALL {
        assert_eq!(
            cx.project(kind, observed()).unwrap_err(),
            ResumeError::BindingMismatch
        );
        // Even a coherent edit of the public JSON header cannot migrate a trusted parent.
        assert_eq!(
            cx.decode(kind, &kind.changed("generation", json!(0)))
                .unwrap_err(),
            ResumeError::BindingMismatch
        );
    }
}

#[test]
fn compare_canonical_sets_and_creation_coordinates_without_changing_request_order() {
    let cx = Context::new();
    for kind in [Resource::Provisional, Resource::Order] {
        let reversed = kind.changed("expected_names", json!(["*.leaf.example", "leaf.example"]));
        assert!(cx.decode(kind, &reversed).unwrap().as_bytes() == kind.document().as_bytes());
        for names in [
            json!([]),
            json!(["leaf.example"]),
            json!(["leaf.example", "leaf.example"]),
            json!(["Leaf.example", "*.leaf.example"]),
            json!(["leaf.example", "other.example"]),
            json!(["leaf.example", "*.leaf.example", "extra.example"]),
            json!([null]),
            json!(["leaf.example", "*.LEAF.EXAMPLE"]),
            json!(["leaf.example", "*.leaf.example."]),
        ] {
            assert!(
                cx.decode(kind, &kind.changed("expected_names", names))
                    .is_err()
            );
        }
        for (key, value) in [
            ("intent", IDS[5]),
            ("creation_attempt", IDS[4]),
            ("creation_journal", IDS[5]),
            ("url", "https://CA.example:443/o/%61?x=%2F&x=%2F"),
            ("url", "https://CA.example:443/o/a?x=%2f&x=%2F"),
            ("requested_profile", "prøfile\"\\"),
            ("requested_profile", "Prøfile\"\\ "),
        ] {
            assert_eq!(
                cx.decode(kind, &kind.changed(key, json!(value)))
                    .unwrap_err(),
                ResumeError::BindingMismatch
            );
        }
    }
}

#[test]
fn required_status_fields_and_exact_stability_of_previously_trusted_echoes() {
    let cx = Context::new();
    let order = Resource::Order;
    let prior = cx.order.reference();
    for (key, value) in [
        ("finalize", json!("https://ca.example/f?x=A")),
        ("certificate", json!("https://ca.example/c/A")),
        ("authorizations", json!([AUTH, "https://ca.example/a/3"])),
        ("authorizations", json!([AUTH])),
        ("not_before", json!("1969-12-31T23:59:59.9999998Z")),
        ("not_after", json!("1970-01-01T00:00:00.0000002Z")),
    ] {
        let bytes = order.changed(key, value);
        // The provisional input has no previously known echoes. Its caller authenticates them.
        assert!(cx.restore_order(&bytes, &cx.trusted).is_ok());
        assert_eq!(
            cx.restore_order(&bytes, prior).unwrap_err(),
            ResumeError::BindingMismatch
        );
    }
    for key in ["not_before", "not_after"] {
        let mut fields = order.fields();
        fields.remove(key);
        assert!(cx.restore_order(&to_vec(&fields).unwrap(), prior).is_err());
    }
    // RFC 3339 §5.6 and design §10.1. Compare instants at full precision. Additional
    // trailing fractional zeros leave each instant unchanged, including before the epoch.
    let same_instants = order
        .document()
        .replace(".9999999Z", ".999999900Z")
        .replace(".0000001Z", ".000000100Z");
    let checked = cx.restore_order(same_instants.as_bytes(), prior).unwrap();
    assert_eq!(checked.reference().details(), prior.details());
    assert!(checked.encode().unwrap().as_bytes() == order.document().as_bytes());
    let reordered = order.changed("authorizations", json!(["https://ca.example/a/2", AUTH]));
    let later = cx.restore_order(&reordered, prior).unwrap();
    assert!(
        later.reference().details().unwrap().authorizations()[0]
            .as_str()
            .ends_with("/2")
    );
    for (key, value) in [
        ("authorizations", json!([AUTH, AUTH])),
        ("authorizations", json!([null])),
        ("authorizations", json!(["/a/1"])),
        ("certificate", json!("https://ca.example/c#fragment")),
        ("finalize", json!("https://user@ca.example/f")),
        ("selected_profile", json!(PROFILE.to_lowercase())),
        ("not_after", json!("1969-12-31T23:59:59.9999999Z")),
        ("not_after", json!("1969-12-31T23:59:59.9999998Z")),
    ] {
        assert!(
            cx.restore_order(&order.changed(key, value), &cx.trusted)
                .is_err()
        );
    }
}

#[test]
fn optional_default_profile_and_unknown_status_survive_without_implying_validity() {
    let cx = Context::new();
    let trusted = reference(
        &cx.account,
        cx.trusted.intent().names().clone(),
        None,
        LOCATION,
        &cx.routes,
    );
    let mut fields = Resource::Order.fields();
    for key in [
        "requested_profile",
        "selected_profile",
        "expires",
        "certificate",
    ] {
        fields.remove(key);
    }
    fields.insert("authorizations".to_owned(), json!([]));
    let restore = |fields: &_| cx.restore_order(&to_vec(fields).unwrap(), &trusted);
    for status in ["valid", "pending"] {
        fields.insert("status".to_owned(), json!(status));
        assert!(restore(&fields).is_err());
    }
    for status in ["ready", "processing", "invalid", " valid ", "É\"\\"] {
        fields.insert("status".to_owned(), json!(status));
        let record = restore(&fields).unwrap();
        let details = record.reference().details().unwrap();
        assert!(details.status().as_str().eq(status));
        assert!(details.selected_profile().is_none());
        assert_eq!(details.authorizations().len(), 0);
        assert!(details.certificate().is_none());
    }
    fields.insert("selected_profile".to_owned(), json!("e\u{301}"));
    let record = restore(&fields).unwrap();
    let details = record.reference().details().unwrap();
    assert!(matches!(details.status(), OrderStatus::Unknown(s) if s == "É\"\\"));
    assert_eq!(details.selected_profile(), Some("e\u{301}"));
    fields.insert("selected_profile".to_owned(), json!("é"));
    let changed = to_vec(&fields).unwrap();
    assert_eq!(
        cx.restore_order(&changed, record.reference()).unwrap_err(),
        ResumeError::BindingMismatch
    );
    assert!(cx.restore_order(&changed, &trusted).is_ok());
}

// RFC 8555 §§7.1.6 and 7.4. Compare a restored observation with independent prior facts.
// Polling can skip intermediate states. An orderNotReady read may still report pending.
#[test]
fn restoration_cannot_reset_terminal_or_processing_state() {
    let cx = Context::new();
    let document = |status: &str| {
        let mut fields = Resource::Order.fields();
        fields.insert("status".to_owned(), json!(status));
        if status != "valid" {
            fields.remove("certificate");
        }
        to_vec(&fields).unwrap()
    };
    for (prior, accepted) in [
        ("invalid", &["invalid"][..]),
        ("valid", &["valid"][..]),
        ("processing", &["processing", "valid", "invalid"][..]),
    ] {
        let trusted = cx.restore_order(&document(prior), &cx.trusted).unwrap();
        for next in [
            "pending",
            "ready",
            "processing",
            "invalid",
            "valid",
            "opaque",
        ] {
            let result = cx.restore_order(&document(next), trusted.reference());
            if accepted.contains(&next) {
                let record = result.unwrap();
                assert_eq!(
                    record.reference().details().unwrap().status().as_str(),
                    next
                );
            } else {
                assert_eq!(result.unwrap_err(), ResumeError::BindingMismatch);
            }
        }
    }
    let ready = cx.restore_order(&document("ready"), &cx.trusted).unwrap();
    for state in ["pending", "valid", "processing", "opaque"] {
        assert!(
            cx.restore_order(&document(state), ready.reference())
                .is_ok()
        );
    }
}
