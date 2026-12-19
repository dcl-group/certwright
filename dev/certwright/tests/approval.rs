//! Public, offline checks of directory choices and inert operator challenges.
#![cfg(test)]

use std::fs;

use certwright::{Clock, FailureKind, ProfileSelection, TermsConsent};
use serde_json::Value;

#[path = "approval/peer.rs"]
mod peer;

use peer::{Fixed, Reply, client, fetch};

const MARKER: &str = "private-marker";

// ACME Profiles draft 03 §§3–4. A descriptor can be a URL, inline data or legacy text.
#[test]
fn choices_preserve_exact_decoded_names_and_ignore_descriptors() {
    let owner = client([Reply::directory(
        r#""profiles":{
        "\u00e9":"data:text/plain,private-marker",
        "e\u0301":"https://profiles.example/private-marker",
        " private-marker ":"<legacy>"
    }"#,
    )]);
    let directory = fetch(&owner, 1).unwrap().value;
    let cached = owner.cached_directory().unwrap().unwrap();
    for name in ["é", "e\u{301}", " private-marker "] {
        let selection: ProfileSelection = directory.select_profile(name, owner.limits()).unwrap();
        assert!(selection.name().eq(name));
        selection.check(&cached, owner.limits()).unwrap();
        assert!(!format!("{selection:?} {selection:#?}").contains(MARKER));
    }
    for name in [
        "É",
        "private-marker",
        "default",
        "<legacy>",
        "data:text/plain,private-marker",
    ] {
        let error = directory.select_profile(name, owner.limits()).unwrap_err();
        assert_eq!(error, FailureKind::Unsupported);
        assert!(!format!("{error} {error:?}").contains(MARKER));
    }
    for name in ["", "a\n", "\u{85}", "\u{9f}", &"a".repeat(257)] {
        assert_eq!(
            directory.select_profile(name, owner.limits()).unwrap_err(),
            FailureKind::InvalidInput
        );
    }
}

// Design §§4.3, 6.1 and 15.2. Test 255, 256 and 257 UTF-8 bytes after unescaping.
#[test]
fn profile_checks_repeat_both_active_byte_limits() {
    let prefix = r"\u00e9".repeat(127);
    let owner =
        client(["a", "ab", "abc"].map(|suffix| {
            Reply::directory(&format!(r#""profiles":{{"{prefix}{suffix}":"legacy"}}"#))
        }));
    for (id, suffix) in [(1, "a"), (2, "ab")] {
        let snapshot = fetch(&owner, id).unwrap().value;
        let name = "é".repeat(127) + suffix;
        let choice = snapshot.select_profile(&name, owner.limits()).unwrap();
        assert!(choice.name().eq(&name));
        for size in [254, 255, 256] {
            for limits in [
                owner
                    .limits()
                    .clone()
                    .with_profile_name_bytes(size)
                    .unwrap(),
                owner.limits().clone().with_json_key_bytes(size).unwrap(),
            ] {
                assert_eq!(
                    snapshot.select_profile(&name, &limits).is_ok(),
                    size >= name.len()
                );
                assert_eq!(choice.check(&snapshot, &limits).is_ok(), size >= name.len());
            }
        }
    }
    assert_eq!(
        fetch(&owner, 3).unwrap_err().kind,
        FailureKind::InvalidResponse
    );
}

#[test]
fn only_successful_publication_or_owner_loss_expires_a_choice() {
    let published = r#""profiles":{"p":"legacy"}"#;
    let owner = client([
        Reply::directory(published),
        Reply::directory(r#""profiles":{"p":"a","\u0070":"b"}"#),
        Reply::directory(published),
        Reply::directory(""),
    ]);
    let original = fetch(&owner, 1).unwrap().value;
    let choice = original.select_profile("p", owner.limits()).unwrap();
    assert_eq!(
        fetch(&owner, 2).unwrap_err().kind,
        FailureKind::InvalidResponse
    );
    choice.check(&original, owner.limits()).unwrap();
    let fresh = fetch(&owner, 3).unwrap().value;
    assert_eq!(original.endpoint_revision(), fresh.endpoint_revision());
    assert_eq!(original.observed_at(), fresh.observed_at());
    for snapshot in [&original, &fresh] {
        assert_eq!(
            choice.check(snapshot, owner.limits()),
            Err(FailureKind::BindingMismatch)
        );
    }
    assert_eq!(
        original.select_profile("p", owner.limits()).unwrap_err(),
        FailureKind::BindingMismatch
    );
    // A superseded capability list cannot answer whether any name is advertised.
    assert_eq!(
        original
            .select_profile("absent", owner.limits())
            .unwrap_err(),
        FailureKind::BindingMismatch
    );
    assert_eq!(
        original.select_profile("", owner.limits()).unwrap_err(),
        FailureKind::InvalidInput
    );
    let next = fresh.select_profile("p", owner.limits()).unwrap();
    let withdrawn = fetch(&owner, 4).unwrap().value;
    assert_eq!(
        next.check(&withdrawn, owner.limits()),
        Err(FailureKind::BindingMismatch)
    );
    assert_eq!(
        withdrawn.select_profile("p", owner.limits()).unwrap_err(),
        FailureKind::Unsupported
    );
    let other = client([Reply::directory(published)]);
    let latest = fetch(&other, 1).unwrap().value;
    let retained = latest.select_profile("p", other.limits()).unwrap();
    drop(other);
    assert_eq!(
        retained.check(&latest, owner.limits()),
        Err(FailureKind::BindingMismatch)
    );
}

// RFC 8555 §§7.1.1 and 7.3. Trust the caller's independent revision, never an extension field.
#[test]
fn only_the_exact_reviewed_reference_can_supply_a_receipt() {
    let terms = "https://Terms.example:443/private-marker?x=%2f&x=%2F";
    let owner = client([Reply::directory(&format!(
        r#""termsOfService":"{terms}","termsRevision":"untrusted","website":"https://other.example/""#
    ))]);
    let snapshot = fetch(&owner, 1).unwrap().value;
    let revision = "  private-marker-révision  ";
    let consent = TermsConsent::approve(&snapshot, terms, Some(revision)).unwrap();
    assert!(consent.reference().eq(terms));
    assert!(consent.revision().eq(&Some(revision)));
    assert_eq!(consent.observed_at(), Fixed.utc());
    assert!(!consent.is_local_fixture());
    assert!(!format!("{consent:?} {consent:#?}").contains(MARKER));
    assert!(
        TermsConsent::approve(&snapshot, terms, None)
            .unwrap()
            .revision()
            .is_none()
    );
    for other in [
        terms.to_lowercase(),
        terms.replace(":443", ""),
        terms.replace("%2f", "%2F"),
        format!("{terms} "),
        "https://other.example/".to_owned(),
    ] {
        let error = TermsConsent::approve(&snapshot, &other, None).unwrap_err();
        assert_eq!(error, FailureKind::BindingMismatch);
        assert!(!format!("{error} {error:#?}").contains(MARKER));
    }
    drop(owner);
    assert_eq!(
        TermsConsent::approve(&snapshot, terms, None).unwrap_err(),
        FailureKind::BindingMismatch
    );
}

#[test]
fn revisions_are_optional_bounded_and_control_free() {
    let terms = "https://terms.example/review";
    let owner = client([Reply::directory(&format!(r#""termsOfService":"{terms}""#))]);
    let snapshot = fetch(&owner, 1).unwrap().value;
    for revision in [
        "",
        "\0",
        "line\rbreak",
        "line\nbreak",
        "\u{7f}",
        "\u{80}",
        "\u{9f}",
    ] {
        assert_eq!(
            TermsConsent::approve(&snapshot, terms, Some(revision)).unwrap_err(),
            FailureKind::InvalidInput
        );
    }
    for (suffix, ok) in [("a", true), ("ab", true), ("abc", false)] {
        let revision = "é".repeat(127) + suffix;
        let result = TermsConsent::approve(&snapshot, terms, Some(&revision));
        assert_eq!(result.is_ok(), ok);
        if let Ok(receipt) = result {
            assert!(receipt.revision().eq(&Some(revision.as_str())));
        }
    }
}

#[test]
fn missing_and_unsafe_terms_never_become_ordinary_consent() {
    let absent = client([Reply::directory("")]);
    let snapshot = fetch(&absent, 1).unwrap().value;
    assert!(snapshot.data().terms_of_service().is_none());
    assert_eq!(
        TermsConsent::approve(&snapshot, "https://terms.example/", None).unwrap_err(),
        FailureKind::PolicyDenied
    );
    for terms in [
        "",
        "relative",
        "http://terms.example/",
        "https://name@terms.example/",
        "https://terms.example/x#fragment",
        "https://terms.example/%ZZ",
        "data:text/plain,other",
    ] {
        let owner = client([Reply::directory(&format!(r#""termsOfService":"{terms}""#))]);
        let observed = fetch(&owner, 1).unwrap().value;
        assert!(observed.data().terms_of_service().is_some());
        assert_eq!(
            TermsConsent::approve(&observed, terms, None).unwrap_err(),
            FailureKind::PolicyDenied
        );
    }
}

// Design §15.3 and Pebble v2.10.3, wfe/wfe.go ToSURL. This vector is repository-only.
#[test]
fn the_reviewed_loopback_fixture_requires_both_exact_strings() {
    let bytes = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/vectors/pebble.json"
    ))
    .unwrap();
    let vector: Value = serde_json::from_slice(&bytes).unwrap();
    let reference = vector["termsReference"].as_str().unwrap();
    let text = vector["plainText"].as_str().unwrap();
    let altered = reference.replace("Do", "do");
    let owner = client(
        [reference, &altered]
            .map(|published| Reply::directory(&format!(r#""termsOfService":"{published}""#))),
    );
    let snapshot = fetch(&owner, 1).unwrap().value;
    assert!(
        snapshot
            .data()
            .terms_of_service()
            .unwrap()
            .display_url()
            .is_none()
    );
    assert!(TermsConsent::approve(&snapshot, reference, None).is_err());
    let receipt =
        TermsConsent::approve_local_fixture(&snapshot, reference, text, Some(MARKER)).unwrap();
    assert!(receipt.is_local_fixture() && receipt.reference().eq(reference));
    assert!(receipt.revision().eq(&Some(MARKER)));
    let debug = format!("{receipt:?} {receipt:#?}");
    for value in [reference, text, MARKER] {
        assert!(!debug.contains(value));
    }
    let changed_text = text.to_lowercase();
    for (url, reviewed) in [
        (altered.as_str(), text),
        (reference, changed_text.as_str()),
        (reference, ""),
    ] {
        assert!(TermsConsent::approve_local_fixture(&snapshot, url, reviewed, None).is_err());
    }
    assert_eq!(
        TermsConsent::approve_local_fixture(&snapshot, reference, text, Some("")).unwrap_err(),
        FailureKind::InvalidInput
    );
    let changed = fetch(&owner, 2).unwrap().value;
    for url in [reference, &altered] {
        assert!(TermsConsent::approve_local_fixture(&changed, url, text, None).is_err());
    }
}

#[path = "approval/actions.rs"]
mod actions;
