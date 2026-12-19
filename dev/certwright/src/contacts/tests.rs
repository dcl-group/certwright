//! RFC 8555 §§7.1.2 and 7.3.2 and design §§3.1, 4.3, 6.2 and 12.3–12.4.

use std::{error::Error, time::Duration};

use crate::{DirectoryUrl, FailureKind, Limits, ProviderId, Scope};

use super::{ContactError, ContactUpdate, Contacts, ObservedContacts, storage};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

fn scope(provider: u8, generation: u64, directory: &str) -> Scope {
    Scope::new(
        ProviderId::new([provider; 16]).unwrap(),
        generation,
        DirectoryUrl::new(directory, &limits()).unwrap(),
    )
}

fn observe(values: &[&str], limits: &Limits) -> Result<ObservedContacts, ContactError> {
    ObservedContacts::from_wire(
        values.iter().map(|value| (*value).to_owned()).collect(),
        limits,
    )
}

#[test]
fn clear_requires_the_exact_provider_generation_and_directory() {
    // Design §§3.1 and 6.2. Matching origins alone cannot carry approval.
    let directory = "https://ca.example/directory?region=%2f";
    let original = scope(1, 7, directory);
    let clear = ContactUpdate::clear(&original);
    assert_eq!(clear.contacts().as_slice().len(), 0);
    assert_eq!(clear.check(&scope(1, 7, directory), &limits()), Ok(()));
    for other in [
        scope(2, 7, directory),
        scope(1, 8, directory),
        scope(1, 7, "https://ca.example/directory?region=%2F"),
        scope(1, 7, "https://CA.example/directory?region=%2f"),
    ] {
        assert_eq!(
            clear.check(&other, &limits()),
            Err(ContactError::ScopeMismatch)
        );
    }
}

#[test]
fn moves_between_clients_recheck_each_active_limit() {
    // Design §4.3. The URI limit counts the percent triplet as three bytes.
    let entry = "mailto:a%3Fb@unit.example";
    let length = entry.len();
    let shorter = length.checked_sub(1).unwrap();
    let active = scope(1, 7, "https://ca.example/directory");
    let values = [entry, entry];
    let update = ContactUpdate::replace(Contacts::new(&values, &limits()).unwrap()).unwrap();
    let exact = limits()
        .with_contacts(2)
        .unwrap()
        .with_contact_bytes(length)
        .unwrap()
        .with_url_bytes(length)
        .unwrap();
    assert_eq!(update.check(&active, &exact), Ok(()));
    assert!(observe(&values, &exact).unwrap().matches(update.contacts()));
    for (tighter, error) in [
        (limits().with_contacts(1).unwrap(), ContactError::TooMany),
        (
            limits().with_contact_bytes(shorter).unwrap(),
            ContactError::TooLong,
        ),
        (
            limits().with_url_bytes(shorter).unwrap(),
            ContactError::TooLong,
        ),
    ] {
        assert_eq!(update.contacts().check(&tighter).unwrap_err(), error);
        assert_eq!(update.check(&active, &tighter).unwrap_err(), error);
        assert_eq!(observe(&values, &tighter).unwrap_err(), error);
    }
}

#[test]
fn the_wire_array_keeps_its_order_and_its_original_storage() {
    // RFC 8555 §7.1.2. Other RFC 3986 §3 URI schemes are metadata only.
    let entries = [
        "urn:example:private-marker",
        "MAILTO:a%3fb@unit.example",
        "x+private://unit.example/path?user=private-marker#section",
        "urn:example:private-marker",
    ];
    let values = Vec::from(entries.map(String::from));
    let allocation = values.as_ptr();
    let observed = ObservedContacts::from_wire(values, &limits()).unwrap();
    assert_eq!(observed.as_slice().as_ptr(), allocation);
    assert!(observed.as_slice().eq(&entries));
    assert!(format!("{observed:?}").eq("ObservedContacts { .. }"));
    assert!(!format!("{observed:#?}").contains("private-marker"));
    let resubmitted: Vec<_> = observed.as_slice().iter().map(String::as_str).collect();
    assert_eq!(
        Contacts::new(&resubmitted, &limits()).unwrap_err(),
        ContactError::UnsupportedScheme
    );
}

#[test]
fn malformed_wire_entries_invalidate_the_list() {
    // RFC 3986 §§2–3, RFC 6068 §2 and RFC 8555 §7.3.
    for value in [
        "",
        "/relative",
        "urn:bad escape",
        "urn:bad%G0",
        "https://[broken",
        "x:line\nbreak",
        "mailto:anonymous",
        "mailto:a@unit.example?subject=private-marker",
        "mailto:a%00@unit.example",
        "mailto:a@unit.example,b@unit.example",
    ] {
        let error = observe(&["urn:example:valid", value], &limits()).unwrap_err();
        assert_eq!(error, ContactError::InvalidUri);
        assert!(error.source().is_none());
        assert!(!format!("{error} {error:#?}").contains("private-marker"));
    }
}

#[test]
fn an_echo_matches_an_exact_multiset_and_never_reorders_the_observation() {
    // RFC 8555 §7.3.2 supplies the resulting account. Design §6.2 defines equality.
    let a = "mailto:a%3Fb@unit.example";
    let b = "mailto:b@unit.example";
    let requested = Contacts::new(&[a, b, a], &limits()).unwrap();
    for (values, matches) in [
        (&[a, a, b][..], true),
        (&[b, a, a], true),
        (&[a, b, b], false),
        (&[b, a], false),
        (&[a, b, a, a], false),
        (&[a, b, "mailto:a%3fb@unit.example"], false),
        (&[a, b, "MAILTO:a%3Fb@unit.example"], false),
        (&[a, b, "mailto:a%3Fb@UNIT.example"], false),
        (&[a, b, "urn:example:other"], false),
        (&[], false),
    ] {
        let observed = observe(values, &limits()).unwrap();
        assert_eq!(observed.matches(&requested), matches);
        assert!(observed.as_slice().eq(values));
        assert!(requested.as_slice().eq(&[a, b, a]));
    }
    let clear = ContactUpdate::clear(&scope(3, 7, "https://ca.example/directory"));
    assert!(observe(&[], &limits()).unwrap().matches(clear.contacts()));
    assert!(!observe(&[a], &limits()).unwrap().matches(clear.contacts()));
}

#[test]
fn observed_occurrences_and_bytes_have_inclusive_ceilings() {
    // RFC 8555 §7.1.2 and design §4.3.
    for count in [15, 16, 17] {
        let values = vec!["urn:example:duplicate"; count];
        assert_eq!(observe(&values, &limits()).is_ok(), count <= 16);
    }
    for size in [2_047_usize, 2_048, 2_049] {
        let value = format!("x:{}", "a".repeat(size.checked_sub(2).unwrap()));
        assert_eq!(observe(&[&value], &limits()).is_ok(), size <= 2_048);
    }
}

#[test]
fn caller_errors_remain_distinct_from_wire_failures() {
    // Design §§3.2 and 12.4. Exercise a real reservation refusal without exhausting memory.
    let capacity = storage::<String>(usize::MAX).unwrap_err();
    assert_eq!(capacity, ContactError::Capacity);
    for (error, kind) in [
        (ContactError::TooMany, FailureKind::InvalidInput),
        (ContactError::TooLong, FailureKind::InvalidInput),
        (ContactError::InvalidUri, FailureKind::InvalidInput),
        (ContactError::EmptyReplacement, FailureKind::InvalidInput),
        (ContactError::UnsupportedScheme, FailureKind::Unsupported),
        (ContactError::ScopeMismatch, FailureKind::BindingMismatch),
        (capacity, FailureKind::BudgetExhausted),
    ] {
        assert_eq!(error.failure_kind(), kind);
        assert!(error.source().is_none());
        assert!(error.to_string().len() <= 80);
    }
}
