//! Client-local lifetime, capacity and late observations (design §6.2).
use std::time::Duration;

use crate::{
    AccountClaim, AccountId, AccountStatus, DirectoryUrl, FailureKind, KeyFingerprint, Limits,
    ProviderId, RegistryId, Scope, Target,
};

use super::{AccountBook, MAX_CLAIMS};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn url() -> Target {
    Target::parse("https://ca.example/id", &limits()).unwrap()
}

fn claim(index: usize) -> AccountClaim {
    let scope = Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        1,
        DirectoryUrl::new("https://ca.example/directory", &limits()).unwrap(),
    );
    let id = (index as u128 + 1).to_be_bytes();
    let mut fingerprint = [0; 32];
    fingerprint[..16].copy_from_slice(&id);
    AccountClaim::new(
        RegistryId::new([2; 16]).unwrap(),
        &scope,
        AccountId::new(id).unwrap(),
        KeyFingerprint::from_v1(fingerprint),
    )
}

#[test]
fn inactive_results_invalidate_live_views_and_late_successes() {
    let book = AccountBook::default();
    let claim = claim(0);
    let known = book.begin(&claim, None, None).unwrap();
    let waiting = book.begin(&claim, Some(&url()), Some(&known)).unwrap();
    book.observe(&claim, &known, &url(), &AccountStatus::Valid)
        .unwrap();
    book.observe(
        &claim,
        &known,
        &url(),
        &AccountStatus::Unknown("future".into()),
    )
    .unwrap();
    assert!(!known.live() && !waiting.live());
    assert!(matches!(
        book.begin(&claim, Some(&url()), Some(&known)),
        Err(FailureKind::BindingMismatch)
    ));
    assert_eq!(
        book.observe(&claim, &waiting, &url(), &AccountStatus::Valid),
        Err(FailureKind::BindingMismatch),
    );
    let fresh = book.begin(&claim, Some(&url()), None).unwrap();
    book.observe(&claim, &fresh, &url(), &AccountStatus::Valid)
        .unwrap();
    assert!(fresh.live());
    // A definitive negative arriving after the intervening refresh still requires a stop.
    assert_eq!(
        book.observe(&claim, &waiting, &url(), &AccountStatus::Revoked),
        Err(FailureKind::BindingMismatch),
    );
    assert!(!fresh.live());
    assert!(matches!(
        book.begin(&claim, None, None),
        Err(FailureKind::BindingMismatch)
    ));
}

#[test]
fn views_cannot_cross_clients_or_account_claims() {
    let book = AccountBook::default();
    let a = claim(0);
    let b = claim(1);
    let guard = book.begin(&a, None, None).unwrap();
    let other = book.begin(&b, None, None).unwrap();
    assert!(matches!(
        book.begin(&b, None, Some(&guard)),
        Err(FailureKind::BindingMismatch)
    ));
    let separate = AccountBook::default();
    assert!(matches!(
        separate.begin(&a, None, Some(&guard)),
        Err(FailureKind::BindingMismatch)
    ));
    let fresh = separate.begin(&a, None, None).unwrap();
    assert!(matches!(
        separate.begin(&a, None, Some(&guard)),
        Err(FailureKind::BindingMismatch)
    ));
    book.conflict(&a);
    assert!(!guard.live());
    assert!(fresh.live() && other.live());
    drop(book);
    assert!(fresh.live() && !other.live());
}

#[test]
fn capacity_preserves_pending_guards_and_all_known_or_quarantined_claims() {
    let book = AccountBook::default();
    let waiting = book.begin(&claim(0), None, None).unwrap();
    let bound = book.begin(&claim(1), None, None).unwrap();
    book.observe(&claim(1), &bound, &url(), &AccountStatus::Valid)
        .unwrap();
    drop(bound);
    for index in 2..MAX_CLAIMS {
        let c = claim(index);
        let held = book.begin(&c, None, None).unwrap();
        book.conflict(&c);
        assert!(!held.live());
    }
    let next = claim(MAX_CLAIMS);
    assert!(matches!(
        book.begin(&next, None, None),
        Err(FailureKind::BudgetExhausted)
    ));
    drop(waiting);
    let last = book.begin(&next, None, None).unwrap();
    assert!(last.live());
    assert!(matches!(
        book.begin(&claim(2), None, None),
        Err(FailureKind::BindingMismatch)
    ));
    let other = Target::parse("https://ca.example/id2", &limits()).unwrap();
    assert!(matches!(
        book.begin(&claim(1), Some(&other), None),
        Err(FailureKind::BindingMismatch)
    ));
    assert!(matches!(
        book.begin(&claim(0), None, None),
        Err(FailureKind::BudgetExhausted)
    ));
}

#[test]
fn only_the_exact_account_status_confirms_eligibility() {
    // RFC 8555 §§7.1.2 and 7.1.6. A future status cannot be folded into valid.
    for (spelling, expected) in [
        ("valid", AccountStatus::Valid),
        ("deactivated", AccountStatus::Deactivated),
        ("revoked", AccountStatus::Revoked),
        ("Valid", AccountStatus::Unknown("Valid".into())),
        ("valid ", AccountStatus::Unknown("valid ".into())),
    ] {
        let observed = AccountStatus::observed(spelling.to_owned());
        assert_eq!(observed, expected);
        assert_eq!(observed.as_str(), spelling);
        assert!(!format!("{observed:?}").contains(spelling));
    }
}

#[test]
fn an_exact_location_is_sticky_even_before_an_account_object_arrives() {
    let book = AccountBook::default();
    let c = claim(0);
    let waiting = book.begin(&c, None, None).unwrap();
    let original = Target::parse("https://ca.example/id?a=%2F", &limits()).unwrap();
    let different = Target::parse("https://ca.example/id?a=%2f", &limits()).unwrap();
    book.remember(&c, &original).unwrap();
    book.remember(&c, &original).unwrap();
    assert!(waiting.live());
    assert_eq!(
        book.remember(&c, &different),
        Err(FailureKind::BindingMismatch)
    );
    assert!(!waiting.live());
    assert_eq!(
        book.remember(&c, &original),
        Err(FailureKind::BindingMismatch)
    );
    assert!(matches!(
        book.begin(&c, Some(&original), None),
        Err(FailureKind::BindingMismatch)
    ));
}
