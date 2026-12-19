//! Public key-inventory boundary, design §§3.1, 5.3–5.5 and 12.3.
#![cfg(test)]

use std::{
    error::Error,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use certwright::{
    AccountClaim, AccountId, AccountRole, Deferral, DirectoryUrl, FailureKind, IsolatedRegistry,
    JournalId, KeyFingerprint, Limits, PinReservation, ProviderId, Registry, RegistryError,
    RegistryId, Scope, Target,
};

fn drive<F: Future + Send>(work: F) -> F::Output {
    let Poll::Ready(value) = pin!(work).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the isolated registry should not suspend");
    };
    value
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn scope() -> Scope {
    Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        9,
        DirectoryUrl::new("https://ca.example/directory?private-marker=%2f", &limits()).unwrap(),
    )
}

fn claim() -> AccountClaim {
    AccountClaim::new(
        RegistryId::new([2; 16]).unwrap(),
        &scope(),
        AccountId::new(*b"opaque-marker-42").unwrap(),
        KeyFingerprint::from_v1([3; 32]),
    )
}

fn account() -> Target {
    Target::parse("https://ca.example/account?private-marker=%2F", &limits()).unwrap()
}

fn delay() -> Deferral {
    Deferral::new(Duration::from_secs(123_456)).unwrap()
}

fn journal() -> JournalId {
    JournalId::new([4; 16]).unwrap()
}

#[test]
fn the_stable_claim_excludes_the_current_policy_generation() {
    let current = scope();
    let claim = claim();
    let make = |scope: &Scope| {
        AccountClaim::new(
            claim.registry(),
            scope,
            claim.account(),
            claim.fingerprint(),
        )
    };
    assert_eq!(claim.registry().as_bytes(), &[2; 16]);
    assert_eq!(claim.provider(), current.provider());
    assert_eq!(claim.directory().as_str(), current.directory().as_str());
    assert_eq!(claim.account().as_bytes(), b"opaque-marker-42");
    assert_eq!(claim.fingerprint().version(), 1);
    assert_eq!(claim.fingerprint().as_bytes(), &[3; 32]);
    let later = Scope::new(current.provider(), 10, current.directory().clone());
    assert_eq!(make(&later), claim);
    let other_provider = Scope::new(
        ProviderId::new([8; 16]).unwrap(),
        current.generation(),
        current.directory().clone(),
    );
    let other_directory = Scope::new(
        current.provider(),
        current.generation(),
        DirectoryUrl::new("https://ca.example/directory?private-marker=%2F", &limits()).unwrap(),
    );
    for foreign in [other_provider, other_directory] {
        assert_ne!(make(&foreign), claim);
        assert_eq!(
            IsolatedRegistry::new(foreign, claim.clone(), journal(), delay()).unwrap_err(),
            RegistryError::KeyConflict
        );
    }
    let reused = JournalId::new(*claim.registry().as_bytes()).unwrap();
    assert_eq!(
        IsolatedRegistry::new(current, claim, reused, delay()).unwrap_err(),
        RegistryError::InvalidBinding
    );
}

#[test]
fn a_new_inventory_never_enrolls_or_imports_from_lookup_or_a_supplied_url() {
    let registry = IsolatedRegistry::new(scope(), claim(), journal(), delay()).unwrap();
    let claim = claim();
    assert_eq!(registry.namespace(), claim.registry());
    for candidate in [
        claim.clone(),
        AccountClaim::new(
            RegistryId::new([9; 16]).unwrap(),
            &scope(),
            claim.account(),
            claim.fingerprint(),
        ),
        AccountClaim::new(
            claim.registry(),
            &scope(),
            AccountId::new([9; 16]).unwrap(),
            claim.fingerprint(),
        ),
        AccountClaim::new(
            claim.registry(),
            &scope(),
            claim.account(),
            KeyFingerprint::from_v1([9; 32]),
        ),
    ] {
        assert_eq!(
            drive(registry.account_role(&scope(), &candidate)),
            Err(RegistryError::KeyConflict)
        );
        assert_eq!(
            registry.record_confirmation(&scope(), &candidate, &account()),
            Err(RegistryError::KeyConflict)
        );
    }
    assert_eq!(
        drive(registry.account_role(&scope(), &claim)),
        Err(RegistryError::KeyConflict)
    );
    assert_eq!(
        registry.retire(&scope(), &claim),
        Err(RegistryError::KeyConflict)
    );
    assert_eq!(
        registry.purge(&scope(), &claim),
        Err(RegistryError::KeyConflict)
    );
}

#[test]
fn only_a_confirmed_active_role_allows_ordinary_account_comparison() {
    for role in [AccountRole::Pending, AccountRole::UnlocatedExisting] {
        assert_eq!(role.lookup_target(), Ok(None));
        assert_eq!(role.active_target(), Err(RegistryError::KeyConflict));
        // A lookup miss cannot provision a different role or supply an account URL.
        assert_eq!(role.lookup_target(), Ok(None));
    }

    let active = AccountRole::Active(account());
    assert_eq!(active.lookup_target(), Ok(Some(&account())));
    assert_eq!(active.active_target(), Ok(&account()));
    let other_spelling =
        Target::parse("https://ca.example/account?private-marker=%2f", &limits()).unwrap();
    assert_ne!(active.active_target(), Ok(&other_spelling));

    let retired = AccountRole::Retired(account());
    assert_eq!(retired.lookup_target(), Err(RegistryError::KeyConflict));
    assert_eq!(retired.active_target(), Err(RegistryError::KeyConflict));
    let AccountRole::Retired(saved) = retired else {
        panic!("expected the revocation-only URL");
    };
    assert_eq!(saved, account());
}

#[test]
fn diagnostics_expose_only_bounded_categories() {
    let registry = IsolatedRegistry::new(scope(), claim(), journal(), delay()).unwrap();
    let values: &[&dyn std::fmt::Debug] = &[
        &registry,
        &claim(),
        &AccountRole::Pending,
        &AccountRole::UnlocatedExisting,
        &AccountRole::Active(account()),
        &AccountRole::Retired(account()),
        &PinReservation::Deferred(delay()),
    ];
    for value in values {
        let text = format!("{value:?}");
        assert_eq!(text, format!("{value:#?}"));
        assert!(text.ends_with(" { .. }"));
        assert!(!text.contains("marker"));
        assert!(!text.contains("ca.example"));
        assert!(!text.contains("123456"));
        assert!(!text.contains('['));
    }
    for (failure, category) in [
        (RegistryError::KeyConflict, FailureKind::KeyConflict),
        (RegistryError::Unavailable, FailureKind::Registry),
        (RegistryError::InvalidBinding, FailureKind::Registry),
    ] {
        assert_eq!(failure.failure_kind(), category);
        assert!(failure.source().is_none());
        let message = format!("{failure} {failure:?} {failure:#?} {category}");
        assert!(!message.contains("marker"));
        assert!(!message.contains("ca.example"));
    }
    let PinReservation::Deferred(wait) = PinReservation::Deferred(delay()) else {
        panic!("expected a delay");
    };
    assert_eq!(wait.delay(), Duration::from_secs(123_456));
    assert_ne!(FailureKind::Deferred(wait), FailureKind::Registry);
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn account_claim_uses_the_canonical_spki_identity_even_for_a_jwk() {
    use certwright::{AccountKey, AwsLcCrypto};

    // Design §5.4 and RFC 7638 §3. These two identities use distinct hashed inputs.
    let vector: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../docs/vectors/keys.json")).unwrap();
    let jwk = serde_json::to_string(&vector["p256"]["jwk"]).unwrap();
    let key = AccountKey::from_jwk(&jwk, &AwsLcCrypto).unwrap();
    let claim = AccountClaim::new(
        claim().registry(),
        &scope(),
        claim().account(),
        key.fingerprint(&AwsLcCrypto).unwrap(),
    );
    assert_eq!(
        claim.fingerprint(),
        key.public_key().fingerprint(&AwsLcCrypto).unwrap()
    );
    assert_ne!(
        claim.fingerprint().as_bytes(),
        key.thumbprint(&AwsLcCrypto).unwrap().as_bytes()
    );
}
