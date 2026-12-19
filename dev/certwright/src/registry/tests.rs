//! Synthetic inventory and journal operations for design §§5.5 and 15.2. No ACME requests.

use std::{
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use crate::{
    AccountId, AttemptId, Deferral, Digest, DirectoryUrl, JournalId, KeyFingerprint, Limits,
    OperationId, ProviderId, RegistryId, Scope, Target,
};

use super::{
    AccountClaim, AccountRole, ExclusionWitness, Finalization, IsolatedRegistry, PinBinding,
    PinIntent, PinPurpose, PinReservation, Registry, RegistryError, RegistryResult, ReleaseProof,
};

mod bindings;
mod model;
mod workers;

fn drive<F: Future + Send>(future: F) -> F::Output {
    let Poll::Ready(value) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the isolated inventory must complete in one poll");
    };
    value
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn target(path: &str) -> Target {
    Target::parse(&format!("https://ca.example/{path}"), &limits()).unwrap()
}

fn scope() -> Scope {
    Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        7,
        DirectoryUrl::new("https://ca.example/directory?private-marker", &limits()).unwrap(),
    )
}

fn journal() -> JournalId {
    JournalId::new([2; 16]).unwrap()
}

fn attempt(id: u128) -> AttemptId {
    AttemptId::new(id.to_be_bytes()).unwrap()
}

fn operation() -> OperationId {
    OperationId::new([3; 16]).unwrap()
}

fn claim() -> AccountClaim {
    AccountClaim::new(
        RegistryId::new([4; 16]).unwrap(),
        &scope(),
        AccountId::new([5; 16]).unwrap(),
        KeyFingerprint::from_v1([6; 32]),
    )
}

fn delay() -> Deferral {
    Deferral::new(Duration::from_secs(42)).unwrap()
}

fn fresh() -> IsolatedRegistry {
    IsolatedRegistry::new(scope(), claim(), journal(), delay()).unwrap()
}

fn register(id: u128) -> PinBinding {
    let intent = PinIntent::registration(
        scope(),
        operation(),
        claim(),
        target("register?private-marker=%2f"),
    )
    .unwrap();
    PinBinding::new(journal(), attempt(id), intent)
}

fn account() -> Target {
    target("account?private-marker=%2f")
}

fn submission(order: &str, digest: u8, retry_of: Option<AttemptId>) -> Finalization {
    Finalization::new(
        account(),
        target(order),
        target("finalize?private-marker=%2f"),
        19,
        Digest::new([digest; 32]),
        KeyFingerprint::from_v1([7; 32]),
        retry_of,
    )
}

fn finalize(id: u128, request: Finalization) -> PinBinding {
    let intent = PinIntent::finalization(scope(), operation(), claim(), request).unwrap();
    PinBinding::new(journal(), attempt(id), intent)
}

fn reserve(registry: &impl Registry, binding: &PinBinding) -> RegistryResult<PinReservation> {
    match binding.intent().purpose() {
        PinPurpose::Register(_) => {
            drive(registry.reserve_account_key(binding.intent().claim(), binding))
        }
        PinPurpose::Finalize(_) => drive(registry.pin_csr_exclusion(binding)),
    }
}

fn pinned(registry: &impl Registry, binding: &PinBinding) -> ExclusionWitness {
    let PinReservation::Pinned(witness) = reserve(registry, binding).unwrap() else {
        panic!("expected an individual pin");
    };
    assert_eq!(witness.binding(), binding);
    assert_eq!(drive(registry.revalidate_pin(&witness)), Ok(()));
    witness
}

fn fence(registry: &impl Registry, binding: &PinBinding) {
    let proof = ReleaseProof::fenced(binding.clone());
    assert_eq!(drive(registry.release_pin(binding, &proof)), Ok(()));
}

fn settle(registry: &impl Registry, binding: &PinBinding) {
    let proof = ReleaseProof::settled(binding.clone());
    assert_eq!(drive(registry.release_pin(binding, &proof)), Ok(()));
}

fn active() -> IsolatedRegistry {
    let registry = fresh();
    let first = register(1);
    pinned(&registry, &first);
    registry
        .record_confirmation(&scope(), &claim(), &account())
        .unwrap();
    settle(&registry, &first);
    registry
}

#[test]
fn lookup_is_read_only_and_confirmation_is_one_way() {
    let registry = fresh();
    let role = || drive(registry.account_role(&scope(), &claim()));
    let confirm = |url: &Target| registry.record_confirmation(&scope(), &claim(), url);
    let retire = || registry.retire(&scope(), &claim());
    let purge = || registry.purge(&scope(), &claim());
    let conflict = Err(RegistryError::KeyConflict);
    assert_eq!(role(), Err(RegistryError::KeyConflict));
    assert_eq!(confirm(&account()), conflict);
    assert_eq!(retire(), conflict);
    assert_eq!(purge(), conflict);
    assert_eq!(role(), Err(RegistryError::KeyConflict));

    let registration = register(1);
    let witness = pinned(&registry, &registration);
    assert_eq!(role(), Ok(AccountRole::Pending));
    assert_eq!(role().unwrap().lookup_target(), Ok(None));
    assert_eq!(retire(), conflict);
    assert_eq!(purge(), conflict);
    assert_eq!(confirm(&account()), Ok(()));
    assert_eq!(confirm(&account()), Ok(()));
    assert_eq!(confirm(&target("account?private-marker=%2F")), conflict);
    assert_eq!(role(), Ok(AccountRole::Active(account())));
    assert_eq!(drive(registry.revalidate_pin(&witness)), conflict);
    assert_eq!(
        reserve(&registry, &registration),
        Err(RegistryError::KeyConflict)
    );
    settle(&registry, &registration);
    // Design §5.5. The same attempt changed from active to closed. A conflicting
    // role cannot mask a stale attempt ID, even after the registration succeeded.
    assert_eq!(
        reserve(&registry, &registration),
        Err(RegistryError::InvalidBinding)
    );

    for id in 2..=4 {
        let binding = register(id);
        assert_eq!(
            reserve(&registry, &binding),
            Err(RegistryError::KeyConflict)
        );
        fence(&registry, &binding);
        assert_eq!(
            reserve(&registry, &binding),
            Err(RegistryError::InvalidBinding)
        );
        if id == 2 {
            assert_eq!(retire(), Ok(()));
            assert_eq!(retire(), Ok(()));
            assert_eq!(role(), Ok(AccountRole::Retired(account())));
            assert_eq!(confirm(&account()), conflict);
        } else {
            assert_eq!(purge(), Ok(()));
            assert_eq!(role(), Err(RegistryError::KeyConflict));
            assert_eq!(confirm(&account()), conflict);
            assert_eq!(retire(), conflict);
        }
    }
}

#[test]
fn definitive_registration_rejection_preserves_pending_role_and_requires_a_new_pin() {
    let registry = fresh();
    let first = register(1);
    let second = register(2);
    let witness = pinned(&registry, &first);
    assert_eq!(pinned(&registry, &register(1)), witness);

    // Design §5.2. The journal must acknowledge definitive rejection and settlement before
    // this projection. The registry cannot grant the observer's retry permission.
    settle(&registry, &first);
    assert_eq!(
        drive(registry.account_role(&scope(), &claim())),
        Ok(AccountRole::Pending)
    );
    assert_eq!(
        reserve(&registry, &first),
        Err(RegistryError::InvalidBinding)
    );
    assert_eq!(
        drive(registry.revalidate_pin(&witness)),
        Err(RegistryError::InvalidBinding)
    );

    let retry = pinned(&registry, &second);
    assert_eq!(retry.binding().intent(), first.intent());
    assert_ne!(retry.pin(), witness.pin());
    settle(&registry, &first);
    assert_eq!(pinned(&registry, &second), retry);
    fence(&registry, &second);
    assert_eq!(
        drive(registry.account_role(&scope(), &claim())),
        Ok(AccountRole::Pending)
    );
}

#[test]
fn leaf_use_requires_the_confirmed_account_and_survives_independent_releases() {
    let registry = fresh();
    let pending = register(1);
    let first = finalize(2, submission("order", 8, None));
    assert_eq!(reserve(&registry, &first), Err(RegistryError::KeyConflict));
    pinned(&registry, &pending);
    let denied = finalize(3, submission("order", 8, None));
    assert_eq!(reserve(&registry, &denied), Err(RegistryError::KeyConflict));
    registry
        .record_confirmation(&scope(), &claim(), &account())
        .unwrap();
    settle(&registry, &pending);
    // An earlier definitive refusal cannot gain a pin after the account changes state.
    for binding in [first, denied] {
        assert_eq!(
            reserve(&registry, &binding),
            Err(RegistryError::KeyConflict)
        );
        fence(&registry, &binding);
        assert_eq!(
            reserve(&registry, &binding),
            Err(RegistryError::InvalidBinding)
        );
    }

    let one = finalize(4, submission("order", 8, None));
    let same_order = finalize(5, submission("order", 8, None));
    let other_order = finalize(6, submission("other-order", 9, None));
    let first = pinned(&registry, &one);
    let second = pinned(&registry, &same_order);
    let third = pinned(&registry, &other_order);
    assert_eq!(first, pinned(&registry, &one));
    assert_ne!(first.pin(), second.pin());
    assert_ne!(second.pin(), third.pin());
    fence(&registry, &same_order);
    settle(&registry, &one);
    assert_eq!(
        drive(registry.revalidate_pin(&second)),
        Err(RegistryError::InvalidBinding)
    );
    assert_eq!(pinned(&registry, &other_order), third);

    registry.retire(&scope(), &claim()).unwrap();
    assert_eq!(
        drive(registry.revalidate_pin(&third)),
        Err(RegistryError::KeyConflict)
    );
    registry.purge(&scope(), &claim()).unwrap();
    assert_eq!(
        reserve(&registry, &other_order),
        Err(RegistryError::KeyConflict)
    );
    settle(&registry, &other_order);
    settle(&registry, &other_order);
}

#[test]
fn retry_identity_matches_the_settled_predecessor_and_checked_submission() {
    let registry = active();
    let first = finalize(2, submission("order", 8, None));
    let retry = |id, prior| finalize(id, submission("order", 8, Some(attempt(prior))));
    let invalid = Err(RegistryError::InvalidBinding);
    let old = pinned(&registry, &first);
    assert_eq!(reserve(&registry, &retry(3, 2)), invalid);
    assert_eq!(reserve(&registry, &retry(4, 1)), invalid);
    assert_eq!(reserve(&registry, &retry(5, 5)), invalid);
    settle(&registry, &first);
    // A definitive refusal cannot gain authority if the predecessor closes while the
    // observer is still fencing the refused attempt. No other intent may use that ID.
    assert_eq!(reserve(&registry, &retry(3, 2)), invalid);
    assert_eq!(
        reserve(&registry, &finalize(3, submission("order", 8, None))),
        invalid
    );
    fence(&registry, &retry(3, 2));
    for changed in [
        submission("other", 8, Some(attempt(2))),
        submission("order", 9, Some(attempt(2))),
    ] {
        assert_eq!(reserve(&registry, &finalize(6, changed)), invalid);
    }
    let second = retry(7, 2);
    let handoff = pinned(&registry, &second);
    assert_ne!(old.pin(), handoff.pin());
    // Design §5.5. Replaying a predecessor release cannot touch the live successor,
    // even though they have the same operation, key and CSR.
    settle(&registry, &first);
    for (binding, proof) in [
        (&first, ReleaseProof::fenced(first.clone())),
        (&second, ReleaseProof::settled(first.clone())),
    ] {
        assert_eq!(
            drive(registry.release_pin(binding, &proof)),
            Err(RegistryError::InvalidBinding)
        );
    }
    assert_eq!(pinned(&registry, &second), handoff);
    assert_eq!(
        drive(registry.revalidate_pin(&old)),
        Err(RegistryError::InvalidBinding)
    );
    settle(&registry, &second);
    let third = retry(8, 7);
    assert_ne!(pinned(&registry, &third).pin(), handoff.pin());
    fence(&registry, &third);
    assert_eq!(reserve(&registry, &retry(9, 8)), invalid);
}

#[test]
fn exhausted_inventory_preserves_live_pins_and_every_prior_fence() {
    let registry = fresh();
    let first = register(1);
    let owner = pinned(&registry, &first);
    for id in 2..=1_024 {
        fence(&registry, &register(id));
    }
    let excess = register(1_025);
    assert_eq!(reserve(&registry, &excess), Err(RegistryError::Unavailable));
    let proof = ReleaseProof::fenced(excess.clone());
    assert_eq!(
        drive(registry.release_pin(&excess, &proof)),
        Err(RegistryError::Unavailable)
    );
    assert_eq!(pinned(&registry, &first), owner);
    for id in [2, 1_023, 1_024] {
        let closed = register(id);
        fence(&registry, &closed);
        assert_eq!(
            reserve(&registry, &closed),
            Err(RegistryError::InvalidBinding)
        );
    }
    fence(&registry, &first);
    assert_eq!(reserve(&registry, &excess), Err(RegistryError::Unavailable));
    assert_eq!(
        drive(registry.account_role(&scope(), &claim())),
        Ok(AccountRole::Pending)
    );
}
