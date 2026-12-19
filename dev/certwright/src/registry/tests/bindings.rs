//! Change one authenticated field at a time, keeping the original allocation live.

use crate::{
    AccountClaim, AccountId, Digest, DirectoryUrl, Finalization, JournalId, KeyFingerprint,
    OperationId, PinBinding, PinId, PinIntent, PinPurpose, ProviderId, Registry, RegistryError,
    RegistryId, ReleaseKind, ReleaseProof, Scope,
};

use super::{
    account, active, attempt, claim, drive, fence, finalize, fresh, journal, limits, operation,
    pinned, register, reserve, scope, submission, target,
};

#[test]
fn allocation_projection_preserves_opaque_bytes_and_exact_targets() {
    let binding = register(1);
    let intent = binding.intent();
    assert_eq!(binding.journal(), journal());
    assert_eq!(binding.attempt(), attempt(1));
    assert_eq!(intent.registry(), claim().registry());
    assert_eq!(intent.scope(), &scope());
    assert_eq!(intent.operation(), operation());
    assert_eq!(intent.claim(), &claim());
    assert_eq!(
        intent.target().as_str(),
        "https://ca.example/register?private-marker=%2f"
    );
    let leaf = finalize(2, submission("order?", 8, Some(attempt(1))));
    let PinPurpose::Finalize(request) = leaf.intent().purpose() else {
        panic!("wrong pin purpose");
    };
    assert_eq!(request.account(), &account());
    assert_eq!(request.order(), &target("order?"));
    assert_eq!(request.target(), leaf.intent().target());
    assert_eq!(request.revision(), 19);
    assert_eq!(request.csr_digest().as_bytes(), &[8; 32]);
    assert_eq!(request.leaf_fingerprint().version(), 1);
    assert_eq!(request.leaf_fingerprint().as_bytes(), &[7; 32]);
    assert_eq!(request.retry_of(), Some(attempt(1)));
    let proof = ReleaseProof::settled(leaf.clone());
    assert_eq!(proof.binding(), &leaf);
    assert_eq!(proof.kind(), ReleaseKind::Settled);
    assert_eq!(
        ReleaseProof::fenced(binding.clone()).kind(),
        ReleaseKind::Fenced
    );

    let witness = binding.witness(PinId::new(*b"opaque-marker-42").unwrap());
    assert_eq!(witness.pin().as_bytes(), b"opaque-marker-42");
    let values: &[&dyn std::fmt::Debug] = &[
        &binding,
        intent,
        intent.purpose(),
        &leaf,
        leaf.intent(),
        leaf.intent().purpose(),
        request,
        &witness,
        &proof,
    ];
    for value in values {
        let output = format!("{value:?}");
        assert_eq!(output, format!("{value:#?}"));
        assert!(output.ends_with(" { .. }"));
        assert!(!output.contains("marker"));
        assert!(!output.contains("example"));
        assert!(!output.contains('['));
    }
}

#[test]
fn intent_rejects_another_provider_directory_or_an_account_key_used_as_a_leaf() {
    let scope = scope();
    let directory =
        DirectoryUrl::new("https://ca.example/directory?private-Marker", &limits()).unwrap();
    let wrong = [
        Scope::new(
            ProviderId::new([2; 16]).unwrap(),
            scope.generation(),
            scope.directory().clone(),
        ),
        Scope::new(scope.provider(), scope.generation(), directory),
    ];
    for other in wrong {
        assert_eq!(
            PinIntent::registration(other.clone(), operation(), claim(), target("register")),
            Err(RegistryError::KeyConflict)
        );
        assert_eq!(
            PinIntent::finalization(other, operation(), claim(), submission("order", 8, None)),
            Err(RegistryError::KeyConflict)
        );
    }
    let request = Finalization::new(
        account(),
        target("order"),
        target("finalize"),
        19,
        Digest::new([8; 32]),
        claim().fingerprint(),
        None,
    );
    assert_eq!(
        PinIntent::finalization(scope, operation(), claim(), request),
        Err(RegistryError::KeyConflict)
    );
}

fn substitutions(current: &PinBinding, other_claim: &AccountClaim) -> [PinBinding; 9] {
    let alter = |scope: Scope, claim, op, endpoint| {
        let intent = PinIntent::registration(scope, op, claim, endpoint).unwrap();
        PinBinding::new(journal(), current.attempt(), intent)
    };
    let other = |registry, id, key| AccountClaim::new(registry, &scope(), id, key);
    let claim = claim();
    let scope = scope();
    let endpoint = || current.intent().target().clone();
    [
        PinBinding::new(
            JournalId::new([8; 16]).unwrap(),
            current.attempt(),
            current.intent().clone(),
        ),
        PinBinding::new(journal(), attempt(2), current.intent().clone()),
        alter(
            scope.clone(),
            other(
                RegistryId::new([9; 16]).unwrap(),
                claim.account(),
                claim.fingerprint(),
            ),
            operation(),
            endpoint(),
        ),
        alter(
            Scope::new(scope.provider(), 8, scope.directory().clone()),
            claim.clone(),
            operation(),
            endpoint(),
        ),
        alter(scope.clone(), other_claim.clone(), operation(), endpoint()),
        alter(
            scope.clone(),
            other(
                claim.registry(),
                claim.account(),
                KeyFingerprint::from_v1([9; 32]),
            ),
            operation(),
            endpoint(),
        ),
        alter(
            scope.clone(),
            claim.clone(),
            OperationId::new([9; 16]).unwrap(),
            endpoint(),
        ),
        alter(
            scope.clone(),
            claim.clone(),
            operation(),
            target("register?private-marker=%2F"),
        ),
        finalize(1, submission("order", 8, None)),
    ]
}

#[test]
fn same_numeric_attempt_in_a_foreign_namespace_cannot_pin_or_release() {
    let registry = fresh();
    let current = register(1);
    let owner = pinned(&registry, &current);
    let other_claim = AccountClaim::new(
        claim().registry(),
        &scope(),
        AccountId::new([9; 16]).unwrap(),
        claim().fingerprint(),
    );
    assert_eq!(
        drive(registry.reserve_account_key(&other_claim, &current)),
        Err(RegistryError::InvalidBinding)
    );
    assert_eq!(
        drive(registry.pin_csr_exclusion(&current)),
        Err(RegistryError::InvalidBinding)
    );
    for changed in &substitutions(&current, &other_claim) {
        assert_ne!(changed, &current);
        if changed.attempt() == current.attempt() {
            assert_eq!(
                reserve(&registry, changed),
                Err(RegistryError::InvalidBinding)
            );
        }
        let forged = changed.witness(owner.pin());
        assert_eq!(
            drive(registry.revalidate_pin(&forged)),
            Err(RegistryError::InvalidBinding)
        );
        for proof in [
            ReleaseProof::fenced(changed.clone()),
            ReleaseProof::settled(changed.clone()),
        ] {
            assert_eq!(
                drive(registry.release_pin(&current, &proof)),
                Err(RegistryError::InvalidBinding)
            );
            if changed.attempt() == current.attempt() {
                assert_eq!(
                    drive(registry.release_pin(changed, &proof)),
                    Err(RegistryError::InvalidBinding)
                );
            }
        }
        assert_eq!(pinned(&registry, &current), owner);
    }
    let wrong_pin = current.witness(PinId::new([9; 16]).unwrap());
    assert_eq!(
        drive(registry.revalidate_pin(&wrong_pin)),
        Err(RegistryError::InvalidBinding)
    );
    assert_eq!(pinned(&registry, &current), owner);
}

#[test]
fn no_part_of_an_active_csr_binding_can_be_reassigned() {
    let registry = active();
    let first = finalize(2, submission("order?", 8, None));
    let owner = pinned(&registry, &first);
    let PinPurpose::Finalize(original) = first.intent().purpose() else {
        panic!("wrong purpose");
    };
    assert_eq!(
        drive(registry.reserve_account_key(&claim(), &first)),
        Err(RegistryError::InvalidBinding)
    );
    for field in 0..7 {
        let choose = |i, value, replacement| if i == field { replacement } else { value };
        let request = Finalization::new(
            choose(
                0,
                original.account().clone(),
                target("account?private-marker=%2F"),
            ),
            choose(1, original.order().clone(), target("order")),
            choose(
                2,
                original.target().clone(),
                target("finalize?private-marker=%2F"),
            ),
            if field == 3 { 20 } else { original.revision() },
            if field == 4 {
                Digest::new([9; 32])
            } else {
                original.csr_digest()
            },
            if field == 5 {
                KeyFingerprint::from_v1([9; 32])
            } else {
                original.leaf_fingerprint()
            },
            (field == 6).then_some(attempt(1)),
        );
        let other = finalize(2, request);
        assert_ne!(first, other);
        assert_eq!(
            reserve(&registry, &other),
            Err(RegistryError::InvalidBinding)
        );
        for proof in [
            ReleaseProof::fenced(other.clone()),
            ReleaseProof::settled(other.clone()),
        ] {
            assert_eq!(
                drive(registry.release_pin(&first, &proof)),
                Err(RegistryError::InvalidBinding)
            );
            assert_eq!(
                drive(registry.release_pin(&other, &proof)),
                Err(RegistryError::InvalidBinding)
            );
        }
        assert_eq!(pinned(&registry, &first), owner);
    }
    let wrong_account = Finalization::new(
        target("account?private-marker=%2F"),
        original.order().clone(),
        original.target().clone(),
        original.revision(),
        original.csr_digest(),
        original.leaf_fingerprint(),
        None,
    );
    assert_eq!(
        reserve(&registry, &finalize(3, wrong_account)),
        Err(RegistryError::KeyConflict)
    );
    fence(&registry, &first);
    let contradictory = ReleaseProof::settled(first.clone());
    assert_eq!(
        drive(registry.release_pin(&first, &contradictory)),
        Err(RegistryError::InvalidBinding)
    );
    fence(&registry, &first);
}

#[test]
fn an_existing_role_never_transfers_to_a_new_claim_or_generation() {
    let registry = fresh();
    let original = register(1);
    let work = pinned(&registry, &original);
    let current = scope();
    let owner = claim();
    let changed = Scope::new(current.provider(), 8, current.directory().clone());
    assert_eq!(
        drive(registry.account_role(&changed, &owner)),
        Err(RegistryError::KeyConflict)
    );
    assert_eq!(
        registry.record_confirmation(&changed, &owner, &account()),
        Err(RegistryError::KeyConflict)
    );
    for (id, other) in [
        (
            2,
            AccountClaim::new(
                owner.registry(),
                &current,
                AccountId::new([9; 16]).unwrap(),
                owner.fingerprint(),
            ),
        ),
        (
            3,
            AccountClaim::new(
                owner.registry(),
                &current,
                owner.account(),
                KeyFingerprint::from_v1([9; 32]),
            ),
        ),
    ] {
        let intent = PinIntent::registration(
            current.clone(),
            operation(),
            other.clone(),
            original.intent().target().clone(),
        )
        .unwrap();
        let impostor = PinBinding::new(journal(), attempt(id), intent);
        assert_eq!(
            drive(registry.account_role(&current, &other)),
            Err(RegistryError::KeyConflict)
        );
        assert_eq!(
            reserve(&registry, &impostor),
            Err(RegistryError::KeyConflict)
        );
        fence(&registry, &impostor);
        assert_eq!(
            reserve(&registry, &impostor),
            Err(RegistryError::InvalidBinding)
        );
        assert_eq!(
            registry.record_confirmation(&current, &other, &account()),
            Err(RegistryError::KeyConflict)
        );
    }
    let proof = ReleaseProof::fenced(original.clone());
    drop(registry.release_pin(&original, &proof));
    assert_eq!(drive(registry.revalidate_pin(&work)), Ok(()));
    fence(&registry, &original);
    assert_eq!(
        drive(registry.revalidate_pin(&work)),
        Err(RegistryError::InvalidBinding)
    );
}

#[test]
fn a_fence_before_leaf_reservation_cannot_remove_a_compatible_owner() {
    let registry = active();
    let owner = finalize(2, submission("order", 8, None));
    let witness = pinned(&registry, &owner);
    let later = finalize(3, submission("order", 8, None));
    let delayed = registry.pin_csr_exclusion(&later);
    fence(&registry, &later);
    assert_eq!(drive(delayed), Err(RegistryError::InvalidBinding));
    assert_eq!(
        reserve(&registry, &later),
        Err(RegistryError::InvalidBinding)
    );
    fence(&registry, &later);
    assert_eq!(pinned(&registry, &owner), witness);
}
