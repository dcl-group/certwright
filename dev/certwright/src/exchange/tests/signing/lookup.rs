//! RFC 8555 §7.3.1 and design sections 5.5 and 15.2. A role read cannot enroll an account key.

use std::sync::atomic::Ordering::SeqCst;

use crate::{
    AccountClaim, AccountId, AccountRole, AttemptId, Digest, FailureKind, Finalization,
    KeyFingerprint, OperationId, PinBinding, PinIntent, PinReservation, Registry, RegistryError,
    ReleaseProof, Target,
};

use super::{Access, Journal, Log, Mark, Reply, Scenario, drive, journal_id, setup};

fn lookup() -> Access<'static> {
    Access::Lookup {
        payload: br#"{"onlyReturnExisting":true}"#,
    }
}

fn rejected(h: &Scenario<Journal>, kind: FailureKind) {
    let calls = h.log.public.load(SeqCst);
    let events = h.log.marks.lock().unwrap().len();
    let failure = drive(h.submit(2, 2, lookup())).unwrap_err();
    assert_eq!(failure.kind, kind);
    assert!(failure.evidence.attempts.is_empty());
    assert_eq!(h.log.public.load(SeqCst), calls);
    assert_eq!(h.log.marks.lock().unwrap().len(), events);
}

fn active() -> (Scenario<Journal>, Target) {
    let h = setup(
        Log::default(),
        vec![Reply::head(200, Some("AA")), Reply::success("AA", None)],
    );
    h.register(1, 2).unwrap();
    let account = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
    h.registry
        .isolated
        .record_confirmation(h.client.scope(), &h.claim, &account)
        .unwrap();
    (h, account)
}

#[test]
fn lookup_rejects_another_claim_retirement_and_purge_before_any_signer_access() {
    let (mut h, _) = active();
    let owner = h.claim.clone();
    let scope = h.client.scope();
    h.claim = AccountClaim::new(
        owner.registry(),
        scope,
        AccountId::new([10; 16]).unwrap(),
        owner.fingerprint(),
    );
    rejected(&h, FailureKind::KeyConflict);
    h.claim = owner;
    h.registry.isolated.retire(scope, &h.claim).unwrap();
    rejected(&h, FailureKind::KeyConflict);
    h.registry.isolated.purge(scope, &h.claim).unwrap();
    rejected(&h, FailureKind::KeyConflict);
}

#[test]
fn even_a_released_leaf_pin_cannot_be_used_for_lookup() {
    let (mut h, account) = active();
    let scope = h.client.scope();
    let target = |url| Target::parse(url, h.client.limits()).unwrap();
    let leaf = KeyFingerprint::from_v1([25; 32]);
    let finalize = Finalization::new(
        account,
        target("https://ca.example/order/1"),
        target("https://ca.example/finalize/1"),
        1,
        Digest::new([70; 32]),
        leaf,
        None,
    );
    let intent = PinIntent::finalization(
        scope.clone(),
        OperationId::new([15; 16]).unwrap(),
        h.claim.clone(),
        finalize,
    )
    .unwrap();
    let binding = PinBinding::new(journal_id(), AttemptId::new([27; 16]).unwrap(), intent);
    let registry = &h.registry.isolated;
    assert!(matches!(
        drive(registry.pin_csr_exclusion(&binding)),
        Ok(PinReservation::Pinned(_))
    ));
    drive(registry.release_pin(&binding, &ReleaseProof::fenced(binding.clone()))).unwrap();
    h.claim = AccountClaim::new(h.claim.registry(), scope, h.claim.account(), leaf);
    rejected(&h, FailureKind::KeyConflict);
}

#[test]
fn an_outage_cannot_be_treated_as_an_authoritative_miss() {
    for (error, kind) in [
        (RegistryError::KeyConflict, FailureKind::KeyConflict),
        (RegistryError::Unavailable, FailureKind::Registry),
        (RegistryError::InvalidBinding, FailureKind::Registry),
    ] {
        let h = setup(
            Log {
                external_role: Some(Err(error)),
                ..Log::default()
            },
            vec![],
        );
        rejected(&h, kind);
    }
}

#[test]
fn all_eligible_roles_can_authorize_a_lookup_without_a_registration_pin() {
    let limits = crate::Limits::new(super::SECOND, super::OPERATION).unwrap();
    let url = Target::parse("https://ca.example/id", &limits).unwrap();
    for role in [
        AccountRole::Pending,
        AccountRole::UnlocatedExisting,
        AccountRole::Active(url),
    ] {
        let h = setup(
            Log {
                external_role: Some(Ok(role)),
                ..Log::default()
            },
            vec![Reply::head(204, Some("AA")), Reply::success("AA", None)],
        );
        let success = drive(h.submit(1, 2, lookup())).unwrap();
        assert_eq!(h.log.count(Mark::Reserve), 0);
        assert_eq!(h.log.count(Mark::Sign), 1);
        assert_eq!(h.log.count(Mark::Debit), 2);
        assert!(success.evidence.attempts.iter().all(|a| a.pin.is_none()));
    }
}
