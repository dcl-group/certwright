//! Public observer views and client-only release proofs, design sections 5.5 and 10.1.

use crate::{
    AccountClaim, AccountId, AccountRole, AttemptId, AttemptOrigin, Certainty, Digest, FailureKind,
    IsolatedRegistry, KeyFingerprint, Method, Observer, OperationContext, PinBinding, PinId,
    PinPurpose, PinReservation, Purpose, Registry, RegistryId, ReleaseKind, Scope, Target,
    transport::RequestSpec,
};

use super::super::{Attempt, Conditions, Exchange, reservation::Leaf};
use super::{
    Event, Fixture, OPAQUE, Policy, Reply, Script, Transaction, delay, drive, responses::REJECTED,
};

pub(super) fn claim(scope: &Scope) -> AccountClaim {
    AccountClaim::new(
        RegistryId::new([7; 16]).unwrap(),
        scope,
        AccountId::new([9; 16]).unwrap(),
        KeyFingerprint::from_v1([8; 32]),
    )
}

fn registration(op: &OperationContext<'_>) -> Conditions {
    Conditions {
        claim: Some(claim(op.scope)),
        revision: Some(12),
        registration: true,
        ..Conditions::default()
    }
}

fn request(scope: &Scope) -> RequestSpec<'_> {
    RequestSpec {
        method: Method::Post,
        purpose: Purpose::NewAccount,
        target: scope.directory().target(),
        payload: OPAQUE,
        body_limit: 1_024,
    }
}

#[test]
fn the_journal_acknowledgment_releases_only_this_registration_binding() {
    // Includes both sides of the dispatch boundary and a lost rejection acknowledgment.
    for (policy, reply, fail, stop, release) in [
        (
            Policy::Deny,
            Reply::OK,
            None,
            None,
            Some(ReleaseKind::Fenced),
        ),
        (
            Policy::DeferDispatch,
            Reply::OK,
            None,
            None,
            Some(ReleaseKind::Fenced),
        ),
        (
            Policy::Grant,
            Reply::OK,
            None,
            None,
            Some(ReleaseKind::Settled),
        ),
        (
            Policy::Grant,
            REJECTED,
            None,
            None,
            Some(ReleaseKind::Settled),
        ),
        (
            Policy::Grant,
            Reply::OK,
            None,
            Some(Transaction::Dispatch),
            Some(ReleaseKind::Settled),
        ),
        (
            Policy::Grant,
            Reply::OK,
            Some(Transaction::Dispatch),
            None,
            None,
        ),
        (
            Policy::Grant,
            Reply::OK,
            Some(Transaction::Settle),
            None,
            None,
        ),
        (
            Policy::Grant,
            REJECTED,
            Some(Transaction::Rejected),
            None,
            None,
        ),
        (
            Policy::Grant,
            REJECTED,
            Some(Transaction::Settle),
            None,
            None,
        ),
        (
            Policy::Deny,
            Reply::OK,
            Some(Transaction::Close),
            None,
            None,
        ),
        (Policy::Grant, Reply::REFUSED, None, None, None),
    ] {
        exercise_release(policy, reply, fail, stop, release);
    }
}

fn exercise_release(
    policy: Policy,
    reply: Reply,
    fail: Option<Transaction>,
    stop: Option<Transaction>,
    release: Option<ReleaseKind>,
) {
    let f = Fixture::new(Script {
        policy,
        reply,
        fail: fail.map(Event::Committed),
        stop: stop.map(Event::Committed),
        ..Script::default()
    });
    let op = f.operation();
    let claim = claim(op.scope);
    let journal = f.client.observer.namespace();
    let registry =
        IsolatedRegistry::new(op.scope.clone(), claim.clone(), journal, delay()).unwrap();
    let exchange = drive(Exchange::allocate(
        &f.client,
        &op,
        &request(op.scope),
        registration(&op),
    ))
    .unwrap();
    let plan = &exchange.plan;
    assert_eq!(plan.origin(), AttemptOrigin::Initial);
    assert_eq!(plan.endpoint_revision(), Some(12));
    assert_eq!(plan.claim(), Some(&claim));
    assert!(plan.account_url().is_none());
    let binding = plan.binding().unwrap();
    assert_eq!(binding.attempt(), plan.attempt());
    assert_eq!(binding.journal(), journal);
    assert_eq!(binding.intent().claim(), &claim);
    assert_eq!(binding.intent().scope(), op.scope);
    assert_eq!(binding.intent().target(), plan.target());
    let PinReservation::Pinned(witness) =
        drive(registry.reserve_account_key(&claim, binding)).unwrap()
    else {
        panic!("first reservation deferred");
    };
    let mut attempt = Attempt::new(plan, Certainty::Unsent);
    attempt.witness = Some(witness.clone());
    let result = drive(exchange.run(&mut attempt, OPAQUE, |_| Ok(())));
    assert_eq!(
        attempt.release.as_ref().map(crate::ReleaseProof::kind),
        release
    );
    if fail.is_some() {
        assert_eq!(result, Err(FailureKind::Observer));
    }
    if let Some(proof) = attempt.release.as_ref() {
        assert_eq!(proof.binding(), binding);
        drive(registry.release_pin(binding, proof)).unwrap();
        assert!(drive(registry.revalidate_pin(&witness)).is_err());
    } else {
        drive(registry.revalidate_pin(&witness)).unwrap();
    }
    assert_eq!(
        drive(registry.account_role(op.scope, &claim)),
        Ok(AccountRole::Pending)
    );
    f.idle();
}

#[test]
fn a_foreign_or_missing_witness_is_fenced_without_a_write() {
    for different in [false, true] {
        let f = Fixture::new(Script::default());
        let op = f.operation();
        let exchange = drive(Exchange::allocate(
            &f.client,
            &op,
            &request(op.scope),
            registration(&op),
        ))
        .unwrap();
        let binding = exchange.plan.binding().unwrap();
        let mut attempt = Attempt::new(&exchange.plan, Certainty::Unsent);
        if different {
            let other = PinBinding::new(
                binding.journal(),
                AttemptId::new([10; 16]).unwrap(),
                binding.intent().clone(),
            );
            attempt.witness = Some(other.witness(PinId::new([4; 16]).unwrap()));
        }
        assert_eq!(
            drive(exchange.run(&mut attempt, OPAQUE, |_| Ok(()))),
            Err(FailureKind::Registry)
        );
        assert_eq!(attempt.release.unwrap().kind(), ReleaseKind::Fenced);
        assert_eq!(f.control.count(Event::Write), 0);
        assert_eq!(f.control.count(Event::Debit), 0);
        f.idle();
    }
}

#[test]
fn child_and_retry_origins_do_not_share_authority() {
    let f = Fixture::new(Script::default());
    let op = f.operation();
    let parent = AttemptId::new([55; 16]).unwrap();
    let child = AttemptOrigin::NonceFor(parent);
    let mut invalid = registration(&op);
    invalid.origin = child;
    let mut spec = request(op.scope);
    spec.method = Method::Head;
    spec.purpose = Purpose::NewNonce;
    assert_eq!(
        invalid.intent(&op, &spec),
        Err(FailureKind::BindingMismatch)
    );
    let conditions = Conditions {
        origin: child,
        revision: Some(12),
        ..Conditions::default()
    };
    assert!(conditions.intent(&op, &spec).unwrap().is_none());
    let target = |s| Target::parse(s, &f.client.limits).unwrap();
    let order = target("https://ca.example/order");
    let account = target("https://ca.example/account");
    let leaf = Leaf {
        order: order.clone(),
        ready_revision: 23,
        digest: Digest::new([10; 32]),
        fingerprint: KeyFingerprint::from_v1([11; 32]),
    };
    let retry = Conditions {
        origin: AttemptOrigin::RetryOf(parent),
        revision: Some(12),
        claim: Some(claim(op.scope)),
        account_url: Some(account.clone()),
        leaf: Some(leaf),
        ..Conditions::default()
    };
    let spec = RequestSpec {
        purpose: Purpose::Finalize,
        ..request(op.scope)
    };
    let exchange = drive(Exchange::allocate(&f.client, &op, &spec, retry)).unwrap();
    let attempt = Attempt::new(&exchange.plan, Certainty::Unsent);
    assert_eq!(attempt.summary.method, Method::Post);
    assert_eq!(attempt.summary.retry_of, Some(parent));
    assert_eq!(attempt.summary.parent, None);
    let binding = exchange.plan.binding().unwrap();
    let PinPurpose::Finalize(request) = binding.intent().purpose() else {
        panic!("expected a CSR binding");
    };
    assert_eq!(request.account(), &account);
    assert_eq!(request.order(), &order);
    assert_eq!(request.revision(), 23);
    assert_eq!(request.retry_of(), Some(parent));
    assert_eq!(
        request.leaf_fingerprint(),
        KeyFingerprint::from_v1([11; 32])
    );
    assert_eq!(request.csr_digest(), Digest::new([10; 32]));
    f.idle();
}
