//! Public DNS-01 operations and propagation checks in the worker (design §§7.3 and 10.3).
//! The supervisor supplies an independent synthetic DNS comparison. No DNS I/O occurs.

use certwright::{
    AuthorizationObservation, AuthorizationSnapshot, AuthorizationStatus, Certainty,
    ChallengeDetails, ChallengeStatus, Dns01Material, DnsApproval, FailureKind, OrderSnapshot,
    Signer, Stage,
};
use zeroize::Zeroizing;

use super::{
    CREATION, Call, Exchange, Fact, Run, TRIGGER,
    adapters::{Host, Inventory},
    fixture::authorization_expiry,
    peer, pipe,
    worker::{Active, completed, local, refused},
};

fn check_details(store: &Inventory, details: &ChallengeDetails, processing: bool) {
    assert!(details.challenge_type().eq("dns-01"));
    assert_eq!(details.url(), &store.bindings.target(peer::CHALLENGE));
    assert_eq!(
        details.status(),
        if processing {
            &ChallengeStatus::Processing
        } else {
            &ChallengeStatus::Pending
        }
    );
    assert!(details.error().is_none() && details.validated().is_none());
}

pub(super) fn check_authorization(
    store: &Inventory,
    auth: &AuthorizationObservation,
    x: Exchange,
    processing: bool,
) {
    assert_eq!(auth.creation(), CREATION.observation());
    assert_eq!(auth.observed_by(), x.observation());
    assert_eq!(auth.observed_at(), store.at);
    assert_eq!(auth.url(), &store.bindings.target(peer::AUTHORIZATION));
    assert!(store.bindings.names.contains(auth.name()) && !auth.name().is_wildcard());
    assert_eq!(auth.status(), &AuthorizationStatus::Pending);
    assert_eq!(auth.expires(), Some(authorization_expiry()));
    let [challenge] = auth.challenges() else {
        panic!("unexpected challenge list")
    };
    check_details(store, challenge, processing);
}

fn check_failure<'a>(
    store: &Inventory,
    auth: &'a AuthorizationObservation,
    x: Exchange,
) -> &'a str {
    assert_eq!(auth.creation(), CREATION.observation());
    assert_eq!(auth.observed_by(), x.observation());
    assert_eq!(auth.observed_at(), store.at);
    assert_eq!(auth.url(), &store.bindings.target(peer::AUTHORIZATION));
    assert!(store.bindings.names.contains(auth.name()) && !auth.name().is_wildcard());
    assert_eq!(auth.status(), &AuthorizationStatus::Invalid);
    let [challenge] = auth.challenges() else {
        panic!("unexpected challenge list")
    };
    assert_eq!(challenge.url(), &store.bindings.target(peer::CHALLENGE));
    assert!(challenge.challenge_type().eq("dns-01"));
    assert_eq!(challenge.status(), &ChallengeStatus::Invalid);
    let problem = challenge.error().unwrap();
    assert_eq!(
        problem.validation_kind(),
        certwright::ValidationProblemKind::IncorrectResponse
    );
    problem.problem_type()
}

pub(super) fn settle_inspection(
    store: &Inventory,
    auth: &AuthorizationObservation,
    x: Exchange,
    fact: Fact,
) {
    let problem = check_failure(store, auth, x);
    assert!(pipe::ask(
        fact,
        &[
            auth.creation().journal().as_bytes(),
            auth.creation().attempt().as_bytes(),
            auth.url().as_str().as_bytes(),
            auth.name().as_str().as_bytes(),
            auth.status().as_str().as_bytes(),
            problem.as_bytes(),
        ]
    ));
}

pub(super) async fn inspect(
    store: &Inventory,
    client: &Host<'_>,
    account: &Active<'_>,
    order: &OrderSnapshot,
) {
    let [member] = order.authorizations() else {
        panic!("unexpected authorization list")
    };
    assert!(order.ready().is_none() && order.certificate().is_none());
    let x = Exchange(store.worker, Call::Inspect);
    let response = client
        .inspect_authorization(&store.op(client, x), account, member)
        .await
        .unwrap();
    assert_eq!(store.run, Run::Inspect);
    let row = completed(&response.evidence, x, Certainty::NotApplicable);
    assert_eq!(row.stage, Stage::Validated);
    check_failure(store, &response.value, x);
}

async fn read_authorization(
    store: &Inventory,
    client: &Host<'_>,
    account: &Active<'_>,
    order: &OrderSnapshot,
    call: Call,
) -> AuthorizationSnapshot {
    let [member] = order.authorizations() else {
        panic!("unexpected authorization list")
    };
    let x = Exchange(store.worker, call);
    let response = client
        .read_authorization(&store.op(client, x), account, member)
        .await
        .unwrap();
    let row = completed(&response.evidence, x, Certainty::NotApplicable);
    assert_eq!(row.stage, Stage::Validated);
    let processing = call == Call::RecheckAuthorization && store.run == Run::ReconcileProcessing;
    for auth in [
        response.value.observation(),
        row.issuance.authorization().unwrap(),
    ] {
        check_authorization(store, auth, x, processing);
    }
    let selected = response.value.challenge().unwrap();
    assert_eq!(
        selected.authorization_observation().observed_by(),
        x.observation()
    );
    assert_eq!(
        selected.authorization().order().observed_by(),
        order.observation().observed_by()
    );
    check_details(store, selected.details(), processing);
    assert!(pipe::ask(
        Fact::Authorization(x, processing),
        &[
            member.url().as_str().as_bytes(),
            selected.url().as_str().as_bytes(),
        ]
    ));
    response.value
}

async fn read_challenge(
    store: &Inventory,
    client: &Host<'_>,
    account: &Active<'_>,
    auth: &AuthorizationSnapshot,
) {
    let x = Exchange(store.worker, Call::Challenge);
    let response = client
        .read_challenge(&store.op(client, x), account, auth.challenge().unwrap())
        .await
        .unwrap();
    let row = completed(&response.evidence, x, Certainty::NotApplicable);
    assert_eq!(row.stage, Stage::Validated);
    let processing = store.run == Run::ReconcileProcessing;
    for observed in [
        response.value.observation(),
        row.issuance.challenge().unwrap(),
    ] {
        assert_eq!(observed.authorization(), auth.observation().observed_by());
        assert_eq!(observed.observed_by(), x.observation());
        assert_eq!(observed.observed_at(), store.at);
        check_details(store, observed.details(), processing);
    }
    pipe::commit(Fact::Challenge(x, processing));
}

fn material(
    store: &Inventory,
    client: &Host<'_>,
    order: &OrderSnapshot,
    auth: &AuthorizationSnapshot,
) -> Dns01Material {
    let op = store.op(client, Exchange(store.worker, Call::Material));
    let derived = client
        .dns01(&op, store.public().unwrap(), order, auth)
        .unwrap();
    assert!(derived.evidence.attempts.is_empty() && derived.evidence.journal.is_none());
    assert!(derived.value.owner().eq("_acme-challenge.restart.test"));
    assert_eq!(
        derived
            .value
            .challenge()
            .authorization_observation()
            .observed_by(),
        auth.observation().observed_by()
    );
    let diagnostic = format!("{:?}", derived.value);
    assert!(!diagnostic.contains(derived.value.value()) && !diagnostic.contains(peer::TOKEN));
    derived.value
}

struct Propagation {
    owner: Zeroizing<String>,
    value: Zeroizing<String>,
}

impl Propagation {
    fn approve(&self, material: Dns01Material) -> DnsApproval {
        material.approve(&self.owner, &self.value).unwrap()
    }
}

fn observe(x: Exchange, material: &Dns01Material) -> Option<Propagation> {
    let auth = material
        .challenge()
        .authorization_observation()
        .observed_by();
    pipe::ask(
        Fact::Propagation(x),
        &[
            auth.attempt().as_bytes(),
            material.owner().as_bytes(),
            material.value().as_bytes(),
        ],
    )
    .then(|| Propagation {
        owner: pipe::text(),
        value: pipe::text(),
    })
}

pub(super) async fn trigger(
    store: &Inventory,
    client: &Host<'_>,
    account: &Active<'_>,
    order: &OrderSnapshot,
) -> ! {
    let auth = read_authorization(store, client, account, order, Call::Authorization).await;
    let derive = || material(store, client, order, &auth);
    let txt = derive();
    let seen = observe(TRIGGER, &txt).unwrap();
    // Design §7.3. Neither the right owner alone nor an exact value on another owner suffices.
    assert_eq!(
        derive().approve(txt.owner(), "wrong").unwrap_err(),
        FailureKind::BindingMismatch
    );
    assert_eq!(
        derive()
            .approve("_acme-challenge.other.test", txt.value())
            .unwrap_err(),
        FailureKind::BindingMismatch
    );
    // Present valid bytes under a different operation. Only the original grant may send.
    let other = Exchange(store.worker, Call::UnapprovedAck);
    let denied = client
        .acknowledge(&store.op(client, other), account, seen.approve(derive()))
        .await
        .unwrap_err();
    refused(&denied, other, Certainty::Unsent);
    let _ = client
        .acknowledge(&store.op(client, TRIGGER), account, seen.approve(txt))
        .await;
    panic!("acknowledgment returned before the planned interruption")
}

pub(super) async fn reconcile(
    store: &Inventory,
    client: &Host<'_>,
    account: &Active<'_>,
    order: &OrderSnapshot,
) {
    let auth = read_authorization(store, client, account, order, Call::Authorization).await;
    let x = Exchange(store.worker, Call::Acknowledge);
    let old = material(store, client, order, &auth);
    // No propagation grant based only on the authorization, even for an identical value.
    assert!(observe(x, &old).is_none());
    read_challenge(store, client, account, &auth).await;
    assert_ineligible(client, store, order, &auth);
    let owner = old.owner().to_owned();
    let value = Zeroizing::new(old.value().to_owned());
    assert_eq!(
        old.approve(&owner, &value).unwrap_err(),
        FailureKind::BindingMismatch
    );

    // Direct observation retired the initial selection. Re-read the parent before deriving
    // fresh material. A processing challenge can never be approved.
    let current =
        read_authorization(store, client, account, order, Call::RecheckAuthorization).await;
    if store.run == Run::ReconcileProcessing {
        assert_ineligible(client, store, order, &current);
        return;
    }
    let derive = || material(store, client, order, &current);
    let fresh = derive();
    assert!(fresh.owner().eq(&owner) && fresh.value().eq(value.as_str()));
    let seen = observe(x, &fresh).unwrap();
    // All checks are fresh, but neither a reused ID nor a new intent can rule out a delayed
    // effect. Exercise the public operation twice with independently consumed approvals.
    let replay = client
        .acknowledge(&store.op(client, TRIGGER), account, seen.approve(derive()))
        .await
        .unwrap_err();
    local(&replay, FailureKind::PolicyDenied, Certainty::Unsent);
    let denied = client
        .acknowledge(&store.op(client, x), account, seen.approve(fresh))
        .await
        .unwrap_err();
    refused(&denied, x, Certainty::Unsent);
}

fn assert_ineligible(
    client: &Host<'_>,
    store: &Inventory,
    order: &OrderSnapshot,
    auth: &AuthorizationSnapshot,
) {
    let op = store.op(client, Exchange(store.worker, Call::Material));
    let failure = client
        .dns01(&op, store.public().unwrap(), order, auth)
        .unwrap_err();
    local(
        &failure,
        FailureKind::BindingMismatch,
        Certainty::NotApplicable,
    );
}
