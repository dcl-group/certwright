//! RFC 8555 §§7.1.3–4 and 7.5.1, design §7.2. One account may have two
//! orders sharing a member before either order has learned its name.

use std::pin::pin;

use certwright::{
    AuthorizationObservation, AuthorizationSnapshot, Certainty, ChallengeStatus, FailureKind,
    OrderSnapshot, Stage,
};

use super::{Bound, FIRST, Peer, SECOND, SHARED, both, local};

const OWNER: &str = "_acme-challenge.bravo.test";
const TARGET: &str = "/challenge/bravo";

// Only the first order includes the wildcard. The issuer reports the same
// membership URL in both orders. The other member has its own DNS owner.
fn orders(p: &Peer, account: &Bound<'_>, inspect: bool) -> (OrderSnapshot, OrderSnapshot) {
    let op = p.op(2);
    let first = p
        .run(
            &op,
            p.client
                .new_order(&op, account, FIRST.create(p, "Aw", Some("BA"))),
        )
        .unwrap()
        .value;
    let status = if inspect { "invalid" } else { "ready" };
    p.enqueue(p.post(FIRST.order, "BA", "", &FIRST.body(p, status), None, None));
    let op = p.op(1);
    let prior = p
        .run(&op, p.client.read_order(&op, account, first.reference()))
        .unwrap()
        .value;
    let op = p.op(2);
    let input = SECOND.create_as(p, "BQ", Some("Bg"), "pending");
    let active = p
        .run(&op, p.client.new_order(&op, account, input))
        .unwrap()
        .value;
    assert_eq!(
        prior.authorizations()[0].url(),
        active.authorizations()[0].url()
    );
    (prior, active)
}

fn challenge(p: &Peer, status: &str) -> String {
    format!(
        r#"{{"type":"dns-01","url":"{}","status":"{status}","token":"synthetic-pending-token_1"}}"#,
        p.url(TARGET)
    )
}

fn sibling(p: &Peer, account: &Bound<'_>, order: &OrderSnapshot) -> AuthorizationSnapshot {
    let body = format!(
        r#"{{"identifier":{{"type":"dns","value":"bravo.test"}},"status":"pending","challenges":[{}]}}"#,
        challenge(p, "pending")
    );
    p.enqueue(p.post(SECOND.members[1], "Bg", "", &body, Some("Bw"), None));
    let op = p.op(1);
    p.run(
        &op,
        p.client
            .read_authorization(&op, account, &order.authorizations()[1]),
    )
    .unwrap()
    .value
}

fn member(wildcard: bool) -> String {
    format!(
        r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"wildcard":{wildcard},"status":"valid","expires":"2030-01-03T00:00:00Z","challenges":[]}}"#
    )
}

fn observe_shared(
    p: &Peer,
    account: &Bound<'_>,
    order: &OrderSnapshot,
    inspect: bool,
    during_settlement: impl FnOnce(),
) -> AuthorizationObservation {
    let op = p.op(1);
    let shared = &order.authorizations()[0];
    if inspect {
        let mut work = pin!(p.client.inspect_authorization(&op, account, shared));
        p.park(&p.gates.settlement, work.as_mut());
        during_settlement();
        p.run(&op, work).unwrap().value
    } else {
        let mut work = pin!(p.client.read_authorization(&op, account, shared));
        p.park(&p.gates.settlement, work.as_mut());
        during_settlement();
        p.run(&op, work).unwrap().value.observation().clone()
    }
}

#[test]
fn an_incompatible_shared_name_withdraws_existing_and_new_dns_permissions() {
    for inspect in [true, false] {
        both(10, &[3, 5, 8], |p, account, _| {
            let (prior, active) = orders(p, account, inspect);
            let bravo = sibling(p, account, &active);
            let material = || p.client.dns01(&p.op(1), p.account_key(), &active, &bravo);
            let held = material().unwrap().value;
            let value = held.value().to_owned();
            let approval = material().unwrap().value.approve(OWNER, &value).unwrap();
            let denied = || {
                let error = material().unwrap_err();
                assert_eq!(
                    (error.kind, error.stage, error.effect),
                    (
                        FailureKind::BindingMismatch,
                        Stage::Local,
                        Certainty::NotApplicable
                    )
                );
                assert!(error.evidence.attempts.is_empty());
            };
            p.enqueue(p.post(SHARED, "Bw", "", &member(true), None, None));
            let facts = observe_shared(p, account, &prior, inspect, || {
                denied();
                assert_eq!(
                    held.approve(OWNER, &value).unwrap_err(),
                    FailureKind::BindingMismatch
                );
            });
            assert!(prior.identifiers().contains(facts.name()));
            assert!(!active.identifiers().contains(facts.name()));
            denied();
            let op = p.op(1);
            let stopped = p
                .run(&op, p.client.acknowledge(&op, account, approval))
                .unwrap_err();
            local(&stopped, FailureKind::BindingMismatch);
        });
    }
}

// Learning a compatible name with no earlier expiry must leave the other
// member's existing approval alone. The shared member earns no active grant.
#[test]
fn a_matching_shared_name_preserves_an_independent_dns_approval() {
    for inspect in [true, false] {
        both(11, &[3, 5, 8, 11], |p, account, _| {
            let (prior, active) = orders(p, account, inspect);
            let bravo = sibling(p, account, &active);
            let held = p
                .client
                .dns01(&p.op(1), p.account_key(), &active, &bravo)
                .unwrap()
                .value;
            let value = held.value().to_owned();
            p.enqueue(p.post(SHARED, "Bw", "", &member(false), Some("CA"), None));
            let facts = observe_shared(p, account, &prior, inspect, || {});
            assert!(active.identifiers().contains(facts.name()));
            let proof = held.approve(OWNER, &value).unwrap();
            p.enqueue(
                p.post(TARGET, "CA", "{}", &challenge(p, "processing"), None, None)
                    .effect(),
            );
            let op = p.op(1);
            let accepted = p
                .run(&op, p.client.acknowledge(&op, account, proof))
                .unwrap();
            assert_eq!(accepted.value.status(), &ChallengeStatus::Processing);
            assert_eq!(
                accepted.evidence.decisive_attempt().unwrap().effect,
                Certainty::Confirmed
            );
        });
    }
}

// The challenge and order are current when signing begins. The journal
// must compare the newly committed shared member at the actual debit.
#[test]
fn the_shared_member_must_still_match_at_the_trigger_debit() {
    for wildcard in [false, true] {
        let (count, effects): (usize, &[usize]) = if wildcard {
            (11, &[3, 5, 8])
        } else {
            (12, &[3, 5, 8, 12])
        };
        both(count, effects, |p, account, _| {
            let (prior, active) = orders(p, account, true);
            let bravo = sibling(p, account, &active);
            let held = p
                .client
                .dns01(&p.op(1), p.account_key(), &active, &bravo)
                .unwrap()
                .value;
            let value = held.value().to_owned();
            let proof = held.approve(OWNER, &value).unwrap();
            let op = p.op(1);
            let mut work = pin!(p.client.acknowledge(&op, account, proof));
            p.park(&p.gates.dispatch, work.as_mut());

            p.nonce("CA");
            p.enqueue(p.post(SHARED, "CA", "", &member(wildcard), None, None));
            let read = p.op(2);
            let checked = p
                .run(
                    &read,
                    p.client
                        .inspect_authorization(&read, account, &prior.authorizations()[0]),
                )
                .unwrap();
            assert_eq!(
                active.identifiers().contains(checked.value.name()),
                !wildcard
            );
            if wildcard {
                let stopped = p.run(&op, work).unwrap_err();
                assert_eq!(
                    (stopped.kind, stopped.stage, stopped.effect),
                    (
                        FailureKind::BindingMismatch,
                        Stage::Signed,
                        Certainty::Unsent
                    )
                );
                let row = stopped.evidence.decisive_attempt().unwrap();
                assert!(!row.dispatched() && !row.handed_off() && !row.settled);
                assert!(p.log().unsent_triggers.contains(&row.id));
            } else {
                p.enqueue(
                    p.post(TARGET, "Bw", "{}", &challenge(p, "processing"), None, None)
                        .effect(),
                );
                let accepted = p.run(&op, work).unwrap();
                assert_eq!(accepted.value.status(), &ChallengeStatus::Processing);
                assert!(p.log().unsent_triggers.is_empty());
            }
        });
    }
}

// Design §7.2. The observer may pause immediately before or after committing
// the grant. At neither point has the operation checked out its nonce.
#[test]
fn the_shared_member_must_still_match_at_trigger_admission() {
    for before in [true, false] {
        for wildcard in [true, false] {
            let (requests, effects): (usize, &[usize]) = if wildcard {
                (10, &[3, 5, 8])
            } else {
                (11, &[3, 5, 8, 11])
            };
            both(requests, effects, |p, account, _| {
                let (prior, active) = orders(p, account, true);
                let bravo = sibling(p, account, &active);
                let held = p
                    .client
                    .dns01(&p.op(1), p.account_key(), &active, &bravo)
                    .unwrap()
                    .value;
                let txt = held.value().to_owned();
                let proof = held.approve(OWNER, &txt).unwrap();
                let op = p.op(1);
                let mut work = pin!(p.client.acknowledge(&op, account, proof));
                let gate = if before {
                    &p.gates.before_admission
                } else {
                    &p.gates.after_admission
                };
                p.park(gate, work.as_mut());
                p.enqueue(p.post(SHARED, "Bw", "", &member(wildcard), Some("CA"), None));
                let read = p.op(1);
                let found = p
                    .run(
                        &read,
                        p.client
                            .inspect_authorization(&read, account, &prior.authorizations()[0]),
                    )
                    .unwrap();
                assert_eq!(active.identifiers().contains(found.value.name()), !wildcard);
                if wildcard {
                    let stopped = p.run(&op, work).unwrap_err();
                    let expected = if before {
                        (FailureKind::PolicyDenied, Stage::Allocated)
                    } else {
                        (FailureKind::BindingMismatch, Stage::Admitted)
                    };
                    assert_eq!((stopped.kind, stopped.stage), expected);
                    assert_eq!(stopped.effect, Certainty::Unsent);
                    let row = stopped.evidence.decisive_attempt().unwrap();
                    assert!(!row.dispatched() && !row.handed_off() && !row.settled);
                } else {
                    p.enqueue(
                        p.post(TARGET, "CA", "{}", &challenge(p, "processing"), None, None)
                            .effect(),
                    );
                    let result = p.run(&op, work).unwrap();
                    assert_eq!(result.value.status(), &ChallengeStatus::Processing);
                }
            });
        }
    }
}

// RFC 8555 §§7.1.4 and 7.2, design §10.1. Hold only the inspection's
// journal write, then admit a direct challenge read on the other order.
#[test]
fn the_nonce_observes_an_earlier_inspection_settled_after_a_refresh() {
    const PATH: &str = "/challenge/shared";
    for shorter in [true, false] {
        let count = if shorter { 11 } else { 13 };
        both(count, &[3, 5, 8], |p, account, _| {
            let (prior, active) = orders(p, account, true);
            let mut first = member(false);
            if shorter {
                first = first.replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:00Z");
            }
            p.enqueue(p.post(SHARED, "Bg", "", &first, None, None));
            let old = p.op(1);
            let mut inspection = pin!(p.client.inspect_authorization(
                &old,
                account,
                &prior.authorizations()[0]
            ));
            p.park(&p.gates.settlement, inspection.as_mut());
            let item = format!(
                r#"{{"type":"dns-01","url":"{}","status":"pending","token":"synthetic-shared-token_1"}}"#,
                p.url(PATH)
            );
            let pending = format!(
                r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"status":"pending","expires":"2030-01-01T00:02:00Z","challenges":[{item}]}}"#
            );
            p.nonce("Bw");
            p.enqueue(p.post(SHARED, "Bw", "", &pending, None, None));
            let refresh = p.op(2);
            let current = p
                .run(
                    &refresh,
                    p.client
                        .read_authorization(&refresh, account, &active.authorizations()[0]),
                )
                .unwrap()
                .value;
            let op = p.op(2);
            let mut read = pin!(p.client.read_challenge(
                &op,
                account,
                current.challenge().unwrap()
            ));
            p.park(&p.gates.before_admission, read.as_mut());
            let late = p.run(&old, inspection).unwrap().value;
            assert_eq!(late.name(), current.observation().name());
            assert_eq!(
                late.expires().unwrap() < current.observation().expires().unwrap(),
                shorter
            );
            if shorter {
                let refused = p.run(&op, read).unwrap_err();
                assert_eq!(
                    (refused.kind, refused.effect),
                    (FailureKind::PolicyDenied, Certainty::NotApplicable)
                );
                let step = refused.evidence.decisive_attempt().unwrap();
                assert_eq!(
                    (step.purpose, step.stage),
                    (certwright::Purpose::NewNonce, Stage::Allocated)
                );
                assert!(
                    refused
                        .evidence
                        .attempts
                        .iter()
                        .all(|row| !row.dispatched())
                );
            } else {
                p.nonce("CA");
                p.enqueue(p.post(PATH, "CA", "", &item, None, None));
                let read = p.run(&op, read).unwrap();
                assert_eq!(read.value.status(), &ChallengeStatus::Pending);
                p.log().window(&read.evidence, super::peer::instant(120));
            }
        });
    }
}
