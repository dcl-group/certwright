//! Stop a signed, undispatched validation trigger when its sibling fails (design §§7.2–3).

use std::pin::pin;

use certwright::{
    AuthorizationSnapshot, AuthorizationStatus, Certainty, ChallengeStatus, FailureKind,
    OrderSnapshot, OrderStatus, Purpose, Signer, Stage,
};

use super::peer::{APEX, Bound, Cut, Peer, WILDCARD, with_account};

pub(super) fn pending_apex(
    p: &Peer,
    account: &Bound<'_>,
    order: &OrderSnapshot,
) -> (AuthorizationSnapshot, String) {
    let [apex, _] = order.authorizations() else {
        panic!("expected two authorizations")
    };
    let challenge = format!(
        r#"{{"type":"dns-01","url":"{}","status":"pending","token":"private-apex-token_12345X"}}"#,
        p.url("/challenge/apex")
    );
    let pending = format!(
        r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"status":"pending","challenges":[{challenge}]}}"#
    );
    p.post(APEX, "BA", "", &pending, Some("BQ"));
    let selected = p
        .run(p.client.read_authorization(&p.op(), account, apex))
        .unwrap();
    (selected.value, challenge)
}

fn pending_wildcard(p: &Peer) -> (String, String) {
    let challenge = format!(
        r#"{{"type":"dns-01","url":"{}","status":"pending","token":"synthetic-star-token_123"}}"#,
        p.url("/challenge/star")
    );
    let pending = format!(
        r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"wildcard":true,"status":"pending","challenges":[{challenge}]}}"#
    );
    (pending, challenge)
}

#[test]
fn an_overlapping_unknown_sibling_retires_the_prior_approval() {
    overlap(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"other","challenges":[]}"#,
        FailureKind::BindingMismatch,
    );
}

#[test]
fn overlapping_siblings_retain_elapsed_expiry_through_an_omission() {
    overlap(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2001-01-02T00:00:00Z","challenges":[]}"#,
        FailureKind::Deadline,
    );
}

// Design §7.2. Complete the restrictive reply first, varying which read
// started first and whether the caller acts before or after the second reply.
fn overlap(restriction: &str, refusal: FailureKind) {
    for older in [true, false] {
        for after_both in [false, true] {
            with_account(9, &[3, 5], |p, account| {
                let order = p.create(account, &OrderStatus::Pending);
                let [_, wildcard] = order.authorizations() else {
                    panic!("expected two authorizations")
                };
                let (apex, _) = pending_apex(p, account, &order);
                let material = || {
                    p.client
                        .dns01(&p.op(), p.signer.public().unwrap(), &order, &apex)
                };
                let held = material().unwrap().value;
                let value = held.value().to_owned();
                let approval = held.approve("_acme-challenge.leaf.test", &value).unwrap();
                let (pending, _) = pending_wildcard(p);
                let (left, right) = if older {
                    (restriction, pending.as_str())
                } else {
                    (pending.as_str(), restriction)
                };
                p.post(WILDCARD, "BQ", "", left, None);
                p.nonce("Bg");
                p.post(WILDCARD, "Bg", "", right, None);
                let a = p.op();
                let b = p.op();
                let mut first = pin!(p.client.read_authorization(&a, account, wildcard));
                let mut second = pin!(p.client.read_authorization(&b, account, wildcard));
                p.park(Cut::Body, first.as_mut());
                p.park(Cut::Body, second.as_mut());
                let (restricted, other) = if older {
                    (first, second)
                } else {
                    (second, first)
                };
                let observed = p.run(restricted);
                if older {
                    let error = observed.unwrap_err();
                    assert_eq!(error.kind, FailureKind::BindingMismatch);
                    let row = error.evidence.decisive_attempt().unwrap();
                    assert!(row.settled && row.issuance.authorization().is_some());
                } else {
                    assert!(observed.is_ok());
                }
                let finish = || {
                    let updated = p.run(other);
                    if older && refusal == FailureKind::Deadline {
                        assert_eq!(
                            updated.unwrap().value.status(),
                            &AuthorizationStatus::Pending
                        );
                    } else {
                        assert_eq!(updated.unwrap_err().kind, FailureKind::BindingMismatch);
                    }
                };
                let check = || {
                    assert_eq!(material().unwrap_err().kind, refusal);
                    let failed = p
                        .run(p.client.acknowledge(&p.op(), account, approval))
                        .unwrap_err();
                    assert_eq!(
                        (failed.kind, failed.stage, failed.effect),
                        (refusal, Stage::Local, Certainty::Unsent)
                    );
                    assert!(failed.evidence.attempts.is_empty());
                };
                if after_both {
                    finish();
                    check();
                } else {
                    check();
                    finish();
                }
            });
        }
    }
}

#[test]
fn a_delayed_unknown_challenge_pauses_siblings_after_a_parent_refresh() {
    with_account(11, &[3, 5], |p, account| {
        let order = p.create(account, &OrderStatus::Pending);
        let [_, wildcard] = order.authorizations() else {
            panic!("expected two authorizations")
        };
        let (apex, _) = pending_apex(p, account, &order);
        let (pending, challenge) = pending_wildcard(p);
        p.post(WILDCARD, "BQ", "", &pending, Some("Bg"));
        let parent = p
            .run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        p.post(
            "/challenge/star",
            "Bg",
            "",
            &challenge.replace("pending", "unrecognized"),
            None,
        );
        let op = p.op();
        let mut read = pin!(p.client.read_challenge(
            &op,
            account,
            parent.value.challenge().unwrap()
        ));
        p.park(Cut::Body, read.as_mut());
        p.nonce("Bw");
        p.post(WILDCARD, "Bw", "", &pending, Some("CA"));
        p.run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        let material = || {
            p.client
                .dns01(&p.op(), p.signer.public().unwrap(), &order, &apex)
        };
        let held = material().unwrap().value;
        let value = held.value().to_owned();
        let late = p.run(read).unwrap_err();
        assert_eq!(late.kind, FailureKind::BindingMismatch);
        let row = late.evidence.decisive_attempt().unwrap();
        assert!(matches!(
            row.issuance.challenge().unwrap().details().status(),
            ChallengeStatus::Unknown(_)
        ));
        assert_eq!(material().unwrap_err().kind, FailureKind::BindingMismatch);
        p.post(WILDCARD, "CA", "", &pending, None);
        p.run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        assert_eq!(
            held.approve("_acme-challenge.leaf.test", &value)
                .unwrap_err(),
            FailureKind::BindingMismatch
        );
        material()
            .unwrap()
            .value
            .approve("_acme-challenge.leaf.test", &value)
            .unwrap();
    });
}

// RFC 8555 §§7.1.4–6, 7.5.1 and 8.4. The wildcard and apex have different authorizations.
// An in-memory propagation decision is enough to reach the signing window. No DNS I/O.
#[test]
fn a_terminal_sibling_during_signing_prevents_the_trigger_debit() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"invalid","challenges":[]}"#,
        &AuthorizationStatus::Invalid,
        Expected::Stop,
    );
}

// RFC 8555 §7.1.4 and design §7.2. The issuer may still report valid
// when the authorization is already unusable on the local UTC clock.
#[test]
fn an_expired_sibling_learned_during_signing_prevents_the_trigger_debit() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2001-01-02T00:00:00Z","challenges":[]}"#,
        &AuthorizationStatus::Valid,
        Expected::Stop,
    );
}

// Design §7.2. Refresh the approval when a newly learned bound narrows the window,
// even if enough time remains to authorize a different operation.
#[test]
fn a_new_earlier_sibling_expiry_restricts_the_existing_trigger_plan() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2098-01-02T00:00:00Z","challenges":[]}"#,
        &AuthorizationStatus::Valid,
        Expected::Reapprove,
    );
}

#[test]
fn a_sibling_outliving_the_order_keeps_the_signed_trigger_eligible() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2100-01-02T00:00:00Z","challenges":[]}"#,
        &AuthorizationStatus::Valid,
        Expected::Send,
    );
}

#[test]
fn an_unknown_sibling_status_suspends_a_signed_trigger() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"unrecognized","challenges":[]}"#,
        &AuthorizationStatus::Unknown("unrecognized".into()),
        Expected::Stop,
    );
}

#[derive(Clone, Copy)]
enum Expected {
    Stop,
    Reapprove,
    Send,
}

fn sibling(document: &str, status: &AuthorizationStatus, expected: Expected) {
    let (requests, effects): (usize, &[usize]) = match expected {
        Expected::Stop => (8, &[3, 5]),
        Expected::Reapprove => (10, &[3, 5, 10]),
        Expected::Send => (9, &[3, 5, 9]),
    };
    with_account(requests, effects, |p, account| {
        let snapshot = p.create(account, &OrderStatus::Pending);
        let order = &snapshot;
        let [_, wildcard] = order.authorizations() else {
            panic!("expected two authorizations")
        };
        let (selected, challenge) = pending_apex(p, account, order);
        let material = p
            .client
            .dns01(&p.op(), p.signer.public().unwrap(), order, &selected)
            .unwrap()
            .value;
        let observed = material.value().to_owned();
        let approval = material
            .approve("_acme-challenge.leaf.test", &observed)
            .unwrap();
        let op = p.op();
        let mut trigger = pin!(p.client.acknowledge(&op, account, approval));
        p.park(Cut::Signature, trigger.as_mut());
        p.log.lock().unwrap().check_totals(6);

        p.nonce("Bg");
        p.post(WILDCARD, "Bg", "", document, None);
        let sibling = p
            .run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        assert_eq!(sibling.value.status(), status);
        assert_ne!(sibling.evidence.operation, op.operation);
        p.log.lock().unwrap().check_totals(8);
        let accepted = challenge.replace("pending", "processing");
        if matches!(expected, Expected::Send) {
            p.post("/challenge/apex", "BQ", "{}", &accepted, None);
            let accepted = p.run(trigger).unwrap();
            assert_eq!(
                accepted.evidence.decisive_attempt().unwrap().effect,
                Certainty::Confirmed
            );
            return;
        }
        let Err(refused) = p.run(trigger) else {
            panic!("a signed trigger was sent after a sibling became ineligible")
        };
        assert_eq!(
            (refused.kind, refused.stage, refused.effect),
            (
                FailureKind::BindingMismatch,
                Stage::Signed,
                Certainty::Unsent
            )
        );
        let [attempt] = refused.evidence.attempts.as_slice() else {
            panic!("expected one acknowledgment attempt")
        };
        assert!(attempt.purpose == Purpose::Acknowledge && !attempt.dispatched());
        assert!(attempt.status.is_none() && attempt.body_grant.is_none());
        let next = p
            .client
            .dns01(&p.op(), p.signer.public().unwrap(), order, &selected);
        if matches!(expected, Expected::Reapprove) {
            let fresh = next
                .unwrap()
                .value
                .approve("_acme-challenge.leaf.test", &observed)
                .unwrap();
            p.nonce("Bw");
            p.post("/challenge/apex", "Bw", "{}", &accepted, None);
            let accepted = p
                .run(p.client.acknowledge(&p.op(), account, fresh))
                .unwrap();
            assert_eq!(
                accepted.evidence.decisive_attempt().unwrap().effect,
                Certainty::Confirmed
            );
        } else {
            let stopped = next.unwrap_err();
            let kind = if *status == AuthorizationStatus::Valid {
                FailureKind::Deadline
            } else {
                FailureKind::BindingMismatch
            };
            assert_eq!(
                (stopped.kind, stopped.effect),
                (kind, Certainty::NotApplicable)
            );
        }
    });
}

// Design §7.2. The older response shortens the selected member's lifetime
// after a newer read omits expiry. Check both the nonce and the signed read.
#[test]
fn a_late_member_expiry_withdraws_a_direct_read_before_handoff() {
    use super::peer::with_debits;
    const EARLIER: &str = r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2001-01-02T00:00:00Z","challenges":[]}"#;
    for warm in [true, false] {
        for cut in [Cut::BeforeDebit, Cut::AfterDebit] {
            let committed = matches!(cut, Cut::AfterDebit);
            with_debits(8, if committed { 9 } else { 8 }, &[3, 5], |p, account| {
                let order = p.create(account, &OrderStatus::Pending);
                let member = &order.authorizations()[1];
                p.post(WILDCARD, "BA", "", EARLIER, None);
                let earlier = p.op();
                let mut late = pin!(p.client.read_authorization(&earlier, account, member));
                p.park(Cut::Body, late.as_mut());
                p.nonce("BQ");
                let (pending, _) = pending_wildcard(p);
                p.post(WILDCARD, "BQ", "", &pending, warm.then_some("Bg"));
                let current = p
                    .run(p.client.read_authorization(&p.op(), account, member))
                    .unwrap()
                    .value;
                assert!(current.observation().expires().is_none());
                let reference = current.challenge().unwrap();
                let op = p.op();
                let mut work = pin!(p.client.read_challenge(&op, account, reference));
                p.park(cut, work.as_mut());

                let delayed = p.run(late).unwrap_err();
                assert_eq!(delayed.kind, FailureKind::BindingMismatch);
                let refusal = p.run(work).unwrap_err();
                assert_eq!(
                    (refusal.kind, refusal.effect),
                    (FailureKind::BindingMismatch, Certainty::NotApplicable)
                );
                let step = refusal.evidence.decisive_attempt().unwrap();
                assert_eq!(
                    step.purpose,
                    if warm {
                        Purpose::ReadChallenge
                    } else {
                        Purpose::NewNonce
                    }
                );
                assert_eq!((step.dispatched(), step.settled), (committed, committed));
                assert!(!step.handed_off() && step.status.is_none());
                let expired = p
                    .run(p.client.read_challenge(&p.op(), account, reference))
                    .unwrap_err();
                assert_eq!(
                    (expired.kind, expired.stage),
                    (FailureKind::Deadline, Stage::Local)
                );
                assert!(expired.evidence.attempts.is_empty());
            });
        }
    }
}
