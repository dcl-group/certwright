//! RFC 8555 §§7.1.4 and 7.2, design §§7.2 and 10.1. A previously decoded
//! authorization can commit after an independent refresh has completed.

use std::pin::pin;

use certwright::{
    AuthorizationStatus, Certainty, FailureKind, Method, OrderStatus, Purpose, Signer,
};

use super::peer::{Cut, WILDCARD, with_debits};

const EARLIER: &str = r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2001-01-02T00:00:00Z","challenges":[]}"#;
const UNKNOWN: &str = r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"other","challenges":[]}"#;
const LATER: &str = "2099-01-01T00:00:00Z";

#[test]
fn a_delayed_settlement_caps_a_direct_read_and_its_nonce() {
    delayed(Purpose::ReadChallenge);
}

#[test]
fn a_delayed_settlement_caps_a_trigger_and_its_nonce() {
    delayed(Purpose::Acknowledge);
}

#[test]
fn a_delayed_settlement_caps_a_submission_and_its_nonce() {
    delayed(Purpose::Finalize);
}

fn delayed(action: Purpose) {
    for prior in [EARLIER, UNKNOWN] {
        for method in [Method::Head, Method::Get, Method::Post] {
            if method != Method::Post {
                check(action, prior, method, Cut::NonceAdmission);
            }
            for cut in [Cut::BeforeDebit, Cut::AfterDebit] {
                check(action, prior, method, cut);
            }
        }
    }
}

fn check(action: Purpose, prior: &str, method: Method, cut: Cut) {
    let warm = method == Method::Post;
    let committed = matches!(cut, Cut::AfterDebit);
    let requests: usize = if method == Method::Get { 11 } else { 10 };
    with_debits(
        requests,
        requests.checked_add(usize::from(committed)).unwrap(),
        &[3, 5],
        |p, account| {
            let finalize = action == Purpose::Finalize;
            let status = if finalize {
                OrderStatus::Ready
            } else {
                OrderStatus::Pending
            };
            let order = p.create(account, &status);
            let member = &order.authorizations()[1];
            p.post(WILDCARD, "BA", "", prior, None);
            let earlier = p.op();
            let mut first = pin!(p.client.read_authorization(&earlier, account, member));
            p.park(Cut::Settlement, first.as_mut());

            // The client can already see the first body. Only its settlement is pending.
            let target = p.url("/challenge/star");
            let body = if finalize {
                EARLIER.replace("2001-01-02T00:00:00Z", LATER)
            } else {
                format!(
                    r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"wildcard":true,"status":"pending","expires":"{LATER}","challenges":[{{"type":"dns-01","url":"{target}","status":"pending","token":"synthetic-star-token_123"}}]}}"#
                )
            };
            p.nonce("BQ");
            p.post(WILDCARD, "BQ", "", &body, warm.then_some("Bg"));
            let active = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap()
                .value;
            let mut op = p.op();
            if method == Method::Get {
                op.attempt_limit = 3;
                p.empty_head();
            }
            let (client, signer, der) = (&p.client, &p.signer, &p.der);
            let mut work = pin!(async {
                match action {
                    Purpose::ReadChallenge => client
                        .read_challenge(&op, account, active.challenge().unwrap())
                        .await
                        .unwrap_err(),
                    Purpose::Acknowledge => {
                        let held = client
                            .dns01(&op, signer.public().unwrap(), &order, &active)
                            .unwrap()
                            .value;
                        let value = held.value().to_owned();
                        let approval = held.approve("_acme-challenge.leaf.test", &value).unwrap();
                        client
                            .acknowledge(&op, account, approval)
                            .await
                            .unwrap_err()
                    }
                    Purpose::Finalize => client
                        .finalize_csr(&op, account, &order.ready().unwrap(), der)
                        .await
                        .unwrap_err(),
                    _ => panic!("unexpected dependent operation"),
                }
            });
            if method == Method::Get {
                // Allow the HEAD to reach settlement before arming the GET boundary.
                p.park(Cut::Settlement, work.as_mut());
            }
            p.park(cut, work.as_mut());
            let late = p.run(first).unwrap();
            if prior == EARLIER {
                assert!(
                    late.value.observation().expires().unwrap()
                        < active.observation().expires().unwrap()
                );
            } else {
                assert!(matches!(
                    late.value.status(),
                    AuthorizationStatus::Unknown(_)
                ));
            }

            // The next nonce belongs to a separately approved refresh. No debit can
            // be spent after the journal learns the shorter or suspended window.
            p.nonce("Bw");
            let stopped = p.run(work);
            check_stop(&stopped, action, method, cut);

            p.post(WILDCARD, "Bw", "", &body, None);
            let fresh = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap();
            assert_eq!(
                fresh.value.observation().expires(),
                active.observation().expires()
            );
        },
    );
}

fn check_stop(stopped: &certwright::Failure, action: Purpose, method: Method, cut: Cut) {
    let warm = method == Method::Post;
    let finalize = action == Purpose::Finalize;
    let committed = matches!(cut, Cut::AfterDebit);
    let sent: Vec<_> = stopped
        .evidence
        .attempts
        .iter()
        .filter(|row| row.handed_off())
        .collect();
    if method == Method::Get {
        let [head] = sent.as_slice() else {
            panic!("expected only the nonce HEAD")
        };
        assert_eq!(
            (head.purpose, head.method, head.status),
            (Purpose::NewNonce, Method::Head, Some(200))
        );
        assert!(head.dispatched() && head.settled);
    } else {
        assert!(sent.is_empty());
    }
    let step = stopped.evidence.decisive_attempt().unwrap();
    assert_eq!(step.method, method);
    assert_eq!(step.purpose, if warm { action } else { Purpose::NewNonce });
    assert_eq!((step.dispatched(), step.settled), (committed, committed));
    assert!(step.status.is_none());
    let expected = if matches!(cut, Cut::NonceAdmission) || (finalize && !committed) {
        FailureKind::PolicyDenied
    } else {
        FailureKind::BindingMismatch
    };
    let effect = if action == Purpose::ReadChallenge {
        Certainty::NotApplicable
    } else {
        Certainty::Unsent
    };
    assert_eq!((stopped.kind, stopped.effect), (expected, effect));
}

// Design §7.2. The approval predates the journal restriction. A successful
// refresh permits a new propagation decision, never reuse of that approval.
#[test]
fn a_delayed_settlement_also_retires_unsubmitted_sibling_approvals() {
    const OWNER: &str = "_acme-challenge.leaf.test";
    let fresh = EARLIER.replace("2001-01-02T00:00:00Z", LATER);
    for prior in [UNKNOWN, EARLIER, fresh.as_str()] {
        super::peer::with_account(11, &[3, 5, 11], |p, account| {
            let order = p.create(account, &OrderStatus::Pending);
            let (apex, item) = super::sibling::pending_apex(p, account, &order);
            let wildcard = &order.authorizations()[1];
            p.post(WILDCARD, "BQ", "", prior, None);
            let earlier = p.op();
            let mut first = pin!(p.client.read_authorization(&earlier, account, wildcard));
            p.park(Cut::Settlement, first.as_mut());
            p.nonce("Bg");
            p.post(WILDCARD, "Bg", "", &fresh, Some("Bw"));
            p.run(p.client.read_authorization(&p.op(), account, wildcard))
                .unwrap();
            let material = || {
                p.client
                    .dns01(&p.op(), p.signer.public().unwrap(), &order, &apex)
            };
            let held = material().unwrap().value;
            let value = held.value().to_owned();
            let approval = material().unwrap().value.approve(OWNER, &value).unwrap();
            p.run(first).unwrap();
            let during = material();
            p.post(WILDCARD, "Bw", "", &fresh, Some("CA"));
            p.run(p.client.read_authorization(&p.op(), account, wildcard))
                .unwrap();
            p.post(
                "/challenge/apex",
                "CA",
                "{}",
                &item.replace("pending", "processing"),
                None,
            );
            let grant = if prior == fresh {
                during.unwrap();
                held.approve(OWNER, &value).unwrap();
                approval
            } else {
                let refused = p
                    .run(p.client.acknowledge(&p.op(), account, approval))
                    .unwrap_err();
                assert_eq!(
                    (refused.kind, refused.effect),
                    (FailureKind::BindingMismatch, Certainty::Unsent)
                );
                assert!(refused.evidence.attempts.is_empty());
                assert_eq!(
                    held.approve(OWNER, &value).unwrap_err(),
                    FailureKind::BindingMismatch
                );
                let kind = if prior == EARLIER {
                    FailureKind::Deadline
                } else {
                    FailureKind::BindingMismatch
                };
                assert_eq!(during.unwrap_err().kind, kind);
                material().unwrap().value.approve(OWNER, &value).unwrap()
            };
            let sent = p
                .run(p.client.acknowledge(&p.op(), account, grant))
                .unwrap();
            assert_eq!(
                sent.evidence.decisive_attempt().unwrap().effect,
                Certainty::Confirmed
            );
        });
    }
}

// RFC 8555 §§7.2 and 7.5. The journal loses the in-flight member read
// when the older ambiguity commits. A new read after settlement can proceed.
#[test]
fn a_delayed_suspension_retires_a_recorded_member_read_and_its_nonce() {
    for (signed, cut) in [
        (false, Cut::NonceAdmission),
        (false, Cut::BeforeDebit),
        (false, Cut::AfterDebit),
        (true, Cut::BeforeDebit),
        (true, Cut::AfterDebit),
    ] {
        let requests: usize = if signed { 9 } else { 8 };
        let committed = matches!(cut, Cut::AfterDebit);
        let debits = requests.checked_add(usize::from(committed)).unwrap();
        with_debits(requests, debits, &[3, 5], |p, account| {
            let order = p.create(account, &OrderStatus::Pending);
            let member = &order.authorizations()[1];
            p.post(WILDCARD, "BA", "", UNKNOWN, None);
            let earlier = p.op();
            let mut first = pin!(p.client.read_authorization(&earlier, account, member));
            p.park(Cut::Settlement, first.as_mut());
            let second = p.op();
            let mut active = pin!(p.client.read_authorization(&second, account, member));
            if signed {
                p.nonce("BQ");
                p.park(Cut::Signature, active.as_mut());
            }
            p.park(cut, active.as_mut());
            let late = p.run(first).unwrap();
            assert!(matches!(
                late.value.status(),
                AuthorizationStatus::Unknown(_)
            ));
            p.nonce("Bg");
            let refusal = p.run(active).unwrap_err();
            let step = refusal.evidence.decisive_attempt().unwrap();
            assert_eq!(
                step.purpose,
                if signed {
                    Purpose::ReadAuthorization
                } else {
                    Purpose::NewNonce
                }
            );
            assert_eq!(
                (step.dispatched(), step.handed_off(), step.settled),
                (committed, false, committed)
            );
            assert!(step.status.is_none());
            let reason = if matches!(cut, Cut::NonceAdmission) {
                FailureKind::PolicyDenied
            } else {
                FailureKind::BindingMismatch
            };
            assert_eq!(
                (refusal.kind, refusal.effect),
                (reason, Certainty::NotApplicable)
            );
            let fresh = EARLIER.replace("2001-01-02T00:00:00Z", LATER);
            p.post(WILDCARD, "Bg", "", &fresh, None);
            let result = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap();
            assert_eq!(result.value.status(), &AuthorizationStatus::Valid);
        });
    }
}
