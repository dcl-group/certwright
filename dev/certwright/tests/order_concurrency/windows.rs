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
