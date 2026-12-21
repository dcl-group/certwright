//! Overlapping authorization reads on an already ready order (design §7.2).

use std::pin::pin;

use certwright::{
    AuthorizationStatus, Certainty, FailureKind, OrderStatus, Purpose, ReleaseKind, Stage,
};

use super::peer::{Cut, WILDCARD, both, with_debits};

// RFC 8555 §§7.1.4–6. The second read sees an unexpired authorization. Its
// predecessor has received a full body, but has not yet published its facts.
const CURRENT: &str = r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2099-01-02T00:00:00Z","challenges":[]}"#;

#[test]
fn a_delayed_authorization_shortens_the_finalization_window() {
    overlap(&CURRENT.replace("2099-", "2001-"), FailureKind::Deadline);
}

#[test]
fn a_delayed_unknown_authorization_pauses_finalization() {
    overlap(
        &CURRENT.replace("valid", "unrecognized"),
        FailureKind::PolicyDenied,
    );
}

#[test]
fn a_delayed_malformed_authorization_pauses_finalization() {
    overlap("{}", FailureKind::PolicyDenied);
}

#[test]
fn agreeing_authorization_reads_keep_the_newer_result_usable() {
    overlap(CURRENT, FailureKind::InvalidInput);
}

fn overlap(delayed: &str, expected: FailureKind) {
    for finish_older_first in [false, true] {
        both(&OrderStatus::Ready, 10, |p, account, order| {
            let ready = order.ready().unwrap();
            let [_, wildcard] = order.authorizations() else {
                panic!("expected two authorizations")
            };
            // An empty CSR differentiates local eligibility from CSR validation
            // without ever admitting a submission (RFC 8555 §7.4).
            let preflight = || {
                let failure = p
                    .run(p.client.finalize_csr(&p.op(), account, &ready, &[]))
                    .unwrap_err();
                assert_eq!(
                    (failure.stage, failure.effect),
                    (Stage::Local, Certainty::Unsent)
                );
                assert!(failure.evidence.attempts.is_empty());
                failure.kind
            };
            p.post(WILDCARD, "BA", "", delayed, None);
            let first = p.op();
            let mut read = pin!(p.client.read_authorization(&first, account, wildcard));
            p.park(Cut::Body, read.as_mut());
            p.nonce("BQ");
            p.post(WILDCARD, "BQ", "", CURRENT, None);
            let second = p.op();
            let mut newer = pin!(p.client.read_authorization(&second, account, wildcard));
            p.park(Cut::Body, newer.as_mut());
            let late = if finish_older_first {
                let late = p.run(read).unwrap_err();
                assert_eq!(preflight(), FailureKind::PolicyDenied);
                let result = p.run(newer);
                if expected == FailureKind::PolicyDenied {
                    // This refresh started before the ambiguity. Only an
                    // independent read can restore permission.
                    let paused = result.unwrap_err();
                    assert_eq!(paused.kind, FailureKind::BindingMismatch);
                    let row = paused.evidence.decisive_attempt().unwrap();
                    assert_eq!(
                        row.issuance.authorization().unwrap().status(),
                        &AuthorizationStatus::Valid
                    );
                } else {
                    assert_eq!(result.unwrap().value.status(), &AuthorizationStatus::Valid);
                }
                late
            } else {
                let current = p.run(newer).unwrap();
                assert_eq!(current.value.status(), &AuthorizationStatus::Valid);
                assert_eq!(preflight(), FailureKind::InvalidInput);
                p.run(read).unwrap_err()
            };
            assert_eq!(
                (late.stage, late.effect),
                (Stage::BodyComplete, Certainty::NotApplicable)
            );
            let row = late.evidence.decisive_attempt().unwrap();
            assert!(row.settled && row.purpose == Purpose::ReadAuthorization);
            if delayed == "{}" {
                assert_eq!(late.kind, FailureKind::InvalidResponse);
                assert!(row.issuance.authorization().is_none());
            } else {
                assert_eq!(late.kind, FailureKind::BindingMismatch);
                let checked = row.issuance.authorization().unwrap();
                assert_eq!(checked.url(), wildcard.url());
                assert_eq!(checked.observed_by().attempt(), row.id);
            }
            p.log.lock().unwrap().check_totals(8);
            assert_eq!(preflight(), expected);
            p.nonce("Bg");
            p.post(WILDCARD, "Bg", "", CURRENT, None);
            let refreshed = p
                .run(p.client.read_authorization(&p.op(), account, wildcard))
                .unwrap();
            assert_eq!(refreshed.value.status(), &AuthorizationStatus::Valid);
            assert_eq!(preflight(), FailureKind::InvalidInput);
        });
    }
}

#[test]
fn a_shorter_authorization_withdraws_a_signed_finalization_before_dispatch() {
    shorter_window(Cut::Signature);
}

#[test]
fn a_shorter_authorization_during_dispatch_prevents_the_finalization_debit() {
    shorter_window(Cut::BeforeDebit);
}

#[test]
fn withdrawal_after_the_debit_settles_without_handing_over_the_csr() {
    shorter_window(Cut::AfterDebit);
}

fn shorter_window(cut: Cut) {
    // Both dates are in the future. Only the original approval window changed.
    let recorded = matches!(cut, Cut::AfterDebit);
    let debits = if recorded { 9 } else { 8 };
    with_debits(8, debits, &[3, 5], |p, account| {
        let order = p.create(account, &OrderStatus::Ready);
        let ready = order.ready().unwrap();
        let [_, wildcard] = order.authorizations() else {
            panic!("expected two authorizations")
        };
        p.post(WILDCARD, "BA", "", &CURRENT.replace("2099-", "2098-"), None);
        let first = p.op();
        let mut read = pin!(p.client.read_authorization(&first, account, wildcard));
        p.park(Cut::Body, read.as_mut());
        p.nonce("BQ");
        p.post(WILDCARD, "BQ", "", CURRENT, Some("Bg"));
        let current = p
            .run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        let op = p.op();
        let mut submit = pin!(p.client.finalize_csr(&op, account, &ready, &p.der));
        p.park(cut, submit.as_mut());
        let late = p.run(read).unwrap_err();
        assert_eq!(late.kind, FailureKind::BindingMismatch);
        let row = late.evidence.decisive_attempt().unwrap();
        let delayed = row.issuance.authorization().unwrap();
        assert!(delayed.expires() < current.value.observation().expires());
        let failure = p.run(submit).unwrap_err();
        // The journal checks its own settled window inside dispatch.
        // On either side of that transaction the local view stops the CSR.
        let kind = if matches!(cut, Cut::BeforeDebit) {
            FailureKind::PolicyDenied
        } else {
            FailureKind::BindingMismatch
        };
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                kind,
                if recorded {
                    Stage::Dispatched
                } else {
                    Stage::Signed
                },
                Certainty::Unsent
            )
        );
        let [attempt] = failure.evidence.attempts.as_slice() else {
            panic!("expected only the finalization attempt")
        };
        assert_eq!(attempt.purpose, Purpose::Finalize);
        assert_eq!(attempt.dispatched(), recorded);
        assert_eq!(attempt.settled, recorded);
        assert_eq!(attempt.body_grant.is_some(), recorded);
        assert!(!attempt.handed_off() && attempt.status.is_none());
        let release = if recorded {
            ReleaseKind::Settled
        } else {
            ReleaseKind::Fenced
        };
        assert_eq!(attempt.pin.as_ref().unwrap().released, Some(release));
    });
}

// RFC 8555 §§6.3, 6.5 and 7.5. Even an identical invalid reread supersedes its parent.
#[test]
fn diagnostic_debit_follows_the_live_revision_on_parent_and_nonce_child() {
    use super::peer::ORDER;
    for warm in [true, false] {
        for cut in [Cut::BeforeDebit, Cut::AfterDebit] {
            let committed = matches!(cut, Cut::AfterDebit);
            with_debits(9, if committed { 10 } else { 9 }, &[3, 5], |p, account| {
                let pending = p.create(account, &OrderStatus::Pending);
                let body = p.body("invalid");
                p.post(ORDER, "BA", "", &body, warm.then_some("BQ"));
                let invalid = p
                    .run(p.client.read_order(&p.op(), account, pending.reference()))
                    .unwrap()
                    .value;
                assert_eq!(invalid.status(), &OrderStatus::Invalid);
                let op = p.op();
                let mut inspection = pin!(p.client.inspect_authorization(
                    &op,
                    account,
                    &invalid.authorizations()[1]
                ));
                p.park(cut, inspection.as_mut());
                p.nonce("Bg");
                p.post(ORDER, "Bg", "", &body, Some("Bw"));
                let newer = p
                    .run(p.client.read_order(&p.op(), account, invalid.reference()))
                    .unwrap()
                    .value;
                assert_eq!(newer.status(), &OrderStatus::Invalid);
                assert!(newer.observation().revision() > invalid.observation().revision());
                let failure = p.run(inspection).unwrap_err();
                assert_eq!(failure.kind, FailureKind::BindingMismatch);
                assert_eq!(failure.effect, Certainty::NotApplicable);
                assert_eq!(failure.evidence.attempts.len(), if warm { 1 } else { 2 });
                let row = failure.evidence.decisive_attempt().unwrap();
                assert_eq!(
                    row.purpose,
                    if warm {
                        Purpose::ReadAuthorization
                    } else {
                        Purpose::NewNonce
                    }
                );
                assert_eq!(row.dispatched(), committed);
                assert_eq!(row.settled, committed);
                assert!(
                    !row.handed_off()
                        && row.status.is_none()
                        && row.issuance.authorization().is_none()
                );
                p.post(WILDCARD, "Bw", "", CURRENT, None);
                let result = p
                    .run(p.client.inspect_authorization(
                        &p.op(),
                        account,
                        &newer.authorizations()[1],
                    ))
                    .unwrap();
                assert_eq!(result.value.status(), &AuthorizationStatus::Valid);
                assert!(newer.ready().is_none());
            });
        }
    }
}

// RFC 8555 §§7.2 and 7.5, design §10.1. Compare both the order revision
// and the per-member read generation inside the nonce admission callback.
#[test]
fn a_nonce_grant_requires_the_current_order_and_inspection() {
    use super::peer::ORDER;
    for replace_order in [true, false] {
        with_debits(9, 9, &[3, 5], |p, account| {
            let pending = p.create(account, &OrderStatus::Pending);
            let body = p.body("invalid");
            p.post(ORDER, "BA", "", &body, None);
            let invalid = p
                .run(p.client.read_order(&p.op(), account, pending.reference()))
                .unwrap()
                .value;
            let op = p.op();
            let mut work = pin!(p.client.inspect_authorization(
                &op,
                account,
                &invalid.authorizations()[1]
            ));
            p.park(Cut::NonceAdmission, work.as_mut());

            p.nonce("Bg");
            let newer;
            let current = if replace_order {
                p.post(ORDER, "Bg", "", &body, Some("Bw"));
                newer = p
                    .run(p.client.read_order(&p.op(), account, invalid.reference()))
                    .unwrap()
                    .value;
                &newer
            } else {
                p.post(WILDCARD, "Bg", "", CURRENT, Some("Bw"));
                p.run(p.client.inspect_authorization(
                    &p.op(),
                    account,
                    &invalid.authorizations()[1],
                ))
                .unwrap();
                &invalid
            };
            let refused = p.run(work).unwrap_err();
            let [parent, child] = refused.evidence.attempts.as_slice() else {
                panic!("expected the inspection and its nonce")
            };
            assert_eq!(parent.stage, Stage::Admitted);
            assert_eq!(child.parent, Some(parent.id));
            assert_eq!(child.purpose, Purpose::NewNonce);
            assert!(!parent.dispatched() && !child.dispatched());
            assert_eq!(
                (refused.kind, child.stage),
                (FailureKind::PolicyDenied, Stage::Allocated)
            );

            p.post(WILDCARD, "Bw", "", CURRENT, None);
            let fresh = p
                .run(
                    p.client
                        .inspect_authorization(&p.op(), account, &current.authorizations()[1]),
                )
                .unwrap();
            assert_eq!(fresh.value.status(), &AuthorizationStatus::Valid);
        });
    }
}
