//! Overlapping authorization reads on an already ready order (design §7.2).

use std::pin::pin;

use certwright::{AuthorizationStatus, Certainty, FailureKind, OrderStatus, Purpose, Stage};

use super::peer::{Cut, WILDCARD, both};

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
    // Both dates are in the future. Only the original approval window changed.
    both(&OrderStatus::Ready, 8, |p, account, order| {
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
        p.park(Cut::Signature, submit.as_mut());
        let late = p.run(read).unwrap_err();
        assert_eq!(late.kind, FailureKind::BindingMismatch);
        let row = late.evidence.decisive_attempt().unwrap();
        let older = row.issuance.authorization().unwrap();
        assert!(older.expires() < current.value.observation().expires());
        let failure = p.run(submit).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::BindingMismatch,
                Stage::Signed,
                Certainty::Unsent
            )
        );
        let [attempt] = failure.evidence.attempts.as_slice() else {
            panic!("expected only the finalization attempt")
        };
        assert!(attempt.purpose == Purpose::Finalize && !attempt.dispatched());
        assert!(attempt.status.is_none() && attempt.body_grant.is_none());
    });
}
