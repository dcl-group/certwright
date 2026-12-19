//! Design §§4.1, 9.3 and 10.2–10.3. Never infer no effect from a stop or a lost response.

use std::{future::poll_fn, pin::pin, sync::Arc, task::Poll};

use certwright::{Account, Certainty, FailureKind, Purpose, Rejection, Stage};
use certwright_mock::Barrier;

use super::{
    journal::{Point, Route, Stop},
    outcomes::ALREADY,
    peer::{PROBLEM, both},
};

#[test]
fn approval_withdrawal_after_nonce_or_inside_dispatch_prevents_the_post() {
    for point in [
        Point::Header(Purpose::NewNonce),
        Point::BeforeDebit(Purpose::RevokeCert),
    ] {
        both(4, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, None);
            p.at(point, |log| log.approval = None);
            p.nonce("Ag");
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            assert_eq!(
                (error.kind, error.effect),
                (FailureKind::PolicyDenied, Certainty::Unsent)
            );
            let [parent, head] = error.evidence.attempts.as_slice() else {
                panic!("expected exactly one admitted nonce child")
            };
            assert!(head.dispatched() && head.headers_recorded && head.settled);
            assert!(!parent.dispatched());
            if point == Point::Header(Purpose::NewNonce) {
                assert_eq!((parent.stage, p.counts().1), (Stage::Admitted, 1));
            } else {
                assert_eq!((parent.stage, p.counts().1), (Stage::Signed, 2));
            }
        });
    }
}

#[test]
fn cancellation_after_debit_keeps_the_charge_and_needs_no_handoff_settlement() {
    for lose_ack in [false, true] {
        both(4, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let signal = Arc::new(Stop::default());
            let cut = Arc::clone(&signal);
            let mut op = p.approve(&issuer.record, Route::Active, None);
            op.cancellation = signal.as_ref();
            p.at(Point::AfterDebit(Purpose::RevokeCert), move |log| {
                cut.request();
                if lose_ack {
                    log.hook = Some((
                        Point::Settlement(Purpose::RevokeCert),
                        Box::new(|log| log.fail = true),
                    ));
                }
            });
            p.nonce("Ag");
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            assert!(error.evidence.cancellation_requested);
            let row = error.evidence.decisive_attempt().unwrap();
            assert!(row.dispatched() && !row.handed_off() && !row.headers_recorded);
            assert_eq!(row.settled, !lose_ack);
            assert_eq!((error.stage, p.counts().2), (Stage::Dispatched, 5));
            let expected = if lose_ack {
                (FailureKind::Observer, Certainty::Unknown)
            } else {
                (FailureKind::Cancelled, Certainty::Unsent)
            };
            assert_eq!((error.kind, error.effect), expected);
        });
    }
}

#[test]
fn canceling_at_a_successful_head_leaves_the_write_unresolved_across_operation_ids() {
    both(5, &[3, 5], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let signal = Arc::new(Stop::default());
        let cut = Arc::clone(&signal);
        let mut op = p.approve(&issuer.record, Route::Active, None);
        op.cancellation = signal.as_ref();
        p.at(Point::Header(Purpose::RevokeCert), move |_| cut.request());
        p.nonce("Ag");
        p.queue(p.revoke("Ag", &issuer.der, None, 200, "", "").effect());
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect, error.stage),
            (FailureKind::Cancelled, Certainty::Unknown, Stage::Headers)
        );
        let row = error.evidence.decisive_attempt().unwrap();
        assert!(
            row.headers_recorded && row.settled && row.handed_off() && row.body_bytes.is_none()
        );
        assert!(p.log.lock().unwrap().lost_hold.is_none());
        let other = p.approve(&issuer.record, Route::Active, None);
        let blocked = p
            .run(
                p.client
                    .revoke(&other, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (blocked.kind, blocked.effect),
            (FailureKind::PolicyDenied, Certainty::Unsent)
        );
        assert_eq!(p.counts().1, 2);
    });
}

#[test]
fn a_dropped_head_commit_keeps_its_debit_and_blocks_another_intent() {
    both(5, &[3, 5], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let op = p.approve(&issuer.record, Route::Active, None);
        p.at(Point::Header(Purpose::RevokeCert), |log| log.suspend = true);
        p.nonce("Ag");
        p.queue(p.revoke("Ag", &issuer.der, None, 200, "", "").effect());
        {
            let mut work = pin!(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None)
            );
            p.runtime.block_on(poll_fn(|cx| {
                assert!(work.as_mut().poll(cx).is_pending());
                if p.log.lock().unwrap().suspend {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
        }
        p.log.lock().unwrap().suspend = false;
        assert_eq!(p.counts().2, 5);
        let fresh = p.approve(&issuer.record, Route::Active, None);
        let error = p
            .run(
                p.client
                    .revoke(&fresh, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::PolicyDenied, Certainty::Unsent)
        );
        assert_eq!(p.counts().1, 2);
    });
}

#[test]
fn lost_reply_and_truncated_problem_leave_a_possible_write_without_replay() {
    for (barrier, effects) in [
        (Barrier::AfterEffect, &[3, 5][..]),
        (Barrier::AfterBody(12), &[3][..]),
    ] {
        both(5, effects, |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, None);
            p.nonce("Ag");
            let step = if barrier == Barrier::AfterEffect {
                p.revoke("Ag", &issuer.der, None, 200, "", "").effect()
            } else {
                p.revoke("Ag", &issuer.der, None, 400, PROBLEM, ALREADY)
            };
            p.queue(step.disconnect_at(barrier).unwrap());
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            assert!(matches!(
                error.kind,
                FailureKind::Transport | FailureKind::InvalidResponse
            ));
            assert_eq!(error.effect, Certainty::Unknown);
            assert!(error.problem.is_none());
            let row = error.evidence.decisive_attempt().unwrap();
            assert!(row.dispatched() && row.handed_off() && row.settled);
            assert!(row.rejection.is_none() && row.body_bytes.is_none());
            assert_eq!(row.headers_recorded, barrier != Barrier::AfterEffect);
            assert_eq!(p.log.lock().unwrap().lost_hold, Some(row.id));
            assert_eq!(p.counts().1, 2);
        });
    }
}

#[test]
fn lost_rejection_or_settlement_acknowledgment_never_yields_a_terminal_result() {
    for point in [
        Point::Rejected(Rejection::AlreadyRevoked),
        Point::Settlement(Purpose::RevokeCert),
    ] {
        both(5, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, None);
            p.at(point, |log| log.fail = true);
            p.nonce("Ag");
            p.queue(p.revoke("Ag", &issuer.der, None, 400, PROBLEM, ALREADY));
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            assert_eq!(
                (error.kind, error.effect),
                (FailureKind::Observer, Certainty::Rejected)
            );
            let row = error.evidence.decisive_attempt().unwrap();
            assert!(row.headers_recorded && row.problem.is_some());
            assert_eq!(row.settled, matches!(point, Point::Rejected(_)));
            assert_eq!(
                row.rejection.unwrap().acknowledged,
                matches!(point, Point::Settlement(_))
            );
        });
    }
}

#[test]
fn a_lost_successful_settlement_acknowledgment_preserves_the_known_effect() {
    both(5, &[3, 5], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let op = p.approve(&issuer.record, Route::Active, None);
        p.at(Point::Settlement(Purpose::RevokeCert), |log| {
            log.fail = true;
        });
        p.nonce("Ag");
        p.queue(p.revoke("Ag", &issuer.der, None, 200, "", "").effect());
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::Observer, Certainty::Confirmed)
        );
        let row = error.evidence.decisive_attempt().unwrap();
        assert_eq!(row.stage, Stage::Validated);
        assert!(row.headers_recorded && !row.settled);
    });
}

// Design §§2.5 and 9.3. The approval read is cancellable. A read outage is an observer
// failure, distinct from an explicit refusal. Either must fence the existing permit.
#[test]
fn cancel_or_fail_a_pending_approval_after_head_before_signing() {
    for cancel in [false, true] {
        both(4, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let mut op = p.approve(&issuer.record, Route::Active, None);
            let signal = Arc::new(Stop::default());
            let cut = Arc::clone(&signal);
            op.cancellation = signal.as_ref();
            p.at(Point::Header(Purpose::NewNonce), move |log| {
                log.hook = Some((
                    Point::CheckApproval,
                    Box::new(move |log| {
                        if cancel {
                            cut.request();
                            log.suspend = true;
                        } else {
                            log.fail = true;
                        }
                    }),
                ));
            });
            p.nonce("Ag");
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            let kind = if cancel {
                FailureKind::Cancelled
            } else {
                FailureKind::Observer
            };
            assert_eq!(
                (error.kind, error.effect, error.stage),
                (kind, Certainty::Unsent, Stage::Admitted)
            );
            assert_eq!(error.evidence.cancellation_requested, cancel);
            let [parent, head] = error.evidence.attempts.as_slice() else {
                panic!("expected exactly one admitted nonce child")
            };
            assert!(head.headers_recorded && head.settled && !parent.dispatched());
            assert_eq!(p.counts().1, 1);
        });
    }
}
