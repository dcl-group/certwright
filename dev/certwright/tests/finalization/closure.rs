//! Cooperative cancellation and missing acknowledgments at the retry boundary (design §10.1).

use std::{
    sync::Mutex,
    task::{Context, Poll, Waker},
};

use certwright::{
    AdapterError, CancelSignal, Certainty, Failure, FailureKind, FinalizeRetry, NonceStatus,
    Observer, ReadyOrder, Rejection, ReleaseKind, RetryHandoff, Stage,
};

use super::{
    journal::{Claim, Cut, Fault},
    peer::{Bound, Peer, both},
    races::rivals,
    rejected, transfer,
};

// The stopped future is the only waiter. Its commit must finish even after this signal.
#[derive(Default)]
struct Stop(Mutex<(bool, Option<Waker>)>);

impl Stop {
    fn request(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap();
            state.0 = true;
            state.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl CancelSignal for Stop {
    fn is_cancelled(&self) -> bool {
        self.0.lock().unwrap().0
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.0.lock().unwrap();
        if state.0 {
            return Poll::Ready(());
        }
        state.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

fn cancel(
    p: &Peer,
    account: &Bound<'_>,
    ready: &ReadyOrder,
    der: &[u8],
    cut: Cut,
    fault: Option<Fault>,
) -> Failure {
    p.reject(der, "Aw", Some("BQ"));
    let stop = Stop::default();
    let mut op = p.op();
    op.cancellation = &stop;
    let work = p.client.finalize_csr(&op, account, ready, der);
    let failure = p
        .interrupt(cut, work, || {
            if let Some(fault) = fault {
                p.store.fault(fault);
            }
            stop.request();
        })
        .unwrap_err();
    assert!(failure.evidence.cancellation_requested);
    assert_eq!(failure.effect, Certainty::Rejected);
    assert_eq!(p.signatures(), 3);
    failure
}

#[test]
fn cancellation_before_settlement_cannot_reserve_a_successor() {
    both(5, None, |p, account, ready, der| {
        let failure = cancel(p, account, ready, der, Cut::Rejected, None);
        assert_eq!(failure.kind, FailureKind::Cancelled);
        let [prior] = failure.evidence.attempts.as_slice() else {
            panic!("unexpected successor")
        };
        rejected(prior, NonceStatus::Valid, FinalizeRetry::NoReservation);
        assert!(prior.retry_handoff.is_none());
        assert_eq!(p.store.claim(), Claim::Closed(prior.id));
        assert_eq!(p.store.closes(), 0);
    });
}

// A canceled successor never reaches a signature. The predecessor needs its own explicit
// close only before transfer, after any allocated successor has been fenced and released.
#[test]
fn cancellation_closes_only_the_unconsumed_reservation() {
    for cut in [Cut::Reserved, Cut::RetryPinned, Cut::Transferred] {
        both(5, None, |p, account, ready, der| {
            let failure = cancel(p, account, ready, der, cut, None);
            assert_eq!(failure.kind, FailureKind::Cancelled);
            let attempts = &failure.evidence.attempts;
            let prior = &attempts[0];
            rejected(prior, NonceStatus::Valid, FinalizeRetry::Reserve);
            if cut == Cut::Reserved {
                assert_eq!(attempts.len(), 1);
                assert!(failure.problem.is_some());
            } else {
                let [_, next] = attempts.as_slice() else {
                    panic!("expected exactly one successor")
                };
                assert_eq!(next.retry_of, Some(prior.id));
                assert_eq!(next.effect, Certainty::Unsent);
                assert!(!next.dispatched() && next.body_grant.is_none());
                assert_eq!(
                    next.pin.as_ref().unwrap().released,
                    Some(ReleaseKind::Fenced)
                );
                assert_eq!(failure.evidence.decisive, Some(next.id));
                assert!(failure.problem.is_none());
                if cut == Cut::Transferred {
                    transfer(prior, next);
                    assert_eq!(next.stage, Stage::Admitted);
                    assert_eq!(p.store.claim(), Claim::Open);
                    assert_eq!(p.store.closes(), 0);
                    return;
                }
                assert_eq!(next.stage, Stage::Allocated);
            }
            assert_eq!(prior.retry_handoff, Some(RetryHandoff::Closed));
            assert_eq!(p.store.claim(), Claim::Closed(prior.id));
            assert_eq!(p.store.closes(), 1);
        });
    }
}

// The same missing acknowledgment can mean either an open or a closed reservation.
// Resolve by predecessor binding. Neither a rival nor a repeated close grants a submission.
#[test]
fn an_uncertain_close_blocks_competitors_until_reconciled() {
    for cut in [Cut::Reserved, Cut::RetryPinned] {
        for fault in [Fault::Close, Fault::CloseReply] {
            both(5, None, |p, account, ready, der| {
                let failure = cancel(p, account, ready, der, cut, Some(fault));
                assert_eq!(failure.kind, FailureKind::Observer);
                let rows = &failure.evidence.attempts;
                let prior = &rows[0];
                rejected(prior, NonceStatus::Valid, FinalizeRetry::Reserve);
                assert!(prior.retry_handoff.is_none());
                let successor = if cut == Cut::RetryPinned {
                    let [_, next] = rows.as_slice() else {
                        panic!("expected one fenced successor")
                    };
                    assert_eq!(
                        next.pin.as_ref().unwrap().released,
                        Some(ReleaseKind::Fenced)
                    );
                    Some(next.id)
                } else {
                    assert_eq!(rows.len(), 1);
                    None
                };
                let expected = if fault == Fault::CloseReply {
                    Claim::Closed(prior.id)
                } else {
                    Claim::Reserved(prior.id, successor)
                };
                assert_eq!((p.store.claim(), p.store.closes()), (expected, 1));
                rivals(p, account, ready, der);
                let binding = p.store.binding(prior.id);
                for _ in 0..2 {
                    p.run(p.store.close_finalization_retry(&binding)).unwrap();
                    assert_eq!(p.store.claim(), Claim::Closed(prior.id));
                }
                assert_eq!(p.store.closes(), 3);
            });
        }
    }
}

#[test]
fn a_failed_successor_fence_or_release_cannot_close_the_reservation() {
    for fault in [Fault::Fence, Fault::Release] {
        both(5, None, |p, account, ready, der| {
            let failure = cancel(p, account, ready, der, Cut::RetryPinned, Some(fault));
            let kind = if fault == Fault::Fence {
                FailureKind::Observer
            } else {
                FailureKind::Registry
            };
            assert_eq!(failure.kind, kind);
            let [prior, next] = failure.evidence.attempts.as_slice() else {
                panic!("expected one assigned successor")
            };
            rejected(prior, NonceStatus::Valid, FinalizeRetry::Reserve);
            assert!(prior.retry_handoff.is_none());
            assert!(next.pin.as_ref().unwrap().released.is_none() && !next.dispatched());
            assert_eq!(p.store.closes(), 0);
            let binding = p.store.binding(prior.id);
            assert_eq!(
                p.run(p.store.close_finalization_retry(&binding)),
                Err(AdapterError::PolicyDenied)
            );
            assert_eq!(p.store.claim(), Claim::Reserved(prior.id, Some(next.id)));
            rivals(p, account, ready, der);
        });
    }
}

// Even a new authenticated ready read cannot resolve a missing reply or release.
// A lost allocation reply leaves the only successor known to the journal, not to the client.
#[test]
fn lost_acknowledgments_keep_the_order_blocked_across_a_new_ready_read() {
    for fault in [
        Fault::RejectionReply,
        Fault::SettlementReply,
        Fault::Release,
        Fault::AllocationReply,
    ] {
        both(7, None, |p, account, ready, der| {
            p.reject(der, "Aw", Some("BQ"));
            p.store.fault(fault);
            let failure = p
                .run(p.client.finalize_csr(&p.op(), account, ready, der))
                .unwrap_err();
            let kind = if fault == Fault::Release {
                FailureKind::Registry
            } else {
                FailureKind::Observer
            };
            assert_eq!((failure.kind, failure.effect), (kind, Certainty::Rejected));
            let [prior] = failure.evidence.attempts.as_slice() else {
                panic!("no successor allocation was acknowledged")
            };
            let rejection = prior.rejection.unwrap();
            assert_eq!(rejection.reason, Rejection::BadNonce);
            assert_eq!(rejection.acknowledged, fault != Fault::RejectionReply);
            assert_eq!(prior.settled, fault != Fault::SettlementReply);
            assert!(prior.retry_handoff.is_none());
            let pin = prior.pin.as_ref().unwrap();
            assert_eq!(
                pin.released,
                (fault == Fault::AllocationReply).then_some(ReleaseKind::Settled)
            );
            assert_eq!(
                p.store.closes(),
                usize::from(fault == Fault::AllocationReply)
            );
            let claim = p.store.claim();
            match fault {
                Fault::RejectionReply => {
                    assert_eq!(prior.finalize_retry, FinalizeRetry::NoReservation);
                    assert_eq!(claim, Claim::Blocked(prior.id));
                }
                Fault::AllocationReply => {
                    assert_eq!(prior.finalize_retry, FinalizeRetry::Reserve);
                    assert!(matches!(claim, Claim::Reserved(id, Some(_)) if id == prior.id));
                }
                _ => {
                    assert_eq!(prior.finalize_retry, FinalizeRetry::Reserve);
                    assert_eq!(claim, Claim::Reserved(prior.id, None));
                }
            }
            p.nonce("Bg");
            let fresh = p.read(account, "Bg", Some("Bw"));
            assert_eq!(p.store.claim(), claim);
            rivals(p, account, &fresh, der);
            assert_eq!(p.signatures(), 4);
        });
    }
}

// The same missing witness can mean an empty or a pinned inventory slot. Fence and close
// either one before closing the predecessor. Refuse a delayed reservation (design §5.5).
#[test]
fn a_failed_repin_closes_the_allocated_successor_before_the_reservation() {
    for fault in [Fault::Repin, Fault::PinReply] {
        both(5, None, |p, account, ready, der| {
            p.reject(der, "Aw", Some("BQ"));
            p.store.fault(fault);
            let failure = p
                .run(p.client.finalize_csr(&p.op(), account, ready, der))
                .unwrap_err();
            assert_eq!(
                (failure.kind, failure.effect),
                (FailureKind::Registry, Certainty::Rejected)
            );
            let [prior, failed] = failure.evidence.attempts.as_slice() else {
                panic!("expected one allocated successor")
            };
            rejected(prior, NonceStatus::Valid, FinalizeRetry::Reserve);
            assert_eq!(prior.retry_handoff, Some(RetryHandoff::Closed));
            assert_eq!(failed.retry_of, Some(prior.id));
            assert_eq!(
                (failed.effect, failed.stage),
                (Certainty::Unsent, Stage::Allocated)
            );
            let pin = failed.pin.as_ref().unwrap();
            assert!(pin.id.is_none() && pin.released == Some(ReleaseKind::Fenced));
            let binding = p.store.binding(failed.id);
            assert_eq!(
                p.run(certwright::Registry::pin_csr_exclusion(&p.store, &binding)),
                Err(certwright::RegistryError::InvalidBinding)
            );
            assert_eq!(p.store.claim(), Claim::Closed(prior.id));
            assert_eq!((p.signatures(), p.store.closes()), (3, 1));
        });
    }
}

// The journal transferred ownership before losing the admission reply. The client can prove
// only a fenced successor. A late predecessor close cannot rewrite that committed transfer.
#[test]
fn losing_the_transfer_reply_preserves_the_journaled_successor() {
    both(7, Some(7), |p, account, ready, der| {
        p.reject(der, "Aw", Some("BQ"));
        p.store.fault(Fault::AdmissionReply);
        let op = p.op();
        let work = p.client.finalize_csr(&op, account, ready, der);
        let failure = p
            .interrupt(Cut::Transferred, work, || {
                assert!(matches!(p.store.claim(), Claim::Admitted(_)));
                rivals(p, account, ready, der);
            })
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::Observer, Certainty::Rejected)
        );
        let [prior, next] = failure.evidence.attempts.as_slice() else {
            panic!("expected one successor allocation")
        };
        rejected(prior, NonceStatus::Valid, FinalizeRetry::Reserve);
        assert!(prior.retry_handoff.is_none());
        assert_eq!(next.retry_of, Some(prior.id));
        assert_eq!(
            (next.stage, next.effect),
            (Stage::Allocated, Certainty::Unsent)
        );
        assert_eq!(
            next.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Fenced)
        );
        let binding = p.store.binding(prior.id);
        for _ in 0..2 {
            assert_eq!(
                p.run(p.store.close_finalization_retry(&binding)),
                Err(AdapterError::PolicyDenied)
            );
            assert_eq!(
                p.store.handoff(prior.id),
                Some(RetryHandoff::Admitted(next.id))
            );
        }
        assert_eq!(p.store.claim(), Claim::Open);
        // After reconciling the exact fence the caller explicitly approves a fresh operation.
        // Its cold HEAD proves that the abandoned replacement was discarded.
        p.nonce("Bg");
        p.accept(der, "Bg");
        let accepted = p
            .run(p.client.finalize_csr(&p.op(), account, ready, der))
            .unwrap();
        assert_ne!(accepted.evidence.operation, op.operation);
        let [new, nonce] = accepted.evidence.attempts.as_slice() else {
            panic!("expected a fresh POST with its own HEAD")
        };
        assert!(new.retry_of.is_none());
        assert_eq!(nonce.parent, Some(new.id));
        assert_eq!(p.signatures(), 4);
    });
}

// The successor has an independent debit and possible effect. Settled cost, the first 400,
// a stale predecessor close and even a newer ready read cannot exclude delayed issuance.
#[test]
fn rejection_of_the_predecessor_cannot_clear_an_uncertain_successor() {
    both(8, Some(6), |p, account, ready, der| {
        p.reject(der, "Aw", Some("BQ"));
        p.malformed_success(der, "BQ");
        let failure = p
            .run(p.client.finalize_csr(&p.op(), account, ready, der))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::InvalidResponse, Certainty::Unknown)
        );
        let [prior, next] = failure.evidence.attempts.as_slice() else {
            panic!("expected one dispatched successor")
        };
        transfer(prior, next);
        assert_eq!(failure.evidence.decisive, Some(next.id));
        assert_eq!((next.status, next.effect), (Some(200), Certainty::Unknown));
        assert!(next.handed_off() && next.settled && next.rejection.is_none());
        assert_eq!(next.finalize_retry, FinalizeRetry::NoReservation);
        assert!(next.pin.as_ref().unwrap().released.is_none());
        assert!(failure.problem.is_none());
        assert_eq!(p.store.closes(), 0);
        let binding = p.store.binding(prior.id);
        assert_eq!(
            p.run(p.store.close_finalization_retry(&binding)),
            Err(AdapterError::PolicyDenied)
        );
        p.nonce("Bg");
        let fresh = p.read(account, "Bg", Some("Bw"));
        assert_eq!(p.store.claim(), Claim::Blocked(next.id));
        rivals(p, account, &fresh, der);
        assert_eq!(p.signatures(), 5);
    });
}
