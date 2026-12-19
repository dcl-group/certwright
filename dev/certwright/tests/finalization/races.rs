//! Deterministic interleavings on the public client. The rival uses an independent operation.

use certwright::{
    AdapterError, Certainty, FailureKind, Observer, PinPurpose, Purpose, ReadyOrder, ReleaseKind,
    Stage,
};

use super::{
    journal::{Claim, Cut},
    peer::{Bound, Peer, both, with_slots},
    pki::{NAMES, leaf, signed},
    transfer,
};

// Each candidate gets a compatible leaf pin. Only the losing allocation can be fenced.
// Test both an identical submission under a new ID and a new key and CSR for this order.
pub(super) fn rivals(p: &Peer, account: &Bound<'_>, ready: &ReadyOrder, der: &[u8]) {
    let claim = p.store.claim();
    let signatures = p.signatures();
    let key = leaf();
    let other = signed(&key, NAMES);
    assert!(der != other);
    for input in [der, &other] {
        let failure = p
            .run(p.client.finalize_csr(&p.op(), account, ready, input))
            .unwrap_err();
        assert!(matches!(failure.kind, FailureKind::Deferred(_)));
        assert_eq!(
            (failure.stage, failure.effect),
            (Stage::Allocated, Certainty::Unsent)
        );
        let [loser] = failure.evidence.attempts.as_slice() else {
            panic!("a competitor reached nonce acquisition")
        };
        assert_eq!(loser.purpose, Purpose::Finalize);
        assert!(loser.retry_of.is_none() && !loser.dispatched());
        let pin = loser.pin.as_ref().unwrap();
        assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Fenced));
        assert_eq!(p.store.claim(), claim);
        assert_eq!(p.signatures(), signatures);
    }
}

// Design §7.4. The owner is visible before a signature exists and through the debit decision.
#[test]
fn competing_operations_cannot_release_an_admitted_owner() {
    for cut in [Cut::Admitted, Cut::BeforeDispatch] {
        both(5, Some(5), |p, account, ready, der| {
            p.accept(der, "Aw");
            let op = p.op();
            let work = p.client.finalize_csr(&op, account, ready, der);
            let mut winner = None;
            let result = p
                .interrupt(cut, work, || {
                    let Claim::Admitted(owner) = p.store.claim() else {
                        panic!("no exclusive owner")
                    };
                    winner = Some(owner);
                    assert_eq!(p.store.binding(owner).intent().operation(), op.operation);
                    rivals(p, account, ready, der);
                })
                .unwrap();
            assert_eq!(result.evidence.decisive, winner);
            assert_eq!(result.evidence.attempts.len(), 1);
            assert_eq!(p.store.claim(), Claim::Blocked(winner.unwrap()));
            assert_eq!((p.signatures(), p.store.closes()), (3, 0));
        });
    }
}

// Design §10.1. A predecessor close cannot release an allocated or admitted successor.
#[test]
fn the_retry_remains_exclusive_through_settlement_pinning_and_transfer() {
    for cut in [
        Cut::Rejected,
        Cut::Reserved,
        Cut::RetryPinned,
        Cut::Transferred,
    ] {
        both(6, Some(6), |p, account, ready, der| {
            p.reject(der, "Aw", Some("BQ"));
            p.accept(der, "BQ");
            let op = p.op();
            let work = p.client.finalize_csr(&op, account, ready, der);
            let result = p
                .interrupt(cut, work, || {
                    let claim = p.store.claim();
                    let prior = match (cut, claim) {
                        (Cut::Rejected, Claim::InFlight(id))
                        | (Cut::Reserved, Claim::Reserved(id, None))
                        | (Cut::RetryPinned, Claim::Reserved(id, Some(_))) => id,
                        (Cut::Transferred, Claim::Admitted(id)) => {
                            let binding = p.store.binding(id);
                            let PinPurpose::Finalize(pin) = binding.intent().purpose() else {
                                panic!("missing leaf binding")
                            };
                            pin.retry_of().unwrap()
                        }
                        _ => panic!("unexpected submission owner"),
                    };
                    rivals(p, account, ready, der);
                    let binding = p.store.binding(prior);
                    for _ in 0..2 {
                        assert_eq!(
                            p.run(p.store.close_finalization_retry(&binding)),
                            Err(AdapterError::PolicyDenied)
                        );
                        assert_eq!(p.store.claim(), claim);
                    }
                })
                .unwrap();
            let [first, next] = result.evidence.attempts.as_slice() else {
                panic!("unexpected extra submission")
            };
            transfer(first, next);
            assert_eq!(p.store.claim(), Claim::Blocked(next.id));
            assert_eq!((p.signatures(), p.store.closes()), (4, 2));
        });
    }
}

// Design §7.4. A real independent POST-as-GET commits a new ready observation. At dispatch
// the old signature already exists, so the read needs its own slot and fresh nonce HEAD.
#[test]
fn a_new_ready_revision_wins_at_admission_and_at_dispatch() {
    for (cut, requests, stage) in [
        (Cut::BeforeAdmission, 6, Stage::Allocated),
        (Cut::BeforeDispatch, 7, Stage::Signed),
    ] {
        with_slots(2, requests, Some(requests), |p, account, ready, der| {
            let op = p.op();
            let work = p.client.finalize_csr(&op, account, ready, der);
            let mut latest = None;
            let failure = p
                .interrupt(cut, work, || {
                    let nonce = if cut == Cut::BeforeDispatch {
                        p.nonce("BA");
                        "BA"
                    } else {
                        "Aw"
                    };
                    latest = Some(p.read(account, nonce, Some("BQ")));
                })
                .unwrap_err();
            assert_eq!(
                (failure.kind, failure.stage, failure.effect),
                (FailureKind::PolicyDenied, stage, Certainty::Unsent)
            );
            let [row] = failure.evidence.attempts.as_slice() else {
                panic!("only the stale parent was allocated")
            };
            assert!(!row.dispatched() && row.body_grant.is_none());
            assert_eq!(
                row.pin.as_ref().unwrap().released,
                Some(ReleaseKind::Fenced)
            );
            assert_eq!(p.store.claim(), Claim::Open);
            let fresh = latest.unwrap();
            assert!(fresh.observation().revision() > ready.observation().revision());
            p.accept(der, "BQ");
            let approved = p
                .run(p.client.finalize_csr(&p.op(), account, &fresh, der))
                .unwrap();
            assert_ne!(approved.evidence.operation, op.operation);
            assert_eq!(approved.evidence.attempts.len(), 1);
            assert_eq!(p.signatures(), if stage == Stage::Signed { 5 } else { 4 });
        });
    }
}

// A newer ready observation can invalidate a reserved or already transferred successor.
// Before transfer the predecessor needs closure. After transfer only the new owner is fenced.
#[test]
fn retry_admission_and_dispatch_recheck_the_latest_ready_revision() {
    for cut in [Cut::BeforeRetryAdmission, Cut::BeforeRetryDispatch] {
        with_slots(2, 8, Some(8), |p, account, ready, der| {
            p.reject(der, "Aw", Some("BQ"));
            let op = p.op();
            let work = p.client.finalize_csr(&op, account, ready, der);
            let mut latest = None;
            let failure = p
                .interrupt(cut, work, || {
                    p.nonce("Bg");
                    latest = Some(p.read(account, "Bg", Some("Bw")));
                })
                .unwrap_err();
            assert_eq!(
                (failure.kind, failure.effect),
                (FailureKind::PolicyDenied, Certainty::Rejected)
            );
            let [prior, stale] = failure.evidence.attempts.as_slice() else {
                panic!("expected one stale successor")
            };
            assert_eq!(stale.retry_of, Some(prior.id));
            assert_eq!(stale.effect, Certainty::Unsent);
            assert!(!stale.dispatched() && stale.body_grant.is_none());
            assert_eq!(
                stale.pin.as_ref().unwrap().released,
                Some(ReleaseKind::Fenced)
            );
            if cut == Cut::BeforeRetryAdmission {
                assert_eq!(stale.stage, Stage::Allocated);
                assert_eq!(prior.retry_handoff, Some(certwright::RetryHandoff::Closed));
                assert_eq!(p.store.closes(), 1);
                p.store.approve_again(prior.id);
            } else {
                transfer(prior, stale);
                assert_eq!(stale.stage, Stage::Signed);
                assert_eq!(p.store.closes(), 0);
            }
            assert_eq!(p.store.claim(), Claim::Open);
            p.accept(der, "Bw");
            let fresh = latest.unwrap();
            let approved = p
                .run(p.client.finalize_csr(&p.op(), account, &fresh, der))
                .unwrap();
            assert_ne!(approved.evidence.operation, op.operation);
            assert_eq!(approved.evidence.attempts.len(), 1);
            assert!(approved.evidence.attempts[0].retry_of.is_none());
            assert_eq!(
                p.signatures(),
                if cut == Cut::BeforeRetryAdmission {
                    5
                } else {
                    6
                }
            );
        });
    }
}
