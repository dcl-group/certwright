//! Order-wide ownership under design §10.1. The isolated observer allocates increasing IDs.

use super::{AttemptId, Digest, FailureKind, Fence, KeyFingerprint, Owner, Rejection};

fn attempt(n: u128) -> AttemptId {
    AttemptId::new(n.to_be_bytes()).unwrap()
}

fn keys(n: u8) -> (Digest, KeyFingerprint) {
    (Digest::new([n; 32]), KeyFingerprint::from_v1([n; 32]))
}

fn owned(recorded: bool) -> Fence {
    Fence {
        owner: Some(Owner {
            attempt: attempt(4),
            recorded,
        }),
        ..Fence::default()
    }
}

#[test]
fn closing_the_loser_cannot_release_another_claim_or_reverse_dispatch() {
    let mut fence = owned(false);
    fence.release_unsent(attempt(5));
    assert_eq!(fence.owner.as_ref().unwrap().attempt, attempt(4));
    fence.release_unsent(attempt(4));
    assert!(fence.owner.is_none());

    let mut fence = owned(true);
    fence.release_unsent(attempt(4));
    assert!(fence.owner.is_some());
    fence.settle(attempt(5), false, None, keys(1), 8);
    assert!(fence.blocked);
    assert!(fence.owner.is_some());
}

#[test]
fn only_a_proven_unsent_or_definitive_bad_nonce_preserves_the_ready_permission() {
    for (handoff, proof) in [(false, None), (true, Some(Rejection::BadNonce))] {
        let mut fence = owned(true);
        fence.settle(attempt(4), handoff, proof, keys(1), 8);
        assert!(fence.owner.is_none());
        assert_eq!(fence.check(attempt(2), keys(1)), Ok(()));
    }
    let mut uncertain = owned(true);
    uncertain.settle(attempt(4), true, None, keys(1), 8);
    for id in [2, 8, 9, 10] {
        for csr in [1, 2] {
            assert_eq!(
                uncertain.check(attempt(id), keys(csr)),
                Err(FailureKind::PolicyDenied)
            );
        }
    }
}

#[test]
fn a_racing_ready_read_is_too_early_for_any_refusal_requiring_refresh() {
    for reason in [
        Rejection::BadCsr,
        Rejection::OrderNotReady,
        Rejection::UserActionRequired,
    ] {
        let mut fence = owned(true);
        fence.settle(attempt(4), true, Some(reason), keys(1), 8);
        for id in [2, 5, 8] {
            assert_eq!(
                fence.check(attempt(id), keys(1)),
                Err(FailureKind::PolicyDenied)
            );
        }
        assert_eq!(fence.check(attempt(9), keys(1)), Ok(()));
        for change in [(keys(1).0, keys(2).1), (keys(2).0, keys(1).1), keys(2)] {
            assert_eq!(
                fence.check(attempt(9), change).is_ok(),
                reason == Rejection::BadCsr
            );
        }
    }
}

#[test]
fn a_superseded_terminal_still_fences_a_late_refusal_and_all_earlier_statuses() {
    // RFC 8555 §7.1.6 and design §10.1. Callback order can differ from publication.
    use crate::OrderStatus::{Invalid, Pending, Processing, Ready, Valid};

    for terminal in [Valid, Invalid] {
        let mut fence = owned(true);
        fence.restrict(&Processing);
        assert!(fence.permits(&terminal) && !fence.permits(&Ready));
        assert_eq!(
            fence.check(attempt(7), keys(1)),
            Err(FailureKind::PolicyDenied)
        );
        fence.restrict(&terminal);
        fence.restrict(&Processing);
        fence.settle(attempt(4), true, Some(Rejection::OrderNotReady), keys(1), 8);
        assert!(fence.permits(&terminal));
        for old in [Pending, Ready, Processing] {
            assert!(!fence.permits(&old));
        }
        assert_eq!(
            fence.check(attempt(9), keys(1)),
            Err(FailureKind::PolicyDenied)
        );
    }
}
