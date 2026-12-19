//! Single-use reservations and cancellation (RFC 8555 §6.5 and design §5.2).

use std::{
    future::pending as suspend,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};

use crate::FailureKind;

use super::{account, at, limits, nonce, pending, pool, start};

#[test]
fn each_replacement_is_exclusive_including_previously_rejected_values() {
    let store = pool(&limits());
    let mut op = start(&store, pending());
    assert!(!op.checkout(at(0)).unwrap());
    assert!(op.current(at(0)).is_err());
    for (time, raw) in [(1, b"AA"), (2, b"AQ"), (3, b"Ag")] {
        op.reserve(nonce(raw), at(time), at(time)).unwrap();
        assert!(op.current(at(time)).unwrap() == raw);
    }
    for raw in [b"AA", b"AQ", b"Ag"] {
        let mut other = start(&store, account(1));
        other.cache(nonce(raw), at(4), at(4)).unwrap();
        assert!(!other.checkout(at(4)).unwrap());
        assert_eq!(
            other.reserve(nonce(raw), at(4), at(4)),
            Err(FailureKind::InvalidResponse)
        );
    }
    assert!(op.reserve(nonce(b"AA"), at(4), at(4)).is_err());
    assert!(op.current(at(4)).is_err());
    assert!(op.reserve(nonce(b"Aw"), at(4), at(4)).is_err());
    assert!(op.checkout(at(4)).is_err());
    drop(op);
    assert!(!start(&store, pending()).checkout(at(5)).unwrap());
}

#[test]
fn checkout_counts_toward_six_and_a_failed_replacement_never_falls_back() {
    let store = pool(&limits());
    let mut op = start(&store, pending());
    start(&store, pending())
        .cache(nonce(b"AA"), at(0), at(0))
        .unwrap();
    assert!(op.checkout(at(1)).unwrap());
    for raw in [b"AQ", b"Ag", b"Aw", b"BA", b"BQ"] {
        op.reserve(nonce(raw), at(2), at(2)).unwrap();
        assert!(op.current(at(2)).unwrap() == raw);
    }
    assert_eq!(
        op.reserve(nonce(b"Bg"), at(3), at(3)),
        Err(FailureKind::BudgetExhausted)
    );
    assert!(op.current(at(3)).is_err());
    assert!(
        start(&store, pending())
            .reserve(nonce(b"AA"), at(4), at(4))
            .is_err()
    );
    let mut direct = start(&store, account(1));
    direct.reserve(nonce(b"Bg"), at(4), at(4)).unwrap();
    direct.cache(nonce(b"Bw"), at(4), at(4)).unwrap();
    assert!(direct.checkout(at(4)).is_err());
    assert!(direct.current(at(4)).is_err());
}

#[test]
fn a_repeated_direct_grant_cannot_be_taken_from_the_cache() {
    let store = pool(&limits());
    start(&store, pending())
        .cache(nonce(b"AA"), at(0), at(0))
        .unwrap();
    let mut other = start(&store, account(1));
    assert!(other.reserve(nonce(b"AA"), at(1), at(1)).is_err());
    assert!(other.current(at(1)).is_err());
    assert!(!start(&store, pending()).checkout(at(1)).unwrap());
}

#[test]
fn receipt_checks_reject_regressions_expiry_and_foreign_limits() {
    let caps = limits()
        .with_nonce_lifetime(at(5))
        .unwrap()
        .with_nonce_bytes(2)
        .unwrap();
    let store = pool(&caps);
    for (raw, received, now) in [(b"AA".as_slice(), 5, 4), (b"AA", 1, 6), (b"AAA", 6, 6)] {
        let mut op = start(&store, pending());
        assert!(op.reserve(nonce(raw), at(received), at(now)).is_err());
        assert!(op.current(at(now)).is_err());
    }
    let mut cold = start(&store, pending());
    assert!(!cold.checkout(at(7)).unwrap());
    assert!(cold.reserve(nonce(b"AA"), at(6), at(8)).is_err());
    let mut op = start(&store, pending());
    op.reserve(nonce(b"AA"), at(9), at(10)).unwrap();
    assert!(op.current(at(11)).is_ok());
    assert!(op.current(at(10)).is_err());
    assert!(op.current(at(12)).is_err());
    assert!(op.reserve(nonce(b"AQ"), at(12), at(12)).is_err());
    let op = start(&store, pending());
    op.cache(nonce(b"AAA"), at(12), at(12)).unwrap();
    assert!(!start(&store, pending()).checkout(at(12)).unwrap());
}

#[test]
fn very_large_monotonic_samples_do_not_overflow_or_extend_a_lifetime() {
    let store = pool(&limits().with_nonce_lifetime(at(1)).unwrap());
    let mut op = start(&store, pending());
    let before = Duration::MAX.checked_sub(at(1)).unwrap();
    op.reserve(nonce(b"AA"), before, before).unwrap();
    assert!(op.current(Duration::MAX).is_err());
    let mut fresh = start(&store, pending());
    fresh
        .reserve(nonce(b"AQ"), Duration::MAX, Duration::MAX)
        .unwrap();
    assert!(fresh.current(Duration::MAX).is_ok());
}

#[test]
fn dropping_a_pending_future_releases_all_exclusions_without_recycling() {
    fn require_send(_: &impl Send) {}
    let store = pool(&limits());
    start(&store, pending())
        .cache(nonce(b"AA"), at(0), at(0))
        .unwrap();
    {
        let mut work = pin!(async {
            let mut op = start(&store, pending());
            assert!(op.checkout(at(1)).unwrap());
            op.reserve(nonce(b"AQ"), at(2), at(2)).unwrap();
            let borrowed = op.current(at(2)).unwrap();
            suspend::<()>().await;
            assert_eq!(borrowed.len(), 2);
        });
        require_send(&work);
        assert!(
            work.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        for raw in [b"AA", b"AQ"] {
            assert!(
                start(&store, account(1))
                    .reserve(nonce(raw), at(3), at(3))
                    .is_err()
            );
        }
    }
    assert!(!start(&store, pending()).checkout(at(4)).unwrap());
    for raw in [b"AA", b"AQ"] {
        start(&store, account(1))
            .reserve(nonce(raw), at(4), at(4))
            .unwrap();
    }
}

#[test]
fn active_exclusions_are_bounded_and_do_not_evict_a_live_owner() {
    let store = pool(&limits());
    let mut live = Vec::new();
    for serial in 0..1_024 {
        let mut op = start(&store, pending());
        op.reserve(nonce(format!("{serial:04X}").as_bytes()), at(0), at(0))
            .unwrap();
        live.push(op);
    }
    assert_eq!(
        start(&store, pending()).reserve(nonce(b"AA"), at(1), at(1)),
        Err(FailureKind::BudgetExhausted)
    );
    assert!(live.iter().all(|op| op.current(at(1)).is_ok()));
    live.pop();
    start(&store, pending())
        .reserve(nonce(b"AA"), at(1), at(1))
        .unwrap();
}

#[test]
fn an_older_concurrent_sample_differs_from_a_regressed_new_operation() {
    let store = pool(&limits());
    let mut earlier = start(&store, pending());
    start(&store, pending())
        .cache(nonce(b"AA"), at(10), at(10))
        .unwrap();
    // A session started before that update can still be processing an earlier sample.
    earlier.reserve(nonce(b"AQ"), at(8), at(9)).unwrap();
    assert!(earlier.current(at(11)).is_ok());
    // An operation begun after that check must never move back before it.
    assert!(start(&store, account(1)).checkout(at(9)).is_err());
    assert!(
        start(&store, account(1))
            .reserve(nonce(b"Ag"), at(9), at(10))
            .is_err()
    );
}

#[test]
fn an_unfunded_replacement_never_holds_credit_or_enters_the_cache() {
    // Design §5.2. Distinguish an unusable grant from exhausted operation credit.
    let store = pool(&limits());
    let mut op = start(&store, pending());
    op.reserve(nonce(b"AA"), at(0), at(0)).unwrap();
    assert_eq!(
        op.reserve_for_post(nonce(b"AQ"), at(1), at(1), false),
        Err(FailureKind::BudgetExhausted),
    );
    assert!(op.current(at(1)).is_err());
    let mut other = start(&store, account(1));
    assert!(!other.checkout(at(1)).unwrap());
    // The failed reservation holds only the original value. A separately issued fresh
    // grant remains usable. A duplicate active grant is invalid even at zero credit.
    other.reserve(nonce(b"AQ"), at(2), at(2)).unwrap();
    assert_eq!(
        other.reserve_for_post(nonce(b"AA"), at(3), at(3), false),
        Err(FailureKind::InvalidResponse),
    );
    assert!(!start(&store, pending()).checkout(at(4)).unwrap());
}
