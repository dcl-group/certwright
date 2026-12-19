//! Competing operations retain their sessions through both results. No sleeps or timeouts.

use std::{sync::Barrier, thread};

use crate::FailureKind;

use super::{account, at, limits, nonce, pending, pool, start};

#[test]
fn a_cached_value_can_be_checked_out_only_once() {
    let store = pool(&limits());
    start(&store, pending())
        .cache(nonce(b"AA"), at(0), at(0))
        .unwrap();
    let gate = Barrier::new(2);
    thread::scope(|scope| {
        let checkout = || {
            let mut op = start(&store, pending());
            gate.wait();
            let hit = op.checkout(at(1)).unwrap();
            (op, hit)
        };
        let worker = scope.spawn(checkout);
        let (one, first) = checkout();
        let (two, second) = worker.join().unwrap();
        assert_ne!(first, second);
        assert_eq!(one.current(at(1)).is_ok(), first);
        assert_eq!(two.current(at(1)).is_ok(), second);
    });
    assert!(!start(&store, pending()).checkout(at(1)).unwrap());
}

#[test]
fn concurrent_partitions_cannot_reserve_the_same_value() {
    let store = pool(&limits());
    let gate = Barrier::new(2);
    let mut one = start(&store, pending());
    let mut two = start(&store, account(1));
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            gate.wait();
            one.reserve(nonce(b"AA"), at(0), at(0))
        });
        gate.wait();
        let other = two.reserve(nonce(b"AA"), at(0), at(0));
        let first = worker.join().unwrap();
        assert!(matches!(
            (first, other),
            (Ok(()), Err(FailureKind::InvalidResponse))
                | (Err(FailureKind::InvalidResponse), Ok(()))
        ));
    });
}

#[test]
fn publication_revokes_an_old_session_on_either_side_of_checkout() {
    let store = pool(&limits());
    let mut op = start(&store, pending());
    op.cache(nonce(b"AA"), at(0), at(0)).unwrap();
    let gate = Barrier::new(2);
    let result = thread::scope(|scope| {
        let publish = scope.spawn(|| {
            gate.wait();
            store.publish(2).unwrap();
        });
        gate.wait();
        let result = op.checkout(at(1));
        publish.join().unwrap();
        result
    });
    assert!(matches!(
        result,
        Ok(true) | Err(FailureKind::BindingMismatch)
    ));
    assert!(op.current(at(1)).is_err());
    let mut fresh = store.begin(2, pending()).unwrap();
    assert!(!fresh.checkout(at(2)).unwrap());
    assert_eq!(
        fresh.reserve(nonce(b"AA"), at(2), at(2)).is_err(),
        result.is_ok()
    );
}
