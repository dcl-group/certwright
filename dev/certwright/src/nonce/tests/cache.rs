//! Receipt order, expiry and scope of successful response values (design §§4.3, 5.2).

use std::time::Duration;

use crate::nonce::{Partition, Pool};

use super::{account, at, limits, nonce, pending, pool, start};

fn take(store: &Pool, partition: Partition, now: Duration, expected: &[u8]) {
    let mut op = start(store, partition);
    assert!(op.checkout(now).unwrap());
    assert!(op.current(now).unwrap() == expected);
}

#[test]
fn pending_and_account_partitions_do_not_share_cached_values() {
    let store = pool(&limits());
    let other = pool(&limits());
    start(&store, pending())
        .cache(nonce(b"AA"), at(1), at(1))
        .unwrap();
    start(&store, account(1))
        .cache(nonce(b"AQ"), at(1), at(1))
        .unwrap();
    assert!(!start(&store, account(2)).checkout(at(2)).unwrap());
    assert!(!start(&other, pending()).checkout(at(2)).unwrap());
    assert!(!start(&other, account(1)).checkout(at(2)).unwrap());
    take(&store, pending(), at(2), b"AA");
    take(&store, account(1), at(2), b"AQ");
}

#[test]
fn a_late_success_cannot_evict_a_newer_receipt_at_either_limit() {
    let caps = limits()
        .with_partition_nonces(2)
        .unwrap()
        .with_cached_nonces(3)
        .unwrap();
    let store = pool(&caps);
    let first = start(&store, pending());
    let second = start(&store, account(1));
    first.cache(nonce(b"AA"), at(3), at(3)).unwrap();
    second.cache(nonce(b"AQ"), at(2), at(4)).unwrap();
    first.cache(nonce(b"Ag"), at(5), at(5)).unwrap();
    // Both partitions are newer than these late completions. Neither can lose a value.
    first.cache(nonce(b"Aw"), at(1), at(6)).unwrap();
    second.cache(nonce(b"BA"), at(1), at(7)).unwrap();
    // Replace the oldest entry in the full partition, preserving the other partition.
    first.cache(nonce(b"BQ"), at(4), at(8)).unwrap();
    take(&store, pending(), at(9), b"Ag");
    take(&store, pending(), at(9), b"BQ");
    assert!(!start(&store, pending()).checkout(at(9)).unwrap());
    take(&store, account(1), at(9), b"AQ");
    assert!(!start(&store, account(1)).checkout(at(9)).unwrap());
}

#[test]
fn client_eviction_uses_receipt_order_and_breaks_ties_by_insertion() {
    let caps = limits().with_cached_nonces(2).unwrap();
    let store = pool(&caps);
    let op = start(&store, pending());
    op.cache(nonce(b"AA"), at(3), at(3)).unwrap();
    start(&store, account(1))
        .cache(nonce(b"AQ"), at(1), at(4))
        .unwrap();
    op.cache(nonce(b"Ag"), at(3), at(5)).unwrap();
    assert!(!start(&store, account(1)).checkout(at(6)).unwrap());
    take(&store, pending(), at(6), b"Ag");
    take(&store, pending(), at(6), b"AA");
    for raw in [b"AA", b"AQ", b"Ag"] {
        op.cache(nonce(raw), at(7), at(7)).unwrap();
    }
    take(&store, pending(), at(7), b"Ag");
    take(&store, pending(), at(7), b"AQ");
    assert!(!start(&store, pending()).checkout(at(7)).unwrap());
}

#[test]
fn successful_duplicates_do_not_extend_lifetime_or_cross_partitions() {
    let caps = limits().with_nonce_lifetime(at(5)).unwrap();
    let store = pool(&caps);
    let op = start(&store, pending());
    op.cache(nonce(b"AA"), at(1), at(2)).unwrap();
    op.cache(nonce(b"AA"), at(4), at(4)).unwrap();
    start(&store, account(1))
        .cache(nonce(b"AA"), at(5), at(5))
        .unwrap();
    assert!(!start(&store, account(1)).checkout(at(5)).unwrap());
    assert!(!start(&store, pending()).checkout(at(6)).unwrap());
    op.cache(nonce(b"Ag"), at(1), at(8)).unwrap();
    op.cache(nonce(b"Aw"), at(9), at(8)).unwrap();
    assert!(!start(&store, pending()).checkout(at(9)).unwrap());
}

#[test]
fn checkout_and_dispatch_keep_the_original_receipt_time() {
    let store = pool(&limits().with_nonce_lifetime(at(5)).unwrap());
    let mut op = start(&store, pending());
    start(&store, pending())
        .cache(nonce(b"AA"), at(10), at(12))
        .unwrap();
    assert!(start(&store, pending()).checkout(at(11)).is_err());
    assert!(op.checkout(at(13)).unwrap());
    assert!(op.current(at(14)).is_ok());
    assert!(op.current(at(15)).is_err());
    assert!(op.current(at(14)).is_err());
    assert!(
        start(&store, account(1))
            .reserve(nonce(b"AA"), at(16), at(16))
            .is_err()
    );
    drop(op);
    assert!(!start(&store, pending()).checkout(at(16)).unwrap());
}

#[test]
fn equal_publication_preserves_values_and_advancement_cannot_be_undone() {
    let store = Pool::new(&limits());
    assert!(store.begin(0, pending()).is_err());
    assert!(store.begin(1, pending()).is_err());
    assert!(store.publish(0).is_err());
    store.publish(1).unwrap();
    let mut old = start(&store, pending());
    let mut late = start(&store, pending());
    late.cache(nonce(b"AA"), at(0), at(0)).unwrap();
    store.publish(1).unwrap();
    assert!(old.checkout(at(0)).unwrap());
    late.cache(nonce(b"AQ"), at(0), at(0)).unwrap();
    store.publish(2).unwrap();
    assert!(store.publish(1).is_err());
    assert!(store.begin(1, pending()).is_err());
    assert!(old.current(at(0)).is_err());
    assert!(old.reserve(nonce(b"Ag"), at(0), at(0)).is_err());
    assert!(late.checkout(at(0)).is_err());
    late.cache(nonce(b"Aw"), at(0), at(0)).unwrap();
    let mut fresh = store.begin(2, pending()).unwrap();
    assert!(!fresh.checkout(at(0)).unwrap());
    assert!(fresh.reserve(nonce(b"AA"), at(0), at(0)).is_err());
    drop(old);
    store.publish(3).unwrap();
    assert!(store.begin(2, pending()).is_err());
    let mut current = store.begin(3, pending()).unwrap();
    current.reserve(nonce(b"AA"), at(0), at(0)).unwrap();
}

#[test]
fn an_impossible_or_failed_dispatch_cannot_seed_a_later_operation() {
    let store = pool(&limits());
    let mut op = start(&store, pending());
    op.reserve(nonce(b"AA"), at(1), at(2)).unwrap();
    op.current(at(4)).unwrap();
    // A response cannot precede this attempt's last pre-dispatch check.
    op.cache(nonce(b"AQ"), at(3), at(5)).unwrap();
    assert!(!start(&store, pending()).checkout(at(5)).unwrap());
    assert!(op.current(at(3)).is_err());
    op.cache(nonce(b"Ag"), at(6), at(6)).unwrap();
    assert!(!start(&store, pending()).checkout(at(6)).unwrap());
}

#[test]
fn the_response_lifetime_is_independent_of_the_dispatched_value() {
    let store = pool(&limits().with_nonce_lifetime(at(5)).unwrap());
    let mut op = start(&store, pending());
    op.reserve(nonce(b"AA"), at(1), at(2)).unwrap();
    op.current(at(4)).unwrap();
    op.cache(nonce(b"AQ"), at(8), at(9)).unwrap();
    take(&store, pending(), at(10), b"AQ");
}

// A samples the clock, then B inserts while A is waiting for the pool mutex.
#[test]
fn a_concurrent_publication_can_be_newer_than_the_checkout_sample() {
    let store = pool(&limits().with_nonce_lifetime(at(6)).unwrap());
    let publishing = start(&store, pending());
    publishing.cache(nonce(b"AA"), at(5), at(5)).unwrap();
    let mut earlier = start(&store, pending());
    publishing.cache(nonce(b"AQ"), at(8), at(10)).unwrap();
    assert!(earlier.checkout(at(9)).unwrap());
    assert!(earlier.current(at(10)).unwrap() == b"AQ");
    // A session started after publication must still reject a regressing clock.
    assert!(start(&store, pending()).checkout(at(9)).is_err());
    take(&store, pending(), at(10), b"AA");
    assert!(!start(&store, pending()).checkout(at(10)).unwrap());
    assert!(earlier.current(at(13)).is_ok());
    assert!(earlier.current(at(14)).is_err());
}
