//! Reservation arithmetic, design §§8.3 and 10.1. Attempt identity and replay are
//! checked by the containing journal before it touches the counters.

use std::time::{Duration, SystemTime};

use crate::{CollectionBudget, FailureKind, Limits, RecordId};

use super::Credit;

fn grant(bytes: usize, attempts: u32) -> CollectionBudget {
    let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(3))
        .unwrap()
        .with_collection_bytes(bytes)
        .unwrap();
    CollectionBudget::new(
        RecordId::new([1; 16]).unwrap(),
        RecordId::new([2; 16]).unwrap(),
        SystemTime::UNIX_EPOCH,
        attempts,
        &limits,
    )
    .unwrap()
}

#[test]
fn shared_reservations_defer_competitors_and_forfeit_uncertain_consumption() {
    let g = grant(7, 4);
    let mut credit = Credit::default();
    credit.debit(&g, 5).unwrap();
    assert_eq!(credit.remaining(&g), Ok(2));
    assert!(credit.debit(&g, 3).is_err());
    credit.debit(&g, 2).unwrap();
    assert!(matches!(
        credit.remaining(&g),
        Err(FailureKind::Deferred(_))
    ));
    assert!(credit.settle(&g, 5, 6).is_err());
    credit.settle(&g, 5, 3).unwrap();
    assert_eq!(credit.remaining(&g), Ok(2));
    credit.settle(&g, 2, 2).unwrap();
    assert!(credit.settle(&g, 2, 2).is_err());
    credit.debit(&g, 2).unwrap();
    credit.settle(&g, 2, 2).unwrap();
    assert_eq!(credit.remaining(&g), Err(FailureKind::BudgetExhausted));
    assert_eq!(credit.attempts, 3);
}

#[test]
fn a_head_and_a_completed_nonce_get_leave_all_bytes_but_consume_two_attempts() {
    let g = grant(65_536, 2);
    let mut credit = Credit::default();
    credit.debit(&g, 0).unwrap();
    credit.settle(&g, 0, 0).unwrap();
    assert_eq!(credit.remaining(&g), Ok(65_536));
    credit.debit(&g, 65_536).unwrap();
    credit.settle(&g, 65_536, 0).unwrap();
    assert_eq!((credit.spent, credit.held), (0, 0));
    assert_eq!(credit.remaining(&g), Err(FailureKind::BudgetExhausted));
}
