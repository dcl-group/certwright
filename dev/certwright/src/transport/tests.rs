//! Content boundaries are independent of any particular HTTP/TLS decoder.

use crate::AdapterError;

use super::{BodyLimits, check_status};

#[test]
fn response_binding_is_unique_even_for_identical_grants() {
    let first = BodyLimits::new(32, Some(14));
    let second = BodyLimits::new(32, Some(14));
    let key = first.key();
    let wrong = second.finish(b"private-marker".to_vec()).unwrap();
    assert!(!format!("{wrong:?}").contains("private-marker"));
    assert_eq!(key.open(wrong), Err(AdapterError::InvalidResponse));
    let key = first.key();
    let right = first.finish(b"private-marker".to_vec()).unwrap();
    assert_eq!(key.open(right).unwrap().as_slice(), b"private-marker");
}

#[test]
fn verified_end_requires_the_exact_length_and_the_actual_grant() {
    for cap in [1_usize, 65_536, 1_048_576] {
        let below = cap.saturating_sub(1);
        let above = cap.checked_add(1).unwrap();
        for len in [below, cap, above] {
            for declared in [None, Some(cap)] {
                let grant = BodyLimits::new(cap, declared);
                assert_eq!(grant.max_bytes(), cap);
                assert_eq!(grant.declared_length(), declared);
                assert_eq!(
                    grant.finish(vec![0; len]).is_ok(),
                    len <= cap && declared.is_none_or(|n| n == len)
                );
            }
        }
        let grant = BodyLimits::new(cap, Some(0));
        assert!(grant.finish(Vec::new()).is_ok());
    }
}

#[test]
fn interim_and_invalid_status_codes_never_create_receipts() {
    for status in 0..=u16::MAX {
        assert_eq!(check_status(status).is_ok(), (200..=599).contains(&status));
    }
}
