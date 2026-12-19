//! RFC 8555 §6.5 and design sections 4.1, 5.2 and 5.5. Separate the retry decision,
//! the signing slot and the key reservation. Failure at one boundary cannot skip another.

use std::{pin::pin, time::Duration};

use serde_json::Value;

use crate::{
    AccountRole, Certainty, FailureKind, Method, Rejection, ReleaseKind, Target,
    nonce::{self, Partition},
};

use super::super::poll;
use super::{
    Access, ENDPOINTS, Journal, Log,
    Mark::{Admit, Allocate, Close, Debit, Reject, Release, Reserve, Settle, Sign, Verify, Write},
    Reply, SECOND, Scenario, drive, registration, setup,
};

fn register() -> Access<'static> {
    Access::Register {
        external: None,
        encode: &registration,
    }
}

fn cache_is_empty(h: &Scenario<Journal>, now: Duration) {
    let partition = Partition::Pending(h.claim.fingerprint());
    let mut next = h
        .client
        .nonces
        .begin(h.directory.endpoint_revision(), partition)
        .unwrap();
    assert!(!next.checkout(now).unwrap());
}

fn lookup_request(_: &Value, payload: &Value) {
    // RFC 8555 §7.3.1. The lookup payload has one member on both attempts.
    assert_eq!(payload.as_object().unwrap().len(), 1);
    assert_eq!(payload["onlyReturnExisting"].as_bool(), Some(true));
}

fn account_request(_: &Value, payload: &Value) {
    // The account-bound test POST uses a synthetic empty object with no lookup flag.
    assert_eq!(payload.as_object().unwrap().len(), 0);
}

#[test]
fn lookup_and_account_posts_retry_with_fresh_authority_but_no_pin() {
    // The transport compares the complete JWK or exact KID, the nonce and the dispatched URL.
    for lookup in [true, false] {
        let limits = crate::Limits::new(SECOND, super::OPERATION).unwrap();
        let account = Target::parse("https://ca.example/id", &limits).unwrap();
        let role = if lookup {
            AccountRole::UnlocatedExisting
        } else {
            AccountRole::Active(account.clone())
        };
        let inspect: fn(&Value, &Value) = if lookup {
            lookup_request
        } else {
            account_request
        };
        let h = setup(
            Log {
                external_role: Some(Ok(role)),
                ..Log::default()
            },
            vec![
                Reply::head(200, Some("AA")),
                Reply {
                    inspect: Some(inspect),
                    ..Reply::rejection("AA", Some("AQ"))
                },
                Reply {
                    inspect: Some(inspect),
                    ..Reply::success("AQ", None)
                },
            ],
        );
        let access = if lookup {
            Access::Lookup {
                payload: br#"{"onlyReturnExisting":true}"#,
            }
        } else {
            Access::Account {
                kid: &account,
                payload: b"{}",
            }
        };
        let observed = drive(h.submit(1, 3, access)).unwrap();
        let [first, child, second] = observed.evidence.attempts.as_slice() else {
            panic!("expected two POSTs and their only nonce request");
        };
        assert_eq!(
            (first.method, child.method, second.method),
            (Method::Post, Method::Head, Method::Post)
        );
        assert_eq!(child.parent, Some(first.id));
        assert_eq!(second.retry_of, Some(first.id));
        assert_ne!(first.id, second.id);
        let rejection = first.rejection.unwrap();
        assert_eq!(rejection.reason, Rejection::BadNonce);
        assert!(rejection.acknowledged && second.rejection.is_none());
        assert_eq!(observed.evidence.decisive, Some(second.id));
        let expected = if lookup {
            (Certainty::NotApplicable, Certainty::NotApplicable)
        } else {
            (Certainty::Rejected, Certainty::Confirmed)
        };
        assert_eq!((first.effect, second.effect), expected);
        for attempt in [first, child, second] {
            assert!(attempt.pin.is_none() && attempt.handed_off() && attempt.settled);
        }
        for mark in [Reserve, Release, Close] {
            assert_eq!(h.log.count(mark), 0);
        }
        for mark in [Allocate, Admit, Debit, Settle] {
            assert_eq!(h.log.count(mark), 3);
        }
        for mark in [Sign, Verify, Write] {
            assert_eq!(h.log.count(mark), 2);
        }
        assert_eq!(h.log.count(Reject), 1);
    }
}

#[test]
fn signed_registration_revalidates_its_authority_after_waiting_for_a_slot() {
    // Hold the only slot until a complete signature is waiting. The warm grant avoids
    // accidentally stopping at the unsigned nonce child's earlier slot acquisition.
    for reason in [
        FailureKind::KeyConflict,
        FailureKind::BindingMismatch,
        FailureKind::InvalidResponse,
    ] {
        let h = setup(
            Log {
                nonce_lifetime: Some(SECOND),
                permit_lifetime: Some(SECOND * 3),
                ..Log::default()
            },
            vec![],
        );
        let partition = Partition::Pending(h.claim.fingerprint());
        let pool = h
            .client
            .nonces
            .begin(h.directory.endpoint_revision(), partition)
            .unwrap();
        let grant = nonce::parse([b"AA".as_slice()].into_iter(), h.client.limits())
            .1
            .unwrap();
        pool.cache(grant, Duration::ZERO, Duration::ZERO).unwrap();
        let slot = drive(h.client.slots.acquire()).unwrap();
        let mut attempt = pin!(h.submit(1, 2, register()));
        assert!(poll(attempt.as_mut()).is_pending());
        assert_eq!(h.log.count(Sign), 1);
        assert_eq!(h.log.count(Verify), 1);
        assert_eq!(h.log.count(Debit), 0);
        assert_eq!(h.log.count(Close), 0);
        let mut now = Duration::ZERO;
        match reason {
            FailureKind::KeyConflict => {
                let url = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
                h.registry
                    .isolated
                    .record_confirmation(h.client.scope(), &h.claim, &url)
                    .unwrap();
            }
            FailureKind::BindingMismatch => {
                h.client.install_fixture(ENDPOINTS).unwrap();
            }
            FailureKind::InvalidResponse => {
                now = SECOND;
                h.log.control.advance_to(now);
            }
            other => panic!("missing slot action for {other:?}"),
        }
        drop(slot);
        let failure = drive(attempt).unwrap_err();
        assert_eq!((failure.kind, failure.effect), (reason, Certainty::Unsent));
        let [row] = failure.evidence.attempts.as_slice() else {
            panic!("a stopped signature cannot refill or retry");
        };
        assert!(!row.dispatched() && !row.handed_off());
        assert_eq!(
            row.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Fenced)
        );
        for mark in [Allocate, Reserve, Admit, Sign, Verify, Close, Release] {
            assert_eq!(h.log.count(mark), 1);
        }
        for mark in [Debit, Write, Settle] {
            assert_eq!(h.log.count(mark), 0);
        }
        cache_is_empty(&h, now);
    }
}

#[test]
fn rejection_cleanup_stops_on_cancellation_expiry_or_missing_release_acknowledgment() {
    for reason in [
        FailureKind::Cancelled,
        FailureKind::InvalidResponse,
        FailureKind::Registry,
    ] {
        let h = setup(
            Log {
                failure: (reason == FailureKind::Registry).then_some((Release, 1)),
                nonce_lifetime: Some(SECOND),
                commit_timeout: Some(SECOND * 3),
                pause_after: Some(Reject),
                ..Log::default()
            },
            vec![
                Reply::head(200, Some("AA")),
                Reply::rejection("AA", Some("AQ")),
            ],
        );
        let mut attempt = pin!(h.submit(1, 4, register()));
        assert!(poll(attempt.as_mut()).is_pending());
        assert_eq!(h.log.count(Reject), 1);
        assert_eq!(h.log.count(Settle), 2);
        assert_eq!(h.log.count(Release), 0);
        let mut now = Duration::ZERO;
        match reason {
            FailureKind::Cancelled => h.log.control.cancel(),
            FailureKind::InvalidResponse => {
                now = SECOND;
                h.log.control.advance_to(now);
            }
            other => assert_eq!(other, FailureKind::Registry),
        }
        h.log.control.release();
        let failure = drive(attempt).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (reason, Certainty::Rejected)
        );
        let [row, child] = failure.evidence.attempts.as_slice() else {
            panic!("the retry must stop before another allocation");
        };
        assert_eq!(child.parent, Some(row.id));
        assert_eq!(failure.evidence.decisive, Some(row.id));
        assert!(row.rejection.unwrap().acknowledged && row.settled);
        assert!(row.problem.is_some() && failure.problem.is_some());
        let release = (reason != FailureKind::Registry).then_some(ReleaseKind::Settled);
        assert_eq!(row.pin.as_ref().unwrap().released, release);
        for mark in [Allocate, Admit, Debit, Settle] {
            assert_eq!(h.log.count(mark), 2);
        }
        for mark in [Sign, Verify, Write, Reject, Release] {
            assert_eq!(h.log.count(mark), 1);
        }
        cache_is_empty(&h, now);
    }
}

#[test]
fn cancelling_while_rejection_is_being_recorded_waits_for_the_receipt() {
    // The marker is observable before the acknowledgment arrives. Cancellation cannot turn it
    // into an early settlement or skip the release of the original registration pin.
    let h = setup(
        Log {
            pause_signed_observation: Some(Reject),
            ..Log::default()
        },
        vec![
            Reply::head(200, Some("AA")),
            Reply::rejection("AA", Some("AQ")),
        ],
    );
    let mut attempt = pin!(h.submit(1, 4, register()));
    assert!(poll(attempt.as_mut()).is_pending());
    assert_eq!(h.log.count(Reject), 1);
    h.log.control.cancel();
    assert!(poll(attempt.as_mut()).is_pending());
    assert_eq!(h.log.count(Settle), 1);
    assert_eq!(h.log.count(Release), 0);
    h.log.control.release();
    let failure = drive(attempt).unwrap_err();
    assert_eq!(
        (failure.kind, failure.effect),
        (FailureKind::Cancelled, Certainty::Rejected)
    );
    let first = failure.evidence.decisive_attempt().unwrap();
    assert!(first.rejection.unwrap().acknowledged && first.settled);
    assert_eq!(
        first.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Settled)
    );
    assert_eq!(h.log.count(Settle), 2);
    assert_eq!(h.log.count(Release), 1);
    assert_eq!(h.log.count(Sign), 1);
    assert_eq!(h.log.count(Write), 1);
    assert_eq!(h.log.count(Allocate), 2);
    cache_is_empty(&h, Duration::ZERO);
}
