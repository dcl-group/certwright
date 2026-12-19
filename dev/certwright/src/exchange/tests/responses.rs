//! Synthetic status and hold vectors for RFC 8555 §§6.6, 6.7 and 7.1.1, RFC 6585 §4,
//! RFC 9110 §§10.2.3 and 15 and the local header barrier in design §§4.1 and 4.5.

use std::{
    pin::pin,
    sync::atomic::Ordering::SeqCst,
    time::{Duration, SystemTime},
};

use crate::{Certainty, FailureKind, Method, Receipt, RetryStatus, Stage};

use super::{
    COMPLETE, Event, Fixture, Policy, Reply, SECRET, Script, Transaction, delay, drive, poll,
};

use Event::{Acknowledged, Before, Committed};
use Transaction::{BodyLimit, Close, Dispatch, Headers, Refusal, Settle};

#[test]
fn refusal_or_deferral_consumes_the_attempt_without_spending_credit() {
    for (policy, stage, kind) in [
        (Policy::Deny, Stage::Allocated, FailureKind::PolicyDenied),
        (
            Policy::Defer,
            Stage::Allocated,
            FailureKind::Deferred(delay()),
        ),
        (
            Policy::DeferDispatch,
            Stage::Admitted,
            FailureKind::Deferred(delay()),
        ),
        (
            Policy::Exhausted,
            Stage::Admitted,
            FailureKind::BudgetExhausted,
        ),
        (
            Policy::Allowance(0),
            Stage::Admitted,
            FailureKind::BudgetExhausted,
        ),
    ] {
        let f = Fixture::new(Script {
            policy,
            ..Script::default()
        });
        let failure = drive(f.run(Method::Post)).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (kind, stage, Certainty::Unsent)
        );
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(!attempt.dispatched() && !attempt.handed_off() && !attempt.settled);
        assert!(attempt.status.is_none() && attempt.metadata.is_none());
        assert_eq!(
            f.control.count(Before(Close)),
            usize::from(stage == Stage::Allocated)
        );
        assert_eq!(
            f.control.count(Before(Dispatch)),
            usize::from(stage == Stage::Admitted)
        );
        assert_eq!(f.control.count(Event::Fence), 1);
        assert_eq!(f.control.count(Event::Debit), 0);
        assert_eq!(f.control.count(Event::Start), 0);
        f.idle();
    }
}

#[test]
fn coalesced_body_stays_suspended_until_the_head_is_acknowledged() {
    for cut in [Before(Headers), Committed(Headers)] {
        let f = Fixture::new(Script {
            pause: Some(cut),
            reply: Reply::PROBLEM,
            ..Script::default()
        });
        let mut work = pin!(f.run(Method::Get));
        assert!(poll(work.as_mut()).is_pending());
        let prior = f.control.trace();
        for _ in 0..5 {
            assert!(poll(work.as_mut()).is_pending());
            assert_eq!(f.control.trace(), prior);
        }
        assert_eq!(f.control.count(Event::Head), 1);
        assert_eq!(f.control.count(Event::Body), 0);
        assert_eq!(f.control.count(Event::DriverDropped), 0);
        f.control.advance_to(Duration::from_secs(3));
        f.control.release();
        let failure = drive(work).unwrap_err();
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.headers_recorded && a.body_limit_recorded && a.settled);
        assert_eq!(failure.kind, FailureKind::RateLimited);
        assert_eq!(f.control.count(Event::Body), 1);
        assert_eq!(f.control.count(Acknowledged(BodyLimit)), 1);
        assert_eq!(f.control.utc_reads.load(SeqCst), 1);
        let receipt = a.metadata.as_ref().unwrap();
        assert_eq!(receipt.observed_at(), SystemTime::UNIX_EPOCH);
        assert_eq!(
            receipt.advice().earliest(),
            SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(17))
        );
        assert!(
            !format!(
                "{failure:#?} {:#?} {:#?}",
                failure.evidence, failure.problem
            )
            .contains(SECRET)
        );
        f.idle();
    }
}

#[test]
fn body_limit_acknowledgment_precedes_settlement_and_return() {
    for status in [403, 429, 503, 599] {
        let f = Fixture::new(Script {
            pause: Some(Committed(BodyLimit)),
            reply: Reply {
                status,
                bytes: br#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#,
                ..Reply::PROBLEM
            },
            ..Script::default()
        });
        let mut work = pin!(f.run(Method::Get));
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.control.count(Event::Body), 1);
        assert_eq!(f.control.count(Event::DriverDropped), 1);
        assert_eq!(f.control.count(Before(Settle)), 0);
        assert_eq!(
            f.control.count(Event::Hold),
            if matches!(status, 429 | 503) { 2 } else { 1 }
        );
        f.control.release();
        let failure = drive(work).unwrap_err();
        assert_eq!(failure.kind, FailureKind::RateLimited);
        assert!(failure.problem.unwrap().is_rate_limited(status));
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        f.idle();
    }
}

#[test]
fn bad_nonce_subproblems_conflicts_and_malformed_json_do_not_authorize_actions() {
    for (bytes, kind) in [
        (br#"{"type":"urn:ietf:params:acme:error:badNonce","status":403}"#.as_slice(), FailureKind::Acme),
        (br#"{"type":"urn:x","subproblems":[{"type":"urn:ietf:params:acme:error:badNonce"}]}"#, FailureKind::Acme),
        (br#"{"type":"urn:ietf:params:acme:error:badNonce","t\u0079pe":"urn:x"}"#, FailureKind::InvalidResponse),
        (br#"{"type":"urn:x","subproblems":[{"type":"urn:ietf:params:acme:error:rateLimited"}]}"#, FailureKind::Acme),
        (br#"{"type":"urn:ietf:params:acme:error:rateLimited","status":403}"#, FailureKind::Acme),
        (br#"{"type":"urn:ietf:params:acme:error:rateLimited","t\u0079pe":"urn:x"}"#, FailureKind::InvalidResponse),
        (br#"{"type":"urn:ietf:params:acme:error:rateLimited""#, FailureKind::InvalidResponse),
    ] {
        let f = Fixture::new(Script {
            reply: Reply { status: 400, bytes, ..Reply::PROBLEM }, ..Script::default()
        });
        let failure = drive(f.run(Method::Post)).unwrap_err();
        assert_eq!((failure.kind, failure.stage, failure.effect), (kind, Stage::BodyComplete, Certainty::Unknown));
        assert_eq!(failure.problem.is_some(), kind == FailureKind::Acme);
        assert_eq!(f.control.count(Event::Hold), 0);
        assert_eq!(f.control.count(Event::Start), 1);
        assert_eq!(f.control.count(Event::Debit), 1);
        assert_eq!(f.control.count(Event::Write), 1);
        f.idle();
    }
}

#[test]
fn framing_refusal_keeps_only_reliable_evidence_and_never_admits_a_body() {
    for status in [429, 503] {
        for refuse in [false, true] {
            let f = Fixture::new(Script {
                reply: Reply {
                    status,
                    refuse,
                    fields: &[
                        ("content-length", b"2"),
                        ("content-length", b"2"),
                        ("retry-after", b"19"),
                        ("location", b"/private-marker"),
                        ("replay-nonce", b"private-marker"),
                    ],
                    ..Reply::OK
                },
                ..Script::default()
            });
            let failure = drive(f.run(Method::Get)).unwrap_err();
            assert_eq!(
                (failure.kind, failure.stage),
                (FailureKind::InvalidResponse, Stage::Headers)
            );
            let a = failure.evidence.decisive_attempt().unwrap();
            let Some(Receipt::FramingRefused(head)) = &a.metadata else {
                panic!("expected a reliable refusal");
            };
            assert_eq!(head.status(), status);
            assert_eq!(
                head.advice().status(),
                if refuse {
                    RetryStatus::Unavailable
                } else {
                    RetryStatus::Valid
                }
            );
            assert!(a.headers_recorded && a.settled && a.body_bytes.is_none());
            assert_eq!(f.control.count(Event::Hold), 1);
            assert_eq!(f.control.count(Acknowledged(Refusal)), 1);
            assert_eq!(f.control.count(Before(Headers)), 0);
            assert_eq!(f.control.count(Event::Body), 0);
            f.idle();
        }
    }
}

#[test]
fn reliable_holds_survive_unsupported_coding_truncation_and_failed_body_delivery() {
    const HTML: &[(&str, &[u8])] = &[("content-type", b"text/html")];
    const CODED: &[(&str, &[u8])] = &[
        ("content-type", b"application/problem+json"),
        ("content-encoding", b"gzip"),
    ];
    const TRUNCATED: &[(&str, &[u8])] = &[
        ("content-type", b"application/problem+json"),
        ("content-length", b"512"),
    ];
    for status in [429, 503] {
        for (fields, read, fail) in [
            (HTML, false, None),
            (CODED, false, None),
            (TRUNCATED, true, None),
            (Reply::PROBLEM.fields, true, Some(Event::Delivered)),
        ] {
            let f = Fixture::new(Script {
                reply: Reply {
                    status,
                    fields,
                    ..Reply::PROBLEM
                },
                fail,
                ..Script::default()
            });
            let failure = drive(f.run(Method::Get)).unwrap_err();
            let a = failure.evidence.decisive_attempt().unwrap();
            assert_eq!(
                (a.status, a.effect),
                (Some(status), Certainty::NotApplicable)
            );
            assert!(a.headers_recorded && !a.body_limit_recorded && a.settled);
            assert_eq!(a.body_bytes, None);
            assert_eq!(f.control.count(Event::Hold), 1);
            assert_eq!(f.control.count(Event::Body), usize::from(read));
            f.idle();
        }
    }
}

#[test]
fn decoder_error_cannot_manufacture_a_status_or_an_observation() {
    for status in [0, 100, 101, 199, 600] {
        let f = Fixture::new(Script {
            reply: Reply {
                status,
                ..Reply::OK
            },
            ..Script::default()
        });
        let failure = drive(f.run(Method::Get)).unwrap_err();
        let a = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(
            (failure.kind, a.stage),
            (FailureKind::InvalidResponse, Stage::PossibleWrite)
        );
        assert!(a.status.is_none() && a.metadata.is_none() && a.settled);
        assert_eq!(f.control.count(Before(Headers)), 0);
        assert_eq!(f.control.count(Before(Refusal)), 0);
        assert_eq!(f.control.utc_reads.load(SeqCst), 0);
        f.idle();
    }
}

#[test]
fn bodyless_replies_and_redirects_do_not_raise_credit_or_poll_the_driver() {
    for (method, status) in [
        (Method::Head, 200),
        (Method::Head, 204),
        (Method::Head, 304),
        (Method::Get, 204),
        (Method::Get, 304),
        (Method::Get, 307),
    ] {
        let f = Fixture::new(Script {
            reply: Reply {
                status,
                ..Reply::OK
            },
            ..Script::default()
        });
        let failure = drive(f.run(method)).unwrap_err();
        let a = failure.evidence.decisive_attempt().unwrap();
        assert!(a.headers_recorded && a.settled);
        assert_eq!(a.body_bytes, (status != 307).then_some(0));
        assert_eq!(a.effect, Certainty::NotApplicable);
        assert_eq!(f.control.count(Event::Start), 1);
        assert_eq!(f.control.count(Event::Body), 0);
        assert_eq!(f.control.count(Event::DriverDropped), 1);
        if method == Method::Head {
            assert_eq!(f.control.grant.load(SeqCst), 0);
        }
        f.idle();
    }
}

#[test]
fn the_committed_grant_bounds_read_and_settlement_independently_of_the_plan_cap() {
    for allowance in [1, COMPLETE.len(), usize::MAX] {
        let f = Fixture::new(Script {
            policy: Policy::Allowance(allowance),
            ..Script::default()
        });
        let result = drive(f.run(Method::Get));
        if allowance < COMPLETE.len() {
            assert_eq!(result.unwrap_err().kind, FailureKind::InvalidResponse);
        } else {
            assert_eq!(
                result
                    .unwrap()
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .body_bytes,
                Some(COMPLETE.len())
            );
        }
        assert_eq!(f.control.grant.load(SeqCst), allowance.min(65_536));
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        f.idle();
    }
}

#[test]
fn narrow_problem_reads_before_delivery_without_changing_the_debit() {
    // Design §4.3. Apply the smaller of the original grant and the error representation cap.
    const MEDIA: (&str, &[u8]) = ("content-type", b"application/problem+json");
    const FIXED: &[(&str, &[u8])] = &[MEDIA, ("content-length", b"16")];
    const EXCESS: &[(&str, &[u8])] = &[MEDIA, ("content-length", b"17")];
    const STREAM: &[(&str, &[u8])] = &[MEDIA];
    const EXACT: &[u8] = br#"{"type":"urn:x"}"#;
    const LONG: &[u8] = br#"{"type":"urn:x"} "#;
    for status in [403, 429, 503] {
        for (fields, bytes, reads, complete) in [
            (FIXED, EXACT, 1, true),
            (EXCESS, LONG, 0, false),
            (STREAM, EXACT, 1, true),
            (STREAM, LONG, 1, false),
        ] {
            let f = Fixture::new(Script {
                reply: Reply {
                    status,
                    fields,
                    bytes,
                    refuse: false,
                },
                error_limit: Some(16),
                ..Script::default()
            });
            let failure = drive(f.run(Method::Get)).unwrap_err();
            let attempt = failure.evidence.decisive_attempt().unwrap();
            assert!(attempt.headers_recorded && attempt.settled);
            assert_eq!(attempt.body_bytes, complete.then_some(16));
            assert_eq!(failure.problem.is_some(), complete);
            assert_eq!(f.control.count(Event::Body), reads);
            assert_eq!(f.control.count(Event::Hold), usize::from(status != 403));
            assert_eq!(f.control.grant.load(SeqCst), 65_536);
            assert_eq!(f.control.count(Event::Debit), 1);
            f.idle();
        }
    }
    let f = Fixture::new(Script {
        error_limit: Some(1),
        ..Script::default()
    });
    drive(f.run(Method::Get)).unwrap();
    f.idle();
}

#[test]
fn a_stricter_connector_can_keep_delay_evidence_but_never_override_a_discard() {
    // RFC 9112 §6.3 and design §4.5.
    const DELAY: (&str, &[u8]) = ("Retry-After", b"19");
    const VALID: &[(&str, &[u8])] = &[DELAY, ("Location", b"/private-marker")];
    const CONFLICT: &[(&str, &[u8])] = &[DELAY, ("Content-Length", b"2"), ("Content-Length", b"3")];
    for (fields, status) in [
        (VALID, RetryStatus::Valid),
        (CONFLICT, RetryStatus::Unavailable),
    ] {
        let f = Fixture::new(Script {
            reply: Reply {
                status: 429,
                fields,
                ..Reply::PROBLEM
            },
            stricter_adapter: true,
            ..Script::default()
        });
        let failure = drive(f.run(Method::Get)).unwrap_err();
        let attempt = failure.evidence.decisive_attempt().unwrap();
        let Some(Receipt::FramingRefused(head)) = &attempt.metadata else {
            panic!("expected a local refusal");
        };
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        assert!(attempt.headers_recorded && attempt.settled);
        assert_eq!(head.advice().status(), status);
        assert_eq!(
            head.advice().delay(),
            (status == RetryStatus::Valid).then_some(Duration::from_secs(19))
        );
        assert_eq!(f.control.count(Event::Hold), 1);
        assert_eq!(f.control.count(Event::Body), 0);
        assert!(!format!("{failure:#?}").contains(SECRET));
        f.idle();
    }
}

#[test]
fn suppressed_bodies_keep_ownership_until_header_acknowledgment() {
    const OVERSIZE: &[(&str, &[u8])] = &[
        ("Content-Type", b"application/json"),
        ("Content-Length", b"65537"),
    ];
    for (method, status, fields) in [
        (Method::Head, 200, Reply::OK.fields),
        (Method::Head, 204, Reply::OK.fields),
        (Method::Head, 304, Reply::OK.fields),
        (Method::Get, 204, Reply::OK.fields),
        (Method::Get, 304, Reply::OK.fields),
        (Method::Get, 200, OVERSIZE),
    ] {
        for cut in [Before(Headers), Committed(Headers)] {
            let f = Fixture::new(Script {
                pause: Some(cut),
                reply: Reply {
                    status,
                    fields,
                    ..Reply::OK
                },
                ..Script::default()
            });
            let mut work = pin!(f.run(method));
            assert!(poll(work.as_mut()).is_pending());
            assert_eq!(f.control.count(Event::DriverDropped), 0);
            assert_eq!(f.control.count(Event::Body), 0);
            f.control.release();
            let failure = drive(work).unwrap_err();
            let attempt = failure.evidence.decisive_attempt().unwrap();
            assert!(attempt.headers_recorded && attempt.settled);
            assert_eq!(attempt.body_bytes, (fields != OVERSIZE).then_some(0));
            assert_eq!(f.control.count(Event::DriverDropped), 1);
            assert_eq!(f.control.count(Event::Body), 0);
            f.idle();
        }
    }
}

#[test]
fn neither_an_immediate_error_nor_a_partial_write_proves_no_handoff() {
    for point in [Event::Start, Event::Write] {
        let f = Fixture::new(Script {
            fail: Some(point),
            ..Script::default()
        });
        let err = drive(f.run(Method::Post)).unwrap_err();
        let attempt = err.evidence.decisive_attempt().unwrap();
        assert_eq!(err.kind, FailureKind::Transport);
        assert_eq!(err.stage, Stage::PossibleWrite);
        assert_eq!(err.effect, Certainty::Unknown);
        assert!(attempt.handed_off() && attempt.settled);
        assert!(attempt.status.is_none());
        assert_eq!(f.control.count(Event::Debit), 1);
        assert_eq!(f.control.count(Event::Start), 1);
        assert_eq!(
            f.control.count(Event::Write),
            usize::from(point == Event::Write)
        );
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        f.idle();
    }
}

// RFC 8555 §6.5. This fixture simulates a signed POST. The wire signature is covered separately.
pub(super) const REJECTED: Reply = Reply {
    status: 400,
    bytes: br#"{"type":"urn:ietf:params:acme:error:badNonce"}"#,
    ..Reply::PROBLEM
};

#[test]
fn the_rejection_is_a_fact_before_settlement_even_without_a_replacement() {
    for reply in [
        REJECTED,
        Reply {
            bytes: br#"{"type":"urn:ietf:params:acme:error:bad\u004eonce","status":400}"#,
            ..REJECTED
        },
    ] {
        let f = Fixture::new(Script {
            reply,
            ..Script::default()
        });
        let failure = drive(f.run(Method::Post)).unwrap_err();
        assert_eq!(failure.effect, Certainty::Rejected);
        let reason = failure
            .evidence
            .decisive_attempt()
            .unwrap()
            .rejection
            .unwrap();
        assert_eq!(reason.reason, crate::Rejection::BadNonce);
        assert!(reason.acknowledged);
        assert_eq!(f.control.count(Acknowledged(Transaction::Rejected)), 1);
        assert_eq!(failure.kind, FailureKind::Acme);
        assert_eq!(f.control.count(Event::Write), 1);
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        f.idle();
    }
}

#[test]
fn only_an_exact_http_400_on_a_signed_attempt_can_reject_a_nonce() {
    for (method, status) in [
        (Method::Post, 401),
        (Method::Post, 403),
        (Method::Post, 500),
        (Method::Get, 400),
    ] {
        let f = Fixture::new(Script {
            reply: Reply { status, ..REJECTED },
            ..Script::default()
        });
        let failure = drive(f.run(method)).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Acme);
        assert_eq!(
            failure.effect,
            if method == Method::Post {
                Certainty::Unknown
            } else {
                Certainty::NotApplicable
            }
        );
        assert_eq!(f.control.count(Event::Write), 1);
        f.idle();
    }
}

#[test]
fn a_delivered_rejection_survives_a_stop_expiry_or_lost_settlement() {
    for (stop, expiry, fail, kind) in [
        (Some(Event::Delivered), None, None, FailureKind::Cancelled),
        (None, Some(super::EXCHANGE), None, FailureKind::Deadline),
        (None, None, Some(Committed(Settle)), FailureKind::Observer),
    ] {
        let f = Fixture::new(Script {
            reply: REJECTED,
            stop,
            delivery_time: expiry,
            fail,
            ..Script::default()
        });
        let failure = drive(f.run(Method::Post)).unwrap_err();
        assert_eq!(failure.effect, Certainty::Rejected);
        assert_eq!(failure.kind, kind);
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert!(attempt.rejection.unwrap().acknowledged);
        assert_eq!(attempt.settled, fail.is_none());
        assert_eq!(f.control.count(Event::Write), 1);
        assert_eq!(f.control.count(Before(Settle)), 1);
        f.idle();
    }
}
