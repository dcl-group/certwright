//! Public order-wide claims and exclusive badNonce retries (design §§5.2, 7.4 and 10.1).
//!
//! This isolated model opts in to durable acknowledgments to exercise the protocol. It has
//! one trusted order and account, one journal and independent leaf pins. It has no persistent
//! storage. The separate order recovery suite covers process loss.
#![cfg(test)]
#![cfg(feature = "https")]

use certwright::{
    AttemptSummary, Certainty, FailureKind, FinalizeRetry, Method, NonceStatus, OrderOrigin,
    OrderStatus, Purpose, Receipt, Rejection, ReleaseKind, RetryHandoff, Stage,
};

#[path = "finalization/closure.rs"]
mod closure;
#[path = "finalization/journal.rs"]
mod journal;
#[path = "finalization/peer.rs"]
mod peer;
#[expect(
    dead_code,
    reason = "only the signed request helpers are shared with the order and download suite"
)]
#[path = "orders/pki.rs"]
mod pki;
#[path = "finalization/races.rs"]
mod races;

use journal::Claim;
use peer::both;

fn rejected(row: &AttemptSummary, status: NonceStatus, decision: FinalizeRetry) {
    assert_eq!((row.method, row.purpose), (Method::Post, Purpose::Finalize));
    assert!(row.parent.is_none() && row.handed_off() && row.headers_recorded && row.settled);
    assert_eq!(
        (row.status, row.stage, row.effect),
        (Some(400), Stage::BodyComplete, Certainty::Rejected)
    );
    let Some(Receipt::Headers(head)) = &row.metadata else {
        panic!("missing response headers")
    };
    assert_eq!(head.nonce_status(), status);
    assert_eq!(row.rejection.unwrap().reason, Rejection::BadNonce);
    assert!(row.rejection.unwrap().acknowledged);
    assert!(
        row.problem
            .as_ref()
            .unwrap()
            .problem_type()
            .eq("urn:ietf:params:acme:error:badNonce")
    );
    assert_eq!(
        row.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Settled)
    );
    assert_eq!(row.finalize_retry, decision);
}

fn transfer(prior: &AttemptSummary, next: &AttemptSummary) {
    rejected(prior, NonceStatus::Valid, FinalizeRetry::Reserve);
    assert_eq!(prior.retry_handoff, Some(RetryHandoff::Admitted(next.id)));
    assert_eq!(next.retry_of, Some(prior.id));
    assert_ne!(prior.id, next.id);
    let first = prior.pin.as_ref().unwrap();
    let second = next.pin.as_ref().unwrap();
    assert_eq!(first.registry, second.registry);
    assert_ne!(first.id.unwrap(), second.id.unwrap());
}

// RFC 8555 §§6.5 and 7.4. The peer issues Aw on the ready read and BQ only on the 400.
// There is no HEAD between attempts. Only the newly signed successor has an effect.
#[test]
fn one_rejection_transfers_the_exact_submission_to_one_fresh_successor() {
    both(6, Some(6), |p, account, ready, der| {
        p.reject(der, "Aw", Some("BQ"));
        p.accept(der, "BQ");
        let mut op = p.op();
        op.attempt_limit = 2;
        let result = p
            .run(p.client.finalize_csr(&op, account, ready, der))
            .unwrap();
        let [prior, next] = result.evidence.attempts.as_slice() else {
            panic!("expected exactly two POSTs")
        };
        assert_eq!(result.evidence.operation, op.operation);
        assert_eq!(result.evidence.decisive, Some(next.id));
        assert!(prior.retry_of.is_none());
        transfer(prior, next);
        assert_eq!(
            (next.method, next.purpose),
            (Method::Post, Purpose::Finalize)
        );
        assert_eq!(
            (next.status, next.stage, next.effect),
            (Some(200), Stage::Validated, Certainty::Confirmed)
        );
        assert!(next.handed_off() && next.headers_recorded && next.settled);
        assert!(next.parent.is_none() && next.rejection.is_none() && next.problem.is_none());
        assert_eq!(next.finalize_retry, FinalizeRetry::NoReservation);
        assert!(next.retry_handoff.is_none());
        assert_eq!(
            next.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Settled)
        );
        assert_eq!(result.value.status(), &OrderStatus::Processing);
        assert_eq!(result.value.observation().origin(), OrderOrigin::Finalized);
        assert_eq!(result.value.observation().observed_by().attempt(), next.id);
        assert_eq!(p.store.claim(), Claim::Blocked(next.id));
        assert_eq!((p.signatures(), p.store.closes()), (4, 0));
    });
}

// RFC 8555 §6.5, RFC 4648 §5 and design §5.2. A valid field can be a repeated checkout.
// A single remaining credit covers the first POST only, even when a fresh nonce arrives.
#[test]
fn unusable_replacement_or_no_credit_settles_without_a_reservation() {
    for (replacement, status, credits) in [
        (None, NonceStatus::Missing, 2),
        (Some(peer::INVALID), NonceStatus::Invalid, 2),
        (Some("Aw"), NonceStatus::Valid, 2),
        (Some("BQ"), NonceStatus::Valid, 1),
        (Some("Aw"), NonceStatus::Valid, 1),
        (None, NonceStatus::Missing, 1),
    ] {
        both(5, None, |p, account, ready, der| {
            p.reject(der, "Aw", replacement);
            let mut op = p.op();
            op.attempt_limit = credits;
            let failure = p
                .run(p.client.finalize_csr(&op, account, ready, der))
                .unwrap_err();
            let kind = if credits == 1 && replacement == Some("BQ") {
                FailureKind::BudgetExhausted
            } else {
                FailureKind::Acme
            };
            assert_eq!((failure.kind, failure.effect), (kind, Certainty::Rejected));
            let [prior] = failure.evidence.attempts.as_slice() else {
                panic!("unexpected successor or refill")
            };
            rejected(prior, status, FinalizeRetry::NoReservation);
            assert!(prior.retry_handoff.is_none());
            assert_eq!(p.store.claim(), Claim::Closed(prior.id));
            assert_eq!((p.signatures(), p.store.closes()), (3, 0));
        });
    }
}

// Design §5.2. The seventh usable nonce is deliberately granted with credits to spare.
#[test]
fn the_sixth_rejection_cannot_reserve_a_seventh_post() {
    both(10, None, |p, account, ready, der| {
        let nonces = ["Aw", "BA", "BQ", "Bg", "Bw", "CA", "CQ"];
        for [value, next] in nonces.array_windows() {
            p.reject(der, value, Some(next));
        }
        let failure = p
            .run(p.client.finalize_csr(&p.op(), account, ready, der))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::Acme, Certainty::Rejected)
        );
        let rows = &failure.evidence.attempts;
        assert_eq!(rows.len(), 6);
        for [prior, next] in rows.array_windows() {
            transfer(prior, next);
        }
        let last = rows.last().unwrap();
        rejected(last, NonceStatus::Valid, FinalizeRetry::NoReservation);
        assert!(last.retry_handoff.is_none());
        assert_eq!(failure.evidence.decisive, Some(last.id));
        assert_eq!(p.store.claim(), Claim::Closed(last.id));
        assert_eq!((p.signatures(), p.store.closes()), (8, 0));
    });
}

// RFC 8555 §§6.5 and 6.7. A fresh nonce cannot repair the wrong HTTP status, a conflicting
// problem status or a nested type. Without proof the dispatched submission remains blocked.
#[test]
fn the_top_level_problem_and_http_status_must_both_prove_bad_nonce() {
    for (status, body) in [
        (403, r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#),
        (
            400,
            r#"{"type":"urn:ietf:params:acme:error:badNonce","status":403}"#,
        ),
        (
            400,
            r#"{"type":"urn:ietf:params:acme:error:malformed","subproblems":[{"type":"urn:ietf:params:acme:error:badNonce"}]}"#,
        ),
    ] {
        both(5, None, |p, account, ready, der| {
            p.problem(der, status, body);
            let failure = p
                .run(p.client.finalize_csr(&p.op(), account, ready, der))
                .unwrap_err();
            assert_eq!(
                (failure.kind, failure.effect),
                (FailureKind::Acme, Certainty::Unknown)
            );
            let [row] = failure.evidence.attempts.as_slice() else {
                panic!("unproven rejection authorized another exchange")
            };
            assert_eq!(row.status, Some(status));
            assert!(row.settled && row.problem.is_some() && row.rejection.is_none());
            assert_eq!(row.finalize_retry, FinalizeRetry::NoReservation);
            assert!(row.retry_handoff.is_none() && row.pin.as_ref().unwrap().released.is_none());
            assert_eq!(p.store.claim(), Claim::Blocked(row.id));
            assert_eq!((p.signatures(), p.store.closes()), (3, 0));
        });
    }
}

// RFC 8555 §§6.5 and 7.2, design §§4.1 and 5.2. Omit the nonce on a successful read to
// force one cold acquisition. A nonce spent by the first POST cannot be reused later.
#[test]
fn a_nonce_child_spends_a_credit_without_acquiring_the_claim() {
    for (credits, requests) in [(2, 7), (4, 8)] {
        both(requests, None, |p, account, _, der| {
            let ready = p.read(account, "Aw", None);
            p.nonce("BA");
            p.reject(der, "BA", Some("BQ"));
            if credits == 4 {
                // Return the spent initial value, distinct from the second rejected nonce.
                p.reject(der, "BQ", Some("BA"));
            }
            let mut op = p.op();
            op.attempt_limit = credits;
            let failure = p
                .run(p.client.finalize_csr(&op, account, &ready, der))
                .unwrap_err();
            let kind = if credits == 2 {
                FailureKind::BudgetExhausted
            } else {
                FailureKind::Acme
            };
            assert_eq!((failure.kind, failure.effect), (kind, Certainty::Rejected));
            let [parent, child, rest @ ..] = failure.evidence.attempts.as_slice() else {
                panic!("missing nonce acquisition")
            };
            assert_eq!(
                (child.method, child.purpose),
                (Method::Head, Purpose::NewNonce)
            );
            assert_eq!(child.parent, Some(parent.id));
            assert!(child.pin.is_none() && child.retry_of.is_none() && child.settled);
            assert_eq!(child.finalize_retry, FinalizeRetry::NoReservation);
            assert_eq!(child.body_grant, Some(0));
            let last = match (credits, rest) {
                (2, []) => parent,
                (4, [successor]) => {
                    transfer(parent, successor);
                    successor
                }
                _ => panic!("unexpected retry or refill"),
            };
            rejected(last, NonceStatus::Valid, FinalizeRetry::NoReservation);
            assert!(last.retry_handoff.is_none());
            assert_eq!(p.store.claim(), Claim::Closed(last.id));
            assert_eq!(
                (p.signatures(), p.store.closes()),
                (if credits == 2 { 4 } else { 5 }, 0)
            );
        });
    }
}

// Design §5.2. The decisive problem survives even when no successor can be funded.
#[test]
fn a_fresh_unfunded_replacement_has_the_same_diagnostic_for_reads_and_submissions() {
    for finalize in [false, true] {
        both(5, None, |p, account, ready, der| {
            let mut op = p.op();
            op.attempt_limit = 1;
            let failure = if finalize {
                p.reject(der, "Aw", Some("BQ"));
                p.run(p.client.finalize_csr(&op, account, ready, der))
                    .unwrap_err()
            } else {
                p.reject_read();
                p.run(
                    p.client
                        .read_order(&op, account, ready.observation().reference()),
                )
                .unwrap_err()
            };
            let [only] = failure.evidence.attempts.as_slice() else {
                panic!("unexpected refill or retry")
            };
            assert!(only.handed_off() && only.settled);
            assert_eq!(only.rejection.unwrap().reason, Rejection::BadNonce);
            assert!(only.rejection.unwrap().acknowledged);
            assert_eq!(only.finalize_retry, FinalizeRetry::NoReservation);
            assert!(only.retry_handoff.is_none());
            assert_eq!(only.status, Some(400));
            assert!(only.problem.is_some() && failure.problem.is_some());
            assert_eq!(
                failure.effect,
                if finalize {
                    Certainty::Rejected
                } else {
                    Certainty::NotApplicable
                }
            );
            assert_eq!(failure.kind, FailureKind::BudgetExhausted);
            assert_eq!(p.signatures(), 3);
        });
    }
}
