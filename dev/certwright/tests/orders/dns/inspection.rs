//! RFC 8555 §§6.3, 6.7, 7.1.3–7.1.6 and 7.5. Diagnose a terminal order without
//! converting any of the issuer's observations into a permission to act.

use std::{
    collections::BTreeSet,
    sync::{Arc, atomic::Ordering::Relaxed},
};

use certwright::{
    AdapterError, AuthorizationObservation, AuthorizationStatus, Certainty, ChallengeStatus,
    FailureKind, Method, ObservationId, OrderOrigin, OrderStatus, Purpose, Stage,
    ValidationProblemKind,
};

use super::{APEX, ECHO, ORDER, ORDINARY, Reply, STAR, WILDCARD, both, local, masked, post};
use crate::{
    Bound, CREATE, EXPIRY, FINALIZE, NEW_ORDER, OrderSnapshot, Peer,
    peer::{Stop, cold},
    pki::{NAMES, leaf, payload, signed},
};

// RFC 8555 §§7.1.4 and 8.2. Only a terminal challenge carries this synthetic refusal.
fn rejected(p: &Peer) -> String {
    let dns = STAR.challenge_body(p, "invalid");
    let with_error = dns.strip_suffix('}').unwrap().to_owned()
        + r#","error":{"type":"urn:ietf:params:acme:error:incorrectResponse","detail":"remote-reason"}}"#;
    STAR.authorization_body(p, "invalid", &with_error)
}

fn inspect(
    p: &Peer,
    account: &Bound<'_>,
    order: &OrderSnapshot,
    choice: super::Choice,
    body: &str,
    (input, output): (&str, &'static str),
) -> AuthorizationObservation {
    p.queue(p.kid(
        choice.authorization,
        input,
        "",
        &Reply::json(200, body).nonce(output),
    ));
    let member = choice.member(p, order);
    let response = p
        .run(p.client.inspect_authorization(&p.op(), account, member))
        .unwrap();
    let row = post(
        &response.evidence,
        Purpose::ReadAuthorization,
        200,
        Certainty::NotApplicable,
    );
    assert_eq!(row.stage, Stage::Validated);
    assert_eq!(row.body_bytes, Some(body.len()));
    assert!(row.problem.is_none() && row.rejection.is_none());
    let saved = row.issuance.authorization().unwrap();
    let facts = response.value;
    assert_eq!(facts.creation(), order.reference().intent().creation());
    assert_eq!(
        facts.observed_by(),
        ObservationId::new(response.evidence.journal.unwrap(), row.id)
    );
    assert_eq!(facts.observed_by(), saved.observed_by());
    assert_eq!(facts.status(), saved.status());
    assert_eq!(facts.name(), saved.name());
    assert_eq!(facts.url(), member.url());
    assert!(facts.name().base().eq("leaf.test"));
    assert_eq!(facts.name().is_wildcard(), choice.wildcard);
    masked(&facts);
    facts
}

// Both names are still pending in the cache. Only the wildcard failed. Each read is
// separately charged, but the application can account for the failed identifier once.
#[test]
fn an_invalid_order_identifies_one_failed_name_across_repeated_inspections() {
    both(11, &[3, 5], |p, account| {
        let start = p.profiled_order(account, "pending");
        let apex = ORDINARY.observe(p, account, &start, "pending", ("BA", "BQ"));
        let wildcard = STAR.observe(p, account, &start, "pending", ("BQ", "Bg"));
        let reply = p.order("invalid", ECHO);
        p.queue(p.kid(ORDER, "Bg", "", &Reply::json(200, &reply).nonce("Bw")));
        let latest = p
            .run(p.client.read_order(&p.op(), account, start.reference()))
            .unwrap();
        p.check_order(&latest, OrderOrigin::Read);
        let order = &latest.value;
        assert_eq!(order.status(), &OrderStatus::Invalid);
        assert!(order.error().is_none());
        for old in [&apex, &wildcard] {
            assert_eq!(old.status(), &AuthorizationStatus::Pending);
            let stale = p
                .run(
                    p.client
                        .inspect_authorization(&p.op(), account, old.reference()),
                )
                .unwrap_err();
            local(
                &stale,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
            let stale = p
                .run(
                    p.client
                        .read_challenge(&p.op(), account, old.challenge().unwrap()),
                )
                .unwrap_err();
            local(
                &stale,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        }
        let valid = ORDINARY.authorization_body(p, "valid", &ORDINARY.challenge_body(p, "valid"));
        let ordinary = inspect(p, account, order, ORDINARY, &valid, ("Bw", "CA"));
        assert_eq!(ordinary.status(), &AuthorizationStatus::Valid);
        assert!(ordinary.expires().unwrap() > ordinary.observed_at());
        let first = inspect(p, account, order, STAR, &rejected(p), ("CA", "CQ"));
        let second = inspect(p, account, order, STAR, &rejected(p), ("CQ", "Cg"));
        assert_ne!(first.observed_by(), second.observed_by());
        let mut failed = BTreeSet::new();
        for facts in [&ordinary, &first, &second] {
            if facts.status() == &AuthorizationStatus::Invalid {
                let [challenge] = facts.challenges() else {
                    panic!("expected one challenge")
                };
                assert_eq!(challenge.status(), &ChallengeStatus::Invalid);
                assert_eq!(challenge.challenge_type(), "dns-01");
                let problem = challenge.error().unwrap();
                assert_eq!(
                    problem.validation_kind(),
                    ValidationProblemKind::IncorrectResponse
                );
                assert!(problem.detail().is_some_and(|s| s == "remote-reason"));
                masked(challenge);
                masked(problem);
                failed.insert(facts.name().clone());
            }
        }
        assert_eq!(failed.len(), 1);
        assert!(failed.contains(wildcard.observation().name()));
        for member in order.authorizations() {
            let denied = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap_err();
            local(
                &denied,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        }
        assert!(order.ready().is_none() && order.certificate().is_none());
    });
}

// RFC 8555 §§6.7 and 7.1.6. Expiry is evidence, distinct from a DNS validation failure.
#[test]
fn a_caa_problem_and_an_expired_member_remain_distinct_after_order_expiry() {
    both(8, &[3, 5], |p, account| {
        let initial = p.created(account, "ready");
        let body = p.order(
            "invalid",
            r#","error":{"type":"urn:ietf:params:acme:error:caa"}"#,
        );
        p.nonce("BA");
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &body).nonce("BQ")));
        let current = p
            .run(p.client.read_order(&p.op(), account, initial.reference()))
            .unwrap()
            .value;
        assert_eq!(
            current.error().unwrap().validation_kind(),
            ValidationProblemKind::Caa
        );
        p.utc.store(EXPIRY, Relaxed);
        let prior = ORDINARY
            .authorization_body(p, "expired", &ORDINARY.challenge_body(p, "valid"))
            .replace("2030-01-03T00:00:00Z", "2030-01-01T12:00:00Z");
        let observed = inspect(p, account, &current, ORDINARY, &prior, ("BQ", "Bg"));
        assert_eq!(observed.status(), &AuthorizationStatus::Expired);
        assert!(observed.expires().unwrap() < observed.observed_at());
        assert!(
            observed
                .challenges()
                .iter()
                .all(|challenge| challenge.error().is_none())
        );
        assert!(initial.ready().is_none() && current.ready().is_none());
    });
}

#[test]
fn inspection_requires_a_current_invalid_parent_and_the_original_account() {
    for status in ["pending", "ready", "processing", "valid", "other"] {
        both(5, &[3, 5], |p, account| {
            let order = p.created(account, status);
            let before = p.identities();
            let error = p
                .run(
                    p.client
                        .inspect_authorization(&p.op(), account, STAR.member(p, &order)),
                )
                .unwrap_err();
            local(
                &error,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
            assert_eq!(before, p.identities());
        });
    }
    both(5, &[3, 5], |p, account| {
        let order = p.created(account, "invalid");
        let member = STAR.member(p, &order);
        both(3, &[3], |other, foreign| {
            let before = other.identities();
            let err = other
                .run(
                    other
                        .client
                        .inspect_authorization(&other.op(), foreign, member),
                )
                .unwrap_err();
            local(&err, FailureKind::BindingMismatch, Certainty::NotApplicable);
            assert_eq!(before, other.identities());
        });
        p.inventory.retire(p.client.scope(), &p.claim).unwrap();
        let err = p
            .run(p.client.inspect_authorization(&p.op(), account, member))
            .unwrap_err();
        local(&err, FailureKind::KeyConflict, Certainty::NotApplicable);
    });
}

// The name bound to a known member cannot switch even to another requested identifier.
#[test]
fn a_conflicting_name_or_location_cannot_supply_a_failure_for_the_wrong_name() {
    for change in ["wildcard", "name", "location", "malformed"] {
        both(8, &[3, 5], |p, account| {
            let order = p.profiled_order(account, "pending");
            STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
            let body = p.order("invalid", ECHO);
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &body).nonce("Bg")));
            let current = p
                .run(p.client.read_order(&p.op(), account, order.reference()))
                .unwrap()
                .value;
            let response = match change {
                "wildcard" => rejected(p).replace(r#""wildcard":true"#, r#""wildcard":false"#),
                "name" => rejected(p).replace("LEAF.TEST", "other.test"),
                "malformed" => "{}".to_owned(),
                _ => rejected(p),
            };
            let mut reply = Reply::json(200, &response);
            if change == "location" {
                reply = reply.field("Location", APEX);
            }
            p.queue(p.kid(WILDCARD, "Bg", "", &reply));
            let bad = p
                .run(
                    p.client
                        .inspect_authorization(&p.op(), account, STAR.member(p, &current)),
                )
                .unwrap_err();
            let kind = if change == "malformed" {
                FailureKind::InvalidResponse
            } else {
                FailureKind::BindingMismatch
            };
            assert_eq!((bad.kind, bad.stage), (kind, Stage::BodyComplete));
            let row = post(
                &bad.evidence,
                Purpose::ReadAuthorization,
                200,
                Certainty::NotApplicable,
            );
            assert!(row.issuance.authorization().is_none());
        });
    }
}

// RFC 8555 §§6.7 and 7.1.6. The server may have removed the member already.
#[test]
fn an_unavailable_member_costs_one_signed_read_and_proves_no_validation_result() {
    for (status, kind) in [(404, FailureKind::Acme), (503, FailureKind::Unavailable)] {
        both(7, &[3, 5], |p, account| {
            let order = p.created(account, "invalid");
            p.nonce("BA");
            let reply = Reply::problem(
                status,
                r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#,
            )
            .field("Retry-After", "30");
            p.queue(p.kid(APEX, "BA", "", &reply));
            let failure = p
                .run(
                    p.client
                        .inspect_authorization(&p.op(), account, ORDINARY.member(p, &order)),
                )
                .unwrap_err();
            assert_eq!(failure.kind, kind);
            cold(&failure.evidence);
            let row = post(
                &failure.evidence,
                Purpose::ReadAuthorization,
                status,
                Certainty::NotApplicable,
            );
            assert!(row.problem.is_some() && row.issuance.authorization().is_none());
        });
    }
}

#[test]
fn an_interrupted_inspection_preserves_the_debit_without_reading_the_body() {
    for lose_ack in [false, true] {
        both(6, &[3, 5], |p, account| {
            let order = p.profiled_order(account, "invalid");
            let stop = Arc::new(Stop::default());
            let signal = Arc::clone(&stop);
            p.after_head(Method::Post, move || {
                if lose_ack {
                    Err(AdapterError::Failed)
                } else {
                    signal.0.store(true, Relaxed);
                    Ok(())
                }
            });
            p.queue(p.kid(WILDCARD, "BA", "", &Reply::json(200, &rejected(p))));
            let mut op = p.op();
            op.cancellation = stop.as_ref();
            let failure = p
                .run(
                    p.client
                        .inspect_authorization(&op, account, STAR.member(p, &order)),
                )
                .unwrap_err();
            let expected = if lose_ack {
                FailureKind::Observer
            } else {
                FailureKind::Cancelled
            };
            assert_eq!(
                (failure.kind, failure.stage, failure.effect),
                (expected, Stage::Headers, Certainty::NotApplicable)
            );
            let [row] = failure.evidence.attempts.as_slice() else {
                panic!("expected one inspection")
            };
            assert!(row.dispatched() && row.handed_off() && row.settled);
            assert_eq!(row.headers_recorded, !lose_ack);
            assert!(row.body_bytes.is_none() && row.issuance.authorization().is_none());
        });
    }
}

// The same account can have a second ready order with a shared authorization.
// A diagnostic success cannot authorize submission on that order (design §7.2).
#[test]
fn inspecting_a_shared_valid_member_cannot_authorize_finalization() {
    shared_member("valid", |p| ORDINARY.challenge_body(p, "valid"), false);
}

fn ambiguous(p: &Peer) -> String {
    let first = ORDINARY.challenge_body(p, "processing");
    let second = ORDINARY
        .challenge_body(p, "invalid")
        .replace("/dns/", "/other/");
    format!("{first},{second}")
}

// RFC 8555 §§7.1.6 and 8.2, erratum 5732. A processing problem does not prove
// failure. Neither does an invalid challenge that cannot be uniquely identified.
#[test]
fn a_fresh_active_read_can_resolve_an_ambiguous_inspection() {
    shared_member(
        "pending",
        |p| ORDINARY.challenge_body(p, "processing"),
        false,
    );
    shared_member("pending", ambiguous, false);
    shared_member(
        "pending",
        |p| {
            ORDINARY
                .challenge_body(p, "invalid")
                .replace(ORDINARY.challenge, "/unused")
        },
        false,
    );
}

#[test]
fn a_fresh_active_read_cannot_erase_a_proven_failure() {
    shared_member("pending", |p| ORDINARY.challenge_body(p, "invalid"), true);
    shared_member("invalid", ambiguous, true);
}

fn shared_member(status: &str, challenges: impl Fn(&Peer) -> String, terminal: bool) {
    const SUBMIT: &str = "/issue/next";
    let (requests, effects, denial): (_, &[usize], _) = if terminal {
        (8, &[3, 5, 7], FailureKind::BindingMismatch)
    } else {
        (9, &[3, 5, 7, 9], FailureKind::PolicyDenied)
    };
    both(requests, effects, |p, account| {
        let prior = p.profiled_order(account, "invalid");
        let body = ORDINARY.authorization_body(p, status, &challenges(p));
        let facts = inspect(p, account, &prior, ORDINARY, &body, ("BA", "BQ"));
        assert_eq!(facts.status().as_str(), status);
        let next_order = |status| {
            p.order(status, "")
                .replace(WILDCARD, "/authz/next")
                .replace(FINALIZE, SUBMIT)
        };
        let body = next_order("ready");
        let next = Reply::json(201, &body)
            .field("Location", "/order/next")
            .nonce("Bg");
        p.queue(p.kid(NEW_ORDER, "BQ", CREATE, &next).effect());
        let active = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap()
            .value;
        let ready = active.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        let denied = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        local(&denied, denial, Certainty::Unsent);
        let live = ORDINARY.observe(p, account, &active, "valid", ("Bg", "Bw"));
        assert_ne!(live.observation().creation(), facts.creation());
        assert_eq!(live.observation().url(), facts.url());
        assert_eq!(prior.status(), &OrderStatus::Invalid);
        if terminal {
            let denied = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            local(&denied, denial, Certainty::Unsent);
            return;
        }
        let processing = next_order("processing");
        let reply = Reply::json(200, &processing);
        p.queue(p.kid(SUBMIT, "Bw", &payload(&der), &reply).effect());
        let accepted = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap();
        assert_eq!(accepted.value.status(), &OrderStatus::Processing);
    });
}

// RFC 8555 §§7.1.4 and 7.5. Inspection needs no approved challenge route,
// even if an active read would have to check that exact DNS-01 target.
#[test]
fn inspection_never_selects_a_pending_challenge_or_follows_its_target() {
    both(7, &[3, 5], |p, account| {
        let order = p.profiled_order(account, "invalid");
        let body = STAR.authorization_body(
            p,
            "pending",
            r#"{"type":"http-01","status":"pending","url":"https://other.invalid/private-target"}"#,
        );
        let observed = inspect(p, account, &order, STAR, &body, ("BA", "BQ"));
        assert_eq!(observed.status(), &AuthorizationStatus::Pending);
        let [challenge] = observed.challenges() else {
            panic!("expected one challenge")
        };
        assert_eq!(challenge.status(), &ChallengeStatus::Pending);
        assert!(challenge.error().is_none());
        let dns = STAR
            .challenge_body(p, "pending")
            .replace(&p.url(STAR.challenge), "https://other.invalid/dns");
        let body = STAR.authorization_body(p, "pending", &dns);
        let observed = inspect(p, account, &order, STAR, &body, ("BQ", "Bg"));
        let [challenge] = observed.challenges() else {
            panic!("expected one DNS-01 challenge")
        };
        assert_eq!(challenge.challenge_type(), "dns-01");
        assert_eq!(challenge.status(), &ChallengeStatus::Pending);
        assert_eq!(p.debits.get(), 7);
    });
}
