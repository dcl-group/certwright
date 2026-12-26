//! Exact signed submission, refusal-specific decisions and order-wide fencing (design §7.4).

use certwright::{
    BindingConflict, Certainty, FailureKind, OrderOrigin, OrderStatus, Purpose, ReadyOrder,
    Rejection, ReleaseKind, Stage,
};
use certwright_mock::Barrier;

use super::{
    Bound, CERTIFICATE, FINALIZE, ORDER, Peer, Reply, both, cold,
    peer::{delay, local},
    pki::{NAMES, leaf, payload, signed},
    post,
};

// Design §§5.5 and 10.1. A fresh operation and a new leaf pin cannot bypass the order fence.
fn fenced(p: &Peer, account: &Bound<'_>, ready: &ReadyOrder, der: &[u8]) {
    let refused = p
        .run(p.client.finalize_csr(&p.op(), account, ready, der))
        .unwrap_err();
    assert_eq!(
        (refused.kind, refused.stage, refused.effect),
        (
            FailureKind::PolicyDenied,
            Stage::Allocated,
            Certainty::Unsent
        )
    );
    let [row] = &refused.evidence.attempts[..] else {
        panic!("expected just the refused parent")
    };
    assert_eq!(row.purpose, Purpose::Finalize);
    assert!(!row.dispatched() && row.metadata.is_none() && row.status.is_none());
    let pin = row.pin.as_ref().unwrap();
    assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Fenced));
}

// RFC 8555 §§7.1.3 and 7.4. The order arrives ready with two unread authorizations.
// The peer expects the nonce and original CSR next, without either authorization read.
#[test]
fn the_original_signed_csr_can_yield_processing_or_immediate_issuance() {
    for status in ["processing", "valid"] {
        both(
            if status == "processing" { 8 } else { 7 },
            &[3, 5, 7],
            |p, account| {
                let created = p.created(account, "ready");
                assert_eq!(created.authorizations().len(), 2);
                let ready = created.ready().unwrap();
                let key = leaf();
                let der = signed(&key, NAMES);
                let body = p.order(status, "");
                p.nonce("BA");
                let reply = Reply::json(200, &body)
                    .field("Location", ORDER)
                    .field("Retry-After", "0")
                    .nonce("BQ");
                p.queue(p.kid(FINALIZE, "BA", &payload(&der), &reply).effect());
                let submitted = p
                    .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                    .unwrap();
                cold(&submitted.evidence);
                p.check_order(&submitted, OrderOrigin::Finalized);
                let row = submitted.evidence.decisive_attempt().unwrap();
                assert_eq!(row.pin.as_ref().unwrap().registry, p.claim.registry());
                delay(row, 0);
                assert!(created.ready().is_none() && submitted.value.ready().is_none());
                let stale = p
                    .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                    .unwrap_err();
                local(&stale, FailureKind::BindingMismatch, Certainty::Unsent);

                let issued = if status == "processing" {
                    assert_eq!(submitted.value.status(), &OrderStatus::Processing);
                    assert!(submitted.value.certificate().is_none());
                    p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &p.order("valid", ""))));
                    let read = p
                        .run(
                            p.client
                                .read_order(&p.op(), account, submitted.value.reference()),
                        )
                        .unwrap();
                    p.check_order(&read, OrderOrigin::Read);
                    assert_eq!(read.evidence.attempts.len(), 1);
                    read.value
                } else {
                    submitted.value
                };
                assert_eq!(issued.status(), &OrderStatus::Valid);
                assert!(!issued.observation().requires_reconciliation());
                assert!(
                    issued
                        .certificate()
                        .unwrap()
                        .url()
                        .as_str()
                        .eq(&p.url(CERTIFICATE))
                );
                assert_eq!(
                    issued.reference().intent().creation(),
                    created.observation().observed_by()
                );
            },
        );
    }
}

// RFC 8555 §§7.1.3, 7.1.6 and 7.4. A refused download route does not
// disprove the first CSR submission or grant a second submission.
#[test]
fn a_denied_certificate_route_preserves_issuance_after_submission() {
    both(7, &[3, 5, 7], |p, account| {
        let created = p.created(account, "ready");
        let held = created.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        let body = p
            .order("valid", "")
            .replace(&p.url(CERTIFICATE), &p.denied_certificate());
        p.nonce("BA");
        p.queue(
            p.kid(FINALIZE, "BA", &payload(&der), &Reply::json(200, &body))
                .effect(),
        );
        let failure = p
            .run(p.client.finalize_csr(&p.op(), account, &held, &der))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::PolicyDenied,
                Stage::BodyComplete,
                Certainty::Unknown
            )
        );
        let row = post(
            &failure.evidence,
            Purpose::Finalize,
            200,
            Certainty::Unknown,
        );
        assert_eq!(
            row.issuance.superseded_order().unwrap().status(),
            &OrderStatus::Valid
        );
        assert!(row.issuance.order().is_none() && row.issuance.binding_conflict().is_none());
        assert!(created.ready().is_none());
        let prior = (p.identities(), p.signatures());
        let stopped = p
            .run(p.client.finalize_csr(&p.op(), account, &held, &der))
            .unwrap_err();
        local(&stopped, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!((p.identities(), p.signatures()), prior);
    });
}

// Design §§4.1 and 5.5. The single credit pays only for the HEAD. A new approved operation
// must obtain both a new exclusion witness and another nonce before the one actual submission.
#[test]
fn exhausting_the_budget_on_a_nonce_closes_only_the_unsent_owner() {
    both(8, &[3, 5, 8], |p, account| {
        let ready = p.created(account, "ready").ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        p.nonce("BA");
        let mut op = p.op();
        op.attempt_limit = 1;
        let failed = p
            .run(p.client.finalize_csr(&op, account, &ready, &der))
            .unwrap_err();
        cold(&failed.evidence);
        assert_eq!(
            (failed.kind, failed.stage, failed.effect),
            (
                FailureKind::BudgetExhausted,
                Stage::Admitted,
                Certainty::Unsent
            )
        );
        let parent = failed.evidence.decisive_attempt().unwrap();
        assert_eq!(parent.purpose, Purpose::Finalize);
        let pin = parent.pin.as_ref().unwrap();
        assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Fenced));

        p.nonce("BQ");
        let body = p.order("processing", "");
        p.queue(
            p.kid(FINALIZE, "BQ", &payload(&der), &Reply::json(200, &body))
                .effect(),
        );
        let next = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap();
        cold(&next.evidence);
        p.check_order(&next, OrderOrigin::Finalized);
        assert_ne!(next.evidence.operation, op.operation);
        assert_ne!(next.evidence.attempts[0].pin.as_ref().unwrap().id, pin.id);
    });
}

// RFC 8555 §7.4 and design §7.4. HTTP 400 for badCSR is a local classification rule.
#[test]
fn a_definitive_refusal_requires_a_new_ready_read_and_specific_csr_approval() {
    for (status, problem, reason) in [
        (403, "orderNotReady", Rejection::OrderNotReady),
        (400, "badCSR", Rejection::BadCsr),
    ] {
        both(10, &[3, 5, 10], |p, account| {
            let order = p.created(account, "ready");
            let original = order.ready().unwrap();
            let key = leaf();
            let der = signed(&key, NAMES);
            let amended = signed(&key, &["leaf.test", "*.leaf.test"]);
            assert!(der != amended);
            p.nonce("BA");
            let kind = format!("urn:ietf:params:acme:error:{problem}");
            let body = format!(r#"{{"type":"{kind}","status":{status},"detail":"remote-reason"}}"#);
            let reply = Reply::problem(status, &body).nonce("BQ");
            p.queue(p.kid(FINALIZE, "BA", &payload(&der), &reply));
            let refused = p
                .run(p.client.finalize_csr(&p.op(), account, &original, &der))
                .unwrap_err();
            let row = post(
                &refused.evidence,
                Purpose::Finalize,
                status,
                Certainty::Rejected,
            );
            assert_eq!(
                (refused.kind, refused.effect, refused.stage),
                (FailureKind::Acme, Certainty::Rejected, Stage::BodyComplete)
            );
            assert_eq!(row.rejection.unwrap().reason, reason);
            assert!(row.rejection.unwrap().acknowledged);
            assert!(refused.problem.as_ref().unwrap().problem_type().eq(&kind));
            fenced(p, account, &original, &der);

            p.nonce("Bg");
            let fresh = p.order("ready", "");
            p.queue(p.kid(ORDER, "Bg", "", &Reply::json(200, &fresh).nonce("Bw")));
            let read = p
                .run(p.client.read_order(&p.op(), account, order.reference()))
                .unwrap();
            cold(&read.evidence);
            p.check_order(&read, OrderOrigin::Read);
            let ready = read.value.ready().unwrap();
            assert!(ready.observation().revision() > original.observation().revision());
            let stale = p
                .run(p.client.finalize_csr(&p.op(), account, &original, &der))
                .unwrap_err();
            local(&stale, FailureKind::BindingMismatch, Certainty::Unsent);

            let approved = if reason == Rejection::OrderNotReady {
                // Even a new signature over the same names with the same key changes the CSR.
                fenced(p, account, &ready, &amended);
                &der
            } else {
                let wrong = signed(&key, &["leaf.test"]);
                let invalid = p
                    .run(p.client.finalize_csr(&p.op(), account, &ready, &wrong))
                    .unwrap_err();
                local(&invalid, FailureKind::InvalidInput, Certainty::Unsent);
                &amended
            };
            let issued = p.order("valid", "");
            p.queue(
                p.kid(
                    FINALIZE,
                    "Bw",
                    &payload(approved),
                    &Reply::json(200, &issued),
                )
                .effect(),
            );
            let accepted = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, approved))
                .unwrap();
            p.check_order(&accepted, OrderOrigin::Finalized);
            assert_eq!(accepted.evidence.attempts.len(), 1);
            let next = accepted.evidence.decisive_attempt().unwrap();
            assert_ne!(next.pin.as_ref().unwrap().id, row.pin.as_ref().unwrap().id);
            assert_ne!(accepted.evidence.operation, refused.evidence.operation);
            assert_eq!(accepted.value.status(), &OrderStatus::Valid);
        });
    }
}

// RFC 8555 §6.5 and design §5.2. Volatile acknowledgment never authorizes a successor.
#[test]
fn a_fresh_bad_nonce_replacement_does_not_trigger_a_volatile_retry() {
    both(7, &[3, 5], |p, account| {
        let ready = p.created(account, "ready").ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        p.nonce("BA");
        let reply =
            Reply::problem(400, r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#).nonce("BQ");
        p.queue(p.kid(FINALIZE, "BA", &payload(&der), &reply));
        let refused = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        cold(&refused.evidence);
        let row = post(
            &refused.evidence,
            Purpose::Finalize,
            400,
            Certainty::Rejected,
        );
        assert_eq!(row.rejection.unwrap().reason, Rejection::BadNonce);
        assert!(row.rejection.unwrap().acknowledged);
        assert_eq!(refused.kind, FailureKind::Acme);
    });
}

// Design §10.3. A read may still report ready while the original request is taking effect.
// Keep the original pin unresolved. Neither identical nor different input may be resubmitted.
#[test]
fn an_unknown_submission_survives_a_fresh_ready_observation() {
    for cut in [Some(Barrier::AfterHead), Some(Barrier::AfterBody(9)), None] {
        both(9, &[3, 5, 7], |p, account| {
            let order = p.created(account, "ready");
            let ready = order.ready().unwrap();
            let key = leaf();
            let der = signed(&key, NAMES);
            let body = if cut.is_some() {
                p.order("processing", "")
            } else {
                "{".to_owned()
            };
            p.nonce("BA");
            let reply = Reply::json(200, &body)
                .field("Retry-After", "45")
                .nonce("BQ");
            let step = p.kid(FINALIZE, "BA", &payload(&der), &reply).effect();
            p.queue(if let Some(at) = cut {
                step.disconnect_at(at).unwrap()
            } else {
                step
            });
            let failed = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            let row = post(&failed.evidence, Purpose::Finalize, 200, Certainty::Unknown);
            assert_eq!(
                (failed.kind, failed.effect),
                (FailureKind::InvalidResponse, Certainty::Unknown)
            );
            assert_eq!(
                failed.stage,
                if cut.is_some() {
                    Stage::Headers
                } else {
                    Stage::BodyComplete
                }
            );
            assert_eq!(row.body_bytes, cut.is_none().then_some(body.len()));
            assert!(row.rejection.is_none() && failed.evidence.provisional_order.is_none());
            delay(row, 45);
            fenced(p, account, &ready, &der);

            p.nonce("Bg");
            p.queue(p.kid(
                ORDER,
                "Bg",
                "",
                &Reply::json(200, &p.order("ready", "")).nonce("Bw"),
            ));
            let read = p
                .run(p.client.read_order(&p.op(), account, order.reference()))
                .unwrap();
            cold(&read.evidence);
            p.check_order(&read, OrderOrigin::Read);
            let newer = read.value.ready().unwrap();
            assert!(newer.observation().revision() > ready.observation().revision());
            fenced(p, account, &newer, &der);
            let other = leaf();
            fenced(p, account, &newer, &signed(&other, NAMES));
        });
    }
}

// RFC 8555 §§7.1.3 and 7.4. A changed identity after submission cannot prove rejection.
#[test]
fn contradictory_finalization_quarantines_the_order_without_releasing_its_pin() {
    both(7, &[3, 5, 7], |p, account| {
        let order = p.created(account, "ready");
        let ready = order.ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        p.nonce("BA");
        let body = p.order("valid", "").replace("LEAF.TEST", "other.test");
        p.queue(
            p.kid(FINALIZE, "BA", &payload(&der), &Reply::json(200, &body))
                .effect(),
        );
        let failed = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        let row = post(&failed.evidence, Purpose::Finalize, 200, Certainty::Unknown);
        assert_eq!(failed.kind, FailureKind::BindingMismatch);
        assert_eq!(
            failed.evidence.binding_conflict,
            Some(BindingConflict::Confirmed)
        );
        assert_eq!(
            row.issuance.creation(),
            Some(order.observation().observed_by())
        );
        assert!(order.ready().is_none());
        let denied = p
            .run(p.client.read_order(&p.op(), account, order.reference()))
            .unwrap_err();
        local(
            &denied,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
    });
}

// Profiles draft 03 §4. Rejection closes this specific attempt without permitting
// a profile switch, an amended request or a retry on the old observation.
#[test]
fn invalid_profile_settles_the_pin_but_never_supplies_a_fallback() {
    both(9, &[3, 5, 9], |p, account| {
        let order = p.profiled_order(account, "ready");
        let initial = order.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        let problem = r#"{"type":"urn:ietf:params:acme:error:invalidProfile","status":400}"#;
        p.queue(p.kid(
            FINALIZE,
            "BA",
            &payload(&der),
            &Reply::problem(400, problem),
        ));
        let failed = p
            .run(p.client.finalize_csr(&p.op(), account, &initial, &der))
            .unwrap_err();
        let row = post(
            &failed.evidence,
            Purpose::Finalize,
            400,
            Certainty::Rejected,
        );
        let refusal = row.rejection.unwrap();
        assert_eq!(refusal.reason, Rejection::InvalidProfile);
        assert!(refusal.acknowledged && row.settled);
        assert_eq!(
            row.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Settled)
        );
        fenced(p, account, &initial, &der);

        p.nonce("BQ");
        let fresh = p.order("ready", super::ECHO);
        p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &fresh).nonce("Bg")));
        let read = p
            .run(p.client.read_order(&p.op(), account, order.reference()))
            .unwrap();
        let ready = read.value.ready().unwrap();
        fenced(p, account, &ready, &signed(&leaf(), NAMES));
        let issued = p.order("valid", super::ECHO);
        p.queue(
            p.kid(FINALIZE, "Bg", &payload(&der), &Reply::json(200, &issued))
                .effect(),
        );
        let confirmed = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap();
        p.check_order(&confirmed, OrderOrigin::Finalized);
    });
}

// RFC 8555 §§6.7 and 7.4 and ACME Profiles draft 03 §4. A wrong status, nested
// type or conflicting compound problem cannot establish a definitive CSR refusal.
#[test]
fn other_problems_do_not_release_the_csr_or_authorize_a_profile_fallback() {
    for (status, body) in [
        (403, r#"{"type":"urn:ietf:params:acme:error:badCSR"}"#),
        (
            400,
            r#"{"type":"urn:ietf:params:acme:error:orderNotReady"}"#,
        ),
        (
            400,
            r#"{"type":"urn:ietf:params:acme:error:badCSR","status":403}"#,
        ),
        (
            400,
            r#"{"type":"urn:ietf:params:acme:error:invalidProfile","subproblems":[{"type":"urn:ietf:params:acme:error:badCSR"}]}"#,
        ),
    ] {
        both(8, &[3, 5], |p, account| {
            let creation = p.order("ready", super::ECHO);
            let created = p.profiled_order(account, "ready");
            let ready = created.ready().unwrap();
            let key = leaf();
            let der = signed(&key, NAMES);
            p.queue(p.kid(
                FINALIZE,
                "BA",
                &payload(&der),
                &Reply::problem(status, body),
            ));
            let failed = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::Finalize,
                status,
                Certainty::Unknown,
            );
            assert_eq!(failed.kind, FailureKind::Acme);
            assert!(row.rejection.is_none() && failed.problem.is_some());

            p.nonce("BQ");
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &creation)));
            let read = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap();
            p.check_order(&read, OrderOrigin::Read);
            fenced(p, account, &read.value.ready().unwrap(), &der);
        });
    }
}

// Design §§4.1 and 10.2. A lost head may also conceal a hold. The isolated observer
// blocks new dispatches in that scope even when the caller supplies a fresh operation ID.
#[test]
fn an_effect_before_any_response_keeps_the_pin_and_blocks_new_traffic() {
    both(7, &[3, 5, 7], |p, account| {
        let created = p.created(account, "ready");
        let ready = created.ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        p.nonce("BA");
        let body = p.order("processing", "");
        p.queue(
            p.kid(FINALIZE, "BA", &payload(&der), &Reply::json(200, &body))
                .effect()
                .disconnect_at(Barrier::AfterEffect)
                .unwrap(),
        );
        let lost = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        cold(&lost.evidence);
        assert_eq!(
            (lost.stage, lost.effect),
            (Stage::PossibleWrite, Certainty::Unknown)
        );
        let row = lost.evidence.decisive_attempt().unwrap();
        assert_eq!(row.purpose, Purpose::Finalize);
        assert!(row.status.is_none() && row.metadata.is_none() && row.body_bytes.is_none());
        let pin = row.pin.as_ref().unwrap();
        assert!(pin.id.is_some() && pin.released.is_none());
        fenced(p, account, &ready, &der);
        let blocked = p
            .run(p.client.read_order(&p.op(), account, created.reference()))
            .unwrap_err();
        assert_eq!(
            (blocked.kind, blocked.stage, blocked.effect),
            (
                FailureKind::PolicyDenied,
                Stage::Allocated,
                Certainty::NotApplicable
            )
        );
    });
}

// A contradictory 200 head cannot confirm a submission or release its pin after a body cut.
// A separate matching read restores the view, while the independent CSR fence persists.
#[test]
fn a_conflicting_finalize_header_suspends_the_order_and_preserves_the_submission_fence() {
    both(9, &[3, 5, 7], |p, account| {
        let created = p.created(account, "ready");
        let ready = created.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        p.nonce("BA");
        let body = p.order("processing", "");
        let reply = Reply::json(200, &body).field("Location", "/order/other");
        p.queue(
            p.kid(FINALIZE, "BA", &payload(&der), &reply)
                .effect()
                .disconnect_at(Barrier::AfterHead)
                .unwrap(),
        );
        let failed = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        let row = post(&failed.evidence, Purpose::Finalize, 200, Certainty::Unknown);
        assert!(created.ready().is_none());
        assert_eq!(row.stage, Stage::Headers);
        assert_eq!(
            row.issuance.creation(),
            Some(created.reference().intent().creation())
        );
        assert_eq!(
            failed.evidence.binding_conflict,
            Some(BindingConflict::Provisional)
        );
        assert!(row.rejection.is_none() && row.pin.as_ref().unwrap().released.is_none());

        p.nonce("BQ");
        p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &p.order("ready", ""))));
        let fresh = p
            .run(p.client.read_order(&p.op(), account, created.reference()))
            .unwrap();
        p.check_order(&fresh, OrderOrigin::Read);
        fenced(p, account, &fresh.value.ready().unwrap(), &der);
    });
}

// RFC 8555 §7.3.3 and design §§6.3, 7.4 and 10.1. A confirmed refusal is independent
// of the new consent receipt. Both consent and a later ready read are required.
#[test]
fn operator_confirmation_does_not_replace_a_fresh_ready_read_or_change_the_csr() {
    both(11, &[3, 5, 11], |p, account| {
        let order = p.created(account, "ready");
        let original = order.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        let other = signed(&leaf(), NAMES);
        let body = format!(
            r#"{{"type":"urn:ietf:params:acme:error:userActionRequired","status":403,"instance":"{}"}}"#,
            p.url("/review")
        );
        let rejected =
            Reply::problem(403, &body).field("Link", r#"</terms>; rel="terms-of-service""#);
        p.nonce("BA");
        p.queue(p.kid(FINALIZE, "BA", &payload(&der), &rejected));
        let submit =
            |ready: &ReadyOrder| p.run(p.client.finalize_csr(&p.op(), account, ready, &der));
        let refused = submit(&original).unwrap_err();
        let row = post(
            &refused.evidence,
            Purpose::Finalize,
            403,
            Certainty::Rejected,
        );
        assert!(row.rejection.unwrap().acknowledged);
        assert_eq!(row.rejection.unwrap().reason, Rejection::UserActionRequired);
        assert_eq!(
            row.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Settled)
        );
        let action = refused.evidence.operator_action().unwrap();
        assert!(action.is_complete());

        local(
            &submit(&original).unwrap_err(),
            FailureKind::PolicyDenied,
            Certainty::Unsent,
        );
        let terms = p.url("/terms");
        let directory = p.discover(&format!(r#""termsOfService":"{terms}""#));
        let consent = certwright::TermsConsent::approve(&directory, &terms, Some("next")).unwrap();
        local(
            &submit(&original).unwrap_err(),
            FailureKind::PolicyDenied,
            Certainty::Unsent,
        );
        p.client.confirm_operator_action(&action, &consent).unwrap();
        fenced(p, account, &original, &der);

        let body = p.order("ready", "");
        p.nonce("BQ");
        p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &body).nonce("Bg")));
        let read = p
            .run(p.client.read_order(&p.op(), account, order.reference()))
            .unwrap();
        p.check_order(&read, OrderOrigin::Read);
        let ready = read.value.ready().unwrap();
        fenced(p, account, &ready, &other);
        let issued = p.order("valid", "");
        p.queue(
            p.kid(FINALIZE, "Bg", &payload(&der), &Reply::json(200, &issued))
                .effect(),
        );
        let next = submit(&ready).unwrap();
        p.check_order(&next, OrderOrigin::Finalized);
        assert_ne!(next.evidence.operation, refused.evidence.operation);
        assert_eq!(next.evidence.attempts.len(), 1);
    });
}

// RFC 8555 §7.3.3. A receipt cannot replace the missing operator action reference.
#[test]
fn an_incomplete_operator_challenge_still_blocks_submission_after_a_ready_read() {
    both(10, &[3, 5], |p, account| {
        let order = p.created(account, "ready");
        let der = signed(&leaf(), NAMES);
        p.nonce("BA");
        let rejected = Reply::problem(
            403,
            r#"{"type":"urn:ietf:params:acme:error:userActionRequired","status":403}"#,
        )
        .field("Link", r#"</terms>; rel="terms-of-service""#);
        p.queue(p.kid(FINALIZE, "BA", &payload(&der), &rejected));
        let result = p.run(
            p.client
                .finalize_csr(&p.op(), account, &order.ready().unwrap(), &der),
        );
        let failure = result.unwrap_err();
        let action = failure.evidence.operator_action().unwrap();
        assert!(!action.is_complete());
        let terms = p.url("/terms");
        let directory = p.discover(&format!(r#""termsOfService":"{terms}""#));
        let consent = certwright::TermsConsent::approve(&directory, &terms, Some("next")).unwrap();
        assert_eq!(
            p.client.confirm_operator_action(&action, &consent),
            Err(FailureKind::PolicyDenied)
        );

        p.nonce("BQ");
        let body = p.order("ready", "");
        p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &body).nonce("Bg")));
        let read = p
            .run(p.client.read_order(&p.op(), account, order.reference()))
            .unwrap();
        let ready = read.value.ready().unwrap();
        let before = p.identities();
        let blocked = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        local(&blocked, FailureKind::PolicyDenied, Certainty::Unsent);
        assert_eq!(p.identities(), before);
    });
}
