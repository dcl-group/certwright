//! Order creation decisions. See RFC 8555 §7.4 and design §§3.2, 6.1 and 10.3.

use certwright::{
    AccountReference, BindingConflict, Certainty, CreationAction, Evidence, FailureKind,
    LocationStatus, ObservationId, OrderIntent, OrderOrigin, OrderReference, OrderStatus, Purpose,
    Stage, Target,
};
use certwright_mock::Barrier;

use super::{
    ACCOUNT, CERTIFICATE, CREATE, ECHO, NEW_ORDER, ORDER, PROFILE, PROFILED, Peer, Reply, both,
    cold, head, located,
    peer::{PROFILES, delay, local},
    post,
};

// RFC 8555 §§7.1.3, 7.1.6 and 7.4. Reconciling an unexpected valid
// creation must preserve the issuer's terminal state through route denial.
#[test]
fn a_denied_certificate_preserves_the_creation_for_reconciliation_only() {
    both(7, &[3, 5], |p, account| {
        let denied = p.denied_certificate();
        let body = p.order("valid", "").replace(&p.url(CERTIFICATE), &denied);
        p.nonce("Aw");
        p.queue(p.kid(NEW_ORDER, "Aw", CREATE, &located(&body)).effect());
        let failure = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::PolicyDenied,
                Stage::BodyComplete,
                Certainty::Unknown
            )
        );
        assert_eq!(failure.creation_action(), CreationAction::ReconcileLocation);
        let row = post(
            &failure.evidence,
            Purpose::NewOrder,
            201,
            Certainty::Unknown,
        );
        let saved = failure.evidence.provisional_order.as_ref().unwrap();
        assert!(saved.details().is_none() && row.issuance.order().is_none());
        assert_eq!(row.issuance.creation(), Some(saved.intent().creation()));
        assert_eq!(
            row.issuance.superseded_order().unwrap().status(),
            &OrderStatus::Valid
        );
        // A different positive URL on an independent read is a binding conflict.
        p.nonce("BA");
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &p.order("valid", ""))));
        let changed = p
            .run(p.client.read_order(&p.op(), account, saved))
            .unwrap_err();
        assert_eq!(
            changed.evidence.binding_conflict,
            Some(BindingConflict::Confirmed)
        );
        let again = p
            .run(p.client.read_order(&p.op(), account, saved))
            .unwrap_err();
        local(
            &again,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
    });
}

// Design §10.1. Reconstruct the approved coordinates independently of the in-memory reference.
// The same isolated journal survives this projection. No restart authority is inferred.
pub(super) fn restore(p: &Peer, evidence: &Evidence, profile: Option<&str>) -> OrderReference {
    let limits = p.client.limits();
    let account = Target::parse(&p.url(ACCOUNT), limits).unwrap();
    let parent = AccountReference::from_trusted(&p.routes, &p.claim, &account, limits).unwrap();
    let creation = ObservationId::new(evidence.journal.unwrap(), evidence.decisive.unwrap());
    let intent = OrderIntent::from_trusted(
        &parent,
        evidence.operation,
        creation,
        p.input().names().clone(),
        profile,
        limits,
    )
    .unwrap();
    let order = Target::parse(&p.url(ORDER), limits).unwrap();
    OrderReference::from_trusted(intent, &order, &p.routes, limits).unwrap()
}

// ACME Profiles draft 03 §§3–4. A new publication withdraws even an identically named choice.
#[test]
fn refresh_or_withdrawal_invalidates_a_selection_before_key_access() {
    for meta in [PROFILES, ""] {
        both(4, &[3], |p, account| {
            let input = p.profiled();
            let current = p.discover(meta);
            let before = p.identities();
            let refused = p
                .run(p.client.new_order(&p.op(), account, input))
                .unwrap_err();
            local(&refused, FailureKind::BindingMismatch, Certainty::Unsent);
            let fresh = current.select_profile(PROFILE, p.client.limits());
            if meta.is_empty() {
                assert_eq!(fresh.unwrap_err(), FailureKind::Unsupported);
            } else {
                assert!(fresh.unwrap().name().eq(PROFILE));
            }
            assert_eq!(
                current
                    .select_profile("private-tls", p.client.limits())
                    .unwrap_err(),
                FailureKind::Unsupported
            );
            assert_eq!(p.identities(), before);
        });
    }
}

// RFC 8555 §7.4, ACME Profiles draft 03 §4, RFC 9773 §5 and design §10.3.
// Neither lost bytes nor a partial or malformed object establishes a different identity.
#[test]
fn a_unique_location_survives_interrupted_or_unusable_creation_bodies() {
    for cut in [Some(Barrier::AfterHead), Some(Barrier::AfterBody(12)), None] {
        both(7, &[3, 5], |p, account| {
            let body = if cut.is_some() {
                p.order("ready", ECHO)
            } else {
                // A contradictory-looking identifier in a malformed container is inconclusive.
                p.order("ready", r#","sta\u0074us":"pending""#)
                    .replace("LEAF.TEST", "other.test")
            };
            p.nonce("Aw");
            let reply = located(&body).field("Retry-After", "90").nonce("BA");
            let step = p.kid(NEW_ORDER, "Aw", PROFILED, &reply).effect();
            p.queue(if let Some(at) = cut {
                step.disconnect_at(at).unwrap()
            } else {
                step
            });
            let failed = p
                .run(p.client.new_order(&p.op(), account, p.profiled()))
                .unwrap_err();
            let row = post(&failed.evidence, Purpose::NewOrder, 201, Certainty::Unknown);
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert_eq!(failed.effect, Certainty::Unknown);
            assert_eq!(
                failed.stage,
                if cut.is_some() {
                    Stage::Headers
                } else {
                    Stage::BodyComplete
                }
            );
            assert_eq!(row.body_bytes, cut.is_none().then_some(body.len()));
            assert_eq!(failed.evidence.binding_conflict, None);
            assert_eq!(failed.creation_action(), CreationAction::ReconcileLocation);
            delay(row, 90);
            let provisional = failed.evidence.provisional_order.as_ref().unwrap();
            assert!(
                provisional.details().is_none() && provisional.url().as_str().eq(&p.url(ORDER))
            );
            assert_eq!(provisional.intent().operation(), failed.evidence.operation);
            assert!(
                provisional
                    .intent()
                    .requested_profile()
                    .is_some_and(|name| name == PROFILE)
            );
            assert_eq!(provisional.intent().names(), p.input().names());
            assert_eq!(provisional.intent().creation().attempt(), row.id);
            assert_eq!(
                Some(provisional.intent().creation().journal()),
                failed.evidence.journal
            );

            let denied = p
                .run(p.client.new_order(&p.op(), account, p.input()))
                .unwrap_err();
            assert_eq!(
                (denied.kind, denied.stage, denied.effect),
                (
                    FailureKind::PolicyDenied,
                    Stage::Allocated,
                    Certainty::Unsent
                )
            );
            assert_ne!(denied.evidence.operation, failed.evidence.operation);

            // The bad response nonce cannot populate the account's pool.
            let restored = restore(p, &failed.evidence, Some(PROFILE));
            p.nonce("BQ");
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &p.order("ready", ECHO))));
            let read = p
                .run(p.client.read_order(&p.op(), account, &restored))
                .unwrap();
            cold(&read.evidence);
            p.check_order(&read, OrderOrigin::Read);
            assert_eq!(
                read.value.reference().intent().creation(),
                provisional.intent().creation()
            );
            assert!(read.value.ready().is_some());
        });
    }
}

// ACME Profiles draft 03 §4 and RFC 9773 §5. Compare echoes independently of the DNS set.
#[test]
fn a_missing_changed_or_unsolicited_echo_allows_only_a_reconciliation_read() {
    for extra in [
        "",
        r#","profile":"other""#,
        r#","profile":"private-\"TLS\\β","replaces":"opaque-old""#,
    ] {
        both(7, &[3, 5], |p, account| {
            p.nonce("Aw");
            let body = p.order("ready", extra);
            p.queue(p.kid(NEW_ORDER, "Aw", PROFILED, &located(&body)).effect());
            let failed = p
                .run(p.client.new_order(&p.op(), account, p.profiled()))
                .unwrap_err();
            let row = post(&failed.evidence, Purpose::NewOrder, 201, Certainty::Unknown);
            assert_eq!(failed.kind, FailureKind::BindingMismatch);
            assert_eq!(failed.effect, Certainty::Unknown);
            assert_eq!(
                row.issuance.binding_conflict(),
                Some(BindingConflict::Provisional)
            );
            assert_eq!(failed.creation_action(), CreationAction::ReconcileLocation);
            let reference = failed.evidence.provisional_order.as_ref().unwrap();
            assert!(reference.details().is_none());
            p.nonce("BA");
            p.queue(p.kid(
                ORDER,
                "BA",
                "",
                &Reply::json(200, &p.order("pending", ECHO)),
            ));
            let read = p
                .run(p.client.read_order(&p.op(), account, reference))
                .unwrap();
            p.check_order(&read, OrderOrigin::Read);
            assert_eq!(read.value.status(), &OrderStatus::Pending);
            assert!(
                read.value
                    .observation()
                    .details()
                    .selected_profile()
                    .is_some_and(|name| name == PROFILE)
            );
        });
    }
}

// RFC 8555 §7.4 and RFC 9110 §10.2.2. A body with valid endpoints cannot supply a Location.
#[test]
fn missing_ambiguous_malformed_or_unapproved_locations_never_become_read_targets() {
    for (fields, expected) in [
        (&[][..], LocationStatus::Missing),
        (&[ORDER, ORDER][..], LocationStatus::Ambiguous),
        (&[""][..], LocationStatus::Invalid),
        (&["http://localhost/other"][..], LocationStatus::Invalid),
        (&["/order/%2e%2e/other"][..], LocationStatus::Invalid),
        (
            &["https://elsewhere.invalid/order"][..],
            LocationStatus::Denied,
        ),
    ] {
        both(5, &[3, 5], |p, account| {
            let body = p.order("ready", "");
            let reply = fields.iter().fold(Reply::json(201, &body), |r, value| {
                r.field("Location", value)
            });
            p.nonce("Aw");
            p.queue(p.kid(NEW_ORDER, "Aw", CREATE, &reply).effect());
            let failed = p
                .run(p.client.new_order(&p.op(), account, p.input()))
                .unwrap_err();
            let row = post(&failed.evidence, Purpose::NewOrder, 201, Certainty::Unknown);
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert_eq!(
                failed.creation_action(),
                CreationAction::InvestigateMissingLocation
            );
            assert!(failed.evidence.provisional_order.is_none());
            assert_eq!(head(row).info().location_status(), expected);
            assert!(head(row).info().location().is_none());
        });
    }
}

// RFC 8555 §§7.1.3 and 7.4. The validated mismatch takes precedence over a missing profile.
#[test]
fn confirmed_name_conflict_revokes_even_a_previously_saved_creation_location() {
    both(5, &[3, 5], |p, account| {
        let body = p.order("ready", "").replace("*.LEAF.test", "*.other.test");
        p.nonce("Aw");
        p.queue(p.kid(NEW_ORDER, "Aw", PROFILED, &located(&body)).effect());
        let failed = p
            .run(p.client.new_order(&p.op(), account, p.profiled()))
            .unwrap_err();
        let row = post(&failed.evidence, Purpose::NewOrder, 201, Certainty::Unknown);
        assert!(
            head(row)
                .info()
                .location()
                .is_some_and(|url| url == p.url(ORDER))
        );
        assert_eq!(
            (failed.kind, failed.effect),
            (FailureKind::BindingMismatch, Certainty::Unknown)
        );
        assert_eq!(
            failed.evidence.binding_conflict,
            Some(BindingConflict::Confirmed)
        );
        assert_eq!(failed.creation_action(), CreationAction::Quarantine);
        assert!(failed.evidence.provisional_order.is_none());
        let saved = restore(p, &failed.evidence, Some(PROFILE));
        assert_eq!(row.issuance.creation(), Some(saved.intent().creation()));
        let before = p.identities();
        let denied = p
            .run(p.client.read_order(&p.op(), account, &saved))
            .unwrap_err();
        local(
            &denied,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        assert_eq!(p.identities(), before);
    });
}

// RFC 8555 §§6.7 and 7.4 and ACME Profiles draft 03 §4. Neither redirection nor a
// complete profile problem can produce a creation reference or cause a fallback request.
#[test]
fn only_created_can_supply_a_location_and_invalid_profile_never_falls_back() {
    for status in [200, 302, 400] {
        both(5, &[3], |p, account| {
            let body = p.order("pending", ECHO);
            let problem =
                r#"{"type":"urn:ietf:params:acme:error:invalidProfile","detail":"remote-reason"}"#;
            let reply = if status == 400 {
                Reply::problem(status, problem)
            } else {
                Reply::json(status, &body)
            };
            p.nonce("Aw");
            p.queue(p.kid(NEW_ORDER, "Aw", PROFILED, &reply.field("Location", ORDER)));
            let failed = p
                .run(p.client.new_order(&p.op(), account, p.profiled()))
                .unwrap_err();
            let (effect, action) = if status == 400 {
                (Certainty::Rejected, CreationAction::Stop)
            } else {
                (
                    Certainty::Unknown,
                    CreationAction::InvestigateMissingLocation,
                )
            };
            let row = post(&failed.evidence, Purpose::NewOrder, status, effect);
            assert_eq!(failed.creation_action(), action);
            assert!(failed.evidence.provisional_order.is_none());
            assert_eq!(head(row).info().location_status(), LocationStatus::Valid);
            if status == 400 {
                assert_eq!(failed.kind, FailureKind::Acme);
                let refusal = row.rejection.unwrap();
                assert!(refusal.acknowledged && row.settled);
                assert_eq!(refusal.reason, certwright::Rejection::InvalidProfile);
                assert!(
                    failed
                        .problem
                        .as_ref()
                        .unwrap()
                        .problem_type()
                        .eq("urn:ietf:params:acme:error:invalidProfile")
                );
            } else {
                assert_eq!(failed.kind, FailureKind::InvalidResponse);
                assert!(failed.problem.is_none());
            }
        });
    }
}

// ACME Profiles draft 03 §4. A name in a subproblem, an unsolicited profile,
// a different status or a contradictory body cannot close this creation.
#[test]
fn profile_refusal_requires_the_profiled_request_and_a_matching_problem() {
    let problem = r#"{"type":"urn:ietf:params:acme:error:invalidProfile"}"#;
    for (profile, status, body) in [
        (false, 400, problem),
        (true, 403, problem),
        (
            true,
            400,
            r#"{"type":"urn:ietf:params:acme:error:invalidProfile","status":409}"#,
        ),
        (
            true,
            400,
            r#"{"type":"urn:example:parent","subproblems":[{"type":"urn:ietf:params:acme:error:invalidProfile"}]}"#,
        ),
    ] {
        both(5, &[3], |p, account| {
            let (input, payload) = if profile {
                (p.profiled(), PROFILED)
            } else {
                (p.input(), CREATE)
            };
            p.nonce("Aw");
            p.queue(p.kid(NEW_ORDER, "Aw", payload, &Reply::problem(status, body)));
            let error = p
                .run(p.client.new_order(&p.op(), account, input))
                .unwrap_err();
            let row = post(
                &error.evidence,
                Purpose::NewOrder,
                status,
                Certainty::Unknown,
            );
            assert!(row.rejection.is_none());
            assert_eq!(
                error.creation_action(),
                CreationAction::InvestigateMissingLocation
            );
        });
    }
}

// Design §§3.2 and 4.1. A problem at the unsigned child cannot create order evidence.
#[test]
fn refusal_at_the_nonce_child_leaves_the_admitted_order_unsent() {
    both(4, &[3], |p, account| {
        let reply = Reply::json(503, "")
            .field("Retry-After", "90")
            .field("Location", ORDER);
        p.queue(
            p.step("HEAD", super::peer::NONCE, &reply)
                .expect_body(&[])
                .unwrap(),
        );
        let failed = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap_err();
        assert_eq!(
            (failed.kind, failed.stage, failed.effect),
            (FailureKind::Unavailable, Stage::Headers, Certainty::Unsent)
        );
        let [parent, child] = failed.evidence.attempts.as_slice() else {
            panic!("expected an admitted order and one nonce HEAD")
        };
        assert_eq!(
            (parent.purpose, parent.stage, parent.effect),
            (Purpose::NewOrder, Stage::Admitted, Certainty::Unsent)
        );
        assert!(parent.status.is_none() && !parent.dispatched());
        assert_eq!(child.parent, Some(parent.id));
        assert_eq!(failed.evidence.decisive, Some(child.id));
        assert_eq!(child.status, Some(503));
        delay(child, 90);
        assert!(failed.evidence.provisional_order.is_none());
        assert_eq!(failed.creation_action(), CreationAction::Stop);
    });
}

// Design §10.3. Only a separate read discovers this conflict. Both the saved projection
// and the original provisional handle must be blocked by the same quarantine.
#[test]
fn conflict_on_the_first_reconciliation_read_revokes_the_provisional_location() {
    both(7, &[3, 5], |p, account| {
        let body = p.order("pending", "");
        p.nonce("Aw");
        p.queue(
            p.kid(NEW_ORDER, "Aw", CREATE, &located(&body))
                .effect()
                .disconnect_at(Barrier::AfterHead)
                .unwrap(),
        );
        let lost = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap_err();
        let creation = post(&lost.evidence, Purpose::NewOrder, 201, Certainty::Unknown);
        assert_eq!(lost.creation_action(), CreationAction::ReconcileLocation);
        let reference = lost.evidence.provisional_order.as_ref().unwrap();
        let saved = restore(p, &lost.evidence, None);
        let other = body.replace("LEAF.TEST", "other.test");
        p.nonce("BA");
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &other)));
        let failed = p
            .run(p.client.read_order(&p.op(), account, &saved))
            .unwrap_err();
        let row = post(
            &failed.evidence,
            Purpose::ReadOrder,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(failed.kind, FailureKind::BindingMismatch);
        assert_eq!(
            failed.evidence.binding_conflict,
            Some(BindingConflict::Confirmed)
        );
        assert_eq!(row.issuance.creation(), Some(reference.intent().creation()));
        assert_ne!(row.id, creation.id);
        let before = p.identities();
        for order in [reference, &saved] {
            let denied = p
                .run(p.client.read_order(&p.op(), account, order))
                .unwrap_err();
            local(
                &denied,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        }
        assert_eq!(before, p.identities());
    });
}

#[path = "creation/refresh.rs"]
mod refresh;
