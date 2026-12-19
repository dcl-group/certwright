//! Independently scheduled order reads (RFC 8555 §§6.3, 7.1.3, 7.1.6 and 7.4).

use certwright::{
    AccountClaim, AccountId, AccountReference, BindingConflict, Certainty, FailureKind, JournalId,
    LocationStatus, ObservationId, OrderIntent, OrderOrigin, OrderReference, OrderStatus, Purpose,
    Stage,
};

use super::{
    APEX, CERTIFICATE, CREATE, ECHO, FINALIZE, NEW_ORDER, ORDER, PROFILE, Reply, both, cold, head,
    located,
    peer::{delay, local},
    post,
};

// Design §§3.1 and 10.1. Sharing the provider, public key and URL cannot replace the account,
// creation journal or original intent. Refuse mismatched saved records before identity access.
#[test]
fn restored_references_remain_bound_to_the_original_account_journal_and_names() {
    both(5, &[3, 5], |p, account| {
        let created = p.created(account, "ready");
        let known = created.reference();
        let intent = known.intent();
        let limits = p.client.limits();
        let other_claim = AccountClaim::new(
            p.claim.registry(),
            p.client.scope(),
            AccountId::new([7; 16]).unwrap(),
            p.claim.fingerprint(),
        );
        let other_account =
            AccountReference::from_trusted(&p.routes, &other_claim, intent.account().url(), limits)
                .unwrap();
        let other_journal = ObservationId::new(
            JournalId::new([8; 16]).unwrap(),
            intent.creation().attempt(),
        );
        let other_names = certwright::DnsNames::parse(["other.test"], limits).unwrap();
        let before = p.identities();
        for (parent, creation, names, selection) in [
            (&other_account, intent.creation(), intent.names(), None),
            (intent.account(), other_journal, intent.names(), None),
            (intent.account(), intent.creation(), &other_names, None),
            (
                intent.account(),
                intent.creation(),
                intent.names(),
                Some(PROFILE),
            ),
        ] {
            let saved = OrderIntent::from_trusted(
                parent,
                intent.operation(),
                creation,
                names.clone(),
                selection,
                limits,
            )
            .unwrap();
            let changed =
                OrderReference::from_trusted(saved, known.url(), &p.routes, limits).unwrap();
            let denied = p
                .run(p.client.read_order(&p.op(), account, &changed))
                .unwrap_err();
            local(
                &denied,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        }
        assert_eq!(p.identities(), before);
        assert!(created.ready().is_some());
    });
}

// RFC 8555 §7.1.3 and design §§3.2 and 7.1. The authoritative immutable set survives
// rereading with a previously saved Location that does not contain a complete order body.
#[test]
fn immutable_disagreement_quarantines_the_original_creation_and_withdraws_ready() {
    for (from, to) in [
        ("LEAF.TEST", "other.test"),
        (APEX, "/authz/apex?x=%2f"),
        (FINALIZE, "/issue/%61?ref=%2f&ref=%2F"),
        ("2030-01-01T00:00:00Z", "2030-01-01T00:00:01Z"),
        ("2030-02-01T00:00:00Z", "2030-02-01T00:00:01Z"),
        (ORDER, "/order/other"),
    ] {
        both(7, &[3, 5], |p, account| {
            let created = p.created(account, "ready");
            assert!(created.ready().is_some());
            let known = created.reference();
            let saved = OrderReference::from_trusted(
                known.intent().clone(),
                known.url(),
                &p.routes,
                p.client.limits(),
            )
            .unwrap();
            assert!(saved.details().is_none());
            let body = p.order("ready", "").replace(from, to);
            let location = if from == ORDER { to } else { ORDER };
            p.nonce("BA");
            let reply = Reply::json(200, &body).field("Location", location);
            p.queue(p.kid(ORDER, "BA", "", &reply));
            let failed = p
                .run(p.client.read_order(&p.op(), account, &saved))
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(
                (failed.kind, failed.effect),
                (FailureKind::BindingMismatch, Certainty::NotApplicable)
            );
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Confirmed)
            );
            assert_eq!(row.issuance.creation(), Some(known.intent().creation()));
            assert_ne!(row.id, known.intent().creation().attempt());
            assert!(failed.evidence.provisional_order.is_none() && row.issuance.order().is_none());
            assert_eq!(created.status(), &OrderStatus::Ready);
            assert!(created.ready().is_none());
            let before = p.identities();
            for reference in [known, &saved] {
                let denied = p
                    .run(p.client.read_order(&p.op(), account, reference))
                    .unwrap_err();
                local(
                    &denied,
                    FailureKind::BindingMismatch,
                    Certainty::NotApplicable,
                );
            }
            assert_eq!(p.identities(), before);
        });
    }
}

// ACME Profiles draft 03 §4 and design §6.1. A default is absent from the creation request
// and bound on later reads. A changed echo withdraws the old view while allowing reconciliation.
#[test]
fn a_server_selected_default_stays_bound_across_independent_reads() {
    both(8, &[3, 5], |p, account| {
        p.nonce("Aw");
        let body = p.order("ready", ECHO);
        p.queue(
            p.kid(NEW_ORDER, "Aw", CREATE, &located(&body).nonce("BA"))
                .effect(),
        );
        let created = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap();
        p.check_order(&created, OrderOrigin::Created);
        let known = created.value.reference();
        assert!(known.intent().requested_profile().is_none());
        assert!(
            created
                .value
                .observation()
                .details()
                .selected_profile()
                .is_some_and(|name| name == PROFILE)
        );
        assert!(created.value.ready().is_some());

        let changed = p.order("ready", r#","profile":"private-other""#);
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &changed).nonce("BQ")));
        let failed = p
            .run(p.client.read_order(&p.op(), account, known))
            .unwrap_err();
        post(
            &failed.evidence,
            Purpose::ReadOrder,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(failed.kind, FailureKind::BindingMismatch);
        assert_eq!(
            failed.evidence.binding_conflict,
            Some(BindingConflict::Provisional)
        );
        assert!(created.value.ready().is_none());

        p.nonce("Bg");
        p.queue(p.kid(ORDER, "Bg", "", &Reply::json(200, &body)));
        let read = p.run(p.client.read_order(&p.op(), account, known)).unwrap();
        cold(&read.evidence);
        p.check_order(&read, OrderOrigin::Read);
        assert!(read.value.ready().is_some() && created.value.ready().is_none());
        assert!(
            read.value
                .observation()
                .details()
                .selected_profile()
                .is_some_and(|name| name == PROFILE)
        );
    });
}

// RFC 8555 §§6.7 and 7.1.6. An embedded problem is diagnostic even when its type
// on a top-level error response would have had operational significance.
#[test]
fn unknown_and_terminal_states_are_observations_without_progression() {
    for status in ["opaque-future", "invalid"] {
        both(7, &[3, 5], |p, account| {
            let created = p.created(account, "ready");
            let body = p.order(status, r#","error":{"type":"urn:ietf:params:acme:error:badNonce","detail":"remote-reason"}"#);
            p.nonce("BA");
            p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &body).nonce("BQ")));
            let read = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap();
            p.check_order(&read, OrderOrigin::Read);
            let row = read.evidence.decisive_attempt().unwrap();
            assert!(row.rejection.is_none() && row.problem.is_none());
            assert!(std::ptr::eq(
                row.issuance.order_error().unwrap(),
                read.value.error().unwrap()
            ));
            assert!(
                read.value
                    .error()
                    .unwrap()
                    .detail()
                    .is_some_and(|value| value == "remote-reason")
            );
            assert!(read.value.ready().is_none() && read.value.certificate().is_none());
            assert!(created.ready().is_none());
            if status == "invalid" {
                assert_eq!(read.value.status(), &OrderStatus::Invalid);
            } else {
                assert!(
                    matches!(read.value.status(), OrderStatus::Unknown(value) if value == status)
                );
            }
        });
    }
}

// Design §7.1. An early issuance is an anomaly. Only the separately authorized
// POST-as-GET supplies a live certificate reference, which is tied to that observation.
#[test]
fn early_processing_or_valid_requires_reconciliation_before_certificate_access() {
    for status in ["processing", "valid"] {
        both(8, &[3, 5], |p, account| {
            let created = p.created(account, status);
            assert!(created.observation().requires_reconciliation());
            assert!(created.certificate().is_none() && created.ready().is_none());
            let before = p.identities();
            assert_eq!(created.authorizations().len(), 2);
            for member in created.authorizations() {
                let denied = p
                    .run(p.client.read_authorization(&p.op(), account, member))
                    .unwrap_err();
                local(
                    &denied,
                    FailureKind::BindingMismatch,
                    Certainty::NotApplicable,
                );
            }
            assert_eq!(p.identities(), before);

            p.nonce("BA");
            let body = p.order("valid", "");
            p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &body).nonce("BQ")));
            let read = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap();
            p.check_order(&read, OrderOrigin::Read);
            assert!(!read.value.observation().requires_reconciliation());
            let certificate = read.value.certificate().unwrap();
            assert!(certificate.url().as_str().eq(&p.url(CERTIFICATE)));
            assert_eq!(
                certificate.order().observed_by(),
                read.value.observation().observed_by()
            );

            let changed = body.replace(CERTIFICATE, "/other-chain");
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &changed)));
            let failed = p
                .run(
                    p.client
                        .read_order(&p.op(), account, read.value.reference()),
                )
                .unwrap_err();
            post(
                &failed.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Confirmed)
            );
            assert!(read.value.certificate().is_none());
        });
    }
}

// RFC 8555 §§7.1.3 and 7.4. A 201 on a read, a pending object lacking expires, or
// a valid object lacking a certificate cannot replace the order or create a new handle.
#[test]
fn unusable_read_responses_never_replace_the_saved_location() {
    for (status, observed, missing) in [
        (201, "ready", None),
        (202, "ready", None),
        (200, "pending", Some("expires")),
        (200, "valid", Some("certificate")),
    ] {
        both(7, &[3, 5], |p, account| {
            let created = p.created(account, "pending");
            let mut body = p.order(observed, "");
            if let Some(field) = missing {
                body = body.replace(&format!(r#""{field}":"#), r#""ignored":"#);
            }
            let reply = Reply::json(status, &body).field("Location", "/order/other");
            p.nonce("BA");
            p.queue(p.kid(ORDER, "BA", "", &reply));
            let failed = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::ReadOrder,
                status,
                Certainty::NotApplicable,
            );
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert_eq!(failed.effect, Certainty::NotApplicable);
            assert_eq!(
                failed.stage,
                if status == 200 {
                    Stage::BodyComplete
                } else {
                    Stage::Headers
                }
            );
            assert!(failed.evidence.provisional_order.is_none());
            assert_eq!(
                failed.evidence.binding_conflict,
                (status == 200).then_some(BindingConflict::Provisional)
            );
            assert_eq!(head(row).info().location_status(), LocationStatus::Valid);
            assert!(created.reference().url().as_str().eq(&p.url(ORDER)));
        });
    }
}

// RFC 8555 §6.6 and RFC 9110 §10.2.3. A body-only hold and a 503 both stop
// the next independently identified operation before any nonce or signature.
#[test]
fn rate_limited_and_unavailable_reads_record_the_hold_before_returning() {
    for status in [400, 503] {
        both(7, &[3, 5], |p, account| {
            let created = p.created(account, "pending");
            p.nonce("BA");
            let body = if status == 400 {
                r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#
            } else {
                r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#
            };
            let reply = Reply::problem(status, body).field("Retry-After", "120");
            p.queue(p.kid(ORDER, "BA", "", &reply));
            let failed = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::ReadOrder,
                status,
                Certainty::NotApplicable,
            );
            assert_eq!(row.body_limit_recorded, status == 400);
            assert_eq!(
                failed.kind,
                if status == 400 {
                    FailureKind::RateLimited
                } else {
                    FailureKind::Unavailable
                }
            );
            delay(row, 120);
            let deferred = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap_err();
            assert!(matches!(deferred.kind, FailureKind::Deferred(_)));
            assert_eq!(
                (deferred.stage, deferred.effect),
                (Stage::Allocated, Certainty::NotApplicable)
            );
            assert_ne!(failed.evidence.operation, deferred.evidence.operation);
        });
    }
}

// A different usable 200 Location is independent of the subsequently interrupted
// body (RFC 9110 §10.2.2, RFC 8555 §7.4 and design §3.2). Retire the earlier permissions
// before delivery, and never turn this comparison into a new read target.
#[test]
fn an_interrupted_order_read_with_an_unexpected_location_suspends_the_prior_ready_revision() {
    use certwright_mock::Barrier;
    for cut in [Barrier::AfterHead, Barrier::AfterBody(12)] {
        both(9, &[3, 5], |p, account| {
            let created = p.created(account, "ready");
            let prior = created.ready().unwrap();
            let known = created.reference();
            let body = p.order("ready", "");
            p.nonce("BA");
            let reply = Reply::json(200, &body)
                .field("Location", "/order/other")
                .nonce("BQ");
            p.queue(p.kid(ORDER, "BA", "", &reply).disconnect_at(cut).unwrap());
            let failed = p
                .run(p.client.read_order(&p.op(), account, known))
                .unwrap_err();
            let attempt = post(
                &failed.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(attempt.stage, Stage::Headers);
            assert!(created.ready().is_none());
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Provisional)
            );
            assert_eq!(attempt.issuance.creation(), Some(known.intent().creation()));
            assert!(
                failed.evidence.provisional_order.is_none() && attempt.issuance.order().is_none()
            );
            let before = p.identities();
            let denied = p
                .run(p.client.finalize_csr(&p.op(), account, &prior, &[]))
                .unwrap_err();
            local(&denied, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(p.identities(), before);

            p.nonce("Bg");
            p.queue(p.kid(
                ORDER,
                "Bg",
                "",
                &Reply::json(200, &body).field("Location", ORDER),
            ));
            let fresh = p.run(p.client.read_order(&p.op(), account, known)).unwrap();
            cold(&fresh.evidence);
            p.check_order(&fresh, OrderOrigin::Read);
            assert!(fresh.value.ready().is_some() && created.ready().is_none());
        });
    }
}

// RFC 8555 §§7.1.3 and 7.1.6. A valid order is terminal even when the
// caller has not enabled the origin that serves the issued certificate.
#[test]
fn a_denied_certificate_route_retires_ready_without_granting_a_download() {
    for location_only in [false, true] {
        both(9, &[3, 5], |p, account| {
            let created = p.created(account, "ready");
            let held = created.ready().unwrap();
            let known = created.reference();
            let saved = OrderReference::from_trusted(
                known.intent().clone(),
                known.url(),
                &p.routes,
                p.client.limits(),
            )
            .unwrap();
            let reference = if location_only { &saved } else { known };
            let denied = p.denied_certificate();
            let body = p.order("valid", "").replace(&p.url(CERTIFICATE), &denied);
            p.nonce("BA");
            p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &body)));
            let failure = p
                .run(p.client.read_order(&p.op(), account, reference))
                .unwrap_err();
            assert_eq!(
                (failure.kind, failure.stage, failure.effect),
                (
                    FailureKind::PolicyDenied,
                    Stage::BodyComplete,
                    Certainty::NotApplicable
                )
            );
            assert_eq!(created.status(), &OrderStatus::Ready);
            assert!(created.ready().is_none());
            let row = post(
                &failure.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert!(row.headers_recorded && row.settled);
            assert_eq!(row.issuance.creation(), Some(known.intent().creation()));
            assert!(row.issuance.binding_conflict().is_none() && row.issuance.order().is_none());
            let observed = row.issuance.superseded_order().unwrap();
            assert_eq!(observed.status(), &OrderStatus::Valid);
            assert!(
                observed
                    .certificate()
                    .is_some_and(|url| url.as_str() == denied)
            );
            let prior = (p.identities(), p.signatures());
            let stopped = p
                .run(p.client.finalize_csr(&p.op(), account, &held, &[]))
                .unwrap_err();
            local(&stopped, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!((p.identities(), p.signatures()), prior);

            // Repeat the exact binding so the only disagreement is the status.
            let old = p.order("ready", &format!(r#","certificate":"{denied}""#));
            p.nonce("BQ");
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &old)));
            let reread = p
                .run(p.client.read_order(&p.op(), account, &saved))
                .unwrap_err();
            assert_eq!(reread.kind, FailureKind::BindingMismatch);
            assert_eq!(
                reread.evidence.binding_conflict,
                Some(BindingConflict::Provisional)
            );
        });
    }
}

// RFC 8555 §7.1.6 and design §7.2. A delayed read must not revive DNS,
// certificate or CSR authority, even when it uses a reference predating the last observation.
#[test]
fn older_statuses_cannot_reopen_an_issued_failed_or_processing_order() {
    for (current, stale) in [
        ("invalid", "pending"),
        ("invalid", "ready"),
        ("invalid", "valid"),
        ("processing", "pending"),
        ("processing", "ready"),
        ("valid", "ready"),
    ] {
        both(10, &[3, 5], |p, account| {
            let created = p.created(account, "pending");
            let body = p.order(current, "");
            p.nonce("BA");
            p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &body).nonce("BQ")));
            let later = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap();
            p.check_order(&later, OrderOrigin::Read);
            assert_eq!(later.value.certificate().is_some(), current == "valid");
            let echo = if current == "valid" {
                format!(r#","certificate":"{}""#, p.url(CERTIFICATE))
            } else {
                String::new()
            };
            let old = p.order(stale, &echo);
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &old)));
            let failed = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap_err();
            assert_eq!(failed.kind, FailureKind::BindingMismatch);
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Provisional)
            );
            let row = post(
                &failed.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert!(row.issuance.order().is_none());
            assert!(later.value.certificate().is_none());

            // The state disagrees. The immutable name set and order URL still match.
            p.nonce("Bg");
            p.queue(p.kid(ORDER, "Bg", "", &Reply::json(200, &body)));
            let confirmed = p
                .run(
                    p.client
                        .read_order(&p.op(), account, later.value.reference()),
                )
                .unwrap();
            assert_eq!(confirmed.value.status().as_str(), current);
            assert_eq!(confirmed.value.certificate().is_some(), current == "valid");
            assert!(confirmed.value.ready().is_none());
        });
    }
}

// Design §§3.2 and 10.3. Reuse the original incomplete 201 reference after a good
// read. A changed immutable target takes precedence over separate routing or echo errors.
#[test]
fn a_provisional_reference_does_not_hide_an_already_observed_immutable_target() {
    for case in 0..4 {
        both(8, &[3, 5], |p, account| {
            let first = p.order("ready", ECHO);
            p.nonce("Aw");
            p.queue(
                p.kid(NEW_ORDER, "Aw", super::PROFILED, &located(&first))
                    .effect()
                    .disconnect_at(certwright_mock::Barrier::AfterHead)
                    .unwrap(),
            );
            let lost = p
                .run(p.client.new_order(&p.op(), account, p.profiled()))
                .unwrap_err();
            let saved = lost.evidence.provisional_order.unwrap();
            assert!(saved.details().is_none());
            p.nonce("BA");
            p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &first).nonce("BQ")));
            let read = p
                .run(p.client.read_order(&p.op(), account, &saved))
                .unwrap();
            assert!(read.value.ready().is_some());
            let changed = match case {
                0 => p.order("ready", "").replace(FINALIZE, "/different"),
                1 => first.replace(&p.url(FINALIZE), "https://other.example/new"),
                2 => p
                    .order("ready", &format!(r#"{ECHO},"replaces":"unrequested""#))
                    .replace(FINALIZE, "/different"),
                _ => p
                    .order("ready", "")
                    .replace(super::WILDCARD, "/other-authorization"),
            };
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &changed)));
            let failed = p
                .run(p.client.read_order(&p.op(), account, &saved))
                .unwrap_err();
            assert_eq!(failed.kind, FailureKind::BindingMismatch);
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Confirmed)
            );
            assert!(read.value.ready().is_none());
            let row = post(
                &failed.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(row.issuance.creation(), Some(saved.intent().creation()));
            let before = p.identities();
            for reference in [&saved, read.value.reference()] {
                let denied = p
                    .run(p.client.read_order(&p.op(), account, reference))
                    .unwrap_err();
                local(
                    &denied,
                    FailureKind::BindingMismatch,
                    Certainty::NotApplicable,
                );
            }
            assert_eq!(p.identities(), before);
        });
    }
}

// RFC 8555 §7.1.3, RFC 3339 §5.6 and design §§3.2 and 7.1. The local
// nonempty interval rule applies before positive identification or quarantine.
#[test]
fn an_invalid_validity_interval_cannot_establish_a_conflicting_order() {
    for end in ["2030-01-01T00:00:00Z", "2029-12-31T23:59:59Z"] {
        let malformed = |p: &super::Peer| {
            let body = p
                .order("ready", "")
                .replace("2030-01-01T00:00:00Z", "2030-01-01T02:00:00+02:00")
                .replace("2030-02-01T00:00:00Z", end);
            let wire = serde_json::from_str::<serde_json::Value>(&body).unwrap();
            assert_eq!(wire["notBefore"], "2030-01-01T02:00:00+02:00");
            assert_eq!(wire["notAfter"], end);
            body
        };
        both(7, &[3, 5], |p, account| {
            let body = malformed(p).replace("LEAF.TEST", "other.test");
            p.nonce("Aw");
            p.queue(p.kid(NEW_ORDER, "Aw", CREATE, &located(&body)).effect());
            let failed = p
                .run(p.client.new_order(&p.op(), account, p.input()))
                .unwrap_err();
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert_eq!(
                (failed.effect, failed.stage),
                (Certainty::Unknown, Stage::BodyComplete)
            );
            assert_eq!(failed.evidence.binding_conflict, None);
            assert_eq!(
                failed.creation_action(),
                certwright::CreationAction::ReconcileLocation
            );
            let original = failed.evidence.provisional_order.as_ref().unwrap();
            p.nonce("BA");
            p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &p.order("ready", ""))));
            let read = p
                .run(p.client.read_order(&p.op(), account, original))
                .unwrap();
            assert!(read.value.ready().is_some());
        });
        both(9, &[3, 5], |p, account| {
            let created = p.created(account, "ready");
            let body = malformed(p);
            p.nonce("BA");
            p.queue(p.kid(
                ORDER,
                "BA",
                "",
                &Reply::json(200, &body).field("Location", "/order/other"),
            ));
            let failed = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap_err();
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Provisional)
            );
            assert!(created.ready().is_none());
            p.nonce("BQ");
            p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &p.order("ready", ""))));
            let read = p
                .run(p.client.read_order(&p.op(), account, created.reference()))
                .unwrap();
            assert!(read.value.ready().is_some());
        });
    }
}

// RFC 8555 §§6.5 and 7.1.3. A problem inside a 200 order is an inert diagnosis,
// even when its type matches an actionable top-level refusal.
#[test]
fn an_order_problem_survives_cancellation_during_settlement_without_authorizing_retry() {
    use std::sync::Arc;
    both(7, &[3, 5], |p, account| {
        let created = p.created(account, "ready");
        let body = p.order(
            "invalid",
            r#","error":{"type":"urn:ietf:params:acme:error:badNonce","detail":"remote-reason"}"#,
        );
        p.nonce("BA");
        p.queue(p.kid(ORDER, "BA", "", &Reply::json(200, &body).nonce("BQ")));
        let mut op = p.op();
        let stop = Arc::new(super::peer::Stop::default());
        op.cancellation = stop.as_ref();
        p.stop_at_order_commit(Arc::clone(&stop));
        let failure = p
            .run(p.client.read_order(&op, account, created.reference()))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::Cancelled,
                Stage::Validated,
                Certainty::NotApplicable
            )
        );
        assert!(failure.evidence.cancellation_requested);
        assert!(failure.problem.is_none() && created.ready().is_none());
        let row = post(
            &failure.evidence,
            Purpose::ReadOrder,
            200,
            Certainty::NotApplicable,
        );
        assert!(row.settled && row.problem.is_none() && row.rejection.is_none());
        assert_eq!(
            row.issuance.order().unwrap().details().status(),
            &OrderStatus::Invalid
        );
        let cause = row.issuance.order_error().unwrap();
        assert!(cause.detail().is_some_and(|s| s == "remote-reason"));
        super::peer::masked(cause);
    });
}
