//! RFC 8555 §§6.5, 6.7 and 7.3.1. Only a settled lookup POST can establish absence.

use std::time::Duration;

use certwright::{
    AccountLookup, AccountOrigin, AccountRole, Certainty, DirectorySnapshot, ExternalAssociation,
    FailureKind, JournalId, LocationStatus, Method, PendingAccount, ProvisionalAccountLocation,
    Purpose, Registration, Rejection, ReleaseKind, Stage,
};
use certwright_mock::{Barrier, Outcome as PeerOutcome};

use super::peer::{
    ACCOUNT, LOOKUP, Peer, Reply, VALID, both, configured, head, limits, local, masked, post,
};

const ABSENT: &str = r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","status":400}"#;
const BAD_NONCE: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;

// Design §§4.1 and 5.3. One credit establishes a pending role, then the nonce child spends
// the entire budget. No matching account, registration POST or imported claim is assumed.
fn pending(p: &Peer) -> DirectorySnapshot {
    let directory = p.discover("");
    let identity = p.identity(&directory);
    let mut op = p.op();
    op.attempt_limit = 1;
    p.nonce("AQ");
    let failure = p
        .run(
            p.client
                .register_account(&op, &PendingAccount::new(&identity), Registration::new()),
        )
        .unwrap_err();
    assert_eq!(
        (failure.kind, failure.effect),
        (FailureKind::BudgetExhausted, Certainty::Unsent)
    );
    let [parent, child] = failure.evidence.attempts.as_slice() else {
        panic!("expected one nonce child")
    };
    assert!(!parent.dispatched() && parent.status.is_none());
    assert_eq!(
        parent.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Fenced)
    );
    assert_eq!((child.method, child.status), (Method::Head, Some(200)));
    assert!(child.settled && child.headers_recorded && child.parent == Some(parent.id));
    assert_eq!(p.role(), AccountRole::Pending);
    directory
}

#[test]
fn an_exact_parent_problem_requires_settlement_and_keeps_the_pending_role() {
    // RFC 7807 §3.1. The optional status may be absent, and the type is compared after decoding.
    let escaped = r#"{"type":"urn:ietf:params:acme:error:accountDoesNotEx\u0069st"}"#;
    for (body, lose_ack) in [(ABSENT, false), (escaped, false), (ABSENT, true)] {
        both(4, &[], |p| {
            let directory = pending(p);
            p.nonce("Ag");
            p.queue(p.jwk(
                "Ag",
                LOOKUP,
                &Reply::problem(400, body).field("Location", ACCOUNT),
            ));
            p.at_post_settlement(lose_ack, |stage, failure| {
                // A failed HTTP exchange can be a conclusive answer to this typed query
                // only after the observer's settlement acknowledgment (design §6.2).
                assert_eq!(stage, Stage::BodyComplete);
                assert_eq!(failure, Some(FailureKind::Acme));
            });
            let result = p.run(p.client.lookup_account(&p.op(), &p.identity(&directory)));
            let evidence = if lose_ack {
                let error = result.unwrap_err();
                assert_eq!(error.kind, FailureKind::Observer);
                *error.evidence
            } else {
                let observed = result.unwrap();
                assert!(matches!(observed.value, AccountLookup::Absent));
                observed.evidence
            };
            let row = evidence.decisive_attempt().unwrap();
            assert_eq!(row.method, Method::Post);
            assert_eq!(row.purpose, Purpose::NewAccount);
            assert_eq!(row.status, Some(400));
            assert_eq!(row.stage, Stage::BodyComplete);
            assert_eq!(row.settled, !lose_ack);
            assert!(row.headers_recorded && row.parent.is_none() && row.pin.is_none());
            assert!(
                row.problem
                    .as_ref()
                    .unwrap()
                    .problem_type()
                    .eq("urn:ietf:params:acme:error:accountDoesNotExist")
            );
            assert!(row.rejection.is_none() && evidence.provisional_account.is_none());
            assert_eq!(row.effect, Certainty::NotApplicable);
            assert_eq!(p.role(), AccountRole::Pending);
        });
    }
}

#[test]
fn wrong_status_media_type_duplicates_and_subproblems_are_inconclusive() {
    // RFC 8555 §§6.7.1 and 7.3.1, design §§3.2 and 14.2. Include a decoded duplicate.
    let other = r#"{"type":"urn:example:remote-problem","detail":"remote-detail","subproblems":[{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}]}"#;
    let duplicate = r#"{"type":"urn:example:other","t\u0079pe":"urn:ietf:params:acme:error:accountDoesNotExist"}"#;
    let missing = r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}"#;
    for (reply, status, kind) in [
        (Reply::problem(404, missing), 404, FailureKind::Acme),
        (
            Reply::problem(
                400,
                r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","status":404}"#,
            ),
            400,
            FailureKind::Acme,
        ),
        (Reply::problem(400, other), 400, FailureKind::Acme),
        (
            Reply::problem(400, duplicate),
            400,
            FailureKind::InvalidResponse,
        ),
        (
            Reply::problem(
                400,
                r#"{"type":"urn:ietf:params:acme:error:accountdoesnotexist"}"#,
            ),
            400,
            FailureKind::Acme,
        ),
        (Reply::json(400, ABSENT), 400, FailureKind::InvalidResponse),
        (
            Reply::account(201, VALID),
            201,
            FailureKind::InvalidResponse,
        ),
        (
            Reply::account(302, VALID),
            302,
            FailureKind::InvalidResponse,
        ),
    ] {
        both(4, &[], |p| {
            let directory = pending(p);
            p.nonce("Ag");
            p.queue(p.jwk("Ag", LOOKUP, &reply));
            let failure = p
                .run(p.client.lookup_account(&p.op(), &p.identity(&directory)))
                .unwrap_err();
            assert_eq!(failure.kind, kind);
            assert_eq!(failure.effect, Certainty::NotApplicable);
            assert_eq!(failure.problem.is_some(), kind == FailureKind::Acme);
            assert!(failure.evidence.provisional_account.is_none());
            let row = post(
                &failure.evidence,
                Purpose::NewAccount,
                status,
                Certainty::NotApplicable,
            );
            assert!(row.rejection.is_none());
        });
    }
}

#[test]
fn a_nonce_child_cannot_supply_a_negative_lookup_or_a_location() {
    both(4, &[], |p| {
        let directory = pending(p);
        p.fallback(&Reply::problem(400, ABSENT).field("Location", ACCOUNT));
        let failure = p
            .run(p.client.lookup_account(&p.op(), &p.identity(&directory)))
            .unwrap_err();
        assert_eq!(failure.kind, FailureKind::Acme);
        let [parent, head, get] = failure.evidence.attempts.as_slice() else {
            panic!("missing nonce fallback")
        };
        assert_eq!((head.method, get.method), (Method::Head, Method::Get));
        assert_eq!((head.status, get.status), (Some(405), Some(400)));
        assert_eq!(failure.evidence.decisive, Some(get.id));
        assert!(get.problem.is_some() && get.settled && get.headers_recorded);
        assert!(parent.problem.is_none() && !parent.dispatched());
        assert!(failure.evidence.provisional_account.is_none());
    });
}

#[test]
fn volatile_rejection_discards_the_replacement_and_never_retries() {
    both(5, &[], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        p.nonce("AQ");
        p.queue(p.jwk("AQ", "{}", &Reply::problem(400, BAD_NONCE).nonce("Ag")));
        let rejected = p
            .run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap_err();
        let row = post(
            &rejected.evidence,
            Purpose::NewAccount,
            400,
            Certainty::Rejected,
        );
        assert_eq!(rejected.kind, FailureKind::Acme);
        let reason = row.rejection.unwrap();
        assert!(reason.acknowledged && reason.reason == Rejection::BadNonce);
        assert_eq!(
            row.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Settled)
        );
        assert_eq!(p.server.journal().requests, 3);

        p.nonce("Aw");
        p.queue(p.jwk("Aw", LOOKUP, &Reply::problem(400, ABSENT)));
        let lookup = p.run(p.client.lookup_account(&p.op(), &identity)).unwrap();
        assert!(matches!(lookup.value, AccountLookup::Absent));
    });
}

// Design §§6.3 and 10.3. The mock records acceptance before losing the response.
// A miss cannot authorize a second registration, even under a new operation ID.
#[test]
fn a_partial_creation_allows_only_original_key_comparison_after_a_miss() {
    for conflict in [false, true] {
        both(7, &[3], |p| {
            let directory = p.discover("");
            let identity = p.identity(&directory);
            let pending = PendingAccount::new(&identity);
            p.nonce("AQ");
            p.queue(
                p.jwk("AQ", "{}", &Reply::account(201, VALID).nonce("Ag"))
                    .effect()
                    .disconnect_at(Barrier::AfterBody(4))
                    .unwrap(),
            );
            let lost = p
                .run(
                    p.client
                        .register_account(&p.op(), &pending, Registration::new()),
                )
                .unwrap_err();
            let row = post(&lost.evidence, Purpose::NewAccount, 201, Certainty::Unknown);
            assert_eq!(lost.stage, Stage::Headers);
            assert!(row.body_bytes.is_none() && row.pin.as_ref().unwrap().released.is_none());
            let location = lost.evidence.provisional_account.as_ref().unwrap();
            masked(location);
            assert!(location.as_str().eq(&p.url(ACCOUNT)));
            assert_eq!(location.scope(), p.client.scope());
            assert_eq!(location.claim(), &p.claim);
            assert_eq!(location.operation(), lost.evidence.operation);
            assert_eq!(Some(location.journal()), lost.evidence.journal);
            assert_eq!(location.attempt(), row.id);
            let recovery = p.identity(&directory).with_provisional(location);
            let before = p.identities();
            let denied = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&recovery),
                    Registration::new(),
                ))
                .unwrap_err();
            local(&denied, FailureKind::PolicyDenied, Certainty::Unsent);
            assert_eq!(p.identities(), before);

            // Never use the nonce from the incomplete 201. The separate lookup starts cold.
            p.nonce("Aw");
            p.queue(p.jwk("Aw", LOOKUP, &Reply::problem(400, ABSENT)));
            let miss = p.run(p.client.lookup_account(&p.op(), &recovery)).unwrap();
            assert!(matches!(miss.value, AccountLookup::Absent));
            post(
                &miss.evidence,
                Purpose::NewAccount,
                400,
                Certainty::NotApplicable,
            );
            assert_eq!(p.role(), AccountRole::Pending);
            let duplicate = p
                .run(
                    p.client
                        .register_account(&p.op(), &pending, Registration::new()),
                )
                .unwrap_err();
            local(&duplicate, FailureKind::PolicyDenied, Certainty::Unsent);

            // RFC 8555 §6.4 and design §3.1. Equivalent decoded escapes do not match.
            let supplied = if conflict {
                "/account/%61?ref=%2f&ref=%2f"
            } else {
                ACCOUNT
            };
            p.nonce("BA");
            p.queue(p.jwk(
                "BA",
                LOOKUP,
                &Reply::json(200, VALID).field("Location", supplied),
            ));
            let recovered = p.run(p.client.lookup_account(&p.op(), &recovery));
            if conflict {
                let error = recovered.unwrap_err();
                assert_eq!(error.kind, FailureKind::BindingMismatch);
                post(
                    &error.evidence,
                    Purpose::NewAccount,
                    200,
                    Certainty::NotApplicable,
                );
                assert_eq!(p.role(), AccountRole::Pending);
            } else {
                let found = recovered.unwrap();
                post(
                    &found.evidence,
                    Purpose::NewAccount,
                    200,
                    Certainty::NotApplicable,
                );
                let AccountLookup::Found(hit) = found.value else {
                    panic!("expected a late hit")
                };
                assert!(matches!(hit.origin(), AccountOrigin::Lookup));
                assert_eq!(
                    hit.reference().reference().association(),
                    ExternalAssociation::Unproven
                );
                p.commit(&hit);
            }
        });
    }
}

#[test]
fn lost_headers_cannot_prove_no_write_or_enable_a_second_enrollment() {
    both(3, &[3], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        let pending = PendingAccount::new(&identity);
        p.nonce("AQ");
        p.queue(
            p.jwk("AQ", "{}", &Reply::account(201, VALID))
                .effect()
                .disconnect_at(Barrier::AfterEffect)
                .unwrap(),
        );
        let lost = p
            .run(
                p.client
                    .register_account(&p.op(), &pending, Registration::new()),
            )
            .unwrap_err();
        let row = lost.evidence.decisive_attempt().unwrap();
        assert_eq!(
            (lost.stage, lost.effect),
            (Stage::PossibleWrite, Certainty::Unknown)
        );
        assert!(row.handed_off() && row.settled && !row.headers_recorded);
        assert!(row.status.is_none() && row.metadata.is_none() && row.problem.is_none());
        assert!(lost.evidence.provisional_account.is_none());
        assert!(row.pin.as_ref().unwrap().released.is_none());
        let event = p.server.wait_done(3, Duration::from_secs(30)).unwrap();
        assert_eq!(event.outcome, PeerOutcome::Abrupt);
        assert_eq!(event.response_bytes, 0);
        let duplicate = p
            .run(
                p.client
                    .register_account(&p.op(), &pending, Registration::new()),
            )
            .unwrap_err();
        local(&duplicate, FailureKind::PolicyDenied, Certainty::Unsent);
    });
}

#[test]
fn a_lookup_head_alone_blocks_enrollment_and_never_grants_account_authority() {
    both(4, &[], |p| {
        let directory = pending(p);
        let identity = p.identity(&directory);
        p.nonce("Ag");
        p.queue(
            p.jwk("Ag", LOOKUP, &Reply::account(200, VALID))
                .disconnect_at(Barrier::AfterHead)
                .unwrap(),
        );
        let lost = p
            .run(p.client.lookup_account(&p.op(), &identity))
            .unwrap_err();
        post(
            &lost.evidence,
            Purpose::NewAccount,
            200,
            Certainty::NotApplicable,
        );
        let location = lost.evidence.provisional_account.as_ref().unwrap();
        assert!(location.as_str().eq(&p.url(ACCOUNT)));
        let blocked = p
            .run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap_err();
        local(&blocked, FailureKind::PolicyDenied, Certainty::Unsent);
        assert_eq!(p.role(), AccountRole::Pending);
    });
}

// RFC 8555 §§7.1.2 and 7.3, RFC 9110 §10.2.2. Never promote a partial account or an
// ambiguous, unauthorized or unsafe response target, even under a success status.
#[test]
fn the_location_and_complete_account_have_independent_validation_boundaries() {
    for reply in [
        Reply::json(201, VALID),
        Reply::account(201, VALID).field("Location", ACCOUNT),
        Reply::json(201, VALID).field("Location", "/account/%2e%2E/other"),
        Reply::json(201, VALID).field("Location", "https://127.0.0.1/account/foreign"),
        Reply::json(201, VALID).field("Location", ""),
    ] {
        both(3, &[3], |p| {
            let directory = p.discover("");
            let identity = p.identity(&directory);
            p.nonce("AQ");
            p.queue(p.jwk("AQ", "{}", &reply).effect());
            let error = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&identity),
                    Registration::new(),
                ))
                .unwrap_err();
            assert_eq!(error.kind, FailureKind::InvalidResponse);
            let row = post(
                &error.evidence,
                Purpose::NewAccount,
                201,
                Certainty::Unknown,
            );
            assert!(head(row).info().location().is_none());
            assert!(error.evidence.provisional_account.is_none());
            assert_eq!(p.role(), AccountRole::Pending);
        });
    }
    for body in [
        "{}",
        r#"{"status":"valid","st\u0061tus":"revoked"}"#,
        r#"{"status":"valid","extension":{"tag":1,"t\u0061g":2}}"#,
        r#"{"status":"valid","onlyReturnExisting":false}"#,
        r#"{"status":"valid"}{}"#,
    ] {
        both(3, &[3], |p| {
            let directory = p.discover("");
            let identity = p.identity(&directory);
            p.nonce("AQ");
            p.queue(p.jwk("AQ", "{}", &Reply::account(201, body)).effect());
            let error = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&identity),
                    Registration::new(),
                ))
                .unwrap_err();
            assert_eq!(
                (error.kind, error.stage),
                (FailureKind::InvalidResponse, Stage::BodyComplete)
            );
            post(
                &error.evidence,
                Purpose::NewAccount,
                201,
                Certainty::Unknown,
            );
            let location = error.evidence.provisional_account.as_ref().unwrap();
            assert!(location.as_str().eq(&p.url(ACCOUNT)));
        });
    }
}

#[test]
fn an_active_role_rejects_a_lookup_hit_for_a_different_url() {
    both(5, &[3], |p| {
        let directory = p.discover("");
        let original = p.create(&directory);
        let identity = p.identity(&directory);
        p.nonce("Ag");
        let reply = Reply::json(200, VALID).field("Location", "/account/other");
        p.queue(p.jwk("Ag", LOOKUP, &reply));
        let error = p
            .run(p.client.lookup_account(&p.op(), &identity))
            .unwrap_err();
        assert_eq!(error.kind, FailureKind::BindingMismatch);
        let row = post(
            &error.evidence,
            Purpose::NewAccount,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(error.stage, Stage::Headers);
        assert!(row.body_bytes.is_none() && original.usable().is_none());
        let before = p.identities();
        let quarantined = p
            .run(p.client.lookup_account(&p.op(), &identity))
            .unwrap_err();
        local(
            &quarantined,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        assert_eq!(p.identities(), before);
        assert_eq!(
            p.role().active_target().unwrap(),
            original.reference().reference().url()
        );
    });
}

// Design §§4.1 and 10.2. Nothing depends on the network winning a race with a timer.
#[test]
fn cancellation_during_the_header_commit_preserves_the_debit_and_comparison_only_location() {
    both(3, &[3], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        p.nonce("AQ");
        p.queue(p.jwk("AQ", "{}", &Reply::account(201, VALID)).effect());
        let stop = p.cancel_on_registration_head();
        let mut op = p.op();
        op.cancellation = stop.as_ref();
        let result = p
            .run(p.client.register_account(
                &op,
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap_err();
        assert_eq!(
            (result.kind, result.stage),
            (FailureKind::Cancelled, Stage::Headers)
        );
        assert_eq!(result.effect, Certainty::Unknown);
        let row = post(
            &result.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Unknown,
        );
        assert!(result.evidence.cancellation_requested);
        assert!(row.body_bytes.is_none() && row.pin.as_ref().unwrap().released.is_none());
        let location = result.evidence.provisional_account.as_ref().unwrap();
        assert_eq!(location.attempt(), row.id);
        assert!(location.as_str().eq(&p.url(ACCOUNT)));
        let unrelated = ProvisionalAccountLocation::restore(
            &p.routes,
            &p.claim,
            location.operation(),
            JournalId::new([7; 16]).unwrap(),
            location.attempt(),
            location.as_str(),
            p.client.limits(),
        )
        .unwrap();
        let wrong_journal = p.identity(&directory).with_provisional(&unrelated);
        let before = p.identities();
        let denied = p
            .run(p.client.lookup_account(&p.op(), &wrong_journal))
            .unwrap_err();
        local(
            &denied,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        assert_eq!(p.identities(), before);
        assert_eq!(p.role(), AccountRole::Pending);
    });
}

// Design §§4.3–4.5. A declared response length can cross the active body allowance by
// one byte. A complete success head must still retain its validated Location.
#[test]
fn the_account_body_grant_is_independent_of_discovery_and_the_location() {
    let grant = VALID.len().checked_add(1).unwrap();
    let policy = limits().with_body_bytes(grant).unwrap();
    for suffix in ["", " ", "  "] {
        configured(&policy, None, 3, &[3], |p| {
            let directory = p.discover("");
            let identity = p.identity(&directory);
            let body = format!("{VALID}{suffix}");
            p.nonce("AQ");
            p.queue(p.jwk("AQ", "{}", &Reply::account(201, &body)).effect());
            let result = p.run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ));
            if body.len() > grant {
                let error = result.unwrap_err();
                assert_eq!(
                    (error.kind, error.stage),
                    (FailureKind::InvalidResponse, Stage::Headers)
                );
                let row = post(
                    &error.evidence,
                    Purpose::NewAccount,
                    201,
                    Certainty::Unknown,
                );
                assert!(row.body_bytes.is_none());
                let location = error.evidence.provisional_account.as_ref().unwrap();
                assert!(location.as_str().eq(&p.url(ACCOUNT)));
            } else {
                let success = result.unwrap();
                let row = post(
                    &success.evidence,
                    Purpose::NewAccount,
                    201,
                    Certainty::Confirmed,
                );
                assert_eq!(row.body_bytes, Some(body.len()));
            }
        });
    }
}

// Design §6.2. A route to newAccount cannot also authorize a returned account URL.
#[test]
fn the_registration_address_pin_grants_no_read_access_to_the_returned_location() {
    configured(&limits(), Some(Purpose::ReadAccount), 3, &[3], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        p.nonce("AQ");
        p.queue(p.jwk("AQ", "{}", &Reply::account(201, VALID)).effect());
        let error = p
            .run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap_err();
        let row = post(
            &error.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Unknown,
        );
        assert_eq!(head(row).info().location_status(), LocationStatus::Denied);
        assert!(error.evidence.provisional_account.is_none());
        assert_eq!(p.role(), AccountRole::Pending);
    });
}

// RFC 8555 §§7.1.2, 7.1.6 and 7.3.1. A lookup can find a disabled account. The
// observed status and the right to make another change are independent.
#[test]
fn a_lookup_hit_with_inactive_status_withdraws_an_earlier_confirmation() {
    for status in ["deactivated", "revoked", "opaque-future-state"] {
        both(5, &[3], |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let earlier = created.usable().unwrap().clone();
            let identity = p.identity(&directory);
            let body = format!(r#"{{"status":"{status}"}}"#);
            p.nonce("Ag");
            p.queue(p.jwk("Ag", LOOKUP, &Reply::account(200, &body)));
            let observed = p.run(p.client.lookup_account(&p.op(), &identity)).unwrap();
            let AccountLookup::Found(hit) = observed.value else {
                panic!("expected an account observation");
            };
            assert!(hit.status().as_str().eq(status));
            assert!(hit.usable().is_none() && created.usable().is_none());
            assert_eq!(
                post(
                    &observed.evidence,
                    Purpose::NewAccount,
                    200,
                    Certainty::NotApplicable
                )
                .stage,
                Stage::Validated
            );
            let before = p.identities();
            let denied = p
                .run(p.client.update_contacts(
                    &p.op(),
                    &certwright::Account::new(&identity, &earlier),
                    certwright::ContactUpdate::clear(p.client.scope()),
                ))
                .unwrap_err();
            local(&denied, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(p.identities(), before);
        });
    }
}
