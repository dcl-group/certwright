//! RFC 8555 §§7.1.2 and 7.3.2, design §6.2. Observe the actual list before confirming a write.

use certwright::{
    Account, AccountOrigin, Certainty, ContactDiscrepancy, ContactError, ContactUpdate, Contacts,
    FailureKind, ListingCapability, PendingAccount, Purpose, Registration, Scope, Stage,
};

use super::peer::{ACCOUNT, Reply, VALID, both, configured, limits, local, masked, post};

// RFC 6068 §2. Preserve percent-escape spelling and duplicate occurrences.
const FIRST: &str = "mailto:private-owner%3Fops@unit.example";
const SECOND: &str = "mailto:private-backup@unit.example";
const REPLACE: &str = r#"{"contact":["mailto:private-owner%3Fops@unit.example","mailto:private-backup@unit.example","mailto:private-owner%3Fops@unit.example"]}"#;
const CLEAR: &str = r#"{"contact":[]}"#;

#[test]
fn reordered_duplicates_confirm_the_replace_and_an_explicit_clear_is_a_distinct_write() {
    both(6, &[3, 5, 6], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, created.usable().unwrap());
        let entries = [FIRST, SECOND, FIRST];
        let update =
            ContactUpdate::replace(Contacts::new(&entries, p.client.limits()).unwrap()).unwrap();
        masked(&update);
        let body = format!(r#"{{"contact":["{SECOND}","{FIRST}","{FIRST}"],"status":"valid"}}"#);
        p.nonce("Ag");
        p.queue(
            p.kid("Ag", REPLACE, &Reply::account(200, &body).nonce("Aw"))
                .effect(),
        );
        let replaced = p
            .run(p.client.update_contacts(&p.op(), &account, update))
            .unwrap();
        let row = post(
            &replaced.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Confirmed,
        );
        assert!(
            super::head(row)
                .info()
                .location()
                .is_some_and(|url| url == p.url(ACCOUNT))
        );
        assert!(matches!(replaced.value.origin(), AccountOrigin::Updated));
        let observed = replaced.value.contacts().unwrap();
        masked(observed);
        assert!(observed.as_slice().eq(&[SECOND, FIRST, FIRST]));

        let empty = Contacts::new(&[], p.client.limits()).unwrap();
        assert_eq!(
            ContactUpdate::replace(empty).unwrap_err(),
            ContactError::EmptyReplacement
        );
        let scope = p.client.scope();
        let other = Scope::new(scope.provider(), 2, scope.directory().clone());
        let account = Account::new(&identity, replaced.value.usable().unwrap());
        let wrong = p
            .run(
                p.client
                    .update_contacts(&p.op(), &account, ContactUpdate::clear(&other)),
            )
            .unwrap_err();
        local(&wrong, FailureKind::BindingMismatch, Certainty::Unsent);

        // The rejected clear could not consume the cached nonce. No registration fields may leak.
        let empty_echo = r#"{"status":"valid","contact":[]}"#;
        p.queue(p.kid("Aw", CLEAR, &Reply::json(200, empty_echo)).effect());
        let cleared = p
            .run(
                p.client
                    .update_contacts(&p.op(), &account, ContactUpdate::clear(scope)),
            )
            .unwrap();
        post(
            &cleared.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Confirmed,
        );
        assert_eq!(cleared.evidence.attempts.len(), 1);
        assert!(matches!(cleared.value.origin(), AccountOrigin::Updated));
        assert_eq!(cleared.value.contacts().unwrap().as_slice().len(), 0);
        assert!(observed.as_slice().eq(&[SECOND, FIRST, FIRST]));
    });
}

#[test]
fn omitted_empty_changed_and_different_multiplicities_need_an_independent_read() {
    for echo in [
        None,
        Some(&[][..]),
        Some(&[FIRST, SECOND, SECOND]),
        Some(&["mailto:private-owner%3fops@unit.example", SECOND, FIRST]),
    ] {
        both(6, &[3, 5], |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let identity = p.identity(&directory);
            let account = Account::new(&identity, created.usable().unwrap());
            let update = ContactUpdate::replace(
                Contacts::new(&[FIRST, SECOND, FIRST], p.client.limits()).unwrap(),
            )
            .unwrap();
            let body = echo.map_or_else(
                || VALID.to_owned(),
                |observed| serde_json::json!({"status":"valid","contact":observed}).to_string(),
            );
            p.nonce("Ag");
            p.queue(
                p.kid("Ag", REPLACE, &Reply::json(200, &body).nonce("Aw"))
                    .effect(),
            );
            let changed = p
                .run(p.client.update_contacts(&p.op(), &account, update))
                .unwrap();
            let row = post(
                &changed.evidence,
                Purpose::UpdateContacts,
                200,
                Certainty::Unknown,
            );
            assert_eq!(row.stage, Stage::Validated);
            assert!(changed.value.usable().is_some());
            match echo {
                None => {
                    assert!(matches!(
                        changed.value.origin(),
                        AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing)
                    ));
                    assert!(changed.value.contacts().is_none());
                }
                Some(expected) => {
                    assert!(matches!(
                        changed.value.origin(),
                        AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Different)
                    ));
                    assert!(changed.value.contacts().unwrap().as_slice().eq(expected));
                }
            }
            assert_eq!(p.server.journal().requests, 5);

            // RFC 8555 §6.3. This is a separate POST-as-GET, never another update.
            let actual =
                format!(r#"{{"status":"valid","contact":["{FIRST}","{SECOND}","{FIRST}"]}}"#);
            p.queue(p.kid("Aw", "", &Reply::json(200, &actual)));
            let view = Account::new(&identity, changed.value.reference());
            let read = p.run(p.client.read_account(&p.op(), &view)).unwrap();
            post(
                &read.evidence,
                Purpose::ReadAccount,
                200,
                Certainty::NotApplicable,
            );
            assert_ne!(changed.evidence.operation, read.evidence.operation);
            assert!(matches!(read.value.origin(), AccountOrigin::Read));
            assert!(
                read.value
                    .contacts()
                    .unwrap()
                    .as_slice()
                    .eq(&[FIRST, SECOND, FIRST])
            );
            assert_eq!(row.effect, Certainty::Unknown);
        });
    }
}

#[test]
fn an_omitted_clear_echo_is_not_an_empty_array_and_bad_contact_data_is_a_failure() {
    for (body, malformed) in [
        (VALID, false),
        (r#"{"status":"valid","contact":null}"#, true),
        (
            r#"{"status":"valid","contact":["mailto:private-owner@unit.example?bcc=other"]}"#,
            true,
        ),
    ] {
        both(5, &[3, 5], |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let identity = p.identity(&directory);
            let account = Account::new(&identity, created.usable().unwrap());
            p.nonce("Ag");
            p.queue(p.kid("Ag", CLEAR, &Reply::json(200, body)).effect());
            let result = p.run(p.client.update_contacts(
                &p.op(),
                &account,
                ContactUpdate::clear(p.client.scope()),
            ));
            if malformed {
                let error = result.unwrap_err();
                assert_eq!(
                    (error.kind, error.effect),
                    (FailureKind::InvalidResponse, Certainty::Unknown)
                );
                post(
                    &error.evidence,
                    Purpose::UpdateContacts,
                    200,
                    Certainty::Unknown,
                );
            } else {
                let observed = result.unwrap();
                post(
                    &observed.evidence,
                    Purpose::UpdateContacts,
                    200,
                    Certainty::Unknown,
                );
                assert!(matches!(
                    observed.value.origin(),
                    AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing)
                ));
                assert!(observed.value.contacts().is_none());
            }
        });
    }
}

// RFC 8555 §§6.3 and 7.3.2, design §6.2. Omission on a read cannot confirm a clear.
#[test]
fn a_second_omission_leaves_the_last_contact_clear_unconfirmed() {
    both(7, &[3, 6], |p| {
        let directory = p.discover("");
        let original = p.create(&directory);
        let identity = p.identity(&directory);
        let body = format!(r#"{{"status":"valid","contact":["{FIRST}"]}}"#);
        p.nonce("Ag");
        p.queue(p.kid("Ag", "", &Reply::json(200, &body).nonce("Aw")));
        let view = Account::new(&identity, original.reference());
        let before = p.run(p.client.read_account(&p.op(), &view)).unwrap();
        let last = before.value.contacts().unwrap();
        assert!(last.as_slice().eq(&[FIRST]));

        p.queue(
            p.kid("Aw", CLEAR, &Reply::json(200, VALID).nonce("BA"))
                .effect(),
        );
        let account = Account::new(&identity, before.value.usable().unwrap());
        let clear = ContactUpdate::clear(p.client.scope());
        let update = p
            .run(p.client.update_contacts(&p.op(), &account, clear))
            .unwrap();
        let row = post(
            &update.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Unknown,
        );
        assert_eq!(
            update.value.origin(),
            AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing)
        );
        assert!(update.value.contacts().is_none());

        p.queue(p.kid("BA", "", &Reply::json(200, VALID)));
        let view = Account::new(&identity, update.value.reference());
        let read = p.run(p.client.read_account(&p.op(), &view)).unwrap();
        post(
            &read.evidence,
            Purpose::ReadAccount,
            200,
            Certainty::NotApplicable,
        );
        assert_ne!(update.evidence.operation, read.evidence.operation);
        assert_eq!(read.value.origin(), AccountOrigin::Read);
        assert!(read.value.contacts().is_none() && read.value.usable().is_some());
        assert!(last.as_slice().eq(&[FIRST]));
        assert_eq!(row.effect, Certainty::Unknown);
    });
}

// RFC 8555 §7.3.2 and design §6.2. A nonempty echo contradicts an explicit clear.
// Keep that observation and require a separately admitted read for reconciliation.
#[test]
fn a_nonempty_echo_after_clear_never_confirms_or_replays_the_change() {
    both(6, &[3, 5], |p| {
        let directory = p.discover("");
        let original = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, original.usable().unwrap());
        let reply = format!(r#"{{"status":"valid","contact":["{SECOND}","{SECOND}"]}}"#);
        p.nonce("Ag");
        p.queue(
            p.kid("Ag", CLEAR, &Reply::json(200, &reply).nonce("Aw"))
                .effect(),
        );
        let changed = p
            .run(p.client.update_contacts(
                &p.op(),
                &account,
                ContactUpdate::clear(p.client.scope()),
            ))
            .unwrap();
        let row = post(
            &changed.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Unknown,
        );
        assert_eq!(
            changed.value.origin(),
            AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Different)
        );
        assert!(
            changed
                .value
                .contacts()
                .unwrap()
                .as_slice()
                .eq(&[SECOND, SECOND])
        );

        p.queue(p.kid(
            "Aw",
            "",
            &Reply::json(200, r#"{"status":"valid","contact":[]}"#),
        ));
        let read = p
            .run(
                p.client
                    .read_account(&p.op(), &Account::new(&identity, changed.value.reference())),
            )
            .unwrap();
        post(
            &read.evidence,
            Purpose::ReadAccount,
            200,
            Certainty::NotApplicable,
        );
        assert_ne!(changed.evidence.operation, read.evidence.operation);
        assert_eq!(read.value.contacts().unwrap().as_slice().len(), 0);
        assert_eq!(row.effect, Certainty::Unknown);
    });
}

#[test]
fn the_active_contact_limits_apply_before_the_nonce_and_again_on_receipt() {
    // Design §4.3. The caller can construct a list under wider limits than the live client's.
    let active = limits()
        .with_contacts(2)
        .unwrap()
        .with_contact_bytes(FIRST.len())
        .unwrap();
    configured(&active, None, 5, &[3, 5], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        let pending = PendingAccount::new(&identity);
        let longer = FIRST.replace("owner", "owners");
        for list in [&[FIRST, FIRST, FIRST][..], &[longer.as_str()]] {
            let input = Registration::new().with_contacts(Contacts::new(list, &limits()).unwrap());
            let failure = p
                .run(p.client.register_account(&p.op(), &pending, input))
                .unwrap_err();
            assert_eq!(failure.kind, FailureKind::InvalidInput);
            assert_eq!(failure.effect, Certainty::Unsent);
            assert!(
                failure
                    .evidence
                    .attempts
                    .iter()
                    .all(|row| !row.dispatched())
            );
        }
        let contacts = Contacts::new(&[FIRST, FIRST], &limits()).unwrap();
        let payload = format!(r#"{{"contact":["{FIRST}","{FIRST}"]}}"#);
        let exact = format!(r#"{{"status":"valid","contact":["{FIRST}","{FIRST}"]}}"#);
        p.nonce("AQ");
        p.queue(p.jwk("AQ", &payload, &Reply::account(201, &exact)).effect());
        let created = p
            .run(p.client.register_account(
                &p.op(),
                &pending,
                Registration::new().with_contacts(contacts),
            ))
            .unwrap();
        post(
            &created.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Confirmed,
        );
        assert!(
            created
                .value
                .contacts()
                .unwrap()
                .as_slice()
                .eq(&[FIRST, FIRST])
        );
        p.commit(&created.value);

        let account = Account::new(&identity, created.value.usable().unwrap());
        let update =
            ContactUpdate::replace(Contacts::new(&[FIRST, FIRST], &limits()).unwrap()).unwrap();
        let excess = format!(r#"{{"status":"valid","contact":["{FIRST}","{FIRST}","{FIRST}"]}}"#);
        p.nonce("Ag");
        p.queue(p.kid("Ag", &payload, &Reply::json(200, &excess)).effect());
        let failure = p
            .run(p.client.update_contacts(&p.op(), &account, update))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::InvalidResponse, Certainty::Unknown)
        );
        post(
            &failure.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Unknown,
        );
    });
}

#[test]
fn the_read_pin_cannot_substitute_for_update_or_listing_permission() {
    configured(&limits(), Some(Purpose::UpdateContacts), 3, &[3], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, created.usable().unwrap());
        let before = p.identities();
        let denied = p
            .run(p.client.update_contacts(
                &p.op(),
                &account,
                ContactUpdate::clear(p.client.scope()),
            ))
            .unwrap_err();
        local(&denied, FailureKind::PolicyDenied, Certainty::Unsent);
        assert_eq!(p.identities(), before);
    });
    configured(&limits(), Some(Purpose::ListOrders), 3, &[3], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        let body = format!(
            r#"{{"status":"valid","orders":"{}"}}"#,
            p.url("/private-list")
        );
        p.nonce("AQ");
        p.queue(p.jwk("AQ", "{}", &Reply::account(201, &body)).effect());
        let created = p
            .run(p.client.register_account(
                &p.op(),
                &PendingAccount::new(&identity),
                Registration::new(),
            ))
            .unwrap();
        assert!(created.value.usable().is_some());
        assert!(matches!(
            created.value.listing(),
            ListingCapability::Malformed
        ));
    });
}

#[test]
fn a_new_location_cannot_redirect_a_contact_update_to_another_account() {
    both(5, &[3, 5], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, created.usable().unwrap());
        let reply = Reply::json(200, r#"{"status":"valid","contact":[]}"#)
            .field("Location", "/account/other");
        p.nonce("Ag");
        p.queue(p.kid("Ag", CLEAR, &reply).effect());
        let conflict = p
            .run(p.client.update_contacts(
                &p.op(),
                &account,
                ContactUpdate::clear(p.client.scope()),
            ))
            .unwrap_err();
        assert_eq!(
            (conflict.kind, conflict.effect),
            (FailureKind::BindingMismatch, Certainty::Unknown)
        );
        post(
            &conflict.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Unknown,
        );
        assert_eq!(conflict.stage, Stage::Headers);
        assert!(created.usable().is_none());
        assert!(conflict.evidence.provisional_account.is_none());
        assert!(
            p.role()
                .active_target()
                .unwrap()
                .as_str()
                .eq(&p.url(ACCOUNT))
        );
    });
}

// Design §6.2. A checked, conflicting account Location is independent of the body.
// The operation can stop during header acknowledgment (RFC 9110 §10.2.2).
#[test]
fn a_kid_conflict_withdraws_authority_before_body_delivery() {
    use super::journal::Stop;
    use std::sync::Arc;

    for update in [false, true] {
        for conflict in [true, false] {
            let effects: &[usize] = if update { &[3, 5] } else { &[3] };
            both(5, effects, |p| {
                let directory = p.discover("");
                let created = p.create(&directory);
                let identity = p.identity(&directory);
                let old = created.usable().unwrap().clone();
                let location = if conflict { "/account/other" } else { ACCOUNT };
                // No complete object is available to the decoder even if the body were read.
                let reply = Reply::json(200, "{").field("Location", location);
                p.nonce("Ag");
                let (purpose, effect) = if update {
                    p.queue(p.kid("Ag", CLEAR, &reply).effect());
                    (Purpose::UpdateContacts, Certainty::Unknown)
                } else {
                    p.queue(p.kid("Ag", "", &reply));
                    (Purpose::ReadAccount, Certainty::NotApplicable)
                };
                let signal = Arc::new(Stop::default());
                let cancel = Arc::clone(&signal);
                p.after_head(purpose, move || cancel.request());
                let mut op = p.op();
                op.cancellation = signal.as_ref();
                let error = if update {
                    p.run(p.client.update_contacts(
                        &op,
                        &Account::new(&identity, &old),
                        ContactUpdate::clear(p.client.scope()),
                    ))
                } else {
                    p.run(
                        p.client
                            .read_account(&op, &Account::new(&identity, old.as_unconfirmed())),
                    )
                }
                .unwrap_err();
                let row = post(&error.evidence, purpose, 200, effect);
                assert_eq!(error.stage, Stage::Headers);
                assert!(row.body_bytes.is_none() && error.evidence.provisional_account.is_none());
                assert_eq!(created.usable().is_none(), conflict);
                assert_eq!(error.effect, effect);
                // Cooperative cancellation remains the outward reason in both cases.
                assert_eq!(error.kind, FailureKind::Cancelled);
                assert!(error.evidence.cancellation_requested);
                if conflict {
                    let before = p.identities();
                    let stale = p
                        .run(p.client.update_contacts(
                            &p.op(),
                            &Account::new(&identity, &old),
                            ContactUpdate::clear(p.client.scope()),
                        ))
                        .unwrap_err();
                    local(&stale, FailureKind::BindingMismatch, Certainty::Unsent);
                    assert_eq!(p.identities(), before);
                }
            });
        }
    }
}

// RFC 8555 §6.7 and design §6.2. A Location on an error is not an account binding.
#[test]
fn an_error_location_does_not_replace_or_withdraw_a_known_account() {
    both(5, &[3], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, created.reference());
        p.nonce("Ag");
        let body = r#"{"type":"urn:ietf:params:acme:error:malformed","status":400}"#;
        let reply = Reply::problem(400, body).field("Location", "/account/other");
        p.queue(p.kid("Ag", "", &reply));
        let failure = p.run(p.client.read_account(&p.op(), &account)).unwrap_err();
        post(
            &failure.evidence,
            Purpose::ReadAccount,
            400,
            Certainty::NotApplicable,
        );
        assert_eq!(failure.kind, FailureKind::Acme);
        assert!(failure.evidence.provisional_account.is_none());
        let present = created.usable().unwrap().as_unconfirmed().reference();
        assert_eq!(p.role().active_target().unwrap(), present.url());
    });
}

// RFC 8555 §§6.3 and 7.3.2 and design §4.5. A KID already identifies this resource.
// An unusable optional header contributes diagnostics but cannot replace that binding.
#[test]
fn an_unusable_optional_location_preserves_the_bound_account_and_contact_echo() {
    use super::peer::head;
    use certwright::LocationStatus::{Ambiguous, Denied, Invalid};

    for (fields, expected) in [
        (&[""][..], Invalid),
        (&["http://ca.example/account"], Invalid),
        (&["https://other.example/account"], Denied),
        (&[ACCOUNT, "/different"], Ambiguous),
        (&["/other", "/other"], Ambiguous),
    ] {
        both(6, &[3, 6], |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let binding = created.reference();
            let url = binding.reference().url();
            let identity = p.identity(&directory);
            let read = Account::new(&identity, binding);
            let reply = |body| {
                fields
                    .iter()
                    .fold(Reply::json(200, body), |r, v| r.field("Location", v))
            };
            p.nonce("Ag");
            p.queue(p.kid("Ag", "", &reply(VALID).nonce("Aw")));
            let refreshed = p.run(p.client.read_account(&p.op(), &read)).unwrap();
            let active = Account::new(&identity, refreshed.value.usable().unwrap());
            p.queue(
                p.kid("Aw", CLEAR, &reply(r#"{"status":"valid","contact":[]}"#))
                    .effect(),
            );
            let changed = p
                .run(p.client.update_contacts(
                    &p.op(),
                    &active,
                    ContactUpdate::clear(p.client.scope()),
                ))
                .unwrap();
            assert!(matches!(changed.value.origin(), AccountOrigin::Updated));
            assert_eq!(changed.value.contacts().unwrap().as_slice().len(), 0);
            for (observation, purpose, effect) in [
                (&refreshed, Purpose::ReadAccount, Certainty::NotApplicable),
                (&changed, Purpose::UpdateContacts, Certainty::Confirmed),
            ] {
                let row = post(&observation.evidence, purpose, 200, effect);
                assert_eq!(row.stage, Stage::Validated);
                assert_eq!(head(row).info().location_status(), expected);
                assert!(head(row).info().location().is_none());
                assert_eq!(observation.value.reference().reference().url(), url);
                assert!(observation.value.usable().is_some());
            }
            assert!(created.usable().is_some());
        });
    }
}

// Design §§3.2 and 4.1. A stop at settlement cannot change the observed CA effect.
// The test journal commits the matching result before suppressing the acknowledgment.
#[test]
fn interrupted_settlement_preserves_the_observed_contact_effect() {
    use super::journal::Stop;
    use std::sync::Arc;
    for (body, effect) in [
        (r#"{"status":"valid","contact":[]}"#, Certainty::Confirmed),
        (VALID, Certainty::Unknown),
    ] {
        for (lose, stop) in [(true, false), (false, true), (true, true)] {
            both(5, &[3, 5], |p| {
                let directory = p.discover("");
                let created = p.create(&directory);
                let identity = p.identity(&directory);
                let account = Account::new(&identity, created.usable().unwrap());
                let signal = Arc::new(Stop::default());
                let cancel = Arc::clone(&signal);
                p.at_post_settlement(lose, move |stage, failure| {
                    assert_eq!(stage, Stage::Validated);
                    assert_eq!(failure, None);
                    if stop {
                        cancel.request();
                    }
                });
                p.nonce("Ag");
                p.queue(p.kid("Ag", CLEAR, &Reply::json(200, body)).effect());
                let mut op = p.op();
                op.cancellation = signal.as_ref();
                let error = p
                    .run(p.client.update_contacts(
                        &op,
                        &account,
                        ContactUpdate::clear(p.client.scope()),
                    ))
                    .unwrap_err();
                let reason = if lose {
                    FailureKind::Observer
                } else {
                    FailureKind::Cancelled
                };
                assert_eq!((error.kind, error.effect), (reason, effect));
                assert_eq!(error.evidence.cancellation_requested, stop);
                let row = error.evidence.decisive_attempt().unwrap();
                assert_eq!(
                    (row.stage, row.effect, row.settled),
                    (Stage::Validated, effect, !lose)
                );
                assert_eq!(row.purpose, Purpose::UpdateContacts);
                assert!(row.dispatched() && row.handed_off() && row.headers_recorded);
                assert_eq!(row.body_bytes, Some(body.len()));
            });
        }
    }
}

// RFC 8555 §§7.1.2 and 7.3.2. The echoed contacts describe this update. Status
// separately controls whether the caller can submit a subsequent change.
#[test]
fn a_contact_echo_cannot_reactivate_a_disabled_account() {
    for (status, echo, effect) in [
        ("deactivated", r#","contact":[]"#, Certainty::Confirmed),
        ("revoked", "", Certainty::Unknown),
        ("future", r#","contact":[]"#, Certainty::Confirmed),
    ] {
        both(5, &[3, 5], |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let identity = p.identity(&directory);
            let old = created.usable().unwrap().clone();
            let account = Account::new(&identity, &old);
            let body = format!(r#"{{"status":"{status}"{echo}}}"#);
            p.nonce("Ag");
            p.queue(p.kid("Ag", CLEAR, &Reply::json(200, &body)).effect());
            let update = || {
                p.run(p.client.update_contacts(
                    &p.op(),
                    &account,
                    ContactUpdate::clear(p.client.scope()),
                ))
            };
            let observed = update().unwrap();
            post(&observed.evidence, Purpose::UpdateContacts, 200, effect);
            assert!(observed.value.status().as_str().eq(status));
            assert_eq!(
                observed.value.origin(),
                if echo.is_empty() {
                    AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing)
                } else {
                    AccountOrigin::Updated
                }
            );
            assert!(created.usable().is_none() && observed.value.usable().is_none());
            let before = p.identities();
            local(
                &update().unwrap_err(),
                FailureKind::BindingMismatch,
                Certainty::Unsent,
            );
            assert_eq!(p.identities(), before);
        });
    }
}
