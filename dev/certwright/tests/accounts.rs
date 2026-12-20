//! Public account lifecycle against the independent HTTPS verifier (design §§6.2–6.3 and 15.1).
#![cfg(test)]
#![cfg(feature = "https")]

use std::sync::Arc;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountLookup, AccountOrigin,
    AccountReference, AccountRole, AccountStatus, AwsLcSigner, Certainty, Confirmed, ContactUpdate,
    Contacts, DirectorySnapshot, ExternalAssociation, FailureKind, ListingCapability,
    PendingAccount, Purpose, Registration, ReleaseKind, Scope, Stage, Target,
};

#[path = "accounts/binding.rs"]
mod binding;
#[path = "accounts/consent.rs"]
mod consent;
#[path = "accounts/contacts.rs"]
mod contacts;
#[path = "accounts/journal.rs"]
mod journal;
#[path = "accounts/lookup.rs"]
mod lookup;
#[path = "accounts/peer.rs"]
mod peer;

use peer::{ACCOUNT, LOOKUP, Peer, Reply, VALID, both, head, local, masked, post};

fn commit_after_lookup(p: &Peer, directory: &DirectorySnapshot) {
    let identity = p.identity(directory);
    // A pending-key lookup may reuse the JWK nonce. The first KID read must start cold.
    p.queue(p.jwk(
        "private-nonce-02",
        LOOKUP,
        &Reply::account(200, VALID).nonce("Aw"),
    ));
    let lookup = p.run(p.client.lookup_account(&p.op(), &identity)).unwrap();
    post(
        &lookup.evidence,
        Purpose::NewAccount,
        200,
        Certainty::NotApplicable,
    );
    assert_eq!(lookup.evidence.attempts.len(), 1);
    let AccountLookup::Found(hit) = lookup.value else {
        panic!("expected an account")
    };
    assert!(matches!(hit.origin(), AccountOrigin::Lookup));
    p.commit(&hit);
}

fn check_pending(p: &Peer, directory: &DirectorySnapshot, confirmed: &Confirmed) {
    let identity = p.identity(directory);
    let pending = PendingAccount::new(&identity);
    assert_eq!(p.role(), AccountRole::Pending);
    let second = p
        .run(
            p.client
                .register_account(&p.op(), &pending, Registration::new()),
        )
        .unwrap_err();
    local(&second, FailureKind::PolicyDenied, Certainty::Unsent);
    let before = p.identities();
    let read = Account::new(&identity, confirmed.as_unconfirmed());
    let blocked = p.run(p.client.read_account(&p.op(), &read)).unwrap_err();
    local(&blocked, FailureKind::KeyConflict, Certainty::NotApplicable);
    let blocked = p
        .run(p.client.update_contacts(
            &p.op(),
            &Account::new(&identity, confirmed),
            ContactUpdate::clear(p.client.scope()),
        ))
        .unwrap_err();
    local(&blocked, FailureKind::KeyConflict, Certainty::Unsent);
    assert_eq!(p.identities(), before);
}

// RFC 8555 §§7.3 and 7.3.1. Empty input omits contact. Only the issuer supplies a location.
#[test]
fn creation_needs_an_explicit_role_commit_before_a_bound_read() {
    both(6, &[3], |p| {
        let directory = p.discover("");
        let identity = p.identity(&directory);
        let pending = PendingAccount::new(&identity);
        let registration =
            Registration::new().with_contacts(Contacts::new(&[], p.client.limits()).unwrap());
        p.nonce("private-nonce-01");
        p.queue(
            p.jwk(
                "private-nonce-01",
                "{}",
                &Reply::account(201, VALID).nonce("private-nonce-02"),
            )
            .effect(),
        );
        let created = p
            .run(p.client.register_account(&p.op(), &pending, registration))
            .unwrap();
        let row = post(
            &created.evidence,
            Purpose::NewAccount,
            201,
            Certainty::Confirmed,
        );
        assert_eq!(row.stage, Stage::Validated);
        let pin = row.pin.as_ref().unwrap();
        assert_eq!(pin.registry, p.claim.registry());
        assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Settled));
        assert_eq!(created.value.observed_at(), head(row).observed_at());
        assert!(matches!(created.value.origin(), AccountOrigin::Created));
        assert!(matches!(created.value.status(), AccountStatus::Valid));
        assert!(matches!(
            created.value.listing(),
            ListingCapability::Missing
        ));
        assert!(created.value.contacts().is_none());
        let saved = created.value.reference().reference();
        assert_eq!(saved.association(), ExternalAssociation::Unproven);
        assert!(saved.url().as_str().eq(&p.url(ACCOUNT)));
        check_pending(p, &directory, created.value.usable().unwrap());

        commit_after_lookup(p, &directory);

        let resumed = p.client.resume_account(&p.op(), &p.signer, saved).unwrap();
        assert!(resumed.evidence.attempts.is_empty() && resumed.evidence.decisive.is_none());
        assert_eq!(resumed.value.reference().url(), saved.url());
        assert_eq!(p.server.journal().requests, 4);
        let listing = p.url("/list/%61?arg=%2F&arg=%2f");
        let body = format!(
            r#"{{"status":"valid","orders":"{listing}","contact":["urn:example:opaque-contact"]}}"#
        );
        p.nonce("BA");
        p.queue(p.kid("BA", "", &Reply::account(200, &body)));
        let read = p
            .run(
                p.client
                    .read_account(&p.op(), &Account::new(&identity, &resumed.value)),
            )
            .unwrap();
        let row = post(
            &read.evidence,
            Purpose::ReadAccount,
            200,
            Certainty::NotApplicable,
        );
        assert!(
            head(row)
                .info()
                .location()
                .is_some_and(|url| url == saved.url().as_str())
        );
        assert_eq!(read.value.observed_at(), head(row).observed_at());
        assert!(matches!(read.value.origin(), AccountOrigin::Read));
        assert!(
            matches!(read.value.listing(), ListingCapability::Available(url) if url.as_str() == listing)
        );
        assert!(
            read.value
                .contacts()
                .unwrap()
                .as_slice()
                .eq(&["urn:example:opaque-contact"])
        );
        assert!(read.value.usable().is_some());
        assert!(created.value.contacts().is_none());
    });
}

// Design §§3.1, 5.3 and 10.1. Restore checks identity locally, even before discovery.
#[test]
fn restore_does_not_authorize_an_unclassified_or_different_key() {
    both(1, &[], |p| {
        let url = Target::parse(&p.url(ACCOUNT), p.client.limits()).unwrap();
        let saved =
            AccountReference::from_trusted(&p.routes, &p.claim, &url, p.client.limits()).unwrap();
        let other =
            AwsLcSigner::new(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
                .unwrap();
        let wrong_key = p
            .client
            .resume_account(&p.op(), &other, &saved)
            .unwrap_err();
        local(
            &wrong_key,
            FailureKind::KeyConflict,
            Certainty::NotApplicable,
        );
        let current = p.client.scope();
        let generation = Scope::new(current.provider(), 2, current.directory().clone());
        let mut op = p.op();
        op.scope = &generation;
        let wrong_scope = p.client.resume_account(&op, &p.signer, &saved).unwrap_err();
        local(
            &wrong_scope,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        let resumed = p.client.resume_account(&p.op(), &p.signer, &saved).unwrap();
        assert!(resumed.evidence.attempts.is_empty());
        assert_eq!(p.server.journal().connections, 0);

        let directory = p.discover("");
        let identity = p.identity(&directory);
        let before = p.identities();
        let lookup = p
            .run(p.client.lookup_account(&p.op(), &identity))
            .unwrap_err();
        local(&lookup, FailureKind::KeyConflict, Certainty::NotApplicable);
        let read = p
            .run(
                p.client
                    .read_account(&p.op(), &Account::new(&identity, &resumed.value)),
            )
            .unwrap_err();
        local(&read, FailureKind::KeyConflict, Certainty::NotApplicable);
        assert_eq!(p.identities(), before);
    });
}

#[test]
fn retired_and_purged_roles_invalidate_previously_usable_views() {
    both(3, &[3], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, created.usable().unwrap());
        let read = Account::new(&identity, created.reference());
        let scope = p.client.scope();
        p.inventory.retire(scope, &p.claim).unwrap();
        let before = p.identities();
        for purged in [false, true] {
            if purged {
                p.inventory.purge(scope, &p.claim).unwrap();
            }
            let lookup = p
                .run(p.client.lookup_account(&p.op(), &identity))
                .unwrap_err();
            local(&lookup, FailureKind::KeyConflict, Certainty::NotApplicable);
            let refresh = p.run(p.client.read_account(&p.op(), &read)).unwrap_err();
            local(&refresh, FailureKind::KeyConflict, Certainty::NotApplicable);
            let update = p
                .run(
                    p.client
                        .update_contacts(&p.op(), &account, ContactUpdate::clear(scope)),
                )
                .unwrap_err();
            local(&update, FailureKind::KeyConflict, Certainty::Unsent);
        }
        assert_eq!(p.identities(), before);
    });
}

// RFC 8555 §§7.1.2 and 7.3.6. An authenticated observation need not grant authority.
#[test]
fn disabled_and_unknown_status_remain_inert_even_with_a_valid_location() {
    for status in ["deactivated", "revoked", "opaque-future-state"] {
        both(3, &[], |p| {
            let directory = p.discover("");
            let identity = p.identity(&directory);
            let body = format!(r#"{{"status":"{status}","orders":"relative"}}"#);
            p.nonce("AQ");
            p.queue(p.jwk("AQ", "{}", &Reply::account(200, &body)));
            let existing = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&identity),
                    Registration::new(),
                ))
                .unwrap();
            post(
                &existing.evidence,
                Purpose::NewAccount,
                200,
                Certainty::Confirmed,
            );
            let account = existing.value;
            assert!(matches!(account.origin(), AccountOrigin::Existing));
            assert!(matches!(account.listing(), ListingCapability::Malformed));
            assert!(account.usable().is_none());
            masked(account.status());
            let expected = match status {
                "deactivated" => AccountStatus::Deactivated,
                "revoked" => AccountStatus::Revoked,
                _ => AccountStatus::Unknown(status.to_owned()),
            };
            assert_eq!(account.status(), &expected);
        });
    }
}

// RFC 8555 §§7.1.6 and 7.3.6, design §§3.1 and 6.2. Test the live guard on the
// previously returned handle as well as the absence of a new one on the adverse response.
#[test]
fn an_inactive_read_withdraws_previously_issued_update_authority() {
    for status in ["deactivated", "revoked", "opaque-future-state"] {
        both(5, &[3], |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let identity = p.identity(&directory);
            let earlier = created.usable().unwrap().clone();
            let body = format!(r#"{{"status":"{status}"}}"#);
            p.nonce("Ag");
            p.queue(p.kid("Ag", "", &Reply::json(200, &body).nonce("Aw")));
            let read = p
                .run(
                    p.client
                        .read_account(&p.op(), &Account::new(&identity, earlier.as_unconfirmed())),
                )
                .unwrap();
            post(
                &read.evidence,
                Purpose::ReadAccount,
                200,
                Certainty::NotApplicable,
            );
            assert!(read.value.status().as_str().eq(status));
            let attempt = read.evidence.decisive_attempt().unwrap();
            assert_eq!(attempt.account_status.as_deref(), Some(read.value.status()));
            assert!(
                read.evidence
                    .attempts
                    .iter()
                    .filter(|row| row.parent.is_some())
                    .all(|row| row.account_status.is_none())
            );
            assert!(!format!("{attempt:?}").contains("opaque-future-state"));
            assert!(read.value.usable().is_none() && created.usable().is_none());
            assert!(matches!(created.status(), AccountStatus::Valid));
            let before = p.identities();
            let stale = p
                .run(p.client.update_contacts(
                    &p.op(),
                    &Account::new(&identity, &earlier),
                    ContactUpdate::clear(p.client.scope()),
                ))
                .unwrap_err();
            local(&stale, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(p.identities(), before);
        });
    }
}

// RFC 8555 §§7.1.6 and 7.3.6 and design §16.12. An unknown status requires new
// confirmation. The original authority stays withdrawn after a later valid read.
#[test]
fn only_an_unknown_status_permits_a_new_confirmation_on_the_same_client() {
    for status in ["deactivated", "revoked", "opaque-future-state"] {
        let can_refresh = status == "opaque-future-state";
        let (expected, effects): (usize, &[usize]) =
            if can_refresh { (7, &[3, 7]) } else { (5, &[3]) };
        both(expected, effects, |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let identity = p.identity(&directory);
            let original = created.usable().unwrap().clone();
            let account = Account::new(&identity, original.as_unconfirmed());
            let body = format!(r#"{{"status":"{status}"}}"#);
            p.nonce("Ag");
            p.queue(p.kid("Ag", "", &Reply::json(200, &body).nonce("Aw")));
            let adverse = p.run(p.client.read_account(&p.op(), &account)).unwrap();
            assert!(adverse.value.status().as_str().eq(status));
            assert!(adverse.value.usable().is_none() && created.usable().is_none());

            if !can_refresh {
                let before = p.identities();
                let read = p.run(p.client.read_account(&p.op(), &account)).unwrap_err();
                local(
                    &read,
                    FailureKind::BindingMismatch,
                    Certainty::NotApplicable,
                );
                let lookup = p
                    .run(p.client.lookup_account(&p.op(), &identity))
                    .unwrap_err();
                local(
                    &lookup,
                    FailureKind::BindingMismatch,
                    Certainty::NotApplicable,
                );
                assert_eq!(p.identities(), before);
                return;
            }

            p.queue(p.kid("Aw", "", &Reply::json(200, VALID).nonce("BA")));
            let recovered = p.run(p.client.read_account(&p.op(), &account)).unwrap();
            post(
                &recovered.evidence,
                Purpose::ReadAccount,
                200,
                Certainty::NotApplicable,
            );
            assert!(created.usable().is_none() && adverse.value.usable().is_none());
            let before = p.identities();
            let stale = p
                .run(p.client.update_contacts(
                    &p.op(),
                    &Account::new(&identity, &original),
                    ContactUpdate::clear(p.client.scope()),
                ))
                .unwrap_err();
            local(&stale, FailureKind::BindingMismatch, Certainty::Unsent);
            assert_eq!(p.identities(), before);

            let reply = Reply::json(200, r#"{"status":"valid","contact":[]}"#);
            p.queue(p.kid("BA", r#"{"contact":[]}"#, &reply).effect());
            let update = p
                .run(p.client.update_contacts(
                    &p.op(),
                    &Account::new(&identity, recovered.value.usable().unwrap()),
                    ContactUpdate::clear(p.client.scope()),
                ))
                .unwrap();
            post(
                &update.evidence,
                Purpose::UpdateContacts,
                200,
                Certainty::Confirmed,
            );
            assert!(created.usable().is_none());
        });
    }
}

// Design §§3.1 and 5.3. Sharing a key, provider and endpoint cannot substitute for a claim.
#[test]
fn the_same_key_cannot_borrow_another_accounts_read_or_update_authority() {
    both(3, &[3], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let scope = p.client.scope();
        let other = AccountClaim::new(
            p.claim.registry(),
            scope,
            AccountId::new([8; 16]).unwrap(),
            p.claim.fingerprint(),
        );
        let identity = AccountIdentity::new(&directory, &p.signer, p.inventory.as_ref(), &other);
        let before = p.identities();
        let strict = p.identity(&directory).require_external_association();
        let gated = Account::new(&strict, created.usable().unwrap());
        let denied = p
            .run(
                p.client
                    .update_contacts(&p.op(), &gated, ContactUpdate::clear(scope)),
            )
            .unwrap_err();
        local(&denied, FailureKind::PolicyDenied, Certainty::Unsent);
        let lookup = p
            .run(p.client.lookup_account(&p.op(), &identity))
            .unwrap_err();
        local(&lookup, FailureKind::KeyConflict, Certainty::NotApplicable);
        let read = p
            .run(
                p.client
                    .read_account(&p.op(), &Account::new(&identity, created.reference())),
            )
            .unwrap_err();
        local(
            &read,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        let account = Account::new(&identity, created.usable().unwrap());
        let update = p
            .run(
                p.client
                    .update_contacts(&p.op(), &account, ContactUpdate::clear(scope)),
            )
            .unwrap_err();
        local(&update, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(p.identities(), before);
        assert_eq!(
            p.role().active_target().unwrap(),
            created.reference().reference().url()
        );
    });
}

// Design §§4.1 and 5.3. Recheck the live role after the independently charged nonce child.
#[test]
fn retirement_during_nonce_acquisition_prevents_the_admitted_update() {
    both(4, &[3], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let account = Account::new(&identity, created.usable().unwrap());
        let inventory = Arc::clone(&p.inventory);
        let claim = p.claim.clone();
        let scope = p.client.scope().clone();
        p.after_head(Purpose::NewNonce, move || {
            inventory.retire(&scope, &claim).unwrap();
        });
        p.nonce("Ag");
        let failure = p
            .run(p.client.update_contacts(
                &p.op(),
                &account,
                ContactUpdate::clear(p.client.scope()),
            ))
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::KeyConflict, Certainty::Unsent)
        );
        let [parent, child] = failure.evidence.attempts.as_slice() else {
            panic!("expected one nonce child")
        };
        assert_eq!(
            (parent.purpose, parent.stage),
            (Purpose::UpdateContacts, Stage::Admitted)
        );
        assert!(parent.status.is_none() && !parent.dispatched());
        assert_eq!(child.parent, Some(parent.id));
        assert!(child.headers_recorded && child.settled);
        assert!(matches!(p.role(), AccountRole::Retired(_)));
    });
}

// Design §§4.2 and 10.1. A previously authorized directory still needs an active pin.
#[test]
fn local_restoration_checks_the_directory_pin_before_the_signer() {
    use std::net::Ipv4Addr;
    peer::configured(&peer::limits(), Some(Purpose::Directory), 0, &[], |p| {
        let limits = p.client.limits();
        let routes = p
            .routes
            .clone()
            .with_address(
                Purpose::Directory,
                p.client.scope().directory().target(),
                Ipv4Addr::LOCALHOST.into(),
            )
            .unwrap();
        let target = Target::parse(&p.url(ACCOUNT), limits).unwrap();
        let saved = AccountReference::from_trusted(&routes, &p.claim, &target, limits).unwrap();
        let before = p.identities();
        let failure = p
            .client
            .resume_account(&p.op(), &p.signer, &saved)
            .unwrap_err();
        local(
            &failure,
            FailureKind::PolicyDenied,
            Certainty::NotApplicable,
        );
        assert_eq!(p.identities(), before);
        assert_eq!(p.server.journal().requests, 0);
    });
}

// Design §§2.1, 4.2 and 10.1. Checking a static capability does not need a Tokio runtime.
#[test]
fn restoration_checks_the_transport_contract_without_starting_the_runtime() {
    use certwright::{
        AwsLcCrypto, Client, FramingPolicy, HttpsTransport, JournalId, ProductVersion,
        RoutingPolicy, TokioClock, TransportIdentity, VolatileObserver,
    };
    peer::configured(&peer::limits(), None, 0, &[], |p| {
        let limits = p.client.limits();
        let url = Target::parse(&p.url(ACCOUNT), limits).unwrap();
        let saved = AccountReference::from_trusted(&p.routes, &p.claim, &url, limits).unwrap();
        let scope = p.client.scope();
        for (connector, active) in [
            (RoutingPolicy::new(scope.clone()), p.routes.clone()),
            (
                p.routes.clone(),
                p.routes
                    .clone()
                    .with_required_framing(FramingPolicy::RawHttp1),
            ),
        ] {
            let client = Client::new(
                HttpsTransport::new(connector, peer::Loopback, &[p.server.root_der()]).unwrap(),
                VolatileObserver::new(JournalId::new([9; 16]).unwrap(), scope.clone()),
                TokioClock::new(),
                limits.clone(),
                active,
                TransportIdentity::new(ProductVersion::new("loopback/1").unwrap(), None),
            )
            .with_crypto(AwsLcCrypto);
            let mut op = p.op();
            op.deadline = client.deadline_after(limits.exchange_timeout()).unwrap();
            let denied = client.resume_account(&op, &p.signer, &saved).unwrap_err();
            local(&denied, FailureKind::Unsupported, Certainty::NotApplicable);
            assert_eq!(p.identities(), 0);
        }
        let restored = p.client.resume_account(&p.op(), &p.signer, &saved).unwrap();
        assert!(restored.evidence.attempts.is_empty());
        assert_eq!(p.identities(), 1);
    });
}
