//! RFC 8555 §§7.1.1, 7.3 and 7.3.3. Only a separate, current approval permits registration.

use certwright::{
    Certainty, DirectorySnapshot, FailureKind, OperatorAction, PendingAccount, Purpose,
    Registration, Rejection, ReleaseKind, TermsConsent,
};

use super::peer::{Peer, Reply, VALID, both, head, local, masked, post};

const AGREED: &str = r#"{"termsOfServiceAgreed":true}"#;
const REQUIRED: &str = "urn:ietf:params:acme:error:userActionRequired";
const TERMS_LINK: &str = r#"</private-terms?rev=%2f>; rel="terms-of-service""#;
// Design §15.3, the exact Pebble v2.10.3 test fixture. This reference is never navigated.
const INLINE: &str = "data:text/plain,Do%20what%20thou%20wilt";

fn review(p: &Peer) -> (DirectorySnapshot, TermsConsent) {
    let reference = p.url("/private-terms?rev=%2f");
    let directory = p.discover(&format!(r#""termsOfService":"{reference}","profiles":{{"private-profile":"data:text/plain,private-description"}}"#));
    let consent = TermsConsent::approve(&directory, &reference, Some("private-revision")).unwrap();
    masked(&consent);
    (directory, consent)
}

fn approved(p: &Peer, directory: &DirectorySnapshot, consent: TermsConsent) {
    let identity = p.identity(directory);
    p.nonce("Aw");
    p.queue(p.jwk("Aw", AGREED, &Reply::account(201, VALID)).effect());
    let result = p
        .run(p.client.register_account(
            &p.op(),
            &PendingAccount::new(&identity),
            Registration::new().with_consent(consent),
        ))
        .unwrap();
    post(
        &result.evidence,
        Purpose::NewAccount,
        201,
        Certainty::Confirmed,
    );
}

#[test]
fn same_endpoints_and_reference_still_need_a_new_approval_after_refresh() {
    both(4, &[4], |p| {
        let (first, old) = review(p);
        // ACME Profiles draft 03 §§3–4 and design §6.1. The descriptor stays inert.
        let selected = first
            .select_profile("private-profile", p.client.limits())
            .unwrap();
        masked(&selected);
        assert_eq!(
            first
                .select_profile("Private-Profile", p.client.limits())
                .unwrap_err(),
            FailureKind::Unsupported
        );
        assert!(matches!(
            TermsConsent::approve(&first, &p.url("/private-terms?rev=%2F"), None),
            Err(FailureKind::BindingMismatch)
        ));
        let (current, fresh) = review(p);
        assert_eq!(current.endpoint_revision(), first.endpoint_revision());
        assert_eq!(
            selected.check(&current, p.client.limits()),
            Err(FailureKind::BindingMismatch)
        );
        let identity = p.identity(&current);
        for (input, reason) in [
            (Registration::new(), FailureKind::PolicyDenied),
            (
                Registration::new().with_consent(old),
                FailureKind::BindingMismatch,
            ),
        ] {
            let denied = p
                .run(
                    p.client
                        .register_account(&p.op(), &PendingAccount::new(&identity), input),
                )
                .unwrap_err();
            local(&denied, reason, Certainty::Unsent);
        }
        assert_eq!(p.identities(), 0);
        approved(p, &current, fresh);
    });
}

#[test]
fn only_the_pinned_inline_fixture_can_supply_test_consent() {
    both(3, &[3], |p| {
        let directory = p.discover(&format!(r#""termsOfService":"{INLINE}""#));
        assert!(TermsConsent::approve(&directory, INLINE, None).is_err());
        assert!(
            TermsConsent::approve_local_fixture(&directory, INLINE, "Do what thou wilT", None)
                .is_err()
        );
        let consent =
            TermsConsent::approve_local_fixture(&directory, INLINE, "Do what thou wilt", None)
                .unwrap();
        approved(p, &directory, consent);
    });
}

// RFC 8555 §§6.7 and 7.3.3, RFC 8288 §3. Bind the problem and both references to the same POST.
fn challenge(p: &Peer, links: &[&str], instance: Option<&str>) -> OperatorAction {
    let (directory, previous) = review(p);
    let identity = p.identity(&directory);
    let pending = PendingAccount::new(&identity);
    let extra = instance.map_or_else(String::new, |url| format!(r#","instance":"{url}""#));
    let body = format!(r#"{{"type":"{REQUIRED}","status":403,"detail":"remote-detail"{extra}}}"#);
    let reply = links
        .iter()
        .fold(Reply::problem(403, &body).nonce("Ag"), |r, link| {
            r.field("Link", link)
        });
    p.nonce("AQ");
    p.queue(p.jwk("AQ", AGREED, &reply));
    let error = p
        .run(p.client.register_account(
            &p.op(),
            &pending,
            Registration::new().with_consent(previous.clone()),
        ))
        .unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::Acme, Certainty::Rejected)
    );
    let row = post(
        &error.evidence,
        Purpose::NewAccount,
        403,
        Certainty::Rejected,
    );
    let rejection = row.rejection.unwrap();
    assert_eq!(rejection.reason, Rejection::UserActionRequired);
    assert!(
        rejection.acknowledged && row.pin.as_ref().unwrap().released == Some(ReleaseKind::Settled)
    );
    let action = error.evidence.operator_action().unwrap();
    masked(&action);
    let problem = error.problem.as_deref().unwrap();
    masked(problem);
    assert!(problem.problem_type() == REQUIRED && problem.detail() == Some("remote-detail"));
    let stale = p
        .run(p.client.register_account(
            &p.op(),
            &pending,
            Registration::new().with_consent(previous),
        ))
        .unwrap_err();
    local(&stale, FailureKind::PolicyDenied, Certainty::Unsent);

    let (refreshed, receipt) = review(p);
    let fresh_identity = p.identity(&refreshed);
    let blocked = p
        .run(p.client.register_account(
            &p.op(),
            &PendingAccount::new(&fresh_identity),
            Registration::new().with_consent(receipt.clone()),
        ))
        .unwrap_err();
    local(&blocked, FailureKind::PolicyDenied, Certainty::Unsent);
    let reconstructed = OperatorAction::from_problem(head(row), problem).unwrap();
    assert_eq!(
        p.client.confirm_operator_action(&reconstructed, &receipt),
        Err(FailureKind::PolicyDenied)
    );
    action
}

#[test]
fn a_complete_challenge_needs_the_original_evidence_and_explicit_operator_confirmation() {
    both(8, &[8], |p| {
        let instance = p.url("/operator?token=private-token");
        let action = challenge(p, &[TERMS_LINK], Some(&instance));
        assert!(action.is_complete());
        assert!(
            action
                .terms()
                .eq(&Some(p.url("/private-terms?rev=%2f").as_str()))
        );
        assert!(action.instance().eq(&Some(instance.as_str())));

        let inline = p.discover(&format!(r#""termsOfService":"{INLINE}""#));
        let fixture =
            TermsConsent::approve_local_fixture(&inline, INLINE, "Do what thou wilt", None)
                .unwrap();
        assert_eq!(
            p.client.confirm_operator_action(&action, &fixture),
            Err(FailureKind::PolicyDenied)
        );
        let (directory, receipt) = review(p);
        p.client.confirm_operator_action(&action, &receipt).unwrap();
        assert_eq!(
            p.client.confirm_operator_action(&action, &receipt),
            Err(FailureKind::PolicyDenied)
        );
        approved(p, &directory, receipt);
    });
}

#[test]
fn unsafe_missing_or_ambiguous_challenge_references_withdraw_consent_without_navigation() {
    for (links, instance) in [
        (&[][..], Some("https://localhost/private-instructions")),
        (
            &[TERMS_LINK, TERMS_LINK],
            Some("https://localhost/private-instructions"),
        ),
        (
            &["<http://localhost/private-terms>; rel=terms-of-service"],
            Some("https://localhost/private-instructions"),
        ),
        (&[TERMS_LINK], None),
        (
            &[TERMS_LINK],
            Some("https://localhost/#private-instructions"),
        ),
    ] {
        both(4, &[], |p| {
            let action = challenge(p, links, instance);
            assert!(!action.is_complete());
            assert!(action.terms().is_none() && action.instance().is_none());
            let current = p.client.cached_directory().unwrap().unwrap();
            let receipt =
                TermsConsent::approve(&current, &p.url("/private-terms?rev=%2f"), None).unwrap();
            assert_eq!(
                p.client.confirm_operator_action(&action, &receipt),
                Err(FailureKind::PolicyDenied)
            );
        });
    }
}

#[test]
fn a_status_or_type_lookalike_does_not_withdraw_approval() {
    // RFC 8555 §§6.7 and 7.3.3. No challenge can be inferred from remote text or a child.
    for (status, body) in [
        (400, format!(r#"{{"type":"{REQUIRED}"}}"#)),
        (403, format!(r#"{{"type":"{REQUIRED}","status":400}}"#)),
        (
            403,
            format!(
                r#"{{"type":"urn:example:remote-other","subproblems":[{{"type":"{REQUIRED}"}}]}}"#
            ),
        ),
        (
            403,
            format!(r#"{{"type":"{REQUIRED}","t\u0079pe":"{REQUIRED}"}}"#),
        ),
    ] {
        both(3, &[], |p| {
            let (directory, approval) = review(p);
            let identity = p.identity(&directory);
            p.nonce("AQ");
            p.queue(p.jwk(
                "AQ",
                AGREED,
                &Reply::problem(status, &body).field("Link", TERMS_LINK),
            ));
            let failure = p
                .run(p.client.register_account(
                    &p.op(),
                    &PendingAccount::new(&identity),
                    Registration::new().with_consent(approval),
                ))
                .unwrap_err();
            let row = post(
                &failure.evidence,
                Purpose::NewAccount,
                status,
                Certainty::Unknown,
            );
            assert!(row.rejection.is_none() && failure.evidence.operator_action().is_none());
            assert!(
                TermsConsent::approve(&directory, &p.url("/private-terms?rev=%2f"), None).is_ok()
            );
        });
    }
}

const CLEAR: &str = r#"{"contact":[]}"#;

// RFC 8555 §§7.3.2 and 7.3.3. A changed-terms challenge can arrive on a KID request.
// A fresh discovery alone never authorizes another mutation.
#[test]
fn a_contact_challenge_blocks_changes_but_keeps_authenticated_reads_available() {
    use certwright::{Account, ContactUpdate};
    for complete in [true, false] {
        let effects: &[usize] = if complete { &[3, 10] } else { &[3] };
        both(if complete { 10 } else { 8 }, effects, |p| {
            let directory = p.discover("");
            let created = p.create(&directory);
            let identity = p.identity(&directory);
            let active = created.usable().unwrap();
            let account = Account::new(&identity, active);
            let update = || {
                p.run(p.client.update_contacts(
                    &p.op(),
                    &account,
                    ContactUpdate::clear(p.client.scope()),
                ))
            };
            let blocked = || {
                let before = p.identities();
                local(
                    &update().unwrap_err(),
                    FailureKind::PolicyDenied,
                    Certainty::Unsent,
                );
                assert_eq!(p.identities(), before);
            };
            let instance = p.url("/private-operator");
            let body = format!(r#"{{"type":"{REQUIRED}","status":403,"instance":"{instance}"}}"#);
            let mut denied = Reply::problem(403, &body);
            if complete {
                denied = denied.field("Link", TERMS_LINK);
            }
            p.nonce("Ag");
            p.queue(p.kid("Ag", CLEAR, &denied));
            let failure = update().unwrap_err();
            let row = post(
                &failure.evidence,
                Purpose::UpdateContacts,
                403,
                Certainty::Rejected,
            );
            assert!(row.rejection.unwrap().acknowledged);
            let action = failure.evidence.operator_action().unwrap();
            assert_eq!(action.is_complete(), complete);
            blocked();

            let (_, receipt) = review(p);
            blocked();
            p.nonce("Aw");
            let read = Account::new(&identity, active.as_unconfirmed());
            p.queue(p.kid("Aw", "", &Reply::json(200, VALID)));
            let confirmed = p.run(p.client.read_account(&p.op(), &read)).unwrap();
            assert!(confirmed.value.usable().is_some());
            blocked();

            let result = p.client.confirm_operator_action(&action, &receipt);
            if complete {
                result.unwrap();
                p.nonce("BA");
                let echo = Reply::json(200, r#"{"status":"valid","contact":[]}"#);
                p.queue(p.kid("BA", CLEAR, &echo).effect());
                let changed = update().unwrap();
                post(
                    &changed.evidence,
                    Purpose::UpdateContacts,
                    200,
                    Certainty::Confirmed,
                );
            } else {
                assert_eq!(result, Err(FailureKind::PolicyDenied));
                blocked();
            }
        });
    }
}

// RFC 8555 §7.3.3 and design §16.11. The actual withdrawal controls reauthorization.
// Equal strings in two separately authenticated responses do not identify one event.
#[test]
fn only_the_latest_of_two_identical_challenges_can_be_resolved() {
    use certwright::{Account, ContactUpdate};

    both(10, &[3, 10], |p| {
        let directory = p.discover("");
        let created = p.create(&directory);
        let identity = p.identity(&directory);
        let active = created.usable().unwrap();
        let readable = Account::new(&identity, active.as_unconfirmed());
        let instance = p.url("/private-operator");
        let body = format!(r#"{{"type":"{REQUIRED}","status":403,"instance":"{instance}"}}"#);
        let denied = Reply::problem(403, &body).field("Link", TERMS_LINK);
        let [first, second] = ["Ag", "Aw"].map(|nonce| {
            p.nonce(nonce);
            p.queue(p.kid(nonce, "", &denied));
            let failure = p
                .run(p.client.read_account(&p.op(), &readable))
                .unwrap_err();
            post(
                &failure.evidence,
                Purpose::ReadAccount,
                403,
                Certainty::NotApplicable,
            );
            failure.evidence.operator_action().unwrap()
        });
        assert!(first.is_complete() && second.is_complete());
        assert!(first.terms() == second.terms() && first.instance() == second.instance());
        let (_, receipt) = review(p);
        assert_eq!(
            p.client.confirm_operator_action(&first, &receipt),
            Err(FailureKind::PolicyDenied)
        );
        let current = Account::new(&identity, active);
        let replace = || {
            p.run(p.client.update_contacts(
                &p.op(),
                &current,
                ContactUpdate::clear(p.client.scope()),
            ))
        };
        local(
            &replace().unwrap_err(),
            FailureKind::PolicyDenied,
            Certainty::Unsent,
        );
        p.client.confirm_operator_action(&second, &receipt).unwrap();
        p.nonce("BA");
        let echo = Reply::json(200, r#"{"status":"valid","contact":[]}"#);
        p.queue(p.kid("BA", CLEAR, &echo).effect());
        let refreshed = replace().unwrap();
        post(
            &refreshed.evidence,
            Purpose::UpdateContacts,
            200,
            Certainty::Confirmed,
        );
    });
}
