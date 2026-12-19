//! RFC 8555 §7.3.3 and design §6.3. Challenges and application consent are separate decisions.

use std::{
    pin::pin,
    sync::{Arc, atomic::Ordering::SeqCst},
};

use crate::{
    AccountIdentity, Certainty, CorrelationToken, EabHandle, FailureKind, OperatorAction,
    PendingAccount, Purpose, Receipt, Registration, Rejection, ReleaseKind, TermsConsent,
    exchange::tests::poll,
};

use super::{
    Access, CORRELATION, Log, Mark, Reply, StopAt, drive, lifecycle::op, registration_with_eab,
    setup,
};

const TERMS: &str = "https://ca.example/terms";
const DIRECTORY: &[u8] = br#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account",
    "newOrder":"https://ca.example/order","meta":{"termsOfService":"https://ca.example/terms"}
}"#;
const OPERATOR: &[u8] = br#"{"type":"urn:ietf:params:acme:error:userActionRequired","status":403,"instance":"https://ca.example/private-MARKER"}"#;
const LINK: &[(&str, &[u8])] = &[("link", b"</terms>; rel=terms-of-service")];

fn challenge(complete: bool) -> Reply {
    Reply {
        status: 403,
        bytes: OPERATOR,
        extra: if complete { LINK } else { &[] },
        ..Reply::success("AA", Some("AQ"))
    }
}

#[test]
fn operator_confirmation_needs_the_actual_challenge_and_new_approval() {
    for complete in [true, false] {
        let mut h = setup(
            Log::default(),
            vec![
                Reply::head(200, Some("AA")),
                challenge(complete),
                Reply::head(200, Some("Ag")),
                Reply::success("Ag", None),
            ],
        );
        let original = h.directory.clone();
        let failure = h.register(1, 4).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Acme);
        assert_eq!(failure.effect, Certainty::Rejected);
        assert_eq!(h.log.count(Mark::Reject), 1);
        assert_eq!(h.log.count(Mark::Release), 1);
        let action = failure.evidence.operator_action().unwrap();
        assert_eq!(action.is_complete(), complete);
        assert!(!format!("{action:?} {:?}", failure.evidence).contains("MARKER"));
        let row = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(row.rejection.unwrap().reason, Rejection::UserActionRequired);
        assert!(row.rejection.unwrap().acknowledged);
        assert!(row.settled);
        assert!(!original.guard(true).live());
        assert!(original.guard(false).live());
        assert_eq!(
            h.register(2, 4).unwrap_err().kind,
            FailureKind::PolicyDenied
        );
        h.directory = h.client.install_fixture(DIRECTORY).unwrap();
        let receipt = TermsConsent::approve(&h.directory, TERMS, Some("approved-policy")).unwrap();
        let submit = |id| {
            drive(h.approved_submission(
                id,
                2,
                Access::Register {
                    external: None,
                    encode: &|_| {
                        Ok(zeroize::Zeroizing::new(
                            br#"{"termsOfServiceAgreed":true}"#.to_vec(),
                        ))
                    },
                },
                Purpose::NewAccount,
                Some(&receipt),
            ))
        };
        assert_eq!(submit(3).unwrap_err().kind, FailureKind::PolicyDenied);
        assert_eq!(h.log.count(Mark::Allocate), 2);
        assert_eq!(h.log.count(Mark::Write), 1);
        if complete {
            let Receipt::Headers(head) = row.metadata.as_ref().unwrap() else {
                panic!("expected head")
            };
            let reconstructed =
                OperatorAction::from_problem(head, row.problem.as_deref().unwrap()).unwrap();
            assert!(reconstructed.is_complete());
            assert_eq!(
                h.client.confirm_operator_action(&reconstructed, &receipt),
                Err(FailureKind::PolicyDenied)
            );
            h.client.confirm_operator_action(&action, &receipt).unwrap();
            assert_eq!(
                h.client.confirm_operator_action(&action, &receipt),
                Err(FailureKind::PolicyDenied)
            );
            submit(4).unwrap();
            assert_eq!(h.log.count(Mark::Write), 2);
            assert_eq!(h.log.count(Mark::Debit), 4);
        } else {
            assert_eq!(
                h.client.confirm_operator_action(&action, &receipt),
                Err(FailureKind::PolicyDenied)
            );
            assert_eq!(submit(4).unwrap_err().kind, FailureKind::PolicyDenied);
            assert_eq!(h.log.count(Mark::Write), 1);
        }
    }
}

#[test]
fn withdrawal_precedes_the_rejection_receipt_and_survives_observer_failure() {
    let h = setup(
        Log {
            failure: Some((Mark::Reject, 1)),
            ..Log::default()
        },
        vec![Reply::head(200, Some("AA")), challenge(true)],
    );
    let failure = h.register(1, 3).unwrap_err();
    assert_eq!(failure.kind, FailureKind::Observer);
    let row = failure.evidence.decisive_attempt().unwrap();
    assert!(!row.rejection.unwrap().acknowledged);
    assert!(failure.evidence.operator_action().unwrap().is_complete());
    assert_eq!(h.log.count(Mark::Release), 0);
    assert_eq!(
        h.register(2, 3).unwrap_err().kind,
        FailureKind::PolicyDenied
    );
    assert_eq!(h.log.count(Mark::Write), 1);
}

#[test]
fn missing_or_superseded_terms_stop_before_key_or_nonce_work() {
    let mut h = setup(Log::default(), vec![]);
    let former = h.client.install_fixture(DIRECTORY).unwrap();
    let approval = TermsConsent::approve(&former, TERMS, None).unwrap();
    h.directory = h.client.install_fixture(DIRECTORY).unwrap();
    let credential = EabHandle::new(
        h.client.scope().clone(),
        h.directory.data().new_account().clone(),
        h.claim.fingerprint(),
        "test",
        Arc::new(()),
        32,
        h.client.limits(),
    )
    .unwrap();
    for (consent, expected) in [
        (None, FailureKind::PolicyDenied),
        (Some(&approval), FailureKind::BindingMismatch),
    ] {
        let stopped = drive(h.approved_submission(
            1,
            2,
            Access::Register {
                external: Some(&credential),
                encode: &registration_with_eab,
            },
            Purpose::NewAccount,
            consent,
        ))
        .unwrap_err();
        assert_eq!(stopped.kind, expected);
        assert_eq!(stopped.effect, Certainty::Unsent);
        assert!(stopped.evidence.attempts.is_empty());
    }
    assert_eq!(h.log.public.load(SeqCst), 0);
    assert_eq!(h.log.capability.load(SeqCst), 0);
    assert!(h.log.marks.lock().unwrap().is_empty());
}

// RFC 8555 §§6.5, 7.3.3 and 7.3.4. The typed registration must use live authority,
// including after a signature completes or an earlier nonce rejection is acknowledged.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Change {
    Terms,
    Credential,
    HostPolicy,
    RetryTerms,
    RetryCredential,
}

#[test]
fn withdrawal_during_signing_debit_or_retry_cannot_leak_another_submission() {
    for change in [
        Change::Terms,
        Change::Credential,
        Change::HostPolicy,
        Change::RetryTerms,
        Change::RetryCredential,
    ] {
        let retry = matches!(change, Change::RetryTerms | Change::RetryCredential);
        let mut replies = vec![Reply::head(200, Some("AA"))];
        if retry {
            replies.push(Reply::rejection("AA", Some("AQ")));
        }
        let log = Log {
            pause_after: match change {
                Change::Terms | Change::Credential => Some(Mark::Sign),
                Change::RetryTerms | Change::RetryCredential => Some(Mark::Reject),
                Change::HostPolicy => None,
            },
            pause_dispatch: (change == Change::HostPolicy)
                .then_some((Purpose::NewAccount, StopAt::BeforeRecord)),
            ..Log::default()
        };
        let h = setup(log, replies);
        let directory = h.client.install_fixture(DIRECTORY).unwrap();
        let credential = EabHandle::new(
            h.client.scope().clone(),
            directory.data().new_account().clone(),
            h.claim.fingerprint(),
            "test",
            Arc::new(()),
            32,
            h.client.limits(),
        )
        .unwrap();
        let consent = TermsConsent::approve(&directory, TERMS, Some("policy-1")).unwrap();
        let registration = Registration::new().with_consent(consent);
        let identity = AccountIdentity::new(&directory, &h.key, &h.registry, &h.claim);
        let pending = PendingAccount::new(&identity).with_eab(&credential);
        let correlation = CorrelationToken::new(CORRELATION).unwrap();
        let operation = op(&h, &correlation, 1);
        let mut work = pin!(
            h.client
                .register_account(&operation, &pending, registration)
        );
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(h.log.count(Mark::Sign), 1);
        assert_eq!(h.log.count(Mark::Write), usize::from(retry));
        let expected = match change {
            Change::Terms | Change::RetryTerms => {
                let revised = str::from_utf8(DIRECTORY)
                    .unwrap()
                    .replace(TERMS, "https://ca.example/new");
                let published = h.client.install_fixture(revised.as_bytes()).unwrap();
                assert_eq!(published.endpoint_revision(), directory.endpoint_revision());
                FailureKind::BindingMismatch
            }
            Change::Credential | Change::RetryCredential => {
                h.log.credential_spent.store(true, SeqCst);
                FailureKind::Unsupported
            }
            Change::HostPolicy => {
                h.log.policy_withdrawn.store(true, SeqCst);
                FailureKind::PolicyDenied
            }
        };
        h.log.control.release();
        let failure = drive(work).unwrap_err();
        assert_eq!(failure.kind, expected);
        let row = failure.evidence.decisive_attempt().unwrap();
        let release = if retry {
            assert_eq!(failure.effect, Certainty::Rejected);
            assert!(row.rejection.unwrap().acknowledged && row.settled);
            ReleaseKind::Settled
        } else {
            assert_eq!(failure.effect, Certainty::Unsent);
            assert!(!row.dispatched() && !row.handed_off());
            ReleaseKind::Fenced
        };
        assert_eq!(row.pin.as_ref().unwrap().released, Some(release));
        for mark in [Mark::Reserve, Mark::Release, Mark::Sign, Mark::Mac] {
            assert_eq!(h.log.count(mark), 1);
        }
        assert_eq!(h.log.count(Mark::Debit), 1 + usize::from(retry));
        assert_eq!(h.log.count(Mark::Write), usize::from(retry));
    }
}

// Design §16.11. An earlier discovery cannot establish a post-challenge observation,
// even if its independent HTTP exchange finishes after withdrawal.
#[test]
fn an_already_issued_discovery_cannot_supply_a_new_operator_receipt() {
    let h = setup(
        Log {
            concurrency: Some(2),
            pause_dispatch: Some((Purpose::Directory, StopAt::AfterRecord)),
            ..Log::default()
        },
        vec![
            Reply::head(200, Some("AA")),
            challenge(true),
            Reply {
                status: 200,
                bytes: DIRECTORY,
                ..Reply::get(None)
            },
        ],
    );
    let tag = CorrelationToken::new(CORRELATION).unwrap();
    let earlier = op(&h, &tag, 20);
    let mut discovery = pin!(h.client.directory(&earlier, h.client.scope().directory()));
    assert!(poll(discovery.as_mut()).is_pending());
    let refused = h.register(21, 2).unwrap_err();
    assert!(refused.evidence.operator_action().unwrap().is_complete());
    h.log.control.release();
    let stale = drive(discovery).unwrap_err();
    assert_eq!(stale.kind, FailureKind::PolicyDenied);
    let received = stale.evidence.decisive_attempt().unwrap();
    assert!(received.settled && received.headers_recorded && received.body_bytes.is_some());
    let cached = h.client.cached_directory().unwrap().unwrap();
    assert!(cached.same_observation(&h.directory));
    assert!(!cached.guard(true).live());
    assert_eq!(h.log.count(Mark::Debit), 3);
    assert_eq!(h.log.count(Mark::Write), 1);
}

// A fresh approval cannot revive a previously signed update, even after the operator
// resolves the challenge before the original debit callback returns (design §6.3).
#[test]
fn resolving_a_concurrent_challenge_does_not_restore_an_old_permit() {
    use super::{OPERATION, SECOND};
    use crate::{Account, AccountReference, AccountRole, ContactUpdate, Limits, Target};
    for (cut, purpose) in [
        (StopAt::BeforeRecord, Purpose::UpdateContacts),
        (StopAt::AfterRecord, Purpose::UpdateContacts),
        (StopAt::BeforeRecord, Purpose::NewNonce),
        (StopAt::AfterRecord, Purpose::NewNonce),
    ] {
        let warm = purpose == Purpose::UpdateContacts;
        let limits = Limits::new(SECOND, OPERATION).unwrap();
        let url = Target::parse("https://ca.example/id", &limits).unwrap();
        let h = setup(
            Log {
                external_role: Some(Ok(AccountRole::Active(url.clone()))),
                concurrency: Some(2),
                pause_dispatch: Some((purpose, cut)),
                pause_operation: Some(crate::OperationId::new([3; 16]).unwrap()),
                ..Log::default()
            },
            vec![
                Reply::head(200, Some("AA")),
                Reply {
                    bytes: br#"{"status":"valid"}"#,
                    ..Reply::success("AA", warm.then_some("AQ"))
                },
                Reply::head(200, Some("Ag")),
                Reply {
                    expected: Some("Ag"),
                    nonce: None,
                    ..challenge(true)
                },
            ],
        );
        let tag = CorrelationToken::new(CORRELATION).unwrap();
        let identity = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
        let reference =
            AccountReference::from_trusted(&h.client.routing, &h.claim, &url, &limits).unwrap();
        let saved = h
            .client
            .resume_account(&op(&h, &tag, 1), &h.key, &reference)
            .unwrap()
            .value;
        let readable = Account::new(&identity, &saved);
        let current = drive(h.client.read_account(&op(&h, &tag, 2), &readable))
            .unwrap()
            .value;
        let active = Account::new(&identity, current.usable().unwrap());
        let updating = op(&h, &tag, 3);
        let mut update = pin!(h.client.update_contacts(
            &updating,
            &active,
            ContactUpdate::clear(h.client.scope())
        ));
        assert!(poll(update.as_mut()).is_pending());
        assert_eq!(h.log.count(Mark::Sign), 1 + usize::from(warm));
        let failed = drive(h.client.read_account(&op(&h, &tag, 4), &readable)).unwrap_err();
        let action = failed.evidence.operator_action().unwrap();
        let published = h.client.install_fixture(DIRECTORY).unwrap();
        assert_eq!(
            published.endpoint_revision(),
            h.directory.endpoint_revision()
        );
        let receipt = TermsConsent::approve(&published, TERMS, None).unwrap();
        h.client.confirm_operator_action(&action, &receipt).unwrap();
        assert!(current.usable().is_some() && h.directory.guard(false).live());
        h.log.control.release();
        let stopped = drive(update).unwrap_err();
        let row = stopped.evidence.decisive_attempt().unwrap();
        let charged = cut == StopAt::AfterRecord;
        assert_eq!(row.purpose, purpose);
        assert_eq!(row.parent.is_some(), !warm);
        assert_eq!(stopped.kind, FailureKind::BindingMismatch);
        assert_eq!(stopped.effect, Certainty::Unsent);
        assert_eq!(row.dispatched(), charged);
        assert_eq!(row.settled, charged);
        assert!(!row.handed_off());
        assert_eq!(h.log.count(Mark::Write), 2);
        assert_eq!(h.log.count(Mark::Debit), 4 + usize::from(charged));
    }
}
