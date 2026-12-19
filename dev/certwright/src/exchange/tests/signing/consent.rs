//! RFC 8555 §7.3.3 and design §6.3. Challenges and application consent are separate decisions.

use std::sync::{Arc, atomic::Ordering::SeqCst};

use crate::{
    Certainty, EabHandle, FailureKind, OperatorAction, Purpose, Receipt, Rejection, TermsConsent,
};

use super::{Access, Log, Mark, Reply, drive, registration_with_eab, setup};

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
