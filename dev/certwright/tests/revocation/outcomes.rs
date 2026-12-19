//! RFC 8555 §§6.5–6.7 and 7.6. A complete delivery and a settled decision are separate facts.

use certwright::{
    Account, Certainty, FailureKind, Method, Purpose, Rejection, RevocationOutcome,
    RevocationReason, Stage,
};

use super::{
    journal::{Point, Route},
    peer::{JSON, NONCE, PROBLEM, both, configured, limits, masked},
};

// RFC 8555 §7.6. The HTTP 400 qualification for alreadyRevoked is local (design §9.3).
pub(super) const ALREADY: &str =
    r#"{"type":"urn:ietf:params:acme:error:alreadyRevoked","detail":"remote-marker"}"#;
const BAD_REASON: &str = r#"{"status":400,"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"remote-marker"}"#;
// RFC 8555 §6.5.2.
const NONCE_ERROR: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;

#[test]
fn only_an_acknowledged_and_settled_top_level_refusal_is_terminal() {
    for body in [
        ALREADY,
        r#"{"status":400,"type":"urn:ietf:params:acme:error:alreadyRevoked"}"#,
    ] {
        both(5, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, None);
            p.nonce("Ag");
            p.queue(p.revoke("Ag", &issuer.der, None, 400, PROBLEM, body));
            let observed = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap();
            assert_eq!(observed.value, RevocationOutcome::AlreadyRevoked);
            let row = observed.evidence.decisive_attempt().unwrap();
            assert_eq!(
                (row.stage, row.effect),
                (Stage::BodyComplete, Certainty::Rejected)
            );
            let refusal = row.rejection.unwrap();
            assert_eq!(refusal.reason, Rejection::AlreadyRevoked);
            assert!(row.headers_recorded && row.settled && refusal.acknowledged);
            assert_eq!(row.status, Some(400));
            assert!(
                row.problem
                    .as_ref()
                    .unwrap()
                    .problem_type()
                    .ends_with(":alreadyRevoked")
            );
        });
    }
}

#[test]
fn a_disallowed_reason_returns_the_original_problem_without_fallback() {
    both(5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let reason = Some(RevocationReason::CertificateHold);
        let op = p.approve(&issuer.record, Route::Active, reason);
        p.nonce("Ag");
        let fields = format!("{PROBLEM}Replay-Nonce: Aw\r\n");
        p.queue(
            p.revoke("Ag", &issuer.der, Some(6), 400, &fields, BAD_REASON)
                .issue_nonce("Aw")
                .unwrap(),
        );
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, reason),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::Acme, Certainty::Rejected)
        );
        let problem = error.problem.as_ref().unwrap();
        assert!(problem.problem_type().ends_with(":badRevocationReason"));
        assert!(
            problem
                .detail()
                .is_some_and(|text| text.eq("remote-marker"))
        );
        masked(problem);
        let row = error.evidence.decisive_attempt().unwrap();
        assert_eq!(
            row.rejection.unwrap().reason,
            Rejection::BadRevocationReason
        );
        assert!(row.rejection.unwrap().acknowledged && row.settled);
        assert_eq!(p.counts().1, 2);
    });
}

// Design §§3.2 and 9.3. Even a parseable wrong-status problem is evidence only.
#[test]
fn wrong_status_media_nested_and_ambiguous_problems_never_complete_revocation() {
    let invalid = FailureKind::InvalidResponse;
    let acme = FailureKind::Acme;
    for (status, fields, body, kind) in [
        (409, PROBLEM, ALREADY, acme),
        // RFC 8555 §7.3.6. A deactivated issuer can receive this denial. Never try a
        // different account or infer the certificate's revocation status from it.
        (
            401,
            PROBLEM,
            r#"{"type":"urn:ietf:params:acme:error:unauthorized"}"#,
            acme,
        ),
        (
            400,
            PROBLEM,
            r#"{"type":"urn:ietf:params:acme:error:alreadyRevoked","status":409}"#,
            acme,
        ),
        (
            400,
            PROBLEM,
            r#"{"type":"urn:ietf:params:acme:error:alreadyrevoked"}"#,
            acme,
        ),
        (
            400,
            PROBLEM,
            r#"{"type":"urn:unknown","subproblems":[{"type":"urn:ietf:params:acme:error:alreadyRevoked"}]}"#,
            acme,
        ),
        (
            400,
            PROBLEM,
            r#"{"type":"urn:ietf:params:acme:error:alreadyRevoked","ty\u0070e":"urn:unknown"}"#,
            invalid,
        ),
        (
            400,
            PROBLEM,
            r#"{"type":"urn:ietf:params:acme:error:alreadyRevoked","extra":{"x":1,"x":1}}"#,
            invalid,
        ),
        (400, JSON, ALREADY, invalid),
        (400, "", ALREADY, invalid),
        (400, PROBLEM, "{", invalid),
        (200, PROBLEM, ALREADY, invalid),
        (200, JSON, "{}", invalid),
        (200, "Content-Encoding: gzip\r\n", "", invalid),
        (201, JSON, "", invalid),
    ] {
        both(5, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, None);
            p.nonce("Ag");
            p.queue(p.revoke("Ag", &issuer.der, None, status, fields, body));
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            assert_eq!((error.kind, error.effect), (kind, Certainty::Unknown));
            assert_eq!(error.problem.is_some(), kind == acme);
            let row = error.evidence.decisive_attempt().unwrap();
            assert_eq!(row.status, Some(status));
            assert!(row.rejection.is_none() && row.settled && row.headers_recorded);
        });
    }
}

// RFC 8555 §7.2. Only a response to the actual issuing-account POST can decide revocation.
#[test]
fn an_already_revoked_problem_on_nonce_get_never_settles_the_waiting_mutation() {
    both(5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let op = p.approve(&issuer.record, Route::Active, None);
        p.queue(p.step("HEAD", NONCE, 405, "", "").expect_body(&[]).unwrap());
        p.queue(
            p.step("GET", NONCE, 400, PROBLEM, ALREADY)
                .expect_body(&[])
                .unwrap(),
        );
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::Acme, Certainty::Unsent)
        );
        let [parent, head, get] = error.evidence.attempts.as_slice() else {
            panic!("expected an admitted parent, HEAD and fallback GET");
        };
        assert_eq!((head.method, get.method), (Method::Head, Method::Get));
        assert_eq!(error.evidence.decisive, Some(get.id));
        assert!(!parent.dispatched() && parent.problem.is_none());
        assert!(head.settled && get.settled && get.rejection.is_none() && get.problem.is_some());
        assert_eq!(p.counts().1, 1);
    });
}

#[test]
fn bad_nonce_retries_need_new_signed_admission_and_the_rejections_own_nonce() {
    for durable in [false, true] {
        let (count, effects): (usize, &[usize]) = if durable { (6, &[3, 6]) } else { (5, &[3]) };
        configured(&limits(), durable, count, effects, |p, issuer| {
            let reason = Some(RevocationReason::Superseded);
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, reason);
            p.nonce("Ag");
            let fields = format!("{PROBLEM}Replay-Nonce: Aw\r\n");
            p.queue(
                p.revoke("Ag", &issuer.der, Some(4), 400, &fields, NONCE_ERROR)
                    .issue_nonce("Aw")
                    .unwrap(),
            );
            if durable {
                p.queue(p.revoke("Aw", &issuer.der, Some(4), 200, "", "").effect());
            }
            let result = p.run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, reason),
            );
            let evidence = if durable {
                let success = result.unwrap();
                assert_eq!(success.value, RevocationOutcome::Revoked);
                let [prior, child, next] = success.evidence.attempts.as_slice() else {
                    panic!("expected one cold acquisition and two signatures")
                };
                assert_eq!(child.parent, Some(prior.id));
                assert_eq!(next.retry_of, Some(prior.id));
                assert_eq!(next.effect, Certainty::Confirmed);
                assert!(next.problem.is_none() && next.settled);
                assert_ne!(prior.id, next.id);
                assert_eq!(p.counts().1, 3);
                success.evidence
            } else {
                let error = result.unwrap_err();
                assert_eq!(
                    (error.kind, error.effect),
                    (FailureKind::Acme, Certainty::Rejected)
                );
                assert_eq!(p.counts().1, 2);
                *error.evidence
            };
            let first = &evidence.attempts[0];
            assert_eq!(first.rejection.unwrap().reason, Rejection::BadNonce);
            assert!(first.rejection.unwrap().acknowledged && first.settled);
            assert!(first.problem.is_some() && first.pin.is_none());
        });
    }
}

#[test]
fn revocation_requires_fresh_approval_after_a_durable_bad_nonce() {
    configured(&limits(), true, 5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let op = p.approve(&issuer.record, Route::Active, None);
        p.at(Point::Settlement(Purpose::RevokeCert), |log| {
            log.approval = None;
        });
        p.nonce("Ag");
        let fields = format!("{PROBLEM}Replay-Nonce: Aw\r\n");
        p.queue(
            p.revoke("Ag", &issuer.der, None, 400, &fields, NONCE_ERROR)
                .issue_nonce("Aw")
                .unwrap(),
        );
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::PolicyDenied, Certainty::Rejected)
        );
        assert_eq!(error.stage, Stage::Allocated);
        assert_eq!(p.counts().1, 2);
    });
}

// RFC 8555 §7.3.3 and design §6.3. A separate local approval cannot override a
// provider-wide operator challenge or authorize reuse of any cached response nonce.
#[test]
fn an_operator_challenge_stops_a_second_revocation_before_key_access() {
    both(5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let op = p.approve(&issuer.record, Route::Active, None);
        p.nonce("Ag");
        let body = r#"{"type":"urn:ietf:params:acme:error:userActionRequired","status":403}"#;
        p.queue(p.revoke("Ag", &issuer.der, None, 403, PROBLEM, body));
        let denied = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        assert_eq!(
            (denied.kind, denied.effect),
            (FailureKind::Acme, Certainty::Rejected)
        );
        assert!(denied.evidence.operator_action().is_some());
        let before = p.counts();
        let second = p.approve(&issuer.record, Route::Active, None);
        let denied = p
            .run(
                p.client
                    .revoke(&second, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        super::peer::local(&denied, FailureKind::PolicyDenied, Certainty::Unsent);
        assert_eq!(before, p.counts());
    });
}
