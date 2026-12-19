//! Stop a signed, undispatched validation trigger when its sibling fails (design §§7.2–3).

use std::pin::pin;

use certwright::{
    AuthorizationStatus, Certainty, FailureKind, OrderStatus, Purpose, Signer, Stage,
};

use super::peer::{APEX, Cut, WILDCARD, with_account};

// RFC 8555 §§7.1.4–6, 7.5.1 and 8.4. The wildcard and apex have different authorizations.
// An in-memory propagation decision is enough to reach the signing window. No DNS I/O.
#[test]
fn a_terminal_sibling_during_signing_prevents_the_trigger_debit() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"invalid","challenges":[]}"#,
        &AuthorizationStatus::Invalid,
        Expected::Stop,
    );
}

// RFC 8555 §7.1.4 and design §7.2. The issuer may still report valid
// when the authorization is already unusable on the local UTC clock.
#[test]
fn an_expired_sibling_learned_during_signing_prevents_the_trigger_debit() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2001-01-02T00:00:00Z","challenges":[]}"#,
        &AuthorizationStatus::Valid,
        Expected::Stop,
    );
}

// Design §7.2. Refresh the approval when a newly learned bound narrows the window,
// even if enough time remains to authorize a different operation.
#[test]
fn a_new_earlier_sibling_expiry_restricts_the_existing_trigger_plan() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2098-01-02T00:00:00Z","challenges":[]}"#,
        &AuthorizationStatus::Valid,
        Expected::Reapprove,
    );
}

#[test]
fn a_sibling_outliving_the_order_keeps_the_signed_trigger_eligible() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"valid","expires":"2100-01-02T00:00:00Z","challenges":[]}"#,
        &AuthorizationStatus::Valid,
        Expected::Send,
    );
}

#[test]
fn an_unknown_sibling_status_suspends_a_signed_trigger() {
    sibling(
        r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"unrecognized","challenges":[]}"#,
        &AuthorizationStatus::Unknown("unrecognized".into()),
        Expected::Stop,
    );
}

#[derive(Clone, Copy)]
enum Expected {
    Stop,
    Reapprove,
    Send,
}

fn sibling(document: &str, status: &AuthorizationStatus, expected: Expected) {
    let (requests, effects): (usize, &[usize]) = match expected {
        Expected::Stop => (8, &[3, 5]),
        Expected::Reapprove => (10, &[3, 5, 10]),
        Expected::Send => (9, &[3, 5, 9]),
    };
    with_account(requests, effects, |p, account| {
        let snapshot = p.create(account, &OrderStatus::Pending);
        let order = &snapshot;
        let [apex, wildcard] = order.authorizations() else {
            panic!("expected two authorizations")
        };
        let challenge = format!(
            r#"{{"type":"dns-01","url":"{}","status":"pending","token":"private-apex-token_12345X"}}"#,
            p.url("/challenge/apex")
        );
        let pending = format!(
            r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"status":"pending","challenges":[{challenge}]}}"#
        );
        p.post(APEX, "BA", "", &pending, Some("BQ"));
        let selected = p
            .run(p.client.read_authorization(&p.op(), account, apex))
            .unwrap();
        let material = p
            .client
            .dns01(&p.op(), p.signer.public().unwrap(), order, &selected.value)
            .unwrap()
            .value;
        let observed = material.value().to_owned();
        let approval = material
            .approve("_acme-challenge.leaf.test", &observed)
            .unwrap();
        let op = p.op();
        let mut trigger = pin!(p.client.acknowledge(&op, account, approval));
        p.park(Cut::Signature, trigger.as_mut());
        p.log.lock().unwrap().check_totals(6);

        p.nonce("Bg");
        p.post(WILDCARD, "Bg", "", document, None);
        let sibling = p
            .run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        assert_eq!(sibling.value.status(), status);
        assert_ne!(sibling.evidence.operation, op.operation);
        p.log.lock().unwrap().check_totals(8);
        let accepted = challenge.replace("pending", "processing");
        if matches!(expected, Expected::Send) {
            p.post("/challenge/apex", "BQ", "{}", &accepted, None);
            let accepted = p.run(trigger).unwrap();
            assert_eq!(
                accepted.evidence.decisive_attempt().unwrap().effect,
                Certainty::Confirmed
            );
            return;
        }
        let Err(refused) = p.run(trigger) else {
            panic!("a signed trigger was sent after a sibling became ineligible")
        };
        assert_eq!(
            (refused.kind, refused.stage, refused.effect),
            (
                FailureKind::BindingMismatch,
                Stage::Signed,
                Certainty::Unsent
            )
        );
        let [attempt] = refused.evidence.attempts.as_slice() else {
            panic!("expected one acknowledgment attempt")
        };
        assert!(attempt.purpose == Purpose::Acknowledge && !attempt.dispatched());
        assert!(attempt.status.is_none() && attempt.body_grant.is_none());
        let next = p
            .client
            .dns01(&p.op(), p.signer.public().unwrap(), order, &selected.value);
        if matches!(expected, Expected::Reapprove) {
            let fresh = next
                .unwrap()
                .value
                .approve("_acme-challenge.leaf.test", &observed)
                .unwrap();
            p.nonce("Bw");
            p.post("/challenge/apex", "Bw", "{}", &accepted, None);
            let accepted = p
                .run(p.client.acknowledge(&p.op(), account, fresh))
                .unwrap();
            assert_eq!(
                accepted.evidence.decisive_attempt().unwrap().effect,
                Certainty::Confirmed
            );
        } else {
            let stopped = next.unwrap_err();
            let kind = if *status == AuthorizationStatus::Valid {
                FailureKind::Deadline
            } else {
                FailureKind::BindingMismatch
            };
            assert_eq!(
                (stopped.kind, stopped.effect),
                (kind, Certainty::NotApplicable)
            );
        }
    });
}
