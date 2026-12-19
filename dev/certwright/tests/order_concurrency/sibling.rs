//! Stop a signed, undispatched validation trigger when its sibling fails (design §§7.2–3).

use std::pin::pin;

use certwright::{
    AuthorizationStatus, Certainty, FailureKind, OrderStatus, Purpose, Signer, Stage,
};

use super::peer::{APEX, Cut, WILDCARD, both};

// RFC 8555 §§7.1.4–6, 7.5.1 and 8.4. The wildcard and apex have different authorizations.
// An in-memory propagation decision is enough to reach the signing window. No DNS I/O.
#[test]
fn a_terminal_sibling_during_signing_prevents_the_trigger_debit() {
    both(&OrderStatus::Pending, 8, |p, account, order| {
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
        let invalid = r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"invalid","challenges":[]}"#;
        p.post(WILDCARD, "Bg", "", invalid, None);
        let sibling = p
            .run(p.client.read_authorization(&p.op(), account, wildcard))
            .unwrap();
        assert_eq!(sibling.value.status(), &AuthorizationStatus::Invalid);
        assert_ne!(sibling.evidence.operation, op.operation);
        p.log.lock().unwrap().check_totals(8);
        let Err(refused) = p.run(trigger) else {
            panic!("a signed trigger was sent after a terminal sibling")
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
    });
}
