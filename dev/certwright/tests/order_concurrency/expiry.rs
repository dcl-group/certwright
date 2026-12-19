//! A local stop can outlive a competing observation (design §§3.2 and 7.2).

use super::{Certainty, FailureKind, ORDER, OrderStatus, Publish, Stage, both};

// RFC 8555 §§7.1.3 and 7.1.6, design §§3.2 and 7.2. Retain the winning
// observations separately from a later local stop. No competing CSR is sent.
#[test]
fn a_delayed_unknown_status_suspends_a_ready_view_until_a_fresh_read() {
    both(&OrderStatus::Ready, 9, |p, account, start| {
        let pair = p.overlap(
            account,
            start,
            [&p.body("ready"), &p.body("other")],
            Publish::First,
        );
        pair.superseded(&OrderStatus::Unknown("other".to_owned()));
        assert!(pair.winner.ready().is_none());
        p.withdrawn(account, pair.ready.as_ref().unwrap());
        p.post(ORDER, "Bg", "", &p.body("ready"), None);
        let current = p
            .run(p.client.read_order(&p.op(), account, start.reference()))
            .unwrap();
        assert!(current.value.ready().is_some() && pair.winner.ready().is_none());
    });
}

#[test]
fn a_delayed_shorter_expiry_suspends_the_winning_ready_view() {
    both(&OrderStatus::Ready, 9, |p, account, start| {
        let expired = p.body("ready").replace("2099-", "2001-");
        let pair = p.overlap(
            account,
            start,
            [&expired, &p.body("ready")],
            Publish::Second,
        );
        let late = pair.superseded(&OrderStatus::Ready);
        assert!(late.expires() < pair.winner.observation().details().expires());
        assert!(pair.winner.ready().is_none());
        p.withdrawn(account, pair.ready.as_ref().unwrap());
        let plain = p
            .body("ready")
            .replace(r#""expires":"2099-01-02T00:00:00Z","#, "");
        p.post(ORDER, "Bg", "", &plain, None);
        let read = p
            .run(p.client.read_order(&p.op(), account, start.reference()))
            .unwrap();
        let held = read.value.ready().unwrap();
        assert!(held.observation().details().expires().is_none());
        let error = p
            .run(p.client.finalize_csr(&p.op(), account, &held, &[]))
            .unwrap_err();
        assert_eq!(
            (error.kind, error.stage, error.effect),
            (FailureKind::Deadline, Stage::Local, Certainty::Unsent)
        );
        assert!(error.evidence.attempts.is_empty());
    });
}
