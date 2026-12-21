//! Overlapping operations on one order (RFC 8555 §§6.3, 7.1.3 and 7.4, design §§3, 4, 7 and 10).
#![cfg(test)]
#![cfg(feature = "https")]

use std::pin::pin;

use certwright::{
    AttemptId, AttemptSummary, BindingConflict, Certainty, CertificateRef, Evidence, Failure,
    FailureKind, Method, ObservationId, OperationId, OrderDetails, OrderSnapshot, OrderStatus,
    Purpose, ReadyOrder, Stage,
};

#[path = "order_concurrency/authorization.rs"]
mod authorization;
#[path = "order_concurrency/expiry.rs"]
mod expiry;
#[path = "order_concurrency/observer.rs"]
mod observer;
#[path = "order_concurrency/peer.rs"]
mod peer;
#[path = "orders/pki.rs"]
mod pki;
#[path = "order_concurrency/settlement.rs"]
mod settlement;
#[path = "order_concurrency/sibling.rs"]
mod sibling;
#[path = "order_concurrency/staggered.rs"]
mod staggered;
#[path = "order_concurrency/windows.rs"]
mod windows;

use peer::{Bound, CERTIFICATE, Cut, FINALIZE, ORDER, Peer, both};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Publish {
    First,
    Second,
}

struct Pair {
    winner: OrderSnapshot,
    ready: Option<ReadyOrder>,
    certificate: Option<CertificateRef>,
    delayed: Failure,
}

impl Pair {
    // Checked fields are journal evidence. A failed publication has no live snapshot.
    fn superseded(&self, status: &OrderStatus) -> &OrderDetails {
        assert_eq!(self.delayed.evidence.binding_conflict, None);
        let row = self.delayed.evidence.decisive_attempt().unwrap();
        let details = row.issuance.superseded_order().unwrap();
        let current = self.winner.observation().details();
        assert_eq!(details.status(), status);
        assert_eq!(details.finalize(), current.finalize());
        assert_eq!(details.authorizations(), current.authorizations());
        assert_eq!(
            details.certificate().is_some(),
            status == &OrderStatus::Valid
        );
        details
    }

    fn quarantined(&self, p: &Peer, account: &Bound<'_>, start: &OrderSnapshot) {
        assert_eq!(
            self.delayed.evidence.binding_conflict,
            Some(BindingConflict::Confirmed)
        );
        let row = self.delayed.evidence.decisive_attempt().unwrap();
        assert!(row.issuance.superseded_order().is_none());
        assert!(self.winner.ready().is_none() && self.winner.certificate().is_none());
        let Err(denied) = p.run(p.client.read_order(&p.op(), account, start.reference())) else {
            panic!("a quarantined order was reread")
        };
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BindingMismatch, Stage::Local)
        );
        assert!(denied.evidence.attempts.is_empty());
    }
}

fn read_attempt(
    evidence: &Evidence,
    operation: OperationId,
    id: AttemptId,
    creation: ObservationId,
    len: usize,
) -> &AttemptSummary {
    assert!(evidence.operation == operation && evidence.decisive == Some(id));
    let row = evidence.decisive_attempt().unwrap();
    assert_eq!(
        (row.method, row.purpose),
        (Method::Post, Purpose::ReadOrder)
    );
    assert!(row.handed_off() && row.headers_recorded && row.settled);
    assert!(row.parent.is_none() && row.retry_of.is_none() && row.pin.is_none());
    assert!(row.status == Some(200) && row.body_bytes == Some(len));
    assert_eq!(row.effect, Certainty::NotApplicable);
    assert_eq!(row.issuance.creation(), Some(creation));
    assert_eq!(row.issuance.binding_conflict(), evidence.binding_conflict);
    row
}

impl Peer {
    // The first POST uses the previous response's nonce. The second needs one HEAD of its
    // own while the first is outstanding. Only the successful read supplies the next nonce.
    fn overlap(
        &self,
        account: &Bound<'_>,
        prior: &OrderSnapshot,
        bodies: [&str; 2],
        publish: Publish,
    ) -> Pair {
        self.post(
            ORDER,
            "BA",
            "",
            bodies[0],
            (publish == Publish::First).then_some("Bg"),
        );
        self.nonce("BQ");
        self.post(
            ORDER,
            "BQ",
            "",
            bodies[1],
            (publish == Publish::Second).then_some("Bg"),
        );
        let a = self.op();
        let b = self.op();
        let mut first = pin!(self.client.read_order(&a, account, prior.reference()));
        let mut second = pin!(self.client.read_order(&b, account, prior.reference()));
        self.park(Cut::Body, first.as_mut());
        self.park(Cut::Body, second.as_mut());

        let ops = [a.operation, b.operation];
        let ids = self.log.lock().unwrap().both_pending(ops);
        let (winner, delayed, index, other) = match publish {
            Publish::First => (first, second, 0, 1),
            Publish::Second => (second, first, 1, 0),
        };
        let observed = self.run(winner).unwrap();
        let ready = observed.value.ready();
        let certificate = observed.value.certificate().cloned();
        let Err(failed) = self.run(delayed) else {
            panic!("a superseded read published another snapshot")
        };
        let creation = prior.reference().intent().creation();
        let current = read_attempt(
            &observed.evidence,
            ops[index],
            ids[index],
            creation,
            bodies[index].len(),
        );
        let late = read_attempt(
            &failed.evidence,
            ops[other],
            ids[other],
            creation,
            bodies[other].len(),
        );
        assert_eq!(current.stage, Stage::Validated);
        assert!(current.issuance.binding_conflict().is_none());
        assert!(current.issuance.superseded_order().is_none());
        assert!(observed.value.observation().revision() > prior.observation().revision());
        assert_eq!(
            observed.value.observation().observed_by().attempt(),
            current.id
        );
        assert_eq!(
            (failed.kind, failed.stage, failed.effect),
            (
                FailureKind::BindingMismatch,
                Stage::BodyComplete,
                Certainty::NotApplicable
            )
        );
        assert!(late.issuance.order().is_none() && failed.evidence.provisional_order.is_none());
        self.log.lock().unwrap().check_reads(current, late);

        let (warm, cold): (&Evidence, &Evidence) = match publish {
            Publish::First => (&observed.evidence, &failed.evidence),
            Publish::Second => (&failed.evidence, &observed.evidence),
        };
        assert_eq!(warm.attempts.len(), 1);
        let [parent, nonce] = cold.attempts.as_slice() else {
            panic!("expected exactly one nonce child")
        };
        assert!(nonce.parent == Some(parent.id) && nonce.settled);
        assert_eq!(
            (nonce.method, nonce.purpose, nonce.stage),
            (Method::Head, Purpose::NewNonce, Stage::Validated)
        );
        Pair {
            winner: observed.value,
            ready,
            certificate,
            delayed: failed,
        }
    }

    fn withdrawn(&self, account: &Bound<'_>, ready: &ReadyOrder) {
        let Err(failure) =
            self.run(
                self.client
                    .finalize_csr(&self.op(), account, ready, &self.der),
            )
        else {
            panic!("a withdrawn ready handle transmitted a CSR")
        };
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::BindingMismatch,
                Stage::Local,
                Certainty::Unsent
            )
        );
        assert!(failure.evidence.attempts.is_empty());
    }

    // A later ready reply cannot undo terminal evidence. Refuse it before it can
    // authorize a finalization or reach the separate journal fence (design §7.2).
    fn still_blocked(&self, account: &Bound<'_>, prior: &OrderSnapshot) {
        self.post(ORDER, "Bg", "", &self.body("ready"), None);
        let Err(failure) = self.run(
            self.client
                .read_order(&self.op(), account, prior.reference()),
        ) else {
            panic!("a new ready reply reopened a terminal order")
        };
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::BindingMismatch,
                Stage::BodyComplete,
                Certainty::NotApplicable
            )
        );
        assert_eq!(
            failure.evidence.binding_conflict,
            Some(BindingConflict::Provisional)
        );
        let [row] = failure.evidence.attempts.as_slice() else {
            panic!("expected exactly one read")
        };
        assert!(row.settled && row.purpose == Purpose::ReadOrder);
        assert!(row.issuance.order().is_none() && row.issuance.superseded_order().is_none());
    }
}

// Design §§7.2 and 10.1. Publication can lose a race without losing terminal evidence.
#[test]
fn a_delayed_invalid_read_withdraws_the_winning_ready_view_and_blocks_submission() {
    both(&OrderStatus::Ready, 9, |p, account, start| {
        let late = p.body("invalid").replacen(
            '{',
            r#"{"error":{"type":"urn:ietf:params:acme:error:badNonce","detail":"remote-decision"},"#,
            1,
        );
        let pair = p.overlap(account, start, [&p.body("ready"), &late], Publish::First);
        pair.superseded(&OrderStatus::Invalid);
        let row = pair.delayed.evidence.decisive_attempt().unwrap();
        assert!(row.problem.is_none() && row.rejection.is_none());
        let diagnostic = row.issuance.order_error().unwrap();
        assert!(diagnostic.detail().is_some_and(|s| s == "remote-decision"));
        assert!(!format!("{diagnostic:?}").contains("remote-decision"));
        p.withdrawn(account, pair.ready.as_ref().unwrap());
        assert!(pair.winner.status() == &OrderStatus::Ready && pair.winner.ready().is_none());
        p.still_blocked(account, &pair.winner);
    });
}

#[test]
fn a_delayed_ready_read_cannot_reopen_an_invalid_order() {
    both(&OrderStatus::Ready, 9, |p, account, start| {
        let prior = start.ready().unwrap();
        let pair = p.overlap(
            account,
            start,
            [&p.body("ready"), &p.body("invalid")],
            Publish::Second,
        );
        pair.superseded(&OrderStatus::Ready);
        assert!(pair.winner.status() == &OrderStatus::Invalid && pair.winner.ready().is_none());
        p.withdrawn(account, &prior);
        p.still_blocked(account, &pair.winner);
    });
}

// RFC 8555 §§7.1.3 and 7.4.2. Neither poll started with a known certificate URL.
#[test]
fn a_delayed_processing_read_preserves_the_issued_certificate_and_download() {
    both(&OrderStatus::Processing, 10, |p, account, start| {
        assert!(start.observation().details().certificate().is_none());
        let pair = p.overlap(
            account,
            start,
            [&p.body("processing"), &p.body("valid")],
            Publish::Second,
        );
        pair.superseded(&OrderStatus::Processing);
        let original = pair.certificate.unwrap();
        let current = pair.winner.certificate().unwrap();
        assert_eq!(
            current.order().observed_by(),
            original.order().observed_by()
        );
        assert_eq!(
            current.url(),
            &certwright::Target::parse(&p.url(CERTIFICATE), p.client.limits()).unwrap()
        );
        p.download(account, &original, "Bg");
    });
}

#[test]
fn a_delayed_valid_read_requires_an_explicit_new_poll_for_download() {
    both(&OrderStatus::Processing, 11, |p, account, start| {
        let pair = p.overlap(
            account,
            start,
            [&p.body("processing"), &p.body("valid")],
            Publish::First,
        );
        let delayed = pair.superseded(&OrderStatus::Valid);
        assert_eq!(
            delayed.certificate(),
            Some(&certwright::Target::parse(&p.url(CERTIFICATE), p.client.limits()).unwrap())
        );
        assert_eq!(pair.winner.status(), &OrderStatus::Processing);
        assert!(pair.certificate.is_none() && pair.winner.certificate().is_none());
        p.post(ORDER, "Bg", "", &p.body("valid"), Some("Bw"));
        let fresh = p
            .run(
                p.client
                    .read_order(&p.op(), account, pair.winner.reference()),
            )
            .unwrap();
        assert!(fresh.value.observation().revision() > pair.winner.observation().revision());
        p.download(account, fresh.value.certificate().unwrap(), "Bw");
    });
}

// Design §§3.2 and 7.1. A changed target is positive evidence even after another publication.
#[test]
fn a_delayed_immutable_target_substitution_still_quarantines_the_creation() {
    both(&OrderStatus::Ready, 8, |p, account, start| {
        let ready = p.body("ready");
        let changed = ready.replace(FINALIZE, "/finalize/%61?ref=%2f");
        let pair = p.overlap(account, start, [&changed, &ready], Publish::Second);
        pair.quarantined(p, account, start);
        p.withdrawn(account, pair.ready.as_ref().unwrap());
    });

    // Two newly supplied, different certificate URLs contradict each other even when
    // neither was present at the start. Only an absent earlier field can be harmless.
    both(&OrderStatus::Processing, 9, |p, account, start| {
        let issued = p.body("valid");
        let changed = issued.replace(CERTIFICATE, "/chain/%41?leaf=%2f");
        let pair = p.overlap(account, start, [&changed, &issued], Publish::Second);
        assert!(pair.certificate.is_some());
        pair.quarantined(p, account, start);
    });
}

// RFC 8555 §7.1.3 and design §§3.2 and 7.1. An unrelated echo cannot turn two
// distinct certificate URLs into an inconclusive observation.
#[test]
fn a_concurrent_certificate_change_takes_precedence_over_a_weaker_echo_failure() {
    for echo in [r#""replaces":"other","#, r#""profile":"other","#] {
        both(&OrderStatus::Processing, 9, |p, account, start| {
            let issued = p.body("valid");
            let changed =
                issued
                    .replace(CERTIFICATE, "/other-chain")
                    .replacen('{', &format!("{{{echo}"), 1);
            let pair = p.overlap(account, start, [&changed, &issued], Publish::Second);
            pair.quarantined(p, account, start);
        });
    }
}
