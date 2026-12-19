//! Order publication precedes the journal's acknowledgment (design §§3.2, 4.1, 7.2, 10.1 and 16.18).

use std::pin::pin;

use certwright::{
    AttemptSummary, BindingConflict, Certainty, FailureKind, OrderOrigin, OrderReference,
    OrderSnapshot, OrderStatus, Outcome, Purpose, ReadyOrder, ReleaseKind, Stage, Target,
};

use super::{
    peer::{Bound, CERTIFICATE, Cut, FINALIZE, ORDER, Peer, both, with_account},
    pki::payload,
    staggered::{cold, member, provisional, settled},
};

#[derive(Clone, Copy)]
enum Basis {
    SameRevision,
    AfterPublication,
}

fn published(row: &AttemptSummary, snapshot: &OrderSnapshot) {
    let order = row.issuance.order().unwrap();
    assert_eq!(row.stage, Stage::Validated);
    assert_eq!(order.origin(), OrderOrigin::Read);
    assert_eq!(order.observed_by().attempt(), row.id);
    assert_eq!(order.observed_by(), snapshot.observation().observed_by());
    assert_eq!(order.revision(), snapshot.observation().revision());
    assert_eq!(order.details(), snapshot.observation().details());
    assert_eq!(
        order.observed_at(),
        row.metadata.as_ref().unwrap().observed_at()
    );
    assert!(row.issuance.superseded_order().is_none());
}

// RFC 8555 §§6.3, 6.5, 7.1.3 and 7.2. A publishes first. Hold its actual
// settlement until B commits. B needs a separate nonce while A is outstanding.
fn reverse_settlements(
    p: &Peer,
    account: &Bound<'_>,
    start: &OrderReference,
    [first, second]: [&str; 2],
    basis: Basis,
) -> (OrderSnapshot, Outcome<OrderSnapshot>) {
    if start.details().is_none() {
        p.nonce("BA");
    }
    p.post(ORDER, "BA", "", first, Some("Bg"));
    p.nonce("BQ");
    p.post(ORDER, "BQ", "", second, None);
    let a = p.op();
    let b = p.op();
    let mut earlier = pin!(p.client.read_order(&a, account, start));
    let mut later = pin!(p.client.read_order(&b, account, start));
    match basis {
        Basis::SameRevision => {
            p.park(Cut::Body, earlier.as_mut());
            p.park(Cut::Body, later.as_mut());
            p.park(Cut::Settlement, earlier.as_mut());
        }
        Basis::AfterPublication => {
            p.park(Cut::Settlement, earlier.as_mut());
            p.park(Cut::Body, later.as_mut());
        }
    }
    let ids = p
        .log
        .lock()
        .unwrap()
        .both_pending([a.operation, b.operation]);

    let second_result = p.run(later);
    let second_row = settled(p, &second_result, b.operation, start, second, 1);
    match basis {
        Basis::SameRevision => {
            let failure = second_result.as_ref().unwrap_err();
            cold(&failure.evidence);
            assert_eq!(second_row.stage, Stage::BodyComplete);
            assert!(second_row.issuance.order().is_none());
            assert!(second_row.issuance.superseded_order().is_some());
        }
        Basis::AfterPublication => {
            let observed = second_result.as_ref().unwrap();
            cold(&observed.evidence);
            published(second_row, &observed.value);
        }
    }

    let first_result = p.run(earlier);
    let first_row = settled(p, &first_result, a.operation, start, first, 2);
    assert_eq!([first_row.id, second_row.id], ids);
    let observed = first_result.as_ref().unwrap();
    published(first_row, &observed.value);
    if start.details().is_none() {
        cold(&observed.evidence);
    } else {
        assert_eq!(observed.evidence.attempts.len(), 1);
    }
    if let Ok(newer) = &second_result {
        assert!(newer.value.observation().revision() > observed.value.observation().revision());
    }
    (first_result.unwrap().value, second_result)
}

// RFC 8555 §§7.1.6 and 7.4. A terminal result closes submission even if it
// reached the journal as checked evidence from a competing first revision.
#[test]
fn a_late_ready_settlement_cannot_reopen_an_invalid_order() {
    for basis in [Basis::SameRevision, Basis::AfterPublication] {
        both(&OrderStatus::Ready, 9, |p, account, start| {
            let held = start.ready().unwrap();
            let (older, terminal) = reverse_settlements(
                p,
                account,
                start.reference(),
                [&p.body("ready"), &p.body("invalid")],
                basis,
            );
            match terminal {
                Ok(newer) => assert_eq!(newer.value.status(), &OrderStatus::Invalid),
                Err(failure) => {
                    assert!(failure.evidence.binding_conflict.is_none());
                    let row = failure.evidence.decisive_attempt().unwrap();
                    let checked = row.issuance.superseded_order().unwrap();
                    assert_eq!(checked.status(), &OrderStatus::Invalid);
                }
            }
            assert_eq!(older.status(), &OrderStatus::Ready);
            assert!(older.observation().revision() > start.observation().revision());
            assert!(older.ready().is_none() && start.ready().is_none());
            p.withdrawn(account, &held);
            p.log.lock().unwrap().check_totals(8);
            p.still_blocked(account, &older);
            let log = p.log.lock().unwrap();
            assert_eq!((log.results.len(), log.quarantines.len()), (3, 0));
            let (_, failure, facts) = log.results.last().unwrap();
            assert_eq!(*failure, Some(FailureKind::BindingMismatch));
            assert_eq!(facts.binding_conflict(), Some(BindingConflict::Provisional));
        });
    }
}

// RFC 8555 §§7.1.3, 7.1.6 and design §10.1. Commit the terminal fact
// before the earlier ready transaction, with no route to the certificate.
#[test]
fn a_denied_download_route_still_closes_submission_across_reversed_settlements() {
    for basis in [Basis::SameRevision, Basis::AfterPublication] {
        both(&OrderStatus::Ready, 8, |p, account, start| {
            let held = start.ready().unwrap();
            let ready = p.body("ready");
            let original = p.url(CERTIFICATE);
            let denied = original.replacen("localhost", "127.0.0.1", 1);
            assert!(!original.eq(&denied));
            let issued = p.body("valid").replace(&original, &denied);
            p.post(ORDER, "BA", "", &ready, None);
            p.nonce("BQ");
            p.post(ORDER, "BQ", "", &issued, None);
            let a = p.op();
            let b = p.op();
            let mut first = pin!(p.client.read_order(&a, account, start.reference()));
            let mut second = pin!(p.client.read_order(&b, account, start.reference()));
            if matches!(basis, Basis::SameRevision) {
                p.park(Cut::Body, first.as_mut());
                p.park(Cut::Body, second.as_mut());
            }
            p.park(Cut::Settlement, first.as_mut());
            let failed = p.run(second).unwrap_err();
            assert_eq!(
                (failed.kind, failed.stage, failed.effect),
                (
                    FailureKind::PolicyDenied,
                    Stage::BodyComplete,
                    Certainty::NotApplicable
                )
            );
            cold(&failed.evidence);
            let row = failed.evidence.decisive_attempt().unwrap();
            assert!(row.settled && row.issuance.order().is_none());
            let terminal = row.issuance.superseded_order().unwrap();
            assert_eq!(terminal.status(), &OrderStatus::Valid);
            assert!(
                terminal
                    .certificate()
                    .is_some_and(|url| url.as_str() == denied)
            );
            let earlier = p.run(first);
            let initial = settled(p, &earlier, a.operation, start.reference(), &ready, 2);
            let older = &earlier.as_ref().unwrap().value;
            published(initial, older);
            assert!(older.ready().is_none() && start.ready().is_none());
            p.withdrawn(account, &held);
            let log = p.log.lock().unwrap();
            let [(id, error, facts), (prior, None, _)] = log.results.as_slice() else {
                panic!("expected terminal evidence followed by the ready settlement")
            };
            assert_eq!((*id, *prior), (row.id, initial.id));
            assert_eq!(*error, Some(FailureKind::PolicyDenied));
            assert_eq!(facts.superseded_order(), Some(terminal));
            assert!(facts.order().is_none() && facts.binding_conflict().is_none());
            assert_eq!(log.quarantines.len(), 0);
        });
    }
}

// RFC 8555 §§7.1.3, 7.1.6 and 7.4.2. A successful download checks the
// authoritative revision after the older processing observation finally settles.
#[test]
fn a_late_processing_settlement_preserves_the_newer_certificate() {
    both(&OrderStatus::Processing, 10, |p, account, start| {
        let (older, later) = reverse_settlements(
            p,
            account,
            start.reference(),
            [&p.body("processing"), &p.body("valid")],
            Basis::AfterPublication,
        );
        assert_eq!(older.status(), &OrderStatus::Processing);
        assert!(older.observation().details().certificate().is_none());
        let newer = later.unwrap().value;
        assert_eq!(newer.status(), &OrderStatus::Valid);
        let certificate = newer.certificate().unwrap();
        assert_eq!(
            certificate.order().observed_by(),
            newer.observation().observed_by()
        );
        assert_eq!(
            certificate.url(),
            &Target::parse(&p.url(CERTIFICATE), p.client.limits()).unwrap()
        );
        p.download(account, certificate, "Bg");
    });
}

// RFC 8555 §7.4 and design §7.4. Require the exact authorized CSR and one debit.
fn submit(p: &Peer, account: &Bound<'_>, ready: &ReadyOrder, nonce: &str, body: &str) {
    p.post(FINALIZE, nonce, &payload(&p.der), body, None);
    let issued = p
        .run(p.client.finalize_csr(&p.op(), account, ready, &p.der))
        .unwrap();
    assert_eq!(issued.value.status(), &OrderStatus::Processing);
    let [row] = issued.evidence.attempts.as_slice() else {
        panic!("expected exactly one authorized submission")
    };
    assert_eq!(
        (row.purpose, row.stage, row.effect),
        (Purpose::Finalize, Stage::Validated, Certainty::Confirmed)
    );
    assert!(row.handed_off() && row.headers_recorded && row.settled);
    assert_eq!((row.status, row.body_bytes), (Some(200), Some(body.len())));
    let pin = row.pin.as_ref().unwrap();
    assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Settled));
    let order = row.issuance.order().unwrap();
    assert_eq!(order.origin(), OrderOrigin::Finalized);
    assert_eq!(order.observed_by().attempt(), row.id);
    assert_eq!(
        order.reference().intent().creation(),
        ready.observation().reference().intent().creation()
    );
    assert!(order.revision() > ready.observation().revision());
}

// Two successful ready reads authorize only the newer revision (design §10.1).
#[test]
fn a_late_ready_settlement_preserves_the_newer_ready_revision() {
    with_account(9, &[3, 5, 9], |p, account| {
        let start = p.create(account, &OrderStatus::Ready);
        let body = p.body("ready");
        let (older, later) = reverse_settlements(
            p,
            account,
            start.reference(),
            [&body, &body],
            Basis::AfterPublication,
        );
        assert_eq!(older.status(), &OrderStatus::Ready);
        assert!(older.ready().is_none());
        let ready = later.unwrap().value.ready().unwrap();
        submit(p, account, &ready, "Bg", &p.body("processing"));
    });
}

// ACME Profiles draft 03 §4, RFC 8555 §§6.3 and 7.4, design §§6.1 and 16.18.
// A matching default permits immediate use. Different selections require a
// read allocated after the suspension, even though A's settlement arrives last.
#[test]
fn a_late_ready_settlement_cannot_lift_a_provisional_profile_suspension() {
    let selected = r#""profile":"default","#;
    for (other, conflict) in [
        (r#""profile":"Default","#, true),
        (r#""profile":"def\u0061ult","#, false),
    ] {
        let requests = if conflict { 13 } else { 10 };
        with_account(requests, &[3, 5, requests], |p, account| {
            let start = provisional(p, account);
            let ready = p.body("ready");
            let first = member(&ready, selected);
            let second = member(&ready, other);
            let (older, later) =
                reverse_settlements(p, account, &start, [&first, &second], Basis::SameRevision);
            let mismatch = later.unwrap_err();
            assert_eq!(mismatch.kind, FailureKind::BindingMismatch);
            let row = mismatch.evidence.decisive_attempt().unwrap();
            let checked = row.issuance.superseded_order().unwrap();
            assert_eq!(checked.status(), &OrderStatus::Ready);
            assert_eq!(
                older.observation().details().selected_profile(),
                Some("default")
            );
            let (authorized, nonce) = if conflict {
                assert_eq!(
                    mismatch.evidence.binding_conflict,
                    Some(BindingConflict::Provisional)
                );
                assert_eq!(checked.selected_profile(), Some("Default"));
                assert!(older.ready().is_none());
                p.log.lock().unwrap().check_totals(9);

                // A new read must confirm the published selection (design §16.18).
                p.post(ORDER, "Bg", "", &second, None);
                let probe = p.op();
                let wrong = p.run(p.client.read_order(&probe, account, &start));
                let refused = settled(p, &wrong, probe.operation, &start, &second, 3);
                assert_eq!(wrong.as_ref().unwrap_err().evidence.attempts.len(), 1);
                assert_eq!(
                    refused.issuance.binding_conflict(),
                    Some(BindingConflict::Provisional)
                );
                assert!(refused.issuance.superseded_order().is_none());
                assert!(older.ready().is_none());

                p.nonce("Bw");
                p.post(ORDER, "Bw", "", &first, Some("CA"));
                let op = p.op();
                let result = p.run(p.client.read_order(&op, account, &start));
                let fresh = settled(p, &result, op.operation, &start, &first, 4);
                let read = result.as_ref().unwrap();
                published(fresh, &read.value);
                cold(&read.evidence);
                assert_eq!(
                    read.value.observation().details(),
                    older.observation().details()
                );
                assert!(read.value.observation().revision() > older.observation().revision());
                assert!(older.ready().is_none());
                (read.value.ready().unwrap(), "CA")
            } else {
                assert!(mismatch.evidence.binding_conflict.is_none());
                assert_eq!(checked, older.observation().details());
                (older.ready().unwrap(), "Bg")
            };
            let processing = member(&p.body("processing"), selected);
            submit(p, account, &authorized, nonce, &processing);
        });
    }
}
