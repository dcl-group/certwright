//! Late order evidence across publication boundaries (design §§3.2, 6.1, 7.2 and 16.18).

use std::pin::pin;

use certwright::{
    AttemptSummary, BindingConflict, Certainty, CreationAction, DnsNames, Evidence, FailureKind,
    Method, OperationId, OrderInput, OrderReference, OrderSnapshot, OrderStatus, Outcome, Purpose,
    Stage,
};

use super::{
    Publish,
    peer::{Bound, CREATE, Cut, FINALIZE, INPUT, ORDER, Peer, both, with_account},
    pki::{NAMES, payload},
    read_attempt,
};

// RFC 8555 §§6.3, 6.5 and 7.2. A cold read has one separately charged HEAD.
pub(super) fn cold(evidence: &Evidence) {
    let [parent, child] = evidence.attempts.as_slice() else {
        panic!("expected exactly one nonce child")
    };
    assert_eq!(
        (child.method, child.purpose, child.parent),
        (Method::Head, Purpose::NewNonce, Some(parent.id))
    );
    assert_eq!((child.status, child.stage), (Some(200), Stage::Validated));
    assert!(child.handed_off() && child.headers_recorded && child.settled);
}

// Match the returned read against its committed settlement, including the precise
// creation and attempt of any quarantine. The peer checks the separate HTTP totals.
pub(super) fn settled<'a>(
    p: &Peer,
    result: &'a Outcome<OrderSnapshot>,
    operation: OperationId,
    start: &OrderReference,
    body: &str,
    count: usize,
) -> &'a AttemptSummary {
    let log = p.log.lock().unwrap();
    assert_eq!(log.results.len(), count);
    let (id, failure, logged) = log.results.last().unwrap();
    let evidence = match result {
        Ok(observed) => {
            assert!(failure.is_none() && observed.evidence.binding_conflict.is_none());
            let order = logged.order().unwrap();
            assert_eq!(order.observed_by().attempt(), *id);
            assert_eq!(order.details(), observed.value.observation().details());
            assert!(logged.superseded_order().is_none());
            &observed.evidence
        }
        Err(error) => {
            assert_eq!(
                (error.kind, error.stage, error.effect),
                (
                    FailureKind::BindingMismatch,
                    Stage::BodyComplete,
                    Certainty::NotApplicable
                )
            );
            assert_eq!(*failure, Some(error.kind));
            assert!(logged.order().is_none());
            &*error.evidence
        }
    };
    let creation = start.intent().creation();
    let row = read_attempt(evidence, operation, *id, creation, body.len());
    assert_eq!(logged.creation(), Some(creation));
    assert_eq!(logged.binding_conflict(), evidence.binding_conflict);
    assert_eq!(logged.superseded_order(), row.issuance.superseded_order());
    let quarantine =
        (evidence.binding_conflict == Some(BindingConflict::Confirmed)).then_some((*id, creation));
    assert!(log.quarantines.iter().copied().eq(quarantine));
    row
}

pub(super) fn member(body: &str, fields: &str) -> String {
    body.replacen('{', &format!("{{{fields}"), 1)
}

// RFC 8555 §7.4 and design §3.2. A framed but incomplete JSON document leaves
// only the acknowledged 201 Location. Neither a profile nor order details are known.
pub(super) fn provisional(p: &Peer, account: &Bound<'_>) -> OrderReference {
    p.nonce("Ag");
    p.post(CREATE, "Ag", INPUT, "{", None);
    let input = OrderInput::new(DnsNames::parse(NAMES.iter().copied(), p.client.limits()).unwrap());
    let lost = p
        .run(p.client.new_order(&p.op(), account, input))
        .unwrap_err();
    assert_eq!(
        (lost.kind, lost.stage, lost.effect),
        (
            FailureKind::InvalidResponse,
            Stage::BodyComplete,
            Certainty::Unknown
        )
    );
    assert_eq!(lost.creation_action(), CreationAction::ReconcileLocation);
    cold(&lost.evidence);
    let row = lost.evidence.decisive_attempt().unwrap();
    assert_eq!((row.purpose, row.status), (Purpose::NewOrder, Some(201)));
    assert!(row.handed_off() && row.headers_recorded && row.settled);
    let creation = row.id;
    let original = lost.evidence.provisional_order.unwrap();
    assert_eq!(original.intent().creation().attempt(), creation);
    assert!(original.details().is_none() && original.intent().requested_profile().is_none());
    original
}

// ACME Profiles draft 03 §4 and design §6.1. Compare exact decoded selections.
// Even the caller holding the winning ready handle must wait for reconciliation.
fn defaults(second: &str, conflict: bool, publish: Publish) {
    let requests = if conflict { 11 } else { 10 };
    with_account(requests, &[3, 5, requests], |p, account| {
        let start = provisional(p, account);
        let ready = p.body("ready");
        let selected = r#""profile":"default","#;
        let first = member(&ready, selected);
        let other = member(&ready, second);
        let (early, late) = match publish {
            Publish::First => (&first, &other),
            Publish::Second => (&other, &first),
        };
        p.nonce("BA");
        p.post(
            ORDER,
            "BA",
            "",
            early,
            (publish == Publish::First).then_some("Bg"),
        );
        p.nonce("BQ");
        p.post(
            ORDER,
            "BQ",
            "",
            late,
            (publish == Publish::Second).then_some("Bg"),
        );
        let a = p.op();
        let b = p.op();
        let mut read_a = pin!(p.client.read_order(&a, account, &start));
        let mut read_b = pin!(p.client.read_order(&b, account, &start));
        p.park(Cut::Body, read_a.as_mut());
        p.park(Cut::Body, read_b.as_mut());
        let ids = p
            .log
            .lock()
            .unwrap()
            .both_pending([a.operation, b.operation]);

        let (winner, delayed, index, other_index) = match publish {
            Publish::First => (read_a, read_b, 0, 1),
            Publish::Second => (read_b, read_a, 1, 0),
        };
        let operations = [a.operation, b.operation];
        let published = p.run(winner);
        let current = settled(p, &published, operations[index], &start, &first, 1);
        let view = published.as_ref().unwrap();
        cold(&view.evidence);
        let held = view.value.ready().unwrap();
        assert_eq!(
            held.observation().details().selected_profile(),
            Some("default")
        );
        let result = p.run(delayed);
        let late = settled(p, &result, operations[other_index], &start, &other, 2);
        cold(&result.as_ref().unwrap_err().evidence);
        assert_eq!([current.id, late.id], [ids[index], ids[other_index]]);
        p.log.lock().unwrap().check_reads(current, late);
        p.log.lock().unwrap().check_totals(9);

        let (authorized, nonce) = if conflict {
            assert_eq!(
                late.issuance.binding_conflict(),
                Some(BindingConflict::Provisional)
            );
            let other = late.issuance.superseded_order().unwrap();
            assert_eq!(other.selected_profile(), Some("Default"));
            assert!(view.value.ready().is_none());
            p.withdrawn(account, &held);
            p.post(ORDER, "Bg", "", &first, Some("Bw"));
            let op = p.op();
            let recovered = p.run(p.client.read_order(&op, account, &start));
            settled(p, &recovered, op.operation, &start, &first, 3);
            let fresh = recovered.unwrap().value;
            assert!(fresh.observation().revision() > held.observation().revision());
            assert_eq!(fresh.observation().details(), held.observation().details());
            assert!(view.value.ready().is_none());
            (fresh.ready().unwrap(), "Bw")
        } else {
            assert!(late.issuance.binding_conflict().is_none());
            assert_eq!(
                late.issuance.superseded_order(),
                Some(held.observation().details())
            );
            assert!(view.value.ready().is_some());
            (held, "Bg")
        };

        // RFC 8555 §7.4. Exercise both the local guard and the observer's submission fence.
        let processing = member(&p.body("processing"), selected);
        p.post(FINALIZE, nonce, &payload(&p.der), &processing, None);
        let issued = p
            .run(p.client.finalize_csr(&p.op(), account, &authorized, &p.der))
            .unwrap();
        assert_eq!(issued.value.status(), &OrderStatus::Processing);
        let [row] = issued.evidence.attempts.as_slice() else {
            panic!("expected one authorized finalization")
        };
        assert_eq!(
            (row.purpose, row.effect),
            (Purpose::Finalize, Certainty::Confirmed)
        );
        assert!(row.handed_off() && row.headers_recorded && row.settled);
    });
}

#[test]
fn different_concurrent_defaults_withdraw_ready_until_a_consistent_read() {
    for publish in [Publish::First, Publish::Second] {
        defaults(r#""profile":"Default","#, true, publish);
    }
}

#[test]
fn agreeing_concurrent_defaults_leave_the_winning_ready_view_usable() {
    for publish in [Publish::First, Publish::Second] {
        defaults(r#""profile":"def\u0061ult","#, false, publish);
    }
}

// RFC 8555 §7.1.3 and RFC 3339 §5.6. Change only one positive bound at a time.
// The complete interval remains strictly increasing in every representation.
const BOUNDS: [(&str, &str); 4] = [
    (
        r#""notBefore":"2030-01-01T00:00:00Z","#,
        r#""notBefore":"2030-01-01T00:00:01Z","#,
    ),
    (
        r#""notAfter":"2030-02-01T00:00:00Z","#,
        r#""notAfter":"2030-02-01T00:00:01Z","#,
    ),
    (
        r#""notBefore":"2030-01-01T00:00:00Z","notAfter":"2030-02-01T00:00:00Z","#,
        r#""notBefore":"2030-01-01T00:00:01Z","notAfter":"2030-02-01T00:00:00Z","#,
    ),
    (
        r#""notBefore":"2030-01-01T00:00:00Z","notAfter":"2030-02-01T00:00:00Z","#,
        r#""notBefore":"2030-01-01T00:00:00Z","notAfter":"2030-02-01T00:00:01Z","#,
    ),
];

// RFC 8555 §§6.3, 7.1.6 and 7.4. A and B have both acknowledged headers. A
// publishes, freeing one slot for C. Only then can B add its first validity fields.
fn stagger(
    p: &Peer,
    account: &Bound<'_>,
    start: &OrderSnapshot,
    added: &str,
    third: &str,
) -> Outcome<OrderSnapshot> {
    let plain = p.body("processing");
    let enriched = member(&plain, added);
    p.post(ORDER, "BA", "", &plain, Some("Bg"));
    p.nonce("BQ");
    p.post(ORDER, "BQ", "", &enriched, None);
    let a = p.op();
    let b = p.op();
    let mut first = pin!(p.client.read_order(&a, account, start.reference()));
    let mut delayed = pin!(p.client.read_order(&b, account, start.reference()));
    p.park(Cut::Body, first.as_mut());
    p.park(Cut::Body, delayed.as_mut());
    let ids = p
        .log
        .lock()
        .unwrap()
        .both_pending([a.operation, b.operation]);

    let published = p.run(first);
    let current = settled(p, &published, a.operation, start.reference(), &plain, 1);
    let winner = &published.as_ref().unwrap().value;
    assert!(winner.observation().revision() > start.observation().revision());
    assert_eq!(
        winner.observation().details(),
        start.observation().details()
    );

    let c = p.op();
    p.post(ORDER, "Bg", "", third, None);
    let mut next = pin!(p.client.read_order(&c, account, winner.reference()));
    p.park(Cut::Body, next.as_mut());
    let result = p.run(delayed);
    let late = settled(p, &result, b.operation, start.reference(), &enriched, 2);
    cold(&result.as_ref().unwrap_err().evidence);
    assert_eq!([current.id, late.id], ids);
    p.log.lock().unwrap().check_reads(current, late);
    assert_eq!(late.issuance.binding_conflict(), None);
    let retained = late.issuance.superseded_order().unwrap();
    assert_eq!(retained.status(), &OrderStatus::Processing);
    assert_eq!(retained.not_before().is_some(), added.contains("notBefore"));
    assert_eq!(retained.not_after().is_some(), added.contains("notAfter"));

    let last = p.run(next);
    settled(p, &last, c.operation, winner.reference(), third, 3);
    p.log.lock().unwrap().check_totals(10);
    last
}

fn quarantined(
    p: &Peer,
    account: &Bound<'_>,
    start: &OrderSnapshot,
    read: &Outcome<OrderSnapshot>,
) {
    let failed = read.as_ref().unwrap_err();
    assert_eq!(
        failed.evidence.binding_conflict,
        Some(BindingConflict::Confirmed)
    );
    let row = failed.evidence.decisive_attempt().unwrap();
    assert!(row.issuance.order().is_none() && row.issuance.superseded_order().is_none());
    let denied = p
        .run(p.client.read_order(&p.op(), account, start.reference()))
        .unwrap_err();
    assert_eq!(
        (denied.kind, denied.stage, denied.effect),
        (
            FailureKind::BindingMismatch,
            Stage::Local,
            Certainty::NotApplicable
        )
    );
    assert!(denied.evidence.attempts.is_empty());
}

// Design §§3.2 and 16.18. Even if C loses publication, preserve the body as
// received. Only a read started after B settled must include the newly known fields.
#[test]
fn an_overlapping_omission_preserves_late_bounds_for_independent_reads() {
    for (added, changed) in BOUNDS {
        for probe in [added, changed, ""] {
            both(&OrderStatus::Processing, 12, |p, account, start| {
                let plain = p.body("processing");
                let third = stagger(p, account, start, added, &plain);
                let lost = third.unwrap_err();
                assert_eq!(lost.evidence.binding_conflict, None);
                let details = lost
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .issuance
                    .superseded_order()
                    .unwrap();
                assert_eq!(details, start.observation().details());

                // Supply the original reference so B is the only possible source
                // of a constraint, even if C returned a new live snapshot.
                let body = member(&plain, probe);
                let op = p.op();
                p.nonce("Bw");
                p.post(ORDER, "Bw", "", &body, None);
                let fresh = p.run(p.client.read_order(&op, account, start.reference()));
                let row = settled(p, &fresh, op.operation, start.reference(), &body, 4);
                if probe == added {
                    let view = fresh.as_ref().unwrap();
                    cold(&view.evidence);
                    assert_eq!(view.value.status(), &OrderStatus::Processing);
                    assert_eq!(row.stage, Stage::Validated);
                } else {
                    quarantined(p, account, start, &fresh);
                }
            });
        }
    }
}

#[test]
fn distinct_positive_bounds_on_staggered_reads_still_quarantine() {
    for (added, changed) in BOUNDS {
        both(&OrderStatus::Processing, 10, |p, account, start| {
            let third = member(&p.body("processing"), changed);
            let result = stagger(p, account, start, added, &third);
            quarantined(p, account, start, &result);
        });
    }
}
