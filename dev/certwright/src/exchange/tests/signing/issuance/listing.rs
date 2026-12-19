//! An account listing never supplies order authority (RFC 8555 §7.1.2.1, design §10.4).

use std::time::{Duration, SystemTime};

use crate::{
    AwsLcCrypto, Crypto, FailureKind, Limits, ListingBudget, OperationId, OrderStatus, RecordId,
};

use super::{Mark, Reply, account_script, body, drive, isolated, op, registered};

const ONE: &[u8] = br#"{"orders":["https://ca.example/o%31","https://ca.example/o%31"]}"#;
const TWO: &[u8] = br#"{"orders":["https://ca.example/o%31","https://ca.example/o1"]}"#;
const READY: &[u8] = br#"{"identifiers":[{"type":"dns","value":"First.example"}],"status":"ready",
    "authorizations":["https://ca.example/a"],"finalize":"https://ca.example/f"}"#;
const NEXT: &[(&str, &[u8])] = &[("Link", br#"<?page=2>; rel="next""#)];

fn budget(attempts: u32, pages: usize, candidates: usize) -> ListingBudget {
    let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(3))
        .unwrap()
        .with_listing_pages(pages)
        .unwrap()
        .with_listing_candidates(candidates)
        .unwrap();
    ListingBudget::new(
        RecordId::new([1; 16]).unwrap(),
        OperationId::new([18; 16]).unwrap(),
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(60))
            .unwrap(),
        attempts,
        &limits,
    )
    .unwrap()
}

fn pages(additional: impl IntoIterator<Item = Reply>) -> Vec<Reply> {
    let mut replies = account_script();
    replies.push(Reply {
        extra: NEXT,
        ..body("AQ", "Ag", ONE)
    });
    replies.extend(additional);
    replies
}

#[test]
fn pagination_charges_exact_distinct_urls_and_never_promotes_a_ready_hit() {
    let h = isolated(pages([body("Ag", "Aw", TWO), body("Aw", "BA", READY)]));
    registered(&h, |account, tag| {
        let c = &h.client;
        let grant = budget(4, 2, 2);
        let first = drive(c.list_orders(&op(&h, tag, 2), account, None, &grant))
            .unwrap()
            .value;
        assert_eq!(first.candidates().len(), 1);
        assert!(first.cursor().incomplete());
        assert_eq!(
            first.cursor().next().unwrap().as_str(),
            "https://ca.example/orders?page=2"
        );
        assert_eq!(
            first.cursor().pages(),
            &[AwsLcCrypto.sha256(b"https://ca.example/orders").unwrap()]
        );
        assert_eq!(
            (
                first.cursor().pages_left(),
                first.cursor().candidates_left()
            ),
            (1, 1)
        );
        let replay = drive(c.list_orders(&op(&h, tag, 3), account, None, &grant)).unwrap_err();
        assert_eq!(replay.kind, FailureKind::PolicyDenied);
        let different = budget(5, 2, 2);
        let substituted =
            drive(c.list_orders(&op(&h, tag, 4), account, Some(first.cursor()), &different))
                .unwrap_err();
        assert_eq!(substituted.kind, FailureKind::BindingMismatch);
        assert!(substituted.evidence.attempts.is_empty());
        let next = drive(c.list_orders(&op(&h, tag, 5), account, Some(first.cursor()), &grant))
            .unwrap()
            .value;
        assert_eq!(next.candidates().len(), 2);
        assert!(!next.cursor().incomplete());
        assert!(next.cursor().next().is_none());
        assert_eq!(
            (next.cursor().pages_left(), next.cursor().candidates_left()),
            (0, 0)
        );
        assert_ne!(next.candidates()[0].digest(), next.candidates()[1].digest());
        let hit = drive(c.inspect_order(&op(&h, tag, 6), account, &first.candidates()[0], &grant))
            .unwrap();
        let facts = &hit.evidence.decisive_attempt().unwrap().issuance;
        assert!(facts.order().is_none());
        assert_eq!(
            facts.candidate().unwrap().observed_by(),
            hit.value.observed_by()
        );
        assert_eq!(hit.value.details().status(), &OrderStatus::Ready);
        let stopped =
            drive(c.inspect_order(&op(&h, tag, 7), account, &next.candidates()[1], &grant))
                .unwrap_err();
        assert_eq!(stopped.kind, FailureKind::BudgetExhausted);
        assert_eq!(h.log.count(Mark::Write), 4);
    });
}

#[test]
fn empty_and_truncated_sequences_preserve_the_investigation_boundary() {
    let mut steps = account_script();
    steps.push(body("AQ", "Ag", br#"{"orders":[]}"#));
    let h = isolated(steps);
    registered(&h, |account, tag| {
        let result = drive(
            h.client
                .list_orders(&op(&h, tag, 2), account, None, &budget(5, 2, 3)),
        )
        .unwrap();
        assert_eq!(result.value.candidates().len(), 0);
        assert_eq!(result.value.cursor().pages_left(), 1);
    });
    let h = isolated(pages([]));
    registered(&h, |account, tag| {
        let grant = budget(8, 1, 2);
        let result = drive(h.client.list_orders(&op(&h, tag, 2), account, None, &grant)).unwrap();
        assert!(result.value.cursor().incomplete());
        let failed = drive(h.client.list_orders(
            &op(&h, tag, 3),
            account,
            Some(result.value.cursor()),
            &grant,
        ))
        .unwrap_err();
        assert_eq!(failed.kind, FailureKind::BudgetExhausted);
        assert!(failed.evidence.attempts.is_empty());
    });
}

#[test]
fn cycles_ambiguous_continuations_invalid_candidates_and_excess_entries_fail_closed() {
    const CYCLE: &[(&str, &[u8])] = &[("Link", b"</orders>; rel=next")];
    const SEVERAL: &[(&str, &[u8])] = &[("Link", b"</x>; rel=next, </y>; rel=next")];
    const MIXED: &[(&str, &[u8])] = &[("Link", br#"</x>; rel="next index""#)];
    for (links, bytes, kind) in [
        (CYCLE, ONE, FailureKind::InvalidResponse),
        (SEVERAL, ONE, FailureKind::InvalidResponse),
        (MIXED, ONE, FailureKind::InvalidResponse),
        (&[], TWO, FailureKind::BudgetExhausted),
        (
            &[],
            br#"{"orders":["/relative"]}"#,
            FailureKind::InvalidResponse,
        ),
        (
            &[],
            br#"{"orders":["https://unapproved.example/o"]}"#,
            FailureKind::PolicyDenied,
        ),
        (
            &[],
            br#"{"orders":[],"orders":[]}"#,
            FailureKind::InvalidResponse,
        ),
        (&[], b"{}", FailureKind::InvalidResponse),
    ] {
        let h = isolated(pages([Reply {
            extra: links,
            ..body("Ag", "Aw", bytes)
        }]));
        registered(&h, |account, tag| {
            let grant = budget(5, 4, 1);
            let first = drive(h.client.list_orders(&op(&h, tag, 2), account, None, &grant))
                .unwrap()
                .value;
            let failed =
                drive(
                    h.client
                        .list_orders(&op(&h, tag, 3), account, Some(first.cursor()), &grant),
                )
                .unwrap_err();
            assert_eq!(failed.kind, kind);
            assert!(
                failed
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .issuance
                    .page()
                    .is_none()
            );
            assert_eq!(first.cursor().pages_left(), 3);
            assert_eq!(first.cursor().candidates().len(), 1);
        });
    }
}

#[test]
fn the_authenticated_cursor_can_continue_but_cannot_restore_more_slots() {
    use crate::{AccountRecord, ListCursorRecord, RecordVersion, Target};
    use serde_json::{Value, json};
    let h = isolated(pages([body("Ag", "Aw", TWO)]));
    registered(&h, |account, tag| {
        let c = &h.client;
        let grant = budget(4, 2, 2);
        let limits = c.limits();
        let routes = &c.routing;
        let first = drive(c.list_orders(&op(&h, tag, 2), account, None, &grant))
            .unwrap()
            .value;
        let record = AccountRecord::new(
            RecordVersion::new(RecordId::new([2; 16]).unwrap(), 4),
            first.cursor().account(),
            first.observed_at(),
            "valid",
            Some(first.cursor().root()),
            routes,
            limits,
        )
        .unwrap();
        let version = RecordVersion::new(grant.search(), u64::MAX);
        let snapshot = ListCursorRecord::new(version, &record, &first, routes, limits).unwrap();
        let bytes = snapshot.encode().unwrap();
        let decode = |input: &[u8]| {
            ListCursorRecord::decode(
                input,
                version,
                &record,
                &grant,
                routes,
                limits,
                &AwsLcCrypto,
            )
        };
        let saved = decode(bytes.as_bytes()).unwrap();
        assert_eq!(saved.parent(), record.version());
        assert_eq!(saved.observed_at(), first.observed_at());
        assert_eq!(saved.encode().unwrap().as_bytes(), bytes.as_bytes());
        assert!(!format!("{saved:?} {bytes:?}").contains("ca.example"));
        let target = first.candidates()[0].url();
        let restored = saved
            .candidate(target, routes, limits, &AwsLcCrypto)
            .unwrap();
        assert_eq!(restored.url(), target);
        let similar = Target::parse("https://ca.example/o1", limits).unwrap();
        assert!(
            saved
                .candidate(&similar, routes, limits, &AwsLcCrypto)
                .is_err()
        );
        let original: Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
        let page = original["pages"][0].clone();
        for (field, value) in [
            ("pages", json!([])),
            ("pages", json!([page, page])),
            ("pages", original["candidates"].clone()),
            ("candidates", json!(["!!!"])),
            ("candidates_left", json!(2)),
            ("pages_left", json!(2)),
            ("pages_left", json!(1.0)),
            ("incomplete", json!(false)),
            ("next", json!("https://ca.example/orders")),
            ("next", json!("https://foreign.example/orders")),
            ("parent_revision", json!(5)),
            ("url", json!("https://ca.example/orders")),
            ("expires", json!("1970-01-01T00:01:01Z")),
            ("unrecognized", json!("extra")),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            assert!(
                decode(&serde_json::to_vec(&changed).unwrap()).is_err(),
                "{field}"
            );
        }
        let lower = limits.clone().with_listing_pages(1).unwrap();
        assert!(
            ListCursorRecord::decode(
                bytes.as_bytes(),
                version,
                &record,
                &grant,
                routes,
                &lower,
                &AwsLcCrypto
            )
            .is_err()
        );
        let page = drive(c.list_orders(&op(&h, tag, 3), account, Some(saved.cursor()), &grant))
            .unwrap()
            .value;
        assert_eq!(page.cursor().pages_left(), 0);
        assert!(page.cursor().next().is_none());
    });
}

#[test]
fn missing_and_malformed_account_capabilities_are_distinct_local_stops() {
    // RFC 8555 §§7.1.2 and 7.1.2.1. A listing is optional in the compatibility profile.
    for (response, kind) in [
        (&br#"{"status":"valid"}"#[..], FailureKind::Unsupported),
        (
            br#"{"status":"valid","orders":"relative"}"#,
            FailureKind::InvalidResponse,
        ),
        (
            br#"{"status":"valid","orders":{}}"#,
            FailureKind::InvalidResponse,
        ),
    ] {
        let mut steps = account_script();
        steps.pop();
        steps[1].bytes = response;
        let h = isolated(steps);
        registered(&h, |account, tag| {
            let result =
                drive(
                    h.client
                        .list_orders(&op(&h, tag, 2), account, None, &budget(3, 1, 1)),
                )
                .unwrap_err();
            assert_eq!(result.kind, kind);
            assert!(result.evidence.attempts.is_empty());
            assert_eq!(h.log.count(Mark::Write), 1);
        });
    }
}

// RFC 8555 §§6.3, 6.5 and 7.1.2.1, design §§4.1 and 10.4. The first
// page costs a HEAD and POST. The rejected read spends the third credit.
// Only the fourth can fund a newly signed read with the replacement nonce.
#[test]
fn a_bad_nonce_successor_rechecks_the_shared_search_before_signing() {
    use super::{Log, setup};
    use crate::{Certainty, Receipt, Rejection, Stage};
    use Mark::{Admit, Allocate, Body, Close, Debit, Head, Reject, Settle, Sign, Verify, Write};

    for inspect in [false, true] {
        for credits in [3, 4] {
            let mut replies = pages([Reply::rejection("Ag", Some("Aw"))]);
            if credits == 4 {
                replies.push(body("Aw", "BA", if inspect { READY } else { TWO }));
            }
            let h = setup(Log::default(), replies);
            registered(&h, |account, tag| {
                let grant = budget(credits, 2, 2);
                h.log.search.lock().unwrap().grant = Some(grant);
                let c = &h.client;
                let first = drive(c.list_orders(&op(&h, tag, 2), account, None, &grant)).unwrap();
                let [page, head] = first.evidence.attempts.as_slice() else {
                    panic!("expected a cold first page")
                };
                assert_eq!(head.parent, Some(page.id));
                let start = h.log.marks.lock().unwrap().len();
                let next_op = op(&h, tag, 3);
                let result = if inspect {
                    drive(c.inspect_order(&next_op, account, &first.value.candidates()[0], &grant))
                        .map(|r| r.evidence)
                } else {
                    drive(c.list_orders(&next_op, account, Some(first.value.cursor()), &grant))
                        .map(|r| r.evidence)
                };
                let evidence = if credits == 3 {
                    let failure = result.unwrap_err();
                    assert_eq!(
                        (failure.kind, failure.stage),
                        (FailureKind::BudgetExhausted, Stage::Admitted)
                    );
                    *failure.evidence
                } else {
                    result.unwrap()
                };
                let [prior, next] = evidence.attempts.as_slice() else {
                    panic!("expected one retry without a nonce refill")
                };
                let rejection = prior.rejection.unwrap();
                assert_eq!(prior.status, Some(400));
                assert_eq!(rejection.reason, Rejection::BadNonce);
                assert!(rejection.acknowledged && prior.settled && prior.problem.is_some());
                assert_eq!(prior.effect, Certainty::NotApplicable);
                assert_eq!(next.effect, Certainty::NotApplicable);
                assert_eq!(next.retry_of, Some(prior.id));
                assert_ne!(next.id, prior.id);
                assert_eq!(next.purpose, prior.purpose);
                assert_eq!(evidence.decisive, Some(next.id));

                let target = if inspect {
                    first.value.candidates()[0].url()
                } else {
                    first.value.cursor().next().unwrap()
                };
                for row in evidence.attempts.iter().filter(|row| row.dispatched()) {
                    let Some(Receipt::Headers(receipt)) = &row.metadata else {
                        panic!("missing search receipt")
                    };
                    assert_eq!(receipt.target(), target);
                }
                let mut trace = vec![
                    Allocate, Admit, Sign, Verify, Debit, Write, Head, Body, Reject, Settle,
                    Allocate, Admit,
                ];
                let mut debits = vec![head.id, page.id, prior.id];
                if credits == 4 {
                    assert!(next.handed_off() && next.settled);
                    assert_eq!((next.status, next.stage), (Some(200), Stage::Validated));
                    assert_eq!(next.issuance.candidate().is_some(), inspect);
                    assert_eq!(next.issuance.page().is_some(), !inspect);
                    debits.push(next.id);
                    trace.extend([Sign, Verify, Debit, Write, Head, Body, Settle]);
                } else {
                    assert!(!next.dispatched() && !next.settled && next.body_grant.is_none());
                    trace.push(Close);
                }
                assert_eq!(h.log.marks.lock().unwrap()[start..], trace);
                let search = h.log.search.lock().unwrap();
                assert_eq!(search.inquiries, [page.id, page.id, prior.id, next.id]);
                assert_eq!(search.debits, debits);
            });
        }
    }
}
