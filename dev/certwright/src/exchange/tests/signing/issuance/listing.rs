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
