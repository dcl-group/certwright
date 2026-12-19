//! Signed, read-only order investigation over TLS (RFC 8555 §§6.3 and 7.1.2.1, design §10.4).

use std::{
    sync::atomic::Ordering,
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    AccountRecord, AwsLcCrypto, Certainty, FailureKind, ListCursorRecord, ListingBudget,
    OperationId, OrderPage, OrderStatus, Purpose, RecordId, RecordVersion, Stage,
};

use super::{
    Bound, EXPIRY, ORDER, Peer, Reply, both, cold,
    peer::{LIST, local, masked},
    post,
};

// RFC 3986 §5.2. A query-only link inherits the path. Encoded octets remain distinct.
const SECOND: &str = "/my-orders?page=%32";
const OTHER: &str = "/order/A?v=%2f&v=%2F";
const NEXT: &str = r#"<?page=%32>; rel="next""#;

fn grant(p: &Peer, attempts: u32) -> ListingBudget {
    let limits = p
        .client
        .limits()
        .clone()
        .with_listing_pages(2)
        .unwrap()
        .with_listing_candidates(2)
        .unwrap();
    ListingBudget::new(
        RecordId::new([41; 16]).unwrap(),
        OperationId::new([42; 16]).unwrap(),
        UNIX_EPOCH.checked_add(Duration::from_secs(EXPIRY)).unwrap(),
        attempts,
        &limits,
    )
    .unwrap()
}

fn first(p: &Peer, account: &Bound<'_>, budget: &ListingBudget) -> OrderPage {
    p.nonce("Aw");
    let url = p.url(ORDER);
    let body = format!(r#"{{"orders":["{url}","{url}"]}}"#);
    p.queue(p.kid(
        LIST,
        "Aw",
        "",
        &Reply::json(200, &body).field("Link", NEXT).nonce("BA"),
    ));
    let response = p
        .run(p.client.list_orders(&p.op(), account, None, budget))
        .unwrap();
    cold(&response.evidence);
    post(
        &response.evidence,
        Purpose::ListOrders,
        200,
        Certainty::NotApplicable,
    );
    let page = response.value;
    assert_eq!(page.candidates().len(), 1);
    assert_eq!(page.candidates()[0].url().as_str(), url);
    let cursor = page.cursor();
    assert_eq!(cursor.pages_left(), 1);
    assert_eq!(cursor.candidates_left(), 1);
    assert!(cursor.incomplete());
    assert_eq!(cursor.next().unwrap().as_str(), p.url(SECOND));
    page
}

fn resume(p: &Peer, page: &OrderPage) -> ListCursorRecord {
    let limits = p.client.limits();
    let cursor = page.cursor();
    let parent = AccountRecord::new(
        RecordVersion::new(RecordId::new([43; 16]).unwrap(), 7),
        cursor.account(),
        page.observed_at(),
        "valid",
        Some(cursor.root()),
        &p.routes,
        limits,
    )
    .unwrap();
    let version = RecordVersion::new(cursor.budget().search(), 9);
    let record = ListCursorRecord::new(version, &parent, page, &p.routes, limits).unwrap();
    let bytes = record.encode().unwrap();
    masked(&bytes);
    ListCursorRecord::decode(
        bytes.as_bytes(),
        version,
        &parent,
        cursor.budget(),
        &p.routes,
        limits,
        &AwsLcCrypto,
    )
    .unwrap()
}

#[test]
fn restored_cursor_and_past_candidate_share_one_search_budget_and_grant_no_order() {
    both(7, &[3], |p, account| {
        let budget = grant(p, 4);
        let page = first(p, account, &budget);
        let saved = resume(p, &page);
        let target = page.candidates()[0].url();
        let hit = saved
            .candidate(target, &p.routes, p.client.limits(), &AwsLcCrypto)
            .unwrap();
        let current = saved.cursor();
        let body = format!(r#"{{"orders":["{}","{}"]}}"#, p.url(ORDER), p.url(OTHER));
        p.queue(p.kid(SECOND, "BA", "", &Reply::json(200, &body).nonce("BQ")));
        let last = p
            .run(
                p.client
                    .list_orders(&p.op(), account, Some(current), &budget),
            )
            .unwrap();
        post(
            &last.evidence,
            Purpose::ListOrders,
            200,
            Certainty::NotApplicable,
        );
        let end = last.value.cursor();
        assert_eq!((end.pages_left(), end.candidates_left()), (0, 0));
        assert!(end.next().is_none() && !end.incomplete());
        assert_eq!(last.value.candidates().len(), 2);
        assert_ne!(last.value.candidates()[1].digest(), hit.digest());
        assert_eq!(last.value.candidates()[0].digest(), hit.digest());
        let forbidden = p
            .run(p.client.list_orders(&p.op(), account, Some(end), &budget))
            .unwrap_err();
        local(
            &forbidden,
            FailureKind::InvalidInput,
            Certainty::NotApplicable,
        );

        p.queue(p.kid(
            ORDER,
            "BQ",
            "",
            &Reply::json(200, &p.order("ready", "")).nonce("Bg"),
        ));
        let read = p
            .run(p.client.inspect_order(&p.op(), account, &hit, &budget))
            .unwrap();
        let row = post(
            &read.evidence,
            Purpose::ReadOrder,
            200,
            Certainty::NotApplicable,
        );
        assert!(row.issuance.order().is_none() && row.issuance.creation().is_none());
        assert_eq!(read.value.details().status(), &OrderStatus::Ready);
        assert_eq!(read.value.candidate().url(), target);
        let stopped = p
            .run(
                p.client
                    .inspect_order(&p.op(), account, &last.value.candidates()[1], &budget),
            )
            .unwrap_err();
        assert_eq!(
            (stopped.kind, stopped.stage),
            (FailureKind::BudgetExhausted, Stage::Allocated)
        );
    });
}

#[test]
fn the_search_expires_for_both_a_restored_page_and_an_earlier_hit_before_any_exchange() {
    both(5, &[3], |p, account| {
        let budget = grant(p, 6);
        let page = first(p, account, &budget);
        let saved = resume(p, &page);
        p.utc.store(EXPIRY, Ordering::Relaxed);
        let page_error = p
            .run(
                p.client
                    .list_orders(&p.op(), account, Some(saved.cursor()), &budget),
            )
            .unwrap_err();
        local(&page_error, FailureKind::Deadline, Certainty::NotApplicable);
        let hit_error = p
            .run(
                p.client
                    .inspect_order(&p.op(), account, &page.candidates()[0], &budget),
            )
            .unwrap_err();
        local(&hit_error, FailureKind::Deadline, Certainty::NotApplicable);
    });
}

// RFC 8288 §3. Multiple continuation targets and loops cannot authorize another request.
#[test]
fn invalid_next_relations_and_candidate_locations_leave_no_authorizing_evidence() {
    for link in [
        "</my-orders?cursor=%41>; rel=next",
        "</page/3>; rel=next, </page/4>; rel=next",
    ] {
        both(8, &[3], |p, account| {
            let budget = grant(p, 5);
            let page = first(p, account, &budget);
            let broken = Reply::json(200, r#"{"orders":[]}"#)
                .field("Link", link)
                .nonce("BQ");
            p.queue(p.kid(SECOND, "BA", "", &broken));
            let bad = p
                .run(
                    p.client
                        .list_orders(&p.op(), account, Some(page.cursor()), &budget),
                )
                .unwrap_err();
            assert_eq!(bad.kind, FailureKind::InvalidResponse);
            let failed = post(
                &bad.evidence,
                Purpose::ListOrders,
                200,
                Certainty::NotApplicable,
            );
            assert!(failed.issuance.page().is_none());
            assert_eq!(page.cursor().pages_left(), 1);

            // An invalid listing does not supply the next inspection's nonce (design §5.2).
            p.nonce("Bg");
            let body = p.order("valid", "");
            p.queue(p.kid(
                ORDER,
                "Bg",
                "",
                &Reply::json(200, &body).field("Location", OTHER),
            ));
            let failed = p
                .run(
                    p.client
                        .inspect_order(&p.op(), account, &page.candidates()[0], &budget),
                )
                .unwrap_err();
            cold(&failed.evidence);
            let row = post(
                &failed.evidence,
                Purpose::ReadOrder,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert!(row.issuance.candidate().is_none() && row.issuance.order().is_none());
        });
    }
}

#[path = "listing/settled.rs"]
mod settled;
