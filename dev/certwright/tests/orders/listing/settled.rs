//! RFC 8555 §§6.3 and 7.1.2.1, design §§4.4 and 10.4. A failed
//! POST-as-GET keeps its debit and never advances the investigation.

use std::{sync::atomic::Ordering::Relaxed, time::Duration};

use certwright::{
    AdapterError, Certainty, Deferral, Evidence, Failure, FailureKind, Method, Purpose, Stage,
};
use certwright_mock::{Barrier, Step};

use crate::peer::{ACCOUNT, delay, timed};

use super::{Bound, ORDER, OrderPage, Peer, Reply, SECOND, cold, first, grant, post};

#[derive(Clone, Copy)]
enum Read {
    Page,
    Candidate,
}

impl Read {
    fn target(self) -> (&'static str, Purpose) {
        match self {
            Self::Page => (SECOND, Purpose::ListOrders),
            Self::Candidate => (ORDER, Purpose::ReadOrder),
        }
    }

    fn body(self, p: &Peer) -> String {
        match self {
            Self::Page => String::from(r#"{"orders":[]}"#),
            Self::Candidate => p.order("ready", ""),
        }
    }

    fn send(self, p: &Peer, account: &Bound<'_>, page: &OrderPage) -> Result<Evidence, Failure> {
        let budget = page.cursor().budget();
        match self {
            Self::Page => p
                .run(
                    p.client
                        .list_orders(&p.op(), account, Some(page.cursor()), budget),
                )
                .map(|result| result.evidence),
            Self::Candidate => p
                .run(
                    p.client
                        .inspect_order(&p.op(), account, &page.candidates()[0], budget),
                )
                .map(|result| result.evidence),
        }
    }
}

fn deferred(error: &Failure, seconds: u64) {
    let wait = Deferral::new(Duration::from_secs(seconds)).unwrap();
    assert_eq!(
        (error.kind, error.stage),
        (FailureKind::Deferred(wait), Stage::Allocated)
    );
    assert!(!error.evidence.decisive_attempt().unwrap().dispatched());
}

// RFC 6585 §4 and RFC 9110 §§10.2.3 and 15.6.4. No Content-Type on the
// empty error. The problem form carries an independently measured body.
fn settled(read: Read, status: u16, problem: bool) {
    timed(8, &[3], |p, account, ticks| {
        let budget = grant(p, 5);
        let page = first(p, account, &budget);
        let (target, purpose) = read.target();
        let body = r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#;
        let hold = matches!(status, 429 | 503);
        let retry = if hold { "Retry-After: 10\r\n" } else { "" };
        let request = if problem {
            p.kid(
                target,
                "BA",
                "",
                &Reply::problem(status, body).field("Retry-After", "10"),
            )
        } else {
            let response = format!("HTTP/1.1 {status} Error\r\nContent-Length: 0\r\n{retry}\r\n");
            let authority = p.server.authority();
            Step::new("POST", &authority, target, response.as_bytes(), &[])
                .unwrap()
                .timeout(Duration::from_secs(30))
                .unwrap()
                .expect_sni("localhost")
                .unwrap()
                .expect_kid(&p.url(target), &p.point, &p.url(ACCOUNT), "BA", b"")
                .unwrap()
        };
        p.queue(request);
        let repeat = || read.send(p, account, &page);
        let failed = repeat().unwrap_err();
        let row = post(&failed.evidence, purpose, status, Certainty::NotApplicable);
        assert_eq!(
            row.stage,
            if problem {
                Stage::BodyComplete
            } else {
                Stage::Headers
            }
        );
        assert!(row.issuance.page().is_none() && row.issuance.candidate().is_none());
        assert_eq!(row.body_bytes, problem.then_some(body.len()));
        assert_eq!(row.problem.is_some(), problem);
        if hold {
            delay(row, 10);
            deferred(&repeat().unwrap_err(), 10);
            ticks.store(9, Relaxed);
            deferred(&repeat().unwrap_err(), 1);
            ticks.store(10, Relaxed);
        }

        // At equality the two remaining credits pay for a fresh HEAD and POST.
        p.nonce("BQ");
        p.queue(p.kid(target, "BQ", "", &Reply::json(200, &read.body(p))));
        let next = repeat().unwrap();
        cold(&next);
        let success = post(&next, purpose, 200, Certainty::NotApplicable);
        assert_ne!(row.id, success.id);
        assert!(success.issuance.order().is_none());
        match read {
            Read::Page => {
                let end = success.issuance.page().unwrap().cursor();
                assert!(end.next().is_none());
                assert_eq!((end.pages_left(), end.candidates_left()), (0, 1));
            }
            Read::Candidate => assert_eq!(
                success.issuance.candidate().unwrap().candidate().digest(),
                page.candidates()[0].digest()
            ),
        }
        let denied = Read::Candidate.send(p, account, &page).unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BudgetExhausted, Stage::Allocated)
        );
    });
}

#[test]
fn a_settled_page_error_releases_only_the_page_marker() {
    for status in [429, 503, 403] {
        settled(Read::Page, status, false);
    }
    settled(Read::Page, 429, true);
}

#[test]
fn a_settled_inspection_error_releases_only_the_candidate_marker() {
    for status in [429, 503, 403] {
        settled(Read::Candidate, status, false);
    }
    settled(Read::Candidate, 503, true);
}

#[test]
fn an_incomplete_success_remains_busy_and_uncertain_holds_block_the_scope() {
    for read in [Read::Page, Read::Candidate] {
        for status in [200, 403, 429] {
            timed(6, &[3], |p, account, ticks| {
                let page = first(p, account, &grant(p, 5));
                let (target, _) = read.target();
                let body = read.body(p);
                let reply = match status {
                    200 => Reply::json(200, &body),
                    403 => {
                        Reply::problem(403, r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#)
                    }
                    _ => Reply::json(429, "").field("Retry-After", "10"),
                };
                let request = p.kid(target, "BA", "", &reply);
                p.queue(if status == 429 {
                    p.after_head(Method::Post, || Err(AdapterError::Failed));
                    request
                } else {
                    request.disconnect_at(Barrier::AfterBody(1)).unwrap()
                });
                let failed = read.send(p, account, &page).unwrap_err();
                let row = failed.evidence.decisive_attempt().unwrap();
                assert_eq!(
                    (row.stage, row.status, row.body_bytes),
                    (Stage::Headers, Some(status), None)
                );
                assert!(row.settled && row.problem.is_none());
                assert_eq!(row.headers_recorded, status != 429);
                ticks.store(11, Relaxed);
                let denied = read.send(p, account, &page).unwrap_err();
                if status == 200 {
                    deferred(&denied, 1);
                } else {
                    assert_eq!(
                        (denied.kind, denied.stage),
                        (FailureKind::PolicyDenied, Stage::Allocated)
                    );
                }
            });
        }
    }
}

// Design §10.4. A truncated 200 keeps one marker busy. Settle the other
// read's HTTP error and a successful follow-up while the first remains unresolved.
#[test]
fn settling_a_page_or_inspection_preserves_the_other_unresolved_marker() {
    for (held, free) in [(Read::Page, Read::Candidate), (Read::Candidate, Read::Page)] {
        timed(10, &[3], |p, account, _| {
            let page = first(p, account, &grant(p, 8));
            let (target, purpose) = held.target();
            let reply = p.kid(target, "BA", "", &Reply::json(200, &held.body(p)));
            p.queue(reply.disconnect_at(Barrier::AfterBody(1)).unwrap());
            let unresolved = held.send(p, account, &page).unwrap_err();
            let row = post(&unresolved.evidence, purpose, 200, Certainty::NotApplicable);
            assert_eq!((row.stage, row.body_bytes), (Stage::Headers, None));
            let busy = || deferred(&held.send(p, account, &page).unwrap_err(), 1);
            busy();

            let (target, purpose) = free.target();
            p.nonce("BQ");
            // The unsupported error media type leaves the byte count unknown.
            // Only the acknowledged failure can close this read (RFC 8555 §6.7).
            p.queue(p.kid(target, "BQ", "", &Reply::json(403, "")));
            let failed = free.send(p, account, &page).unwrap_err();
            cold(&failed.evidence);
            let error = post(&failed.evidence, purpose, 403, Certainty::NotApplicable);
            assert_eq!((error.stage, error.body_bytes), (Stage::Headers, None));
            busy();

            p.nonce("Bg");
            p.queue(p.kid(target, "Bg", "", &Reply::json(200, &free.body(p))));
            let next = free.send(p, account, &page).unwrap();
            cold(&next);
            let success = post(&next, purpose, 200, Certainty::NotApplicable);
            assert_ne!(error.id, success.id);
            assert_eq!(success.stage, Stage::Validated);
            busy();
        });
    }
}
