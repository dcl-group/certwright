//! RFC 8555 §7.2, RFC 9112 §6.3 and design §§4.1 and 8.3. A fallback GET
//! reserves bytes for an error even though a 204 cannot have a body.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};

use certwright::{
    AdapterError, AttemptSummary, CancelSignal, Failure, FailureKind, Method, NonceStatus, Receipt,
};
use certwright_mock::{Barrier, Step};

use crate::peer::{NONCE, timed};

use super::{
    Certainty, Formats, MEDIA, Peer, Purpose, Reply, Stage, chain, cold, fetch, grant, head,
    issued, leaf, pem, post, step,
};

const VALID: &str = "Replay-Nonce: BQ\r\n";

// The only writer runs in the same task during the synchronous header commit.
#[derive(Default)]
struct Stop(AtomicBool);

impl CancelSignal for Stop {
    fn is_cancelled(&self) -> bool {
        self.0.load(Relaxed)
    }

    fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
        if self.is_cancelled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

fn fallback(p: &Peer, get: Step) {
    p.queue(
        p.step("HEAD", NONCE, &Reply::json(405, ""))
            .expect_body(&[])
            .unwrap(),
    );
    p.queue(get.expect_body(&[]).unwrap());
}

// RFC 9110 §8.6. Even a zero Content-Length is forbidden on 204.
fn no_content(p: &Peer, fields: &str) -> Step {
    let response = format!("HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\n{fields}\r\n");
    let authority = p.server.authority();
    let get = Step::new("GET", &authority, NONCE, response.as_bytes(), &[])
        .unwrap()
        .timeout(Duration::from_secs(30))
        .unwrap()
        .expect_sni("localhost")
        .unwrap();
    if fields == VALID {
        get.issue_nonce("BQ").unwrap()
    } else {
        get
    }
}

fn unsent(failed: &Failure, status: u16) -> &AttemptSummary {
    assert_eq!(
        (failed.stage, failed.effect),
        (Stage::Headers, Certainty::NotApplicable)
    );
    let [parent, first, get] = failed.evidence.attempts.as_slice() else {
        panic!("expected an unsent parent and two nonce exchanges")
    };
    assert_eq!(parent.purpose, Purpose::Download);
    assert_eq!(parent.stage, Stage::Admitted);
    assert!(parent.body_grant.is_none() && !parent.dispatched());
    assert_eq!((first.method, first.status), (Method::Head, Some(405)));
    assert_eq!((first.body_grant, first.body_bytes), (Some(0), Some(0)));
    assert_eq!((get.method, get.status), (Method::Get, Some(status)));
    assert_eq!(get.body_grant, Some(4096));
    assert_eq!(failed.evidence.decisive, Some(get.id));
    assert!(first.settled && first.headers_recorded && get.settled && get.handed_off());
    assert_eq!(get.headers_recorded, failed.kind != FailureKind::Observer);
    get
}

fn stopped_get(fields: &str, nonce: Option<NonceStatus>, reason: FailureKind) {
    let zero = nonce.is_some() && reason != FailureKind::Observer;
    let requests = if zero { 11 } else { 9 };
    timed(requests, &[3, 5, 7], |p, account, ticks| {
        let key = leaf();
        let order = issued(p, account, &key);
        let certificate = order.certificate().unwrap();
        let budget = grant(p, 4096, 4);
        fallback(p, no_content(p, fields));
        let signal = Arc::new(Stop::default());
        let mut op = p.op();
        op.cancellation = signal.as_ref();
        match reason {
            FailureKind::Cancelled => {
                let stop = Arc::clone(&signal);
                p.after_head(Method::Get, move || {
                    stop.0.store(true, Relaxed);
                    Ok(())
                });
            }
            FailureKind::Deadline => {
                op.deadline = p.client.deadline_after(Duration::from_secs(10)).unwrap();
                p.after_head(Method::Get, move || {
                    ticks.store(10, Relaxed);
                    Ok(())
                });
            }
            FailureKind::Observer => p.after_head(Method::Get, || Err(AdapterError::Failed)),
            FailureKind::InvalidResponse => {}
            _ => panic!("unexpected failure case"),
        }
        p.expect_collection(budget);
        let failed = p
            .run(
                p.client
                    .download(&op, account, certificate, &Formats::PemChain, &budget),
            )
            .unwrap_err();
        assert_eq!(failed.kind, reason);
        assert_eq!(
            failed.evidence.cancellation_requested,
            reason == FailureKind::Cancelled
        );
        let get = unsent(&failed, 204);
        if let Some(expected) = nonce {
            assert_eq!(head(get).nonce_status(), expected);
        } else {
            assert!(matches!(get.metadata, Some(Receipt::FramingRefused(_))));
        }

        if !zero {
            assert!(get.body_bytes.is_none());
            let denied = fetch(p, account, certificate, &budget).unwrap_err();
            let kind = if reason == FailureKind::Observer {
                FailureKind::PolicyDenied
            } else {
                FailureKind::BudgetExhausted
            };
            assert_eq!((denied.kind, denied.stage), (kind, Stage::Allocated));
            return;
        }

        // Two HTTP credits remain. Discard even a valid nonce on a stopped GET.
        p.nonce("Bg");
        let blocks = chain(&key);
        let bytes = [pem(&blocks[0]), pem(&blocks[1])].concat();
        p.queue(step(p, "Bg", &Reply::json(200, &bytes).media(MEDIA)));
        let next = fetch(p, account, certificate, &budget).unwrap();
        assert_eq!(get.body_bytes, Some(0));
        cold(&next.evidence);
        let row = post(
            &next.evidence,
            Purpose::Download,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(
            (row.body_grant, row.body_bytes),
            (Some(4096), Some(bytes.len()))
        );
    });
}

#[test]
fn an_unusable_nonce_does_not_spend_a_bodyless_get_grant() {
    for (fields, status) in [
        ("", NonceStatus::Missing),
        ("Replay-Nonce: !\r\n", NonceStatus::Invalid),
        (
            "Replay-Nonce: BQ\r\nReplay-Nonce: BQ\r\n",
            NonceStatus::Multiple,
        ),
        (
            "Replay-Nonce: BQ\r\nContent-Encoding: gzip\r\n",
            NonceStatus::Valid,
        ),
    ] {
        stopped_get(fields, Some(status), FailureKind::InvalidResponse);
    }
}

#[test]
fn stopping_at_the_acknowledged_get_preserves_the_grant_but_discards_the_nonce() {
    for reason in [FailureKind::Cancelled, FailureKind::Deadline] {
        stopped_get(VALID, Some(NonceStatus::Valid), reason);
    }
}

#[test]
fn a_lost_acknowledgment_or_refused_204_cannot_release_the_get_grant() {
    stopped_get(VALID, Some(NonceStatus::Valid), FailureKind::Observer);
    stopped_get("Content-Length: 0\r\n", None, FailureKind::InvalidResponse);
}

// RFC 9110 §§10.2.3 and 15.6.4. The hold can end without restoring unmeasured bytes.
#[test]
fn a_truncated_nonce_problem_retains_the_get_grant_after_its_hold() {
    timed(9, &[3, 5, 7], |p, account, ticks| {
        let order = issued(p, account, &leaf());
        let certificate = order.certificate().unwrap();
        let budget = grant(p, 4096, 4);
        let reply = Reply::problem(503, r#"{"type":"urn:other"}"#).field("Retry-After", "10");
        let get = p.step("GET", NONCE, &reply);
        fallback(p, get.disconnect_at(Barrier::AfterBody(1)).unwrap());
        let read = || fetch(p, account, certificate, &budget).unwrap_err();
        let failed = read();
        assert!(unsent(&failed, 503).body_bytes.is_none());
        assert!(matches!(read().kind, FailureKind::Deferred(_)));
        ticks.store(10, Relaxed);
        assert_eq!(read().kind, FailureKind::BudgetExhausted);
    });
}

// RFC 8555 §7.2 and design §4.1. A fallback is optional and needs its own credit.
#[test]
fn an_exhausted_collection_cannot_allocate_the_nonce_fallback() {
    timed(8, &[3, 5, 7], |p, account, _| {
        let key = leaf();
        let order = issued(p, account, &key);
        let budget = grant(p, 4096, 1);
        let before = p.disable_signing();
        p.queue(
            p.step("HEAD", NONCE, &Reply::json(405, ""))
                .expect_body(&[])
                .unwrap(),
        );
        let failed = super::fetch(p, account, order.certificate().unwrap(), &budget).unwrap_err();
        assert_eq!(failed.kind, FailureKind::BudgetExhausted);
        assert_eq!(before, p.signatures());
        let [parent, head] = failed.evidence.attempts.as_slice() else {
            panic!("expected only one child")
        };
        assert!(!parent.dispatched() && parent.stage == Stage::Admitted);
        assert_eq!(
            (head.method, head.status, head.settled),
            (Method::Head, Some(405), true)
        );
    });
}
