//! MTC draft 09 §9.1, RFC 9110 §10.2.3 and design §§4.4 and 8.3.

use std::{
    future::poll_fn,
    mem,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};

use certwright::{FailureKind, Formats, Method, MtcPath, Purpose, Stage};
use certwright_mock::Barrier;

use super::{
    FLEXIBLE, LATER, NOW, NotApplicable, OPTIONAL, ORDINARY, Reply, SIDE, at, body, get, grant,
    mtc, pending, post, primary, queue,
};

#[test]
fn a_provider_hold_survives_the_poll_and_the_path_keeps_its_own_timer() {
    for status in [429, 503] {
        mtc(Formats::MtcFlexible, 11, |p, account, capability| {
            let original = body();
            let budget = grant(p, 2, 8192, 5);
            let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
            let path = &root.paths()[0];
            queue(
                p,
                LATER,
                "BQ",
                FLEXIBLE,
                &Reply::json(202, "").field("Retry-After", "0").nonce("Bg"),
            );
            let observed = pending(p, account, path, None);
            let decision = observed.schedule().approve(at(0)).unwrap();
            let problem = r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#;
            queue(
                p,
                LATER,
                "Bg",
                FLEXIBLE,
                &Reply::problem(status, problem)
                    .field("Retry-After", "30")
                    .nonce("Bw"),
            );
            let error = get(p, account, path, Some(&decision)).unwrap_err();
            let kind = if status == 429 {
                FailureKind::RateLimited
            } else {
                FailureKind::Unavailable
            };
            assert_eq!(error.kind, kind);
            let row = post(&error.evidence, Purpose::Download, status, NotApplicable);
            assert!(row.headers_recorded && row.issuance.pending_download().is_none());
            assert_eq!(row.body_bytes, Some(problem.len()));
            p.utc.store(NOW + 100, Relaxed);
            p.ticks.store(29, Relaxed);
            let before = p.signatures();
            let refused = get(p, account, path, Some(&decision)).unwrap_err();
            let FailureKind::Deferred(delay) = refused.kind else {
                panic!("expected provider hold")
            };
            assert_eq!(delay.delay(), Duration::from_secs(1));
            assert_eq!(refused.stage, Stage::Allocated);
            assert_eq!(p.signatures(), before);
            assert_eq!(path.pending().unwrap().as_ref(), Some(observed.schedule()));
            p.ticks.store(30, Relaxed);
            // RFC 8555 §§6.5 and 7.2, design §5.2. Error nonces never warm the cache.
            p.nonce("CA");
            queue(
                p,
                LATER,
                "CA",
                FLEXIBLE,
                &Reply::json(200, &original).media(ORDINARY),
            );
            let success = get(p, account, path, Some(&decision)).unwrap();
            crate::cold(&success.evidence);
            assert!(matches!(success.value, MtcPath::Complete(_)));
            assert!(path.pending().unwrap().is_none());
            assert!(root.pem() == original.as_bytes());
        });
    }
}

#[test]
fn a_clock_rollback_before_dispatch_or_handoff_prevents_an_early_poll() {
    for dispatched in [false, true] {
        mtc(Formats::MtcFlexible, 8, |p, account, capability| {
            let original = body();
            let budget = grant(p, 2, 8192, 4);
            let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
            let path = &root.paths()[0];
            queue(
                p,
                LATER,
                "BQ",
                FLEXIBLE,
                &Reply::json(202, "wait")
                    .field("Retry-After", "5")
                    .nonce("Bg"),
            );
            let observed = pending(p, account, path, None);
            let decision = observed.schedule().approve(at(5)).unwrap();
            p.utc.store(NOW + 5, Relaxed);
            p.ticks.store(5, Relaxed);
            let changed = Arc::clone(&p.utc);
            let rollback = move || changed.store(NOW + 4, Relaxed);
            if dispatched {
                p.after_dispatch(Purpose::Download, rollback);
                p.expect_no_request();
            } else {
                p.before_dispatch(Purpose::Download, rollback);
            }
            let failure = get(p, account, path, Some(&decision)).unwrap_err();
            let attempt = failure.evidence.decisive_attempt().unwrap();
            assert_eq!(attempt.dispatched(), dispatched);
            assert!(!attempt.handed_off() && attempt.status.is_none());
            if dispatched {
                assert_eq!(failure.kind, FailureKind::PolicyDenied);
            } else {
                assert!(matches!(failure.kind, FailureKind::Deferred(_)));
            }
            assert_eq!(path.pending().unwrap().as_ref(), Some(observed.schedule()));
            assert!(root.pem() == original.as_bytes());
        });
    }
}

#[test]
fn a_stopped_or_truncated_202_never_commits_a_body_or_new_edges() {
    for cancel in [true, false] {
        mtc(Formats::MtcFlexible, 8, |p, account, capability| {
            let original = body();
            let budget = grant(
                p,
                2,
                if cancel {
                    2_097_152
                } else {
                    original.len() + 16
                },
                5,
            );
            let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
            let path = &root.paths()[0];
            let reply = Reply::json(202, "unread")
                .field("Retry-After", "5")
                .field("Link", "</other>; rel=alternate");
            let request = p
                .kid(LATER, "BQ", "", &reply)
                .expect_header("accept", FLEXIBLE.as_bytes())
                .unwrap();
            let stop = Arc::new(crate::peer::Stop::default());
            if cancel {
                let signal = Arc::clone(&stop);
                p.after_head(Method::Post, move || {
                    signal.0.store(true, Relaxed);
                    Ok(())
                });
                p.queue(request);
            } else {
                p.queue(request.disconnect_at(Barrier::AfterBody(1)).unwrap());
            }
            let mut op = p.op();
            op.cancellation = stop.as_ref();
            p.expect_collection(budget);
            let attempt = p
                .run(p.client.download_mtc_path(&op, account, path, None))
                .unwrap_err();
            let row = post(&attempt.evidence, Purpose::Download, 202, NotApplicable);
            assert!(row.headers_recorded && row.settled);
            assert_eq!(
                (row.stage, row.body_grant, row.body_bytes),
                (
                    Stage::Headers,
                    Some(if cancel { 1_048_576 } else { 16 }),
                    None
                )
            );
            assert!(
                row.issuance.pending_download().is_none() && row.issuance.alternate().is_none()
            );
            assert!(path.fetched_by().unwrap().is_none());
            let before = p.signatures();
            let next = get(p, account, path, None).unwrap_err();
            if cancel {
                super::local(&next, FailureKind::PolicyDenied, NotApplicable);
            } else {
                assert_eq!(next.kind, FailureKind::BudgetExhausted);
            }
            assert_eq!(p.signatures(), before);
            assert!(root.pem() == original.as_bytes());
        });
    }
}

#[test]
fn an_interrupted_202_closes_every_alias_even_with_spare_credit() {
    interrupted_visit(202, false);
}

#[test]
fn stopping_after_settlement_cannot_reopen_a_decoded_202_or_200() {
    for status in [202, 200] {
        interrupted_visit(status, true);
    }
}

fn interrupted_visit(status: u16, settled: bool) {
    for expire in [false, true] {
        mtc(Formats::MtcFlexible, 11, |p, account, capability| {
            let original = body();
            let budget = grant(p, 4, if settled { 16_384 } else { 2_097_152 }, 7);
            let links = format!("{OPTIONAL}, <{SIDE}>; rel=alternate, </other>; rel=alternate");
            let main = primary(p, account, &capability, &budget, &original, &links);
            let [first, side, independent] = main.paths() else {
                panic!("three paths")
            };
            queue(
                p,
                SIDE,
                "BQ",
                FLEXIBLE,
                &Reply::json(200, &original)
                    .media(ORDINARY)
                    .field("Link", OPTIONAL)
                    .nonce("Bg"),
            );
            let MtcPath::Complete(branch) = get(p, account, side, None).unwrap().value else {
                panic!("side path")
            };
            let other = &branch.paths()[0];
            assert_ne!(other.source_attempt(), first.source_attempt());
            assert_eq!(other.url(), first.url());
            assert_eq!(other.incoming_sources().unwrap().len(), 2);
            let (reply, length) = if status == 202 {
                (Reply::json(202, "wait").field("Retry-After", "0"), 4)
            } else {
                (Reply::json(200, &original).media(ORDINARY), original.len())
            };
            queue(p, LATER, "Bg", FLEXIBLE, &reply);
            let stop = p.interrupt_download(Arc::clone(&p.ticks), expire, settled);
            let mut op = p.op();
            op.deadline = p.client.deadline_after(Duration::from_secs(1)).unwrap();
            op.cancellation = stop.as_ref();
            p.expect_collection(budget);
            let failure = p
                .run(p.client.download_mtc_path(&op, account, other, None))
                .unwrap_err();
            let row = post(&failure.evidence, Purpose::Download, status, NotApplicable);
            assert_eq!(
                failure.kind,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::Cancelled
                }
            );
            let charge = if settled {
                assert_eq!(
                    (row.stage, row.body_bytes),
                    (Stage::Validated, Some(length))
                );
                assert_eq!(row.issuance.pending_download().is_some(), status == 202);
                length
            } else {
                assert_eq!(
                    (row.stage, row.body_grant, row.body_bytes),
                    (Stage::Headers, Some(1_048_576), None)
                );
                1_048_576
            };
            let before = p.signatures();
            for path in [first, other] {
                let timer = path.pending().unwrap();
                let approval = timer.map(|schedule| schedule.approve(at(0)).unwrap());
                assert!(path.fetched_by().unwrap().is_none());
                let denied = get(p, account, path, approval.as_ref()).unwrap_err();
                super::local(&denied, FailureKind::PolicyDenied, NotApplicable);
            }
            assert_eq!(p.signatures(), before);
            p.nonce("CA");
            queue(
                p,
                "/other",
                "CA",
                FLEXIBLE,
                &Reply::json(200, &original).media(ORDINARY),
            );
            let next = get(p, account, independent, None).unwrap();
            let completed = post(&next.evidence, Purpose::Download, 200, NotApplicable);
            assert_eq!(
                completed.body_grant,
                budget
                    .byte_limit()
                    .checked_sub(original.len())
                    .and_then(|bytes| bytes.checked_sub(original.len()))
                    .and_then(|bytes| bytes.checked_sub(charge))
            );
            assert!(main.pem() == original.as_bytes());
        });
    }
}

#[test]
fn loss_of_the_settlement_reply_cannot_authorize_the_next_poll() {
    for status in [200, 202] {
        mtc(Formats::MtcFlexible, 10, |p, account, capability| {
            let original = body();
            let budget = grant(p, 3, 16_384, 6);
            let links = format!("{OPTIONAL}, <{SIDE}>; rel=alternate");
            let root = primary(p, account, &capability, &budget, &original, &links);
            let path = &root.paths()[0];
            let (reply, charged) = if status == 200 {
                (Reply::json(200, &original).media(ORDINARY), original.len())
            } else {
                (Reply::json(202, "wait").field("Retry-After", "0"), 4)
            };
            queue(p, LATER, "BQ", FLEXIBLE, &reply);
            let recorded = Arc::new(AtomicBool::new(false));
            p.log.lock().unwrap().on_settlement = Some(Arc::clone(&recorded));
            let op = p.op();
            p.expect_collection(budget);
            let mut work = Box::pin(p.client.download_mtc_path(&op, account, path, None));
            p.runtime.block_on(poll_fn(|cx| {
                assert!(work.as_mut().poll(cx).is_pending());
                if recorded.load(Relaxed) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            drop(work);
            let _lost = mem::take(&mut *p.log.lock().unwrap());
            p.debits.set(p.debits.get().checked_add(1).unwrap());
            let before = p.signatures();
            let poll = path
                .pending()
                .unwrap()
                .map(|timer| timer.approve(at(0)).unwrap());
            assert_eq!(poll.is_some(), status == 202);
            let denied = get(p, account, path, poll.as_ref()).unwrap_err();
            super::local(&denied, FailureKind::PolicyDenied, NotApplicable);
            assert_eq!(p.signatures(), before);
            p.nonce("CA");
            queue(
                p,
                SIDE,
                "CA",
                FLEXIBLE,
                &Reply::json(200, &original).media(ORDINARY),
            );
            let next = get(p, account, &root.paths()[1], None).unwrap();
            let row = post(&next.evidence, Purpose::Download, 200, NotApplicable);
            assert_eq!(
                row.body_grant,
                budget
                    .byte_limit()
                    .checked_sub(original.len())
                    .and_then(|n| n.checked_sub(charged))
            );
            assert!(root.pem() == original.as_bytes());
        });
    }
}

#[test]
fn a_concurrent_optional_visit_and_a_dropped_owner_cannot_reuse_a_dispatch() {
    mtc(Formats::MtcFlexible, 8, |p, account, capability| {
        let original = body();
        let budget = grant(p, 2, 2_097_152, 8);
        let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let path = &root.paths()[0];
        let id = p.debits.get().checked_add(1).unwrap();
        let pause = Barrier::AfterHead;
        let response = Reply::json(202, "scheduled").field("Retry-After", "30");
        p.queue(
            p.kid(LATER, "BQ", "", &response)
                .expect_header("accept", FLEXIBLE.as_bytes())
                .unwrap()
                .pause_at(pause)
                .unwrap()
                .disconnect_at(pause)
                .unwrap(),
        );
        let reached = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reached);
        p.after_head(Method::Post, move || {
            flag.store(true, Relaxed);
            Ok(())
        });
        let (op, other) = (p.op(), p.op());
        p.expect_collection(budget);
        let mut work = Box::pin(p.client.download_mtc_path(&op, account, path, None));
        p.runtime.block_on(poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            if reached.load(Relaxed) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        p.server
            .wait_paused(id, pause, Duration::from_secs(5))
            .unwrap();
        let before = p.signatures();
        let duplicate = path.clone();
        let blocked = p
            .runtime
            .block_on(
                p.client
                    .download_mtc_path(&other, account, &duplicate, None),
            )
            .unwrap_err();
        assert_eq!(blocked.stage, Stage::Local);
        assert!(matches!(blocked.kind, FailureKind::Deferred(_)));
        assert!(blocked.evidence.attempts.is_empty());
        drop(work);
        p.server.release(id, pause).unwrap();
        p.server.wait_done(id, Duration::from_secs(5)).unwrap();
        p.debits.set(id);
        let _lost = mem::take(&mut *p.log.lock().unwrap());
        let denied = get(p, account, &duplicate, None).unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::PolicyDenied, Stage::Allocated)
        );
        assert_eq!(p.signatures(), before);
        assert!(path.fetched_by().unwrap().is_none());
        assert!(root.pem() == original.as_bytes());
    });
}
