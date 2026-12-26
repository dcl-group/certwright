//! Deliberate interleavings at signing, receipt and settlement (design §§8.2, 10.1).

use std::{
    future::poll_fn,
    mem,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::Poll,
};

use certwright::{FailureKind, Formats, HttpWrite, Method, MtcPath, Purpose, Stage};

use super::{
    FLEXIBLE, LATER, NOW, OPTIONAL, ORDINARY, Reply, SIDE, at, body, get, grant, mtc, pending,
    primary, queue,
};

#[test]
fn a_later_scheduling_decision_withdraws_an_earlier_poll_during_signing() {
    mtc(Formats::MtcFlexible, 8, |p, account, capability| {
        let budget = grant(p, 2, 8192, 4);
        let original = body();
        let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let path = &root.paths()[0];
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(202, "").field("Retry-After", "0").nonce("Bg"),
        );
        let receipt = pending(p, account, path, None);
        let early = receipt.schedule().approve(at(0)).unwrap();
        let signatures = p.signatures();
        p.pause_signing();
        let op = p.op();
        p.expect_collection(budget);
        let mut work = pin!(p.client.download_mtc_path(&op, account, path, Some(&early)));
        p.runtime.block_on(poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            if p.signatures() == signatures {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
        let later = path.pending().unwrap().unwrap().approve(at(30)).unwrap();
        let denied = p.runtime.block_on(work).unwrap_err();
        assert_eq!(denied.kind, FailureKind::BindingMismatch);
        mem::take(&mut *p.log.lock().unwrap()).check_withdrawn_poll(&denied.evidence);
        let wait = get(p, account, path, Some(&later)).unwrap_err();
        assert!(matches!(wait.kind, FailureKind::Deferred(_)));
        assert!(wait.evidence.attempts.is_empty());
        assert!(root.pem() == original.as_bytes());
    });
}

#[test]
fn a_later_decision_after_debit_stops_the_poll_and_nonce_before_handoff() {
    for method in [Method::Post, Method::Head, Method::Get] {
        extend_after_dispatch(method, false);
    }
}

#[test]
fn a_later_decision_during_resolution_stops_the_poll_and_nonce_before_connecting() {
    for method in [Method::Post, Method::Head, Method::Get] {
        extend_after_dispatch(method, true);
    }
}

fn extend_after_dispatch(method: Method, resolving: bool) {
    let purpose = if method == Method::Post {
        Purpose::Download
    } else {
        Purpose::NewNonce
    };
    let requests = if method == Method::Get { 9 } else { 8 };
    mtc(Formats::MtcFlexible, requests, |p, account, capability| {
        let budget = grant(p, 2, 8192, 5);
        let original = body();
        let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let path = &root.paths()[0];
        let reply = Reply::json(202, "").field("Retry-After", "0");
        let reply = if purpose == Purpose::Download {
            reply.nonce("Bg")
        } else {
            reply
        };
        queue(p, LATER, "BQ", FLEXIBLE, &reply);
        let receipt = pending(p, account, path, None);
        let early = receipt.schedule().approve(at(0)).unwrap();
        // A second approval for the same instant must not invalidate the first.
        let timer = receipt.schedule().clone();
        let _same_time = timer.approve(at(0)).unwrap();
        let later = move || {
            timer.approve(at(30)).unwrap();
        };
        let events = Arc::downgrade(&p.log);
        let arm = move || {
            let events = events.upgrade().unwrap();
            let mut log = events.lock().unwrap();
            if resolving {
                assert!(log.during_resolution.replace(Box::new(later)).is_none());
            } else {
                assert!(
                    log.after_dispatch
                        .replace((purpose, Box::new(later)))
                        .is_none()
                );
            }
            Ok(())
        };
        if method == Method::Get {
            // RFC 8555 §7.2. Let the nonce HEAD finish before testing its fallback.
            p.nonce_fallback(None);
            p.after_head(Method::Head, arm);
        } else {
            arm().unwrap();
        }
        p.expect_no_request();
        let before = p.signatures();
        let failure = get(p, account, path, Some(&early)).unwrap_err();
        assert_eq!(
            failure.kind,
            if resolving {
                FailureKind::PolicyDenied
            } else {
                FailureKind::BindingMismatch
            }
        );
        let attempt = failure.evidence.decisive_attempt().unwrap();
        assert_eq!((attempt.purpose, attempt.method), (purpose, method));
        assert!(attempt.dispatched() && attempt.settled);
        assert_eq!(attempt.handed_off(), resolving);
        // The timing adapter wraps HTTPS. After handoff its own activity is
        // unknown to the client even though the peer sees no request.
        assert_eq!(
            attempt.http_write(),
            if resolving {
                HttpWrite::Possible
            } else {
                HttpWrite::NotStarted
            }
        );
        assert_eq!(
            attempt.stage,
            if resolving {
                Stage::PossibleWrite
            } else {
                Stage::Dispatched
            }
        );
        assert!(attempt.tls.is_none() && attempt.status.is_none());
        assert_eq!(
            p.signatures(),
            before
                .checked_add(usize::from(purpose == Purpose::Download))
                .unwrap()
        );
        let later = receipt.schedule().approve(at(30)).unwrap();
        let wait = get(p, account, path, Some(&later)).unwrap_err();
        assert!(matches!(wait.kind, FailureKind::Deferred(_)));
        assert!(wait.evidence.attempts.is_empty());
        assert!(root.pem() == original.as_bytes());
    });
}

#[test]
fn a_new_ordinary_constraint_withdraws_an_in_flight_signature_before_debit() {
    mtc(Formats::MtcFlexible, 9, |p, account, capability| {
        let links = format!("{OPTIONAL}, <{SIDE}>; rel=alternate");
        let budget = grant(p, 3, 8192, 5);
        let original = body();
        let root = primary(p, account, &capability, &budget, &original, &links);
        let [later, side] = root.paths() else {
            panic!("two paths")
        };
        let op = p.op();
        p.expect_collection(budget);
        p.pause_signing();
        let count = p.signatures();
        let mut work = pin!(p.client.download_mtc_path(&op, account, side, None));
        p.runtime.block_on(poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            if p.signatures() == count {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
        let _admitted = mem::take(&mut *p.log.lock().unwrap());
        p.nonce("Bg");
        queue(
            p,
            LATER,
            "Bg",
            FLEXIBLE,
            &Reply::json(200, &body())
                .media(ORDINARY)
                .field("Link", "</side>; rel=alternate"),
        );
        let sibling = get(p, account, later, None).unwrap();
        assert!(matches!(sibling.value, MtcPath::Complete(_)));
        assert_eq!(side.incoming_sources().unwrap().len(), 2);
        let error = p.runtime.block_on(work).unwrap_err();
        assert_eq!(
            (error.kind, error.stage),
            (FailureKind::BindingMismatch, Stage::Signed)
        );
        let row = error.evidence.decisive_attempt().unwrap();
        assert!(!row.dispatched() && !row.handed_off() && row.tls.is_none());
        assert!(root.pem() == original.as_bytes());
    });
}

#[test]
fn rollback_at_receipt_cannot_publish_an_unrestorable_response() {
    for status in [200, 202] {
        mtc(Formats::MtcFlexible, 9, |p, account, capability| {
            let budget = grant(p, 2, 8192, 4);
            let original = body();
            let root = primary(p, account, &capability, &budget, &original, OPTIONAL);
            let path = &root.paths()[0];
            queue(
                p,
                LATER,
                "BQ",
                FLEXIBLE,
                &Reply::json(202, "").field("Retry-After", "5").nonce("Bg"),
            );
            let observation = pending(p, account, path, None);
            let approval = observation.schedule().approve(at(5)).unwrap();
            p.utc.store(NOW + 5, Relaxed);
            p.ticks.store(5, Relaxed);
            let changed = Arc::clone(&p.utc);
            p.log.lock().unwrap().before_receipt =
                Some(Box::new(move || changed.store(NOW + 4, Relaxed)));
            let corrected = Arc::clone(&p.utc);
            p.after_head(Method::Post, move || {
                corrected.store(NOW + 5, Relaxed);
                Ok(())
            });
            queue(
                p,
                LATER,
                "Bg",
                FLEXIBLE,
                &Reply::json(status, &original)
                    .media(ORDINARY)
                    .field("Retry-After", "10"),
            );
            let error = get(p, account, path, Some(&approval)).unwrap_err();
            assert!(matches!(error.kind, FailureKind::Deferred(_)));
            let row = error.evidence.decisive_attempt().unwrap();
            assert_eq!(row.metadata.as_ref().unwrap().observed_at(), at(4));
            assert!(row.settled && row.issuance.alternate().is_none());
            assert_eq!(row.body_bytes, Some(original.len()));
            assert!(row.issuance.pending_download().is_none());
            assert_eq!(
                path.pending().unwrap().as_ref(),
                Some(observation.schedule())
            );
            assert!(path.fetched_by().unwrap().is_none());
            assert!(root.pem() == original.as_bytes());
        });
    }
}

#[test]
fn an_edge_rejected_only_after_settlement_does_not_claim_a_completed_target() {
    mtc(Formats::MtcFlexible, 12, |p, account, capability| {
        let links = format!("{OPTIONAL}, <{SIDE}>; rel=alternate");
        let budget = grant(p, 3, 2_097_152, 6);
        let original = body();
        let root = primary(p, account, &capability, &budget, &original, &links);
        let [later, side] = root.paths() else {
            panic!("two paths")
        };
        let stop = Arc::new(AtomicBool::new(false));
        p.log.lock().unwrap().on_settlement = Some(Arc::clone(&stop));
        queue(
            p,
            SIDE,
            "BQ",
            FLEXIBLE,
            &Reply::json(200, &original)
                .media(ORDINARY)
                .field("Link", "</later?q=%2f>; rel=alternate"),
        );
        let op = p.op();
        p.expect_collection(budget);
        let mut first = pin!(p.client.download_mtc_path(&op, account, side, None));
        p.runtime.block_on(poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            if stop.load(Relaxed) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        let earlier = mem::take(&mut *p.log.lock().unwrap());
        p.debits.set(p.debits.get().checked_add(1).unwrap());
        p.nonce("Bg");
        queue(
            p,
            LATER,
            "Bg",
            FLEXIBLE,
            &Reply::json(200, &body()).media(ORDINARY),
        );
        let sibling = get(p, account, later, None).unwrap();
        assert!(matches!(sibling.value, MtcPath::Complete(_)));
        let failure = p.runtime.block_on(first).unwrap_err();
        earlier.check(&failure.evidence);
        assert_eq!(failure.kind, FailureKind::BindingMismatch);
        assert!(failure.evidence.attempts[0].settled);
        assert!(side.fetched_by().unwrap().is_none());
        p.nonce("Bw");
        queue(
            p,
            SIDE,
            "Bw",
            FLEXIBLE,
            &Reply::json(200, &original).media(ORDINARY),
        );
        let corrected = get(p, account, side, None).unwrap();
        assert!(matches!(corrected.value, MtcPath::Complete(_)));
        assert!(side.fetched_by().unwrap().is_some());
        assert_eq!(later.incoming_sources().unwrap(), [root.observed_by()]);
        assert!(root.pem() == original.as_bytes());
    });
}
