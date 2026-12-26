//! Shared HTTP, byte and path grants. RFC 8555 §§6.5, 7.2 and 7.4.2,
//! RFC 9112 §6.3 and design §§4.1 and 8.3.

use std::{
    future::poll_fn,
    mem,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};

use certwright::{FailureKind, Formats, Method, Purpose, Rejection, Stage};
use certwright_mock::{Barrier, Step};

use crate::peer::{NONCE, NOW, local};

use super::{
    BOTH, LEFT, MEDIA, NotApplicable, RIGHT, Reply, SHARED, both, certificate, checked, get, grant,
    post, primary, queue, root,
};

#[test]
fn the_original_expiry_is_checked_at_entry_and_when_spending_the_permit() {
    both(9, &[3, 5, 7], |p, account| {
        let (cert, _, original) = certificate(p, account);
        let budget = grant(p, 3, 8192, 5);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let utc = Arc::clone(&p.utc);
        p.before_dispatch(Purpose::Download, move || utc.store(NOW + 3600, Relaxed));
        let first = get(p, account, &main.paths()[0]).unwrap_err();
        assert_eq!(
            (first.kind, first.stage),
            (FailureKind::Deadline, Stage::Signed)
        );
        assert!(first.evidence.attempts.iter().all(|row| !row.dispatched()));
        let before = p.identities();
        local(
            &get(p, account, &main.paths()[1]).unwrap_err(),
            FailureKind::Deadline,
            NotApplicable,
        );
        assert_eq!(p.identities(), before);
        assert!(main.pem().eq(original.as_bytes()));
    });
}

// One HEAD refused with 405 and one fallback GET with bodyless 204 debit
// distinct attempts. Neither visit can use a path slot or consume a byte.
#[test]
fn alternate_nonce_children_share_the_primary_grant_and_can_exhaust_it() {
    for proceed in [false, true] {
        let requests = 11 + usize::from(proceed);
        both(requests, &[3, 5, 7], |p, account| {
            let (cert, first, original) = certificate(p, account);
            let budget = grant(p, 2, original.len() + first.len(), 4 + u32::from(proceed));
            let reply = Reply::json(200, &original).media(MEDIA).field("Link", BOTH);
            let main = primary(p, account, &cert, &budget, &reply);
            p.queue(
                p.step("HEAD", NONCE, &Reply::json(405, ""))
                    .expect_body(&[])
                    .unwrap(),
            );
            let response =
                b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nReplay-Nonce: Bg\r\n\r\n";
            p.queue(
                Step::new("GET", &p.server.authority(), NONCE, response, &[])
                    .unwrap()
                    .expect_sni("localhost")
                    .unwrap()
                    .expect_body(&[])
                    .unwrap()
                    .issue_nonce("Bg")
                    .unwrap(),
            );
            let before = p.signatures();
            if proceed {
                queue(p, LEFT, "Bg", &Reply::json(200, &first).media(MEDIA));
            }
            let result = get(p, account, &main.paths()[0]);
            let evidence = if proceed {
                let success = result.unwrap();
                assert!(success.value.leaf_der().eq(main.leaf_der()));
                let row = post(&success.evidence, Purpose::Download, 200, NotApplicable);
                assert_eq!(
                    (row.body_grant, row.body_bytes),
                    (Some(first.len()), Some(first.len()))
                );
                success.evidence
            } else {
                let failed = result.unwrap_err();
                assert_eq!(
                    (failed.kind, failed.stage),
                    (FailureKind::BudgetExhausted, Stage::Admitted)
                );
                assert!(!failed.evidence.attempts[0].dispatched());
                assert_eq!(p.signatures(), before);
                *failed.evidence
            };
            let [parent, head, fallback] = evidence.attempts.as_slice() else {
                panic!("expected both nonce children")
            };
            assert_eq!(
                (head.method, head.status, head.body_grant),
                (Method::Head, Some(405), Some(0))
            );
            assert_eq!(
                (fallback.method, fallback.status, fallback.body_grant),
                (Method::Get, Some(204), Some(first.len()))
            );
            for child in [head, fallback] {
                assert_eq!((child.parent, child.body_bytes), (Some(parent.id), Some(0)));
                assert!(child.dispatched() && child.settled);
            }
            let denied = get(p, account, &main.paths()[1]).unwrap_err();
            assert_eq!(denied.kind, FailureKind::BudgetExhausted);
            assert!(main.pem().eq(original.as_bytes()));
        });
    }
}

// A valid replacement never authorizes a volatile retry. Reuse the failed slot
// only for a separate, explicitly authorized operation, starting with a fresh HEAD.
#[test]
fn a_volatile_bad_nonce_keeps_the_charge_and_stops_before_retry() {
    both(12, &[3, 5, 7], |p, account| {
        let (cert, first, original) = certificate(p, account);
        let problem = r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;
        let budget = grant(p, 2, original.len() + problem.len() + first.len(), 5);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let path = &main.paths()[0];
        queue(p, LEFT, "Bg", &Reply::problem(400, problem).nonce("Bw"));
        let error = get(p, account, path).unwrap_err();
        assert_eq!(error.kind, FailureKind::Acme);
        let row = post(&error.evidence, Purpose::Download, 400, NotApplicable);
        assert_eq!(error.evidence.attempts.len(), 1);
        assert_eq!(row.body_bytes, Some(problem.len()));
        let rejection = row.rejection.unwrap();
        assert!(rejection.acknowledged && rejection.reason == Rejection::BadNonce);
        assert_eq!(path.fetched_by().unwrap(), None);
        p.nonce("CA");
        queue(p, LEFT, "CA", &Reply::json(200, &first).media(MEDIA));
        let alternate = checked(p, account, path, &first, first.len());
        assert_ne!(alternate.observed_by().attempt(), row.id);
        assert!(main.pem().eq(original.as_bytes()));
    });
}

// Suspend the first delivery after the journaled 200. Its byte reservation
// excludes the sibling until settlement. A second visit to the same target
// must stop even earlier, before any admission, signature or nonce child.
#[test]
fn an_outstanding_visit_excludes_replays_and_defers_unfunded_siblings() {
    both(12, &[3, 5, 7], |p, account| {
        let (cert, first, original) = certificate(p, account);
        let budget = grant(p, 4, original.len() + 3 * first.len(), 5);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let [left, right] = main.paths() else {
            panic!("two paths")
        };
        let links = "<?q=%2F&q=%2f>; rel=alternate, <shared?>; rel=alternate";
        queue(
            p,
            LEFT,
            "Bg",
            &Reply::json(200, &first)
                .media(MEDIA)
                .nonce("Bw")
                .field("Link", links),
        );
        let branch = checked(p, account, left, &first, 3 * first.len());
        let [cross, other] = branch.paths() else {
            panic!("two outgoing paths")
        };
        assert_eq!(cross.url(), right.url());
        assert_ne!(cross.source_attempt(), right.source_attempt());
        let pause = Barrier::AfterHead;
        let id = p.debits.get().checked_add(1).unwrap();
        let reply = Reply::json(200, &first).media(MEDIA).nonce("CA");
        p.queue(
            p.kid(RIGHT, "Bw", "", &reply)
                .expect_header("accept", MEDIA.as_bytes())
                .unwrap()
                .pause_at(pause)
                .unwrap(),
        );
        let observed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&observed);
        p.after_head(Method::Post, move || {
            flag.store(true, Relaxed);
            Ok(())
        });
        let (b, c, a) = (p.op(), p.op(), p.op());
        let client = &p.client;
        let duplicate = cross.clone();
        let mut winner =
            pin!(client.download_alternate(&a, account, right, &Formats::PemChain, &budget));
        let mut contender =
            pin!(client.download_alternate(&b, account, &duplicate, &Formats::PemChain, &budget));
        let mut sibling =
            pin!(client.download_alternate(&c, account, other, &Formats::PemChain, &budget));
        let server = &p.server;
        let log = &p.log;
        let mut released = false;
        p.expect_collection(budget);
        let result = p
            .run(poll_fn(|cx| {
                let progress = winner.as_mut().poll(cx);
                if !released && observed.load(Relaxed) {
                    assert!(progress.is_pending());
                    server
                        .wait_paused(id, pause, Duration::from_secs(5))
                        .unwrap();
                    // Compare the competing attempt's callbacks separately.
                    let saved = mem::take(&mut *log.lock().unwrap());
                    log.lock().unwrap().collection = Some(budget);
                    let Poll::Ready(Err(duplicate)) = contender.as_mut().poll(cx) else {
                        panic!("duplicate visit did not stop locally")
                    };
                    assert!(matches!(duplicate.kind, FailureKind::Deferred(_)));
                    assert_eq!(duplicate.stage, Stage::Local);
                    assert!(duplicate.evidence.attempts.is_empty());
                    let Poll::Ready(Err(deferred)) = sibling.as_mut().poll(cx) else {
                        panic!("unfunded sibling reached the transport")
                    };
                    assert!(matches!(deferred.kind, FailureKind::Deferred(_)));
                    assert_eq!(deferred.stage, Stage::Allocated);
                    assert!(!deferred.evidence.attempts[0].dispatched());
                    mem::replace(&mut *log.lock().unwrap(), saved).check(&deferred.evidence);
                    server.release(id, pause).unwrap();
                    released = true;
                }
                progress
            }))
            .unwrap();
        assert!(released && main.pem().eq(original.as_bytes()));
        assert_eq!(
            cross.fetched_by().unwrap(),
            Some(result.value.observed_by())
        );
        queue(p, SHARED, "CA", &Reply::json(200, &first).media(MEDIA));
        let next = checked(p, account, other, &first, first.len());
        assert!(next.leaf_der().eq(main.leaf_der()));
    });
}

// Exactly 16 successful sources contribute 32 distinct ordinary edges each.
// The 513th edge would require either an excessive list or a seventeenth source.
#[test]
fn the_full_graph_retains_512_edges_but_never_fetches_a_seventeenth_target() {
    fn links(level: usize) -> String {
        (0..32)
            .map(|column| format!("</tree/{level}/{column}>; rel=alternate"))
            .collect::<Vec<_>>()
            .join(", ")
    }
    const NONCES: [&str; 16] = [
        "Bg", "Bw", "CA", "CQ", "Cg", "Cw", "DA", "DQ", "Dg", "Dw", "EA", "EQ", "Eg", "Ew", "FA",
        "FQ",
    ];
    both(24, &[3, 5, 7], |p, account| {
        let (cert, first, original) = certificate(p, account);
        assert!(p.client.limits().clone().with_collection_paths(17).is_err());
        assert!(p.client.limits().clone().with_links(33).is_err());
        let budget = grant(p, 16, 131_072, 32);
        let reply = Reply::json(200, &original)
            .media(MEDIA)
            .field("Link", &links(1))
            .nonce(NONCES[0]);
        let main = primary(p, account, &cert, &budget, &reply);
        let mut edges = main.paths().to_vec();
        let mut next = edges[0].clone();
        for level in 1..16 {
            let at = format!("/tree/{level}/0");
            assert!(next.url().as_str().eq(&p.url(&at)));
            let response = Reply::json(200, &first)
                .media(MEDIA)
                .field("Link", &links(level + 1))
                .nonce(NONCES[level]);
            queue(p, &at, NONCES[level - 1], &response);
            let result = get(p, account, &next).unwrap().value;
            assert_eq!(next.fetched_by().unwrap(), Some(result.observed_by()));
            assert_eq!(result.paths().len(), 32);
            next = result.paths()[0].clone();
            edges.extend_from_slice(result.paths());
        }
        assert_eq!(edges.len(), 512);
        assert_eq!(
            edges
                .iter()
                .filter(|edge| edge.fetched_by().unwrap().is_some())
                .count(),
            15
        );
        let signatures = p.signatures();
        let denied = get(p, account, &next).unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BudgetExhausted, Stage::Allocated)
        );
        assert_eq!(p.signatures(), signatures);
        assert!(main.pem().eq(original.as_bytes()));
    });
}

// An interruption after handoff can leave bytes or advice unread. The
// volatile journal cannot reconcile this destination, even with ample credit.
#[test]
fn cancelling_an_alternate_after_headers_closes_only_that_destination() {
    interrupted_visit(false, false);
}

#[test]
fn an_expired_alternate_closes_only_that_destination_and_keeps_its_charge() {
    interrupted_visit(true, false);
}

#[test]
fn an_interruption_at_settlement_keeps_the_exact_charge_and_closes_the_visit() {
    for expire in [false, true] {
        interrupted_visit(expire, true);
    }
}

fn interrupted_visit(expire: bool, settled: bool) {
    crate::peer::timed(12, &[3, 5, 7], |p, account, ticks| {
        let (cert, first, original) = certificate(p, account);
        let budget = grant(p, 3, if settled { 16_384 } else { 2_097_152 }, 8);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let [left, right] = main.paths() else {
            panic!("two paths")
        };
        let stop = p.interrupt_download(ticks, expire, settled);
        queue(p, LEFT, "Bg", &Reply::json(200, &first).media(MEDIA));
        let mut op = p.op();
        op.deadline = p.client.deadline_after(Duration::from_secs(1)).unwrap();
        op.cancellation = stop.as_ref();
        p.expect_collection(budget);
        let failure = p
            .run(
                p.client
                    .download_alternate(&op, account, left, &Formats::PemChain, &budget),
            )
            .unwrap_err();
        let attempt = post(&failure.evidence, Purpose::Download, 200, NotApplicable);
        assert_eq!(
            failure.kind,
            if expire {
                FailureKind::Deadline
            } else {
                FailureKind::Cancelled
            }
        );
        let charge = if settled {
            assert_eq!(attempt.stage, Stage::Validated);
            assert!(attempt.issuance.alternate().is_some());
            assert_eq!(attempt.body_bytes, Some(first.len()));
            first.len()
        } else {
            assert_eq!(attempt.stage, Stage::Headers);
            assert!(attempt.body_bytes.is_none());
            assert_eq!(attempt.body_grant, Some(1_048_576));
            1_048_576
        };
        let before = p.signatures();
        local(
            &get(p, account, left).unwrap_err(),
            FailureKind::PolicyDenied,
            NotApplicable,
        );
        assert_eq!(p.signatures(), before);
        p.nonce("Bw");
        queue(p, RIGHT, "Bw", &Reply::json(200, &first).media(MEDIA));
        let remaining = budget
            .byte_limit()
            .checked_sub(original.len())
            .unwrap()
            .checked_sub(charge)
            .unwrap();
        let other = checked(p, account, right, &first, remaining);
        assert_eq!(right.fetched_by().unwrap(), Some(other.observed_by()));
        assert!(left.fetched_by().unwrap().is_none());
    });
}

// A 200 head is insufficient to advertise paths. Cancel during its acknowledgment
// or interrupt the body. Preserve the unrecoverable reservation in both cases.
#[test]
fn interrupted_alternates_grant_no_edges_and_forfeit_unread_bytes() {
    for cancel in [true, false] {
        both(10, &[3, 5, 7], |p, account| {
            let (cert, first, original) = certificate(p, account);
            let budget = grant(p, 3, 2 * original.len(), 8);
            let main = primary(p, account, &cert, &budget, &root(&original));
            let [left, right] = main.paths() else {
                panic!("two paths")
            };
            let response = Reply::json(200, &original)
                .media(MEDIA)
                .field("Link", "<extra>; rel=alternate");
            let request = p
                .kid(LEFT, "Bg", "", &response)
                .expect_header("accept", MEDIA.as_bytes())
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
                p.queue(
                    request
                        .disconnect_at(Barrier::AfterBody(first.len()))
                        .unwrap(),
                );
            }
            let mut op = p.op();
            op.cancellation = stop.as_ref();
            p.expect_collection(budget);
            let failed = p
                .run(
                    p.client
                        .download_alternate(&op, account, left, &Formats::PemChain, &budget),
                )
                .unwrap_err();
            let reason = if cancel {
                FailureKind::Cancelled
            } else {
                FailureKind::InvalidResponse
            };
            assert_eq!(failed.kind, reason);
            assert_eq!(failed.evidence.cancellation_requested, cancel);
            let row = post(&failed.evidence, Purpose::Download, 200, NotApplicable);
            assert_eq!(row.stage, Stage::Headers);
            assert_eq!(
                (row.body_grant, row.body_bytes),
                (Some(original.len()), None)
            );
            assert!(row.issuance.alternate().is_none());
            assert_eq!(left.fetched_by().unwrap(), None);
            assert_eq!(
                get(p, account, right).unwrap_err().kind,
                FailureKind::BudgetExhausted
            );
            assert!(main.pem().eq(original.as_bytes()));
        });
    }
}

// A hard drop returns no evidence. Losing the local visit owner cannot erase
// the journal's unresolved dispatch or authorize replay through a copied edge.
#[test]
fn dropping_a_delivery_leaves_the_dispatch_fenced_in_the_journal() {
    both(10, &[3, 5, 7], |p, account| {
        let (cert, first, original) = certificate(p, account);
        let budget = grant(p, 3, 2_097_152, 8);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let path = &main.paths()[0];
        let id = p.debits.get().checked_add(1).unwrap();
        let at = Barrier::AfterHead;
        let response = Reply::json(200, &first).media(MEDIA).field("Link", BOTH);
        p.queue(
            p.kid(LEFT, "Bg", "", &response)
                .expect_header("accept", MEDIA.as_bytes())
                .unwrap()
                .pause_at(at)
                .unwrap()
                .disconnect_at(at)
                .unwrap(),
        );
        let reached = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reached);
        p.after_head(Method::Post, move || {
            flag.store(true, Relaxed);
            Ok(())
        });
        let op = p.op();
        p.expect_collection(budget);
        let mut work =
            Box::pin(
                p.client
                    .download_alternate(&op, account, path, &Formats::PemChain, &budget),
            );
        p.runtime.block_on(poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            if reached.load(Relaxed) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        p.server
            .wait_paused(id, at, Duration::from_secs(5))
            .unwrap();
        drop(work);
        p.server.release(id, at).unwrap();
        p.server.wait_done(id, Duration::from_secs(5)).unwrap();
        // Compare the interrupted dispatch directly because Peer::run has no result.
        assert_eq!(p.server.journal().requests, id);
        p.debits.set(id);
        let _lost = mem::take(&mut *p.log.lock().unwrap());
        let signatures = p.signatures();
        for edge in [path.clone(), main.paths()[1].clone()] {
            let error = get(p, account, &edge).unwrap_err();
            assert_eq!(
                (error.kind, error.stage),
                (FailureKind::PolicyDenied, Stage::Allocated)
            );
            assert!(error.evidence.attempts.iter().all(|row| !row.dispatched()));
            assert_eq!(edge.fetched_by().unwrap(), None);
        }
        assert_eq!(p.signatures(), signatures);
        assert!(main.pem().eq(original.as_bytes()));
    });
}

// Design §§4.3 and 8.3. Eight explicit failures forfeit at most one MiB each.
// The last allowance excludes the primary's measured bytes. Use one failed slot.
#[test]
fn unread_attempts_exhaust_exactly_eight_mib_without_a_ninth_read() {
    const MIB: usize = 1_048_576;
    both(24, &[3, 5, 7], |p, account| {
        let (cert, _, original) = certificate(p, account);
        let budget = grant(p, 3, 8 * MIB, 24);
        assert!(
            p.client
                .limits()
                .clone()
                .with_collection_bytes(8 * MIB + 1)
                .is_err()
        );
        let main = primary(p, account, &cert, &budget, &root(&original));
        let path = &main.paths()[0];
        let mut remaining = budget.byte_limit().checked_sub(original.len()).unwrap();
        for nonce in ["Bg", "Bw", "CA", "CQ", "Cg", "Cw", "DA", "DQ"] {
            if nonce != "Bg" {
                p.nonce(nonce);
            }
            queue(p, LEFT, nonce, &Reply::json(202, "unread").media(MEDIA));
            let error = get(p, account, path).unwrap_err();
            let row = post(&error.evidence, Purpose::Download, 202, NotApplicable);
            assert_eq!(error.kind, FailureKind::InvalidResponse);
            assert_eq!(
                (row.body_grant, row.body_bytes),
                (Some(remaining.min(MIB)), None)
            );
            remaining = remaining.checked_sub(row.body_grant.unwrap()).unwrap();
        }
        assert_eq!(remaining, 0);
        let denied = get(p, account, &main.paths()[1]).unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BudgetExhausted, Stage::Allocated)
        );
        assert!(main.pem().eq(original.as_bytes()));
    });
}

// Both branches have permission before either response is published. With enough
// independent byte credit, a different target may proceed. The later completion
// must recheck the first publication before accepting a new edge (design §8.2).
#[test]
fn an_admitted_branch_cannot_close_a_new_cross_branch_cycle() {
    both(12, &[3, 5, 7], |p, account| {
        let (cert, first, original) = certificate(p, account);
        let budget = grant(p, 3, 2_097_152, 5);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let [left, right] = main.paths() else {
            panic!("two paths")
        };
        let pause = Barrier::AfterHead;
        let id = p.debits.get().checked_add(1).unwrap();
        let reply = Reply::json(200, &first)
            .media(MEDIA)
            .field("Link", "<?q=%2F&q=%2f>; rel=alternate");
        p.queue(
            p.kid(LEFT, "Bg", "", &reply)
                .expect_header("accept", MEDIA.as_bytes())
                .unwrap()
                .pause_at(pause)
                .unwrap(),
        );
        p.nonce("Bw");
        queue(
            p,
            RIGHT,
            "Bw",
            &Reply::json(200, &first)
                .media(MEDIA)
                .field("Link", "<?q=%2f&q=%2F>; rel=alternate"),
        );
        let reached = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reached);
        p.after_head(Method::Post, move || {
            flag.store(true, Relaxed);
            Ok(())
        });
        let (a, b) = (p.op(), p.op());
        let client = &p.client;
        p.expect_collection(budget);
        let mut earlier =
            pin!(client.download_alternate(&a, account, left, &Formats::PemChain, &budget));
        let mut later =
            pin!(client.download_alternate(&b, account, right, &Formats::PemChain, &budget));
        p.runtime.block_on(poll_fn(|cx| {
            assert!(earlier.as_mut().poll(cx).is_pending());
            if reached.load(Relaxed) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        p.server
            .wait_paused(id, pause, Duration::from_secs(5))
            .unwrap();
        let first_trace = mem::take(&mut *p.log.lock().unwrap());
        p.expect_collection(budget);
        p.runtime.block_on(poll_fn(|cx| {
            assert!(later.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }));
        let waiting = mem::replace(&mut *p.log.lock().unwrap(), first_trace);
        waiting.check_waiting_download(b.operation);
        assert_eq!(p.server.journal().requests, id);
        assert_eq!(right.incoming_sources().unwrap(), [main.observed_by()]);
        p.server.release(id, pause).unwrap();
        let result = p.runtime.block_on(earlier).unwrap();
        mem::replace(&mut *p.log.lock().unwrap(), waiting).check(&result.evidence);
        let row = post(&result.evidence, Purpose::Download, 200, NotApplicable);
        assert_eq!(row.body_grant, Some(1_048_576));
        p.debits.set(id);
        let [cross] = result.value.paths() else {
            panic!("expected forward edge")
        };
        assert_eq!(cross.url(), right.url());
        assert_eq!(
            cross.incoming_sources().unwrap(),
            [main.observed_by(), result.value.observed_by()]
        );
        let last = p.run(later).unwrap();
        crate::peer::cold(&last.evidence);
        assert!(last.value.paths().is_empty());
        assert_eq!(last.value.metadata().info().links().len(), 1);
        assert_eq!(cross.fetched_by().unwrap(), Some(last.value.observed_by()));
        assert!(main.pem().eq(original.as_bytes()));
    });
}
