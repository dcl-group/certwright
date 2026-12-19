//! A shared-budget inquiry can be abandoned. Only dispatch spends credit
//! (design §§3.2, 4.1, 8.3, 10.1 and 10.4).

use std::{
    future::poll_fn,
    mem,
    pin::{Pin, pin},
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    task::{Poll, Waker},
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    AdapterResult, AttemptId, AttemptOrigin, BudgetStatus, Certainty::NotApplicable, Failure,
    FailureKind, Formats, ListingBudget, Method, ObservationKind, Observer, OperationId, Plan,
    Purpose, RecordId, Stage, VolatileObserver,
};

use crate::{
    Bound, EXPIRY, ORDER, Peer, Reply, cold,
    download::{fetch, grant, issued},
    peer::{LIST, NONCE, Stop, timed},
    pki::leaf,
    post,
};

use super::{Fact, Log};

const SHORT_PERMIT: Duration = Duration::from_secs(5);
const OPERATION: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    Initial,
    ShortPermit,
    Fallback,
    Signing,
}

impl Point {
    // RFC 8555 §7.2, RFC 9110 §15.5.6 and design §5.2. Only the 405 permits a GET here.
    fn head(self) -> Option<u16> {
        match self {
            Self::Initial | Self::ShortPermit => None,
            Self::Fallback => Some(405),
            Self::Signing => Some(200),
        }
    }
}

#[derive(Default)]
enum Read {
    #[default]
    Armed,
    Pending(AttemptId, Waker),
    Released,
    Dropped,
}

pub(super) struct Pause {
    point: Point,
    read: Arc<Mutex<Read>>,
}

impl Log {
    pub(super) fn take_budget_pause(&mut self) -> Option<Pause> {
        let settled = matches!(self.facts.last(), Some(Fact::Settle(..)));
        self.pause_budget
            .take_if(|pause| pause.point.head().is_some() == settled)
    }

    // VolatileObserver grants the full operation interval. For one initial
    // inquiry the wrapper grants a shorter permit on its own allocation.
    pub(super) fn permit_lifetime(&self) -> Option<Duration> {
        self.pause_budget
            .as_ref()
            .filter(|pause| pause.point == Point::ShortPermit)
            .map(|_| SHORT_PERMIT)
    }
}

impl Pause {
    pub(super) async fn check(
        self,
        journal: &VolatileObserver,
        plan: &Plan,
    ) -> AdapterResult<BudgetStatus> {
        let sampled = if self.point == Point::ShortPermit {
            assert_eq!(plan.purpose(), Purpose::ListOrders);
            None
        } else {
            let status = journal.check_budget(plan).await?;
            assert_eq!(status, BudgetStatus::Available);
            Some(status)
        };
        poll_fn(|cx| {
            let mut read = self.read.lock().unwrap();
            if matches!(*read, Read::Released) {
                return Poll::Ready(());
            }
            *read = Read::Pending(plan.attempt(), cx.waker().clone());
            Poll::Pending
        })
        .await;
        Ok(sampled.expect("the short permit must expire before any reply"))
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        *self.read.lock().unwrap() = Read::Dropped;
    }
}

fn suspend(
    p: &Peer,
    mut work: Pin<&mut impl Future>,
    point: Point,
) -> (AttemptId, Arc<Mutex<Read>>) {
    let read = Arc::default();
    p.log.lock().unwrap().pause_budget = Some(Pause {
        point,
        read: Arc::clone(&read),
    });
    let parent = p.runtime.block_on(poll_fn(|cx| {
        assert!(work.as_mut().poll(cx).is_pending(), "missed the inquiry");
        let Read::Pending(id, _) = *read.lock().unwrap() else {
            return Poll::Pending;
        };
        // A spurious poll cannot complete the inquiry either.
        assert!(work.as_mut().poll(cx).is_pending());
        assert!(matches!(*read.lock().unwrap(), Read::Pending(same, _) if same == id));
        Poll::Ready(id)
    }));
    (parent, read)
}

// Peer::run normally accounts from returned evidence. If that is absent or
// still pending, compare the committed callbacks directly with the TLS peer.
fn take_trace(p: &Peer) -> Log {
    let log = mem::take(&mut *p.log.lock().unwrap());
    let spent = log
        .facts
        .iter()
        .filter(|fact| matches!(fact, Fact::Dispatch(_, _, Some(_))))
        .count();
    let total = p.debits.get().checked_add(spent).unwrap();
    let seen = p.server.journal();
    assert_eq!((seen.connections, seen.requests), (total, total));
    p.debits.set(total);
    log
}

// RFC 8555 §§6.5 and 7.2. A hard drop returns no evidence. The caller must
// recover the admitted parent by ID. There is no asynchronous close on drop.
fn abandoned(p: &Peer, operation: OperationId, parent: AttemptId, point: Point) {
    let log = take_trace(p);
    let mut expected = vec![
        Fact::Allocate(operation, AttemptOrigin::Initial, false),
        Fact::Admit(parent, Purpose::ListOrders, true),
    ];
    if let Some(status) = point.head() {
        let Fact::Admit(child, Purpose::NewNonce, true) = log.facts[3] else {
            panic!("missing nonce admission")
        };
        assert_ne!(parent, child);
        expected.extend([
            Fact::Allocate(operation, AttemptOrigin::NonceFor(parent), false),
            Fact::Admit(child, Purpose::NewNonce, true),
            Fact::Dispatch(child, None, Some(0)),
            Fact::Observe(child, status, ObservationKind::Headers, true),
            Fact::Settle(child, Stage::Validated, NotApplicable, Some(0), None, None),
        ]);
    }
    assert_eq!(log.facts, expected);
}

fn exhausted(error: &Failure, stage: Stage) {
    assert_eq!(
        (error.kind, error.stage, error.effect),
        (FailureKind::BudgetExhausted, stage, NotApplicable)
    );
    let row = error.evidence.decisive_attempt().unwrap();
    assert!(!row.dispatched() && !row.settled && row.body_grant.is_none());
}

// RFC 8555 §§6.3, 6.5, 7.1.2.1 and 7.2. Exactly two credits remain for
// a fresh nonce and a page. An inspection must fail even with a new operation ID.
fn follow_up(
    p: &Peer,
    account: &Bound<'_>,
    budget: &ListingBudget,
    prior: OperationId,
    parent: AttemptId,
) {
    p.nonce("BA");
    let body = format!(r#"{{"orders":["{}"]}}"#, p.url(ORDER));
    p.queue(p.kid(LIST, "BA", "", &Reply::json(200, &body)));
    let next = p
        .run(p.client.list_orders(&p.op(), account, None, budget))
        .unwrap();
    cold(&next.evidence);
    assert_ne!(next.evidence.operation, prior);
    assert!(next.evidence.attempts.iter().all(|row| row.id != parent));
    post(&next.evidence, Purpose::ListOrders, 200, NotApplicable);
    let hit = &next.value.candidates()[0];
    let failure = p
        .run(p.client.inspect_order(&p.op(), account, hit, budget))
        .unwrap_err();
    exhausted(&failure, Stage::Allocated);
}

// RFC 8555 §§6.5 and 7.2, RFC 9110 §15.5.6 and design §5.2. Registration
// leaves the account partition cold. A 405 allows a separately admitted fallback.
fn interrupted(point: Point, reason: Option<FailureKind>) {
    let (requests, attempts) = if point.head().is_some() {
        (6, 3)
    } else {
        (5, 2)
    };
    timed(requests, &[3], |p, account, ticks| {
        let budget = ListingBudget::new(
            RecordId::new([41; 16]).unwrap(),
            OperationId::new([42; 16]).unwrap(),
            UNIX_EPOCH.checked_add(Duration::from_secs(EXPIRY)).unwrap(),
            attempts,
            p.client.limits(),
        )
        .unwrap();
        let stop = Stop::default();
        let mut op = p.op();
        op.cancellation = &stop;
        op.deadline = p.client.deadline_after(OPERATION).unwrap();
        let signatures = p.signatures();
        match point {
            Point::Signing => p.nonce("Aw"),
            Point::Fallback => p.queue(
                p.step("HEAD", NONCE, &Reply::json(405, ""))
                    .expect_body(&[])
                    .unwrap(),
            ),
            Point::Initial | Point::ShortPermit => {}
        }
        let mut work = Box::pin(p.client.list_orders(&op, account, None, &budget));
        let (parent, read) = suspend(p, work.as_mut(), point);
        if let Some(kind) = reason {
            match kind {
                FailureKind::Cancelled => stop.0.store(true, Relaxed),
                FailureKind::PermitExpired => ticks.store(SHORT_PERMIT.as_secs(), Relaxed),
                FailureKind::Deadline => ticks.store(OPERATION.as_secs(), Relaxed),
                _ => panic!("unexpected stop"),
            }
            // Peer::run checks exactly one Close(parent) after any child settlement.
            let failed = p
                .run(poll_fn(|cx| {
                    let result = work.as_mut().poll(cx);
                    assert!(
                        matches!(*read.lock().unwrap(), Read::Dropped),
                        "a stop must interrupt the read before waiting on cleanup"
                    );
                    result
                }))
                .unwrap_err();
            assert_eq!(
                (failed.kind, failed.stage, failed.effect),
                (kind, Stage::Admitted, NotApplicable)
            );
            let evidence = &failed.evidence;
            assert_eq!(
                evidence.cancellation_requested,
                kind == FailureKind::Cancelled
            );
            let row = evidence.decisive_attempt().unwrap();
            assert_eq!((row.id, row.purpose), (parent, Purpose::ListOrders));
            assert!(!row.dispatched() && !row.settled && row.status.is_none());
            if let Some(status) = point.head() {
                let [_, child] = evidence.attempts.as_slice() else {
                    panic!("expected exactly one child")
                };
                assert_eq!(
                    (child.method, child.status, child.stage),
                    (Method::Head, Some(status), Stage::Validated)
                );
                assert_eq!((child.body_grant, child.body_bytes), (Some(0), Some(0)));
            } else {
                assert_eq!(evidence.attempts.len(), 1);
            }
        } else {
            drop(work);
            abandoned(p, op.operation, parent, point);
        }
        assert!(matches!(*read.lock().unwrap(), Read::Dropped));
        assert_eq!(p.signatures(), signatures);
        follow_up(p, account, &budget, op.operation, parent);
    });
}

#[test]
fn a_cooperative_stop_fences_the_parent_while_the_inquiry_is_pending() {
    for point in [Point::Initial, Point::Fallback, Point::Signing] {
        for kind in [FailureKind::Cancelled, FailureKind::Deadline] {
            interrupted(point, Some(kind));
        }
    }
    interrupted(Point::ShortPermit, Some(FailureKind::PermitExpired));
}

#[test]
fn a_dropped_inquiry_leaves_the_admission_for_caller_recovery() {
    for point in [Point::Initial, Point::Fallback, Point::Signing] {
        interrupted(point, None);
    }
}

// RFC 8555 §§6.5, 7.2 and 7.4.2. One collection, one slot. Both parents
// obtain a nonce, but the second HEAD spends the first parent's last credit.
#[test]
fn an_available_reply_cannot_replace_the_atomic_dispatch_check() {
    timed(9, &[3, 5, 7], |p, account, _| {
        let order = issued(p, account, &leaf());
        let certificate = order.certificate().unwrap();
        let budget = grant(p, 4096, 2);
        let before = p.signatures();
        let op = p.op();
        p.expect_collection(budget);
        p.nonce("BQ");
        let work = p
            .client
            .download(&op, account, certificate, &Formats::PemChain, &budget);
        let mut first = pin!(work);
        let (parent, read) = suspend(p, first.as_mut(), Point::Signing);
        assert_eq!(p.signatures(), before);

        // Separate the two callback traces. Keep the same client and underlying journal.
        let pending = take_trace(p);
        p.nonce("Bg");
        let other = fetch(p, account, certificate, &budget).unwrap_err();
        cold(&other.evidence);
        exhausted(&other, Stage::Admitted);
        assert_eq!(p.signatures(), before);

        *p.log.lock().unwrap() = pending;
        let Read::Pending(_, wake) = mem::replace(&mut *read.lock().unwrap(), Read::Released)
        else {
            panic!("lost the pending budget reply")
        };
        wake.wake();
        let failed = p.runtime.block_on(first).unwrap_err();
        mem::take(&mut *p.log.lock().unwrap()).check(&failed.evidence);
        cold(&failed.evidence);
        let row = failed.evidence.decisive_attempt().unwrap();
        assert_eq!((row.id, row.purpose), (parent, Purpose::Download));
        assert_ne!(failed.evidence.operation, other.evidence.operation);
        for attempt in &failed.evidence.attempts {
            assert!(other.evidence.attempts.iter().all(|b| attempt.id != b.id));
        }
        exhausted(&failed, Stage::Signed);
        assert_eq!(p.signatures(), before.checked_add(1).unwrap());
        let denied = fetch(p, account, certificate, &budget).unwrap_err();
        exhausted(&denied, Stage::Allocated);
    });
}
