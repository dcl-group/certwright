//! Interrupt each side of the commit boundary, including the debit before transport handoff.

use std::{pin::pin, sync::atomic::Ordering::SeqCst};

use crate::{Certainty, FailureKind, Method, Stage};

use super::{
    COMMIT, EXCHANGE, Event, Fixture, Policy, Reply, SECOND, Script, Transaction, drive, poll,
};

use Event::{Acknowledged, Before, Committed};
use Transaction::{
    Admit, Allocate, BodyLimit, Close, Dispatch, Headers, Refusal, Rejected, Settle,
};

const COMMITS: [Transaction; 9] = [
    Allocate, Admit, Close, Dispatch, Headers, Refusal, BodyLimit, Rejected, Settle,
];

#[cfg(feature = "https")]
#[test]
fn tls_shutdown_failure_and_slot_expiry_preserve_the_settled_selection() {
    use crate::{HttpWrite, NegotiatedTls, Purpose, TlsGroup, TlsVersion};
    use std::{
        sync::Arc,
        task::{Context, Wake, Waker},
    };

    struct Advance(Arc<super::Control>);
    impl Wake for Advance {
        fn wake(self: Arc<Self>) {
            self.0.advance_to(super::OPERATION);
        }
    }

    for shutdown_error in [true, false] {
        let f = Fixture::new(Script {
            policy: Policy::TlsProbe,
            fail: shutdown_error.then_some(Event::TlsShutdown),
            pause: Some(Before(Settle)),
            ..Script::default()
        });
        let op = f.operation();
        let mut call = pin!(f.client.probe_tls(
            &op,
            Purpose::Directory,
            op.scope.directory().target()
        ));
        assert!(poll(call.as_mut()).is_pending());
        assert_eq!(f.control.count(Before(Settle)), 1);
        let mut waiter = Box::pin(f.client.slots.acquire());
        if !shutdown_error {
            let waker = Waker::from(Arc::new(Advance(Arc::clone(&f.control))));
            assert!(
                waiter
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        f.control.release();
        let failure = drive(call).unwrap_err();
        let expected = if shutdown_error {
            FailureKind::Transport
        } else {
            FailureKind::Deadline
        };
        assert_eq!(failure.kind, expected);
        let row = failure.evidence.decisive_attempt().unwrap();
        assert!(row.settled && row.handed_off() && row.metadata.is_none());
        assert_eq!(
            (row.stage, row.http_write()),
            (Stage::TlsProbe, HttpWrite::NotStarted)
        );
        assert_eq!(
            row.tls,
            Some(NegotiatedTls::new(
                TlsVersion::Tls13,
                TlsGroup::X25519MLKEM768
            ))
        );
        assert_eq!(f.control.count(Event::TlsShutdown), 1);
        assert_eq!(f.control.count(Event::Write), 0);
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        drop(waiter);
        f.idle();
    }
}

fn script_for(tx: Transaction) -> Script {
    match tx {
        Close => Script {
            policy: Policy::Deny,
            ..Script::default()
        },
        Refusal => Script {
            reply: Reply::REFUSED,
            ..Script::default()
        },
        Rejected => Script {
            reply: super::responses::REJECTED,
            ..Script::default()
        },
        BodyLimit => Script {
            reply: Reply::PROBLEM,
            ..Script::default()
        },
        _ => Script::default(),
    }
}

#[test]
fn one_slot_orders_every_commit_and_drops_the_driver_before_settlement() {
    let f = Fixture::new(Script::default());
    let result = drive(f.run(Method::Post)).unwrap();
    let attempt = result.evidence.decisive_attempt().unwrap();
    assert!(!result.evidence.cancellation_requested);
    assert_eq!(attempt.effect, Certainty::Confirmed);
    assert_eq!(attempt.stage, Stage::Validated);
    assert!(attempt.headers_recorded && attempt.settled);
    assert_eq!(
        f.control.trace(),
        [
            Before(Allocate),
            Committed(Allocate),
            Acknowledged(Allocate),
            Before(Admit),
            Committed(Admit),
            Acknowledged(Admit),
            Before(Dispatch),
            Event::Debit,
            Committed(Dispatch),
            Acknowledged(Dispatch),
            Event::Start,
            Event::Write,
            Event::Head,
            Before(Headers),
            Committed(Headers),
            Acknowledged(Headers),
            Event::Body,
            Event::Delivered,
            Event::DriverDropped,
            Before(Settle),
            Committed(Settle),
            Acknowledged(Settle),
        ]
    );
    f.idle();
}

#[test]
fn hard_drop_at_each_commit_keeps_exactly_the_committed_prefix() {
    for tx in COMMITS {
        for cut in [Before(tx), Committed(tx)] {
            let f = Fixture::new(Script {
                pause: Some(cut),
                ..script_for(tx)
            });
            let mut work = Box::pin(f.run(Method::Post));
            assert!(poll(work.as_mut()).is_pending());
            let expected = f.control.trace();
            assert_eq!(expected.last(), Some(&cut));
            assert_eq!(
                f.control.count(Committed(tx)),
                usize::from(cut == Committed(tx))
            );
            assert_eq!(f.control.count(Acknowledged(tx)), 0);
            let debited = matches!(tx, Headers | Refusal | BodyLimit | Rejected | Settle)
                || cut == Committed(Dispatch);
            assert_eq!(f.control.count(Event::Debit), usize::from(debited));
            if tx == Dispatch {
                assert_eq!(f.control.count(Event::Start), 0);
            }
            if tx == Headers {
                assert_eq!(f.control.count(Event::Body), 0);
                assert_eq!(f.control.count(Event::DriverDropped), 0);
            }
            drop(work);
            f.control.release();
            f.control.cancel();
            f.control.advance_to(COMMIT);
            // The only permitted destructor action is synchronous resource cleanup.
            let mut after = f.control.trace();
            if tx == Headers {
                assert_eq!(after.pop(), Some(Event::DriverDropped));
            }
            assert_eq!(after, expected);
            f.idle();
        }
    }
}

#[test]
fn each_commit_has_its_own_timeout_and_observer_failure_wins_over_a_stop() {
    for tx in COMMITS {
        for cut in [Before(tx), Committed(tx)] {
            for timeout in [false, true] {
                let f = Fixture::new(Script {
                    pause: Some(cut),
                    fail: (!timeout).then_some(cut),
                    ..script_for(tx)
                });
                let mut work = pin!(f.run(Method::Post));
                assert!(poll(work.as_mut()).is_pending());
                f.control.cancel();
                assert!(poll(work.as_mut()).is_pending());
                if timeout {
                    f.control.advance_to(COMMIT);
                } else {
                    f.control.release();
                }
                let failure = drive(work).unwrap_err();
                assert_eq!(failure.kind, FailureKind::Observer, "{cut:?}");
                assert!(failure.evidence.cancellation_requested, "{cut:?}");
                assert_eq!(f.control.count(Before(tx)), 1);
                assert_eq!(
                    f.control.count(Committed(tx)),
                    usize::from(cut == Committed(tx))
                );
                assert_eq!(f.control.count(Acknowledged(tx)), 0);
                let effect = match tx {
                    Allocate | Admit | Close => Certainty::Unsent,
                    Dispatch | Headers | Refusal | BodyLimit => Certainty::Unknown,
                    Rejected => Certainty::Rejected,
                    Settle => Certainty::Confirmed,
                };
                assert_eq!(failure.effect, effect);
                if matches!(tx, Allocate | Admit | Dispatch | Close) {
                    assert_eq!(f.control.count(Event::Start), 0);
                    assert_eq!(f.control.count(Before(Settle)), 0);
                } else {
                    let a = failure.evidence.decisive_attempt().unwrap();
                    assert!(a.dispatched() && a.handed_off());
                    assert_eq!(a.settled, tx != Settle);
                    assert_eq!(
                        a.headers_recorded,
                        matches!(tx, BodyLimit | Rejected | Settle)
                    );
                    assert_eq!(
                        a.rejection.map(|r| r.acknowledged),
                        (tx == Rejected).then_some(false)
                    );
                    assert!(!a.body_limit_recorded);
                    assert_eq!(
                        a.body_bytes.is_some(),
                        matches!(tx, BodyLimit | Rejected | Settle)
                    );
                    assert_eq!(f.control.count(Before(Settle)), 1);
                    if tx == BodyLimit {
                        assert!(failure.problem.unwrap().is_rate_limited(403));
                    }
                }
                f.idle();
            }
        }
    }
}

#[test]
fn cooperative_stop_and_deadline_wait_for_the_active_transaction_only() {
    for tx in COMMITS {
        for cut in [Before(tx), Committed(tx)] {
            for cancel in [false, true] {
                let f = Fixture::new(Script {
                    pause: Some(cut),
                    timeout: Some(SECOND),
                    ..script_for(tx)
                });
                let mut work = pin!(f.run(Method::Post));
                assert!(poll(work.as_mut()).is_pending());
                let prior = f.control.trace();
                let kind = if cancel {
                    f.control.cancel();
                    FailureKind::Cancelled
                } else {
                    f.control.advance_to(SECOND);
                    FailureKind::Deadline
                };
                assert!(poll(work.as_mut()).is_pending());
                assert_eq!(f.control.trace(), prior);
                f.control.release();
                let failure = drive(work).unwrap_err();
                assert_eq!(failure.kind, kind, "{cut:?}");
                assert_eq!(failure.evidence.cancellation_requested, cancel, "{cut:?}");
                assert_eq!(f.control.count(Acknowledged(tx)), 1);
                let attempt = failure.evidence.decisive_attempt().unwrap();
                let (stage, effect) = match tx {
                    Allocate | Close => (Stage::Allocated, Certainty::Unsent),
                    Admit => (Stage::Admitted, Certainty::Unsent),
                    Dispatch if cut == Before(tx) => (Stage::Admitted, Certainty::Unsent),
                    Dispatch => (Stage::Dispatched, Certainty::Unsent),
                    Headers | Refusal => (Stage::Headers, Certainty::Unknown),
                    BodyLimit => (Stage::BodyComplete, Certainty::Unknown),
                    Rejected => (Stage::BodyComplete, Certainty::Rejected),
                    Settle => (Stage::Validated, Certainty::Confirmed),
                };
                assert_eq!((failure.stage, failure.effect), (stage, effect));
                assert_eq!(attempt.body_limit_recorded, tx == BodyLimit);
                assert_eq!(
                    attempt.rejection.map(|r| r.acknowledged),
                    (tx == Rejected).then_some(true)
                );
                assert_eq!(
                    f.control.count(Event::Debit),
                    usize::from(attempt.dispatched())
                );
                assert_eq!(
                    f.control.count(Event::Fence),
                    usize::from(!attempt.dispatched())
                );
                assert_eq!(
                    f.control.count(Event::Start),
                    usize::from(attempt.handed_off())
                );
                assert_eq!(
                    f.control.count(Event::NoHandoff),
                    usize::from(cut == Committed(Dispatch))
                );
                assert_eq!(
                    f.control.count(Event::Body),
                    usize::from(matches!(tx, BodyLimit | Rejected | Settle))
                );
                assert_eq!(attempt.settled, attempt.dispatched());
                assert_eq!(
                    f.control.count(Committed(Settle)),
                    usize::from(attempt.dispatched())
                );
                f.idle();
            }
        }
    }
}

#[test]
fn lost_no_handoff_settlement_never_proves_unsent_even_after_local_commit() {
    for cut in [Before(Settle), Committed(Settle)] {
        for timeout in [false, true] {
            for method in [Method::Post, Method::Get] {
                let f = Fixture::new(Script {
                    stop: Some(Committed(Dispatch)),
                    pause: Some(cut),
                    fail: (!timeout).then_some(cut),
                    ..Script::default()
                });
                let mut work = pin!(f.run(method));
                assert!(poll(work.as_mut()).is_pending());
                if timeout {
                    f.control.advance_to(COMMIT);
                } else {
                    f.control.release();
                }
                let failure = drive(work).unwrap_err();
                let effect = if method == Method::Post {
                    Certainty::Unknown
                } else {
                    Certainty::NotApplicable
                };
                assert_eq!(
                    (failure.kind, failure.stage, failure.effect),
                    (FailureKind::Observer, Stage::Dispatched, effect)
                );
                let a = failure.evidence.decisive_attempt().unwrap();
                assert!(a.dispatched() && !a.handed_off() && !a.settled);
                assert_eq!(
                    f.control.count(Event::NoHandoff),
                    usize::from(cut == Committed(Settle))
                );
                let expected = (cut == Committed(Settle)).then_some((
                    Stage::Dispatched,
                    effect,
                    Some(FailureKind::Cancelled),
                ));
                assert_eq!(*f.control.settlement.lock().unwrap(), expected);
                assert_eq!(f.control.count(Event::Debit), 1);
                assert_eq!(f.control.count(Event::Start), 0);
                assert_eq!(f.control.count(Event::Fence), 0);
                f.idle();
            }
        }
    }
}

#[test]
fn a_stop_inside_a_ready_poll_cannot_erase_a_head_or_decisive_body() {
    for stop in [Event::Head, Event::Delivered] {
        let f = Fixture::new(Script {
            stop: Some(stop),
            reply: Reply::PROBLEM,
            ..Script::default()
        });
        let failure = drive(f.run(Method::Get)).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Cancelled);
        let a = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(a.effect, Certainty::NotApplicable);
        assert!(a.headers_recorded && a.settled);
        assert_eq!(a.status, Some(403));
        let complete = stop == Event::Delivered;
        assert_eq!(a.body_limit_recorded, complete);
        assert_eq!(failure.problem.is_some(), complete);
        assert_eq!(f.control.count(Event::Hold), usize::from(complete));
        assert_eq!(f.control.count(Event::Body), usize::from(complete));
        f.idle();
    }
}

#[test]
fn driver_drops_without_new_work_on_timeout_cancellation_or_hard_drop() {
    for cut in [Event::Start, Event::Write, Event::Head, Event::Delivered] {
        for stop in [
            None,
            Some(FailureKind::Deadline),
            Some(FailureKind::Cancelled),
        ] {
            let f = Fixture::new(Script {
                pause: Some(cut),
                ..Script::default()
            });
            let mut work = Box::pin(f.run(Method::Post));
            assert!(poll(work.as_mut()).is_pending());
            assert_eq!(f.control.count(Event::DriverDropped), 0);
            if let Some(kind) = stop {
                if kind == FailureKind::Deadline {
                    f.control.advance_to(EXCHANGE);
                } else {
                    f.control.cancel();
                }
                let failure = drive(work).unwrap_err();
                assert_eq!((failure.kind, failure.effect), (kind, Certainty::Unknown));
                let a = failure.evidence.decisive_attempt().unwrap();
                assert!(a.handed_off() && a.settled);
                assert_eq!(a.headers_recorded, cut == Event::Delivered);
                assert_eq!(a.status.is_some(), cut == Event::Delivered);
                assert!(a.body_bytes.is_none());
            } else {
                drop(work);
                assert_eq!(f.control.count(Before(Settle)), 0);
            }
            f.control.release();
            assert_eq!(
                f.control.count(Event::Write),
                usize::from(cut != Event::Start)
            );
            assert_eq!(f.control.count(Event::Debit), 1);
            assert_eq!(f.control.count(Event::DriverDropped), 1);
            f.idle();
        }
    }
}

#[test]
fn a_permit_expires_in_its_own_domain_while_awaiting_admission_slot_or_dispatch() {
    for cut in [Committed(Admit), Acknowledged(Admit), Before(Dispatch)] {
        let f = Fixture::new(Script {
            policy: Policy::ExpireAfter(SECOND),
            pause: Some(cut),
            ..Script::default()
        });
        let slot = (cut == Acknowledged(Admit)).then(|| drive(f.client.slots.acquire()).unwrap());
        let mut work = pin!(f.run(Method::Post));
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.control.trace().last(), Some(&cut));
        f.control.advance_to(SECOND);
        f.control.release();
        let failure = drive(work).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (
                FailureKind::PermitExpired,
                Stage::Admitted,
                Certainty::Unsent
            )
        );
        assert_eq!(f.control.count(Event::Fence), 1);
        assert_eq!(f.control.count(Event::Start), 0);
        assert_eq!(f.control.count(Event::Debit), 0);
        drop(slot);
        f.idle();
    }
}

#[test]
fn stale_generation_and_changed_capabilities_cannot_cross_the_dispatch_boundary() {
    for cut in [Before(Dispatch), Committed(Dispatch)] {
        let f = Fixture::new(Script {
            pause: Some(cut),
            ..Script::default()
        });
        let mut work = pin!(f.run(Method::Post));
        assert!(poll(work.as_mut()).is_pending());
        if cut == Before(Dispatch) {
            f.control.stale.store(true, SeqCst);
        } else {
            f.control.unsupported.store(true, SeqCst);
        }
        f.control.release();
        let failure = drive(work).unwrap_err();
        let (kind, debit) = if cut == Before(Dispatch) {
            (FailureKind::PolicyDenied, 0)
        } else {
            (FailureKind::Unsupported, 1)
        };
        assert_eq!((failure.kind, failure.effect), (kind, Certainty::Unsent));
        assert_eq!(f.control.count(Event::Debit), debit);
        assert_eq!(f.control.count(Event::NoHandoff), debit);
        assert_eq!(f.control.count(Event::Start), 0);
        f.idle();
    }
}

#[test]
fn separate_commit_timers_allow_longer_total_work_without_extending_the_exchange() {
    let f = Fixture::new(Script {
        reply: Reply::PROBLEM,
        pause_commits: true,
        ..Script::default()
    });
    let mut work = pin!(f.run(Method::Post));
    let mut now = std::time::Duration::ZERO;
    for tx in [Allocate, Admit, Dispatch, Headers, BodyLimit, Settle] {
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.control.trace().last(), Some(&Before(tx)));
        let timers: Vec<_> = f
            .control
            .alarms
            .lock()
            .unwrap()
            .values()
            .map(|(at, _)| *at)
            .collect();
        assert_eq!(timers, [now.checked_add(COMMIT).unwrap()]);
        now = now
            .checked_add(COMMIT.checked_sub(SECOND).unwrap())
            .unwrap();
        f.control.advance_to(now);
        assert!(poll(work.as_mut()).is_pending());
        f.control.release();
    }
    let failure = drive(work).unwrap_err();
    assert_eq!(failure.kind, FailureKind::RateLimited);
    assert!(failure.evidence.decisive_attempt().unwrap().settled);
    assert_eq!(f.control.count(Event::Hold), 1);
    f.idle();
}

#[test]
fn a_stop_while_queued_fences_only_the_waiter_and_keeps_the_occupied_slot() {
    for cancel in [false, true] {
        let f = Fixture::new(Script::default());
        let active = drive(f.client.slots.acquire()).unwrap();
        let mut work = pin!(f.run(Method::Post));
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.control.trace().last(), Some(&Acknowledged(Admit)));
        let expected = if cancel {
            f.control.cancel();
            FailureKind::Cancelled
        } else {
            f.control.advance_to(super::OPERATION);
            FailureKind::Deadline
        };
        let failure = drive(work).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage, failure.effect),
            (expected, Stage::Admitted, Certainty::Unsent)
        );
        assert_eq!(f.control.count(Event::Fence), 1);
        assert_eq!(f.control.count(Before(Dispatch)), 0);
        assert_eq!(f.control.count(Event::Start), 0);
        assert!(poll(pin!(f.client.slots.acquire())).is_pending());
        drop(active);
        f.idle();
    }
}

#[test]
fn changed_transport_policy_cannot_resume_a_suspended_driver() {
    let f = Fixture::new(Script {
        pause: Some(Committed(Headers)),
        ..Script::default()
    });
    let mut work = pin!(f.run(Method::Get));
    assert!(poll(work.as_mut()).is_pending());
    f.control.unsupported.store(true, SeqCst);
    f.control.release();
    let failure = drive(work).unwrap_err();
    assert_eq!(
        (failure.kind, failure.stage),
        (FailureKind::Unsupported, Stage::Headers)
    );
    let a = failure.evidence.decisive_attempt().unwrap();
    assert!(a.headers_recorded && a.settled);
    assert_eq!(f.control.count(Event::Body), 0);
    f.idle();
}

#[test]
fn simultaneous_stop_precedes_only_a_conclusive_allocation_refusal() {
    use crate::AdapterError;

    for reason in [
        AdapterError::PolicyDenied,
        AdapterError::BudgetExhausted,
        AdapterError::Failed,
    ] {
        for cancel in [false, true] {
            let f = Fixture::new(Script {
                pause: Some(Before(Allocate)),
                timeout: Some(SECOND),
                allocation_refusal: Some(reason),
                ..Script::default()
            });
            let mut work = pin!(f.run(Method::Get));
            assert!(poll(work.as_mut()).is_pending());
            let stopped = if cancel {
                f.control.cancel();
                FailureKind::Cancelled
            } else {
                f.control.advance_to(SECOND);
                FailureKind::Deadline
            };
            f.control.release();
            let failure = drive(work).unwrap_err();
            let expected = if reason == AdapterError::Failed {
                FailureKind::Observer
            } else {
                stopped
            };
            assert_eq!(failure.kind, expected);
            assert_eq!(failure.evidence.cancellation_requested, cancel);
            assert_eq!(failure.stage, Stage::Local);
            assert!(failure.evidence.attempts.is_empty());
            assert_eq!(f.control.count(Event::Debit), 0);
            assert_eq!(f.control.count(Event::Start), 0);
            f.idle();
        }
    }
}

#[test]
fn exchange_expiry_during_a_ready_body_preserves_decisive_facts() {
    for reply in [Reply::OK, Reply::PROBLEM] {
        for lose_ack in [false, true] {
            let f = Fixture::new(Script {
                reply,
                delivery_time: Some(EXCHANGE),
                fail: lose_ack.then_some(Committed(Settle)),
                ..Script::default()
            });
            let failure = drive(f.run(Method::Post)).unwrap_err();
            let expected = if lose_ack {
                FailureKind::Observer
            } else {
                FailureKind::Deadline
            };
            assert_eq!(failure.kind, expected);
            assert!(!failure.evidence.cancellation_requested);
            let attempt = failure.evidence.decisive_attempt().unwrap();
            assert!(attempt.headers_recorded);
            assert_eq!(attempt.settled, !lose_ack);
            assert_eq!(attempt.body_bytes, Some(reply.bytes.len()));
            assert_eq!(attempt.body_limit_recorded, reply.status == 403);
            assert_eq!(f.control.count(Before(Settle)), 1);
            assert_eq!(f.control.count(Event::Debit), 1);
            assert_eq!(f.control.count(Event::Body), 1);
            assert_eq!(
                f.control.count(Event::Hold),
                usize::from(reply.status == 403)
            );
            if reply.status == 200 {
                assert_eq!(attempt.effect, Certainty::Confirmed);
            }
            f.idle();
        }
    }
}

const DIRECTORY: &[u8] = br#"{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o"}"#;

fn directory(f: &Fixture) -> impl Future<Output = crate::Outcome<crate::DirectorySnapshot>> + Send {
    use crate::{OperationContext, OperationId};

    let op = OperationContext {
        scope: f.client.scope(),
        operation: OperationId::new([3; 16]).unwrap(),
        correlation: &f.correlation,
        deadline: f.client.deadline_after(super::OPERATION).unwrap(),
        cancellation: f.control.as_ref(),
        attempt_limit: 1,
        commit_timeout: COMMIT,
    };
    async move { f.client.directory(&op, op.scope.directory()).await }
}

#[test]
fn a_directory_delivered_at_exchange_expiry_is_not_published() {
    for late in [false, true] {
        let f = Fixture::new(Script {
            reply: Reply {
                bytes: DIRECTORY,
                ..Reply::OK
            },
            delivery_time: late.then_some(EXCHANGE),
            ..Script::default()
        });
        let outcome = drive(directory(&f));
        assert_eq!(f.client.cached_directory().unwrap().is_none(), late);
        if late {
            let failure = outcome.unwrap_err();
            assert_eq!(failure.kind, FailureKind::Deadline);
            assert!(!failure.evidence.cancellation_requested);
            assert_eq!(failure.stage, Stage::Validated);
            assert!(failure.evidence.decisive_attempt().unwrap().settled);
        } else {
            assert_eq!(outcome.unwrap().value.endpoint_revision(), 1);
        }
        assert_eq!(f.control.count(Event::Body), 1);
        assert_eq!(f.control.count(Event::Debit), 1);
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        f.idle();
    }
}

#[test]
fn on_time_delivery_can_settle_later_but_a_stop_before_publication_wins() {
    for cancel in [false, true] {
        let f = Fixture::new(Script {
            reply: Reply {
                bytes: DIRECTORY,
                ..Reply::OK
            },
            delivery_time: Some(EXCHANGE.checked_sub(SECOND).unwrap()),
            pause: Some(Committed(Settle)),
            ..Script::default()
        });
        let mut work = pin!(directory(&f));
        assert!(poll(work.as_mut()).is_pending());
        assert!(f.client.cached_directory().unwrap().is_none());
        f.control.advance_to(EXCHANGE.checked_add(SECOND).unwrap());
        if cancel {
            f.control.cancel();
        }
        f.control.release();
        let outcome = drive(work);
        if cancel {
            let failure = outcome.unwrap_err();
            assert_eq!(failure.kind, FailureKind::Cancelled);
            assert!(failure.evidence.cancellation_requested);
            assert_eq!(failure.stage, Stage::Validated);
            assert!(failure.evidence.decisive_attempt().unwrap().settled);
            assert!(f.client.cached_directory().unwrap().is_none());
        } else {
            let observed = outcome.unwrap();
            let cached = f.client.cached_directory().unwrap().unwrap();
            assert!(std::ptr::eq(cached.data(), observed.value.data()));
        }
        assert_eq!(f.control.count(Event::Body), 1);
        assert_eq!(f.control.count(Event::Start), 1);
        assert_eq!(f.control.count(Event::Debit), 1);
        assert_eq!(f.control.count(Acknowledged(Settle)), 1);
        f.idle();
    }
}

#[test]
fn a_maximum_permit_lifetime_at_nonzero_time_still_ends_at_the_operation_deadline() {
    for elapsed in [false, true] {
        let f = Fixture::new(Script {
            policy: Policy::ExpireAfter(std::time::Duration::MAX),
            pause: Some(Before(Dispatch)),
            timeout: Some(SECOND),
            ..Script::default()
        });
        f.control.advance_to(SECOND);
        let mut work = pin!(f.run(Method::Post));
        assert!(poll(work.as_mut()).is_pending());
        assert_eq!(f.control.count(Acknowledged(Admit)), 1);
        if elapsed {
            f.control.advance_to(SECOND.checked_mul(2).unwrap());
        }
        f.control.release();
        let outcome = drive(work);
        if elapsed {
            let err = outcome.unwrap_err();
            assert_eq!(
                (err.kind, err.effect),
                (FailureKind::Deadline, Certainty::Unsent)
            );
        } else {
            outcome.unwrap();
        }
        assert_eq!(f.control.count(Event::Debit), usize::from(!elapsed));
        assert_eq!(f.control.count(Event::Start), usize::from(!elapsed));
        f.idle();
    }
}
