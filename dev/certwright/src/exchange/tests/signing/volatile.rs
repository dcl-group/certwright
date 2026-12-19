//! Serialize the actual process-local inventory decision with the debit (design §5.5).

use std::{pin::pin, sync::Arc};

use crate::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, Certainty,
    CloseRequest, Dispatch, DispatchRequest, FailureKind, JournalId, Method, Observation, Observer,
    OperationId, Purpose, ReleaseKind, Settlement, Target, UnsentProof, VolatileObserver,
};

use super::{Access, Log, Mark, Reply, Scenario, drive, registration, scenario};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Gate {
    Post(u128),
    HeadSettled,
}

struct Pause {
    gate: Gate,
    log: Arc<Log>,
    observer: VolatileObserver,
}

impl Observer for Pause {
    fn namespace(&self) -> JournalId {
        self.observer.namespace()
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        self.observer.allocate(request).await
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        self.observer.admit(request).await
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        if let Gate::Post(id) = self.gate
            && request.plan().operation() == OperationId::new(id.to_be_bytes()).unwrap()
            && request.plan().method() == Method::Post
        {
            self.log.control.wait_for_release().await;
        }
        let decision = self.observer.dispatch(request).await?;
        if matches!(decision, Dispatch::Recorded(_)) {
            self.log.note(Mark::Debit)?;
        }
        Ok(decision)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.observer.close_unsent(request).await
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        self.observer.observe(event).await
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        let head = settlement.plan().method() == Method::Head;
        self.observer.settle(settlement).await?;
        self.log.note(Mark::Settle)?;
        if head && self.gate == Gate::HeadSettled {
            self.log.control.wait_for_release().await;
        }
        Ok(())
    }
}

fn paused(gate: Gate, steps: Vec<Reply>) -> Scenario<Pause> {
    scenario(Log::default(), steps, |log, registry| Pause {
        gate,
        log,
        observer: VolatileObserver::for_account(registry).unwrap(),
    })
}

fn confirm(h: &Scenario<Pause>) {
    let location = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
    h.registry
        .isolated
        .record_confirmation(h.client.scope(), &h.claim, &location)
        .unwrap();
    h.log.control.release();
}

#[test]
fn confirmation_before_debit_stops_the_signed_parent_and_preserves_its_child() {
    let h = paused(
        Gate::Post(1),
        vec![Reply::head(200, Some("AA")), Reply::success("AA", None)],
    );
    let mut op = pin!(h.submit(
        1,
        3,
        Access::Register {
            external: None,
            encode: &registration
        }
    ));
    assert!(super::super::poll(op.as_mut()).is_pending());
    assert_eq!(h.log.count(Mark::Sign), 1);
    confirm(&h);
    let error = drive(op).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::KeyConflict, Certainty::Unsent)
    );
    let [parent, head] = error.evidence.attempts.as_slice() else {
        panic!("one signed attempt and one HEAD expected")
    };
    assert!(head.dispatched() && head.settled);
    assert!(!parent.dispatched());
    assert_eq!(
        parent.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Fenced)
    );
    assert_eq!(h.log.count(Mark::Debit), 1);
    assert_eq!(h.log.count(Mark::Settle), 1);
    assert_eq!(h.log.count(Mark::Write), 0);
    assert_eq!(h.log.count(Mark::Release), 1);
}

#[test]
fn retiring_an_active_key_before_a_lookup_debit_prevents_the_post() {
    let h = paused(
        Gate::Post(2),
        vec![
            Reply::head(200, Some("AA")),
            Reply::success("AA", Some("AQ")),
            Reply::success("AQ", None),
        ],
    );
    h.register(1, 2).unwrap();
    let location = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
    h.registry
        .isolated
        .record_confirmation(h.client.scope(), &h.claim, &location)
        .unwrap();
    let mut op = pin!(h.submit(
        2,
        1,
        Access::Lookup {
            payload: br#"{"onlyReturnExisting":true}"#
        }
    ));
    assert!(super::super::poll(op.as_mut()).is_pending());
    h.registry
        .isolated
        .retire(h.client.scope(), &h.claim)
        .unwrap();
    h.log.control.release();
    let error = drive(op).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::KeyConflict, Certainty::NotApplicable)
    );
    let [parent] = error.evidence.attempts.as_slice() else {
        panic!("one lookup expected")
    };
    assert!(!parent.dispatched() && parent.pin.is_none());
    assert_eq!(h.log.count(Mark::Debit), 2);
    assert_eq!(h.log.count(Mark::Write), 1);
    assert_eq!(h.log.count(Mark::Release), 1);
}

#[test]
fn the_settled_head_cannot_authorize_a_get_with_a_stale_parent_witness() {
    let h = paused(Gate::HeadSettled, vec![Reply::head(405, None)]);
    let mut op = pin!(h.submit(
        1,
        4,
        Access::Register {
            external: None,
            encode: &registration
        }
    ));
    assert!(super::super::poll(op.as_mut()).is_pending());
    confirm(&h);
    let error = drive(op).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::KeyConflict, Certainty::Unsent)
    );
    assert_eq!(h.log.count(Mark::Debit), 1);
    assert_eq!(h.log.count(Mark::Settle), 1);
    assert_eq!(h.log.count(Mark::Write), 0);
    assert_eq!(h.log.count(Mark::Sign), 0);
    assert_eq!(h.log.count(Mark::Release), 1);
}

// Design sections 4.1 and 5.2. Contend on either actual lock after signing while keeping
// the commit timer live. A deferred poll cannot retain an earlier authorization.
#[test]
fn contention_discards_the_sample_before_debit() {
    use super::{OPERATION, SECOND};
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering::SeqCst},
            mpsc::sync_channel,
        },
        task::{Context, Wake, Waker},
        thread,
    };

    struct Notification(AtomicBool);
    impl Wake for Notification {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }

    for journal in [true, false] {
        for refresh in [true, false] {
            let h = scenario(
                Log {
                    nonce_lifetime: Some(SECOND),
                    commit_timeout: Some(OPERATION),
                    ..Log::default()
                },
                vec![Reply::head(200, Some("AA")), Reply::success("AA", None)],
                |log, registry| Pause {
                    gate: Gate::Post(1),
                    log,
                    observer: VolatileObserver::for_account(registry).unwrap(),
                },
            );
            let mut work = pin!(h.submit(
                1,
                2,
                Access::Register {
                    external: None,
                    encode: &registration,
                }
            ));
            assert!(super::super::poll(work.as_mut()).is_pending());
            assert_eq!(h.log.count(Mark::Sign), 1);
            let ledger = &h.client.observer.observer;
            let inventory = &h.registry.isolated;
            thread::scope(|scope| {
                let (entered, locked) = sync_channel(0);
                let (release, resume) = sync_channel(0);
                let holder = scope.spawn(move || {
                    let wait = || {
                        entered.send(()).unwrap();
                        // Bounds failure only. The channels determine the interleaving.
                        resume.recv_timeout(SECOND * 5).unwrap();
                    };
                    if journal {
                        ledger.hold_ledger_for_test(wait);
                    } else {
                        inventory.hold_inventory_for_test(wait);
                    }
                });
                locked.recv_timeout(SECOND * 5).unwrap();
                h.log.control.release();
                let ready = Arc::new(Notification(AtomicBool::new(false)));
                let waker = Waker::from(ready.clone());
                let mut cx = Context::from_waker(&waker);
                assert!(work.as_mut().poll(&mut cx).is_pending());
                assert!(ready.0.load(SeqCst));
                assert_eq!(h.log.count(Mark::Debit), 1);
                if refresh {
                    let changed = h.client.install_fixture(super::super::ENDPOINTS).unwrap();
                    assert_eq!(h.directory.endpoint_revision(), changed.endpoint_revision());
                } else {
                    h.log.control.advance_to(SECOND);
                }
                release.send(()).unwrap();
                holder.join().unwrap();
            });
            let failure = drive(work).unwrap_err();
            let reason = if refresh {
                FailureKind::BindingMismatch
            } else {
                FailureKind::InvalidResponse
            };
            assert_eq!((failure.kind, failure.effect), (reason, Certainty::Unsent));
            let parent = failure.evidence.decisive_attempt().unwrap();
            assert!(!parent.dispatched());
            assert_eq!(
                parent.pin.as_ref().unwrap().released,
                Some(ReleaseKind::Fenced)
            );
            assert_eq!(h.log.count(Mark::Write), 0);
            assert_eq!(h.log.count(Mark::Debit), 1);
            assert_eq!(h.log.count(Mark::Settle), 1);
            assert_eq!(h.log.count(Mark::Release), 1);
        }
    }
}

#[test]
fn the_first_registration_blocks_reenrollment_before_confirmation() {
    // Design §6.2. The caller has not recorded the URL in the registry yet.
    let h = paused(
        Gate::Post(9),
        vec![
            Reply::head(200, Some("AA")),
            Reply::success("AA", Some("AQ")),
            Reply::success("AQ", None),
        ],
    );
    let created = h.register(1, 2).unwrap();
    assert_eq!(
        created.evidence.decisive_attempt().unwrap().effect,
        Certainty::Confirmed
    );
    let stopped = h.register(2, 2).unwrap_err();
    assert_eq!(stopped.kind, FailureKind::PolicyDenied);
    assert_eq!(stopped.effect, Certainty::Unsent);
    assert!(stopped.evidence.attempts.is_empty());
    assert_eq!(h.log.count(Mark::Reserve), 1);
    assert_eq!(h.log.count(Mark::Sign), 1);
    assert_eq!(h.log.count(Mark::Write), 1);
    assert_eq!(h.log.count(Mark::Debit), 2);
}

#[test]
fn a_new_operation_after_an_acknowledged_bad_nonce_is_an_explicit_call() {
    let h = paused(
        Gate::Post(9),
        vec![
            Reply::head(200, Some("AA")),
            Reply::rejection("AA", Some("AQ")),
            Reply::head(200, Some("Ag")),
            Reply::success("Ag", None),
        ],
    );
    let rejected = h.register(1, 3).unwrap_err();
    assert_eq!(rejected.effect, Certainty::Rejected);
    assert_eq!(h.log.count(Mark::Write), 1);
    assert_eq!(h.log.count(Mark::Debit), 2);
    h.register(2, 2).unwrap();
    assert_eq!(h.log.count(Mark::Reserve), 2);
    assert_eq!(h.log.count(Mark::Write), 2);
    assert_eq!(h.log.count(Mark::Debit), 4);
}

#[test]
fn original_key_reconciliation_never_reopens_a_possible_enrollment() {
    // RFC 8555 §7.3.1 and design §6.3. A miss can overtake delayed acceptance.
    for located in [true, false] {
        let registration = if located {
            Reply::rejection("AA", None)
        } else {
            Reply {
                bytes: b"{",
                ..Reply::success("AA", None)
            }
        };
        let lookup = if located {
            Reply::success("AQ", Some("Ag"))
        } else {
            Reply {
                status: 400,
                bytes: br#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}"#,
                ..Reply::success("AQ", None)
            }
        };
        let h = paused(
            Gate::Post(9),
            vec![
                Reply::head(200, Some("AA")),
                registration,
                Reply::head(200, Some("AQ")),
                lookup,
                Reply::success("Ag", None),
            ],
        );
        let original = h.register(1, 2).unwrap_err();
        let expected = if located {
            Certainty::Rejected
        } else {
            Certainty::Unknown
        };
        assert_eq!(original.effect, expected);
        let hit = drive(h.submit(
            2,
            2,
            Access::Lookup {
                payload: br#"{"onlyReturnExisting":true}"#,
            },
        ));
        if located {
            hit.unwrap();
        } else {
            assert_eq!(hit.unwrap_err().kind, FailureKind::Acme);
        }
        let stopped = h.register(3, 2).unwrap_err();
        assert_eq!(stopped.kind, FailureKind::PolicyDenied);
        assert!(stopped.evidence.attempts.is_empty());
        assert_eq!(h.log.count(Mark::Reserve), 1);
        assert_eq!(h.log.count(Mark::Sign), 2);
        assert_eq!(h.log.count(Mark::Write), 2);
        assert_eq!(h.log.count(Mark::Debit), 4);
    }
}

#[test]
fn the_account_role_is_still_required_at_debit_for_both_resource_uses() {
    // RFC 8555 sections 6.3 and 7.3.2. The same account URL can require two different permissions.
    for purpose in [Purpose::ReadAccount, Purpose::UpdateContacts] {
        for retire in [true, false] {
            let h = paused(
                Gate::Post(2),
                vec![
                    Reply::head(200, Some("AA")),
                    Reply::success("AA", Some("AQ")),
                    Reply::head(200, Some("Ag")),
                    Reply::success("Ag", None),
                ],
            );
            h.register(1, 2).unwrap();
            let url = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
            h.registry
                .isolated
                .record_confirmation(h.client.scope(), &h.claim, &url)
                .unwrap();
            let read = purpose == Purpose::ReadAccount;
            let payload: &[u8] = if read { b"" } else { br#"{"contact":[]}"# };
            let mut work = pin!(h.submit_to(2, 2, Access::Account { kid: &url, payload }, purpose));
            assert!(super::super::poll(work.as_mut()).is_pending());
            assert_eq!(h.log.count(Mark::Sign), 2);
            if retire {
                h.registry
                    .isolated
                    .retire(h.client.scope(), &h.claim)
                    .unwrap();
            }
            h.log.control.release();
            let result = drive(work);
            if retire {
                let error = result.unwrap_err();
                assert_eq!(error.kind, FailureKind::KeyConflict);
                assert_eq!(
                    error.effect,
                    if read {
                        Certainty::NotApplicable
                    } else {
                        Certainty::Unsent
                    }
                );
                assert_eq!(h.log.count(Mark::Debit), 3);
                assert_eq!(h.log.count(Mark::Write), 1);
            } else {
                let observed = result.unwrap();
                let effect = observed.evidence.decisive_attempt().unwrap().effect;
                assert_eq!(
                    effect,
                    if read {
                        Certainty::NotApplicable
                    } else {
                        Certainty::Confirmed
                    }
                );
                assert_eq!(h.log.count(Mark::Debit), 4);
                assert_eq!(h.log.count(Mark::Write), 2);
            }
        }
    }
}

// Design §§4.1 and 5.5. A pending registration can consume the last slot in the
// bounded history without any HTTP debit. Its nonce child has no implicit capacity.
#[test]
fn the_volatile_history_limit_counts_the_signed_parent_and_its_nonce_child() {
    use super::{CORRELATION, ENDPOINTS, OPERATION, SECOND};
    use crate::{
        AccountIdentity, CorrelationToken, OperationContext, PendingAccount, Registration,
    };

    for available in [1, 2] {
        let warmup = 1_024 - available;
        let mut replies: Vec<_> = (0..warmup)
            .map(|_| Reply {
                status: 200,
                bytes: ENDPOINTS,
                ..Reply::get(None)
            })
            .collect();
        if available == 2 {
            replies.push(Reply::head(200, Some("AA")));
            replies.push(Reply {
                status: 201,
                bytes: br#"{"status":"valid"}"#,
                extra: &[("Location", b"/id")],
                ..Reply::success("AA", None)
            });
        }
        let h = paused(Gate::Post(u128::MAX), replies);
        let tag = CorrelationToken::new(CORRELATION).unwrap();
        let context = |i: u128| OperationContext {
            scope: h.client.scope(),
            operation: OperationId::new(i.to_be_bytes()).unwrap(),
            correlation: &tag,
            deadline: h.client.deadline_after(OPERATION).unwrap(),
            cancellation: h.log.control.as_ref(),
            attempt_limit: 2,
            commit_timeout: SECOND,
        };
        let discover = |i| {
            drive(
                h.client
                    .directory(&context(i), h.client.scope().directory()),
            )
        };
        for i in 1..=warmup {
            assert!(discover(u128::try_from(i).unwrap()).is_ok());
        }
        let current = h.client.cached_directory().unwrap().unwrap();
        let identity = AccountIdentity::new(&current, &h.key, &h.registry, &h.claim);
        let outcome = drive(h.client.register_account(
            &context(2_000),
            &PendingAccount::new(&identity),
            Registration::new(),
        ));
        if available == 1 {
            let error = outcome.unwrap_err();
            assert_eq!(error.kind, FailureKind::BudgetExhausted);
            assert_eq!(error.effect, Certainty::Unsent);
            let [parent] = error.evidence.attempts.as_slice() else {
                panic!("unexpected child allocation")
            };
            assert!(!parent.dispatched());
            assert_eq!(
                parent.pin.as_ref().unwrap().released,
                Some(ReleaseKind::Fenced)
            );
        } else {
            let observed = outcome.unwrap();
            assert!(observed.value.usable().is_some());
            let [parent, child] = observed.evidence.attempts.as_slice() else {
                panic!("expected nonce child")
            };
            assert_eq!(child.parent, Some(parent.id));
            assert!(parent.settled && child.settled);
            assert_eq!(parent.effect, Certainty::Confirmed);
        }
        let blocked = discover(2_001).unwrap_err();
        assert_eq!(blocked.kind, FailureKind::BudgetExhausted);
        assert!(blocked.evidence.attempts.is_empty());
        assert_eq!(discover(1).unwrap_err().kind, FailureKind::PolicyDenied);
        let submitted = usize::from(available == 2);
        assert_eq!(h.log.count(Mark::Debit), warmup + 2 * submitted);
        assert_eq!(h.log.count(Mark::Settle), warmup + 2 * submitted);
        assert_eq!(h.log.count(Mark::Write), submitted);
        assert_eq!(h.log.count(Mark::Sign), submitted);
        assert!(h.client.transport.queue.lock().unwrap().is_empty());
    }
}
