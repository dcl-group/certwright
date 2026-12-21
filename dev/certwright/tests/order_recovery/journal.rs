//! Worker-side projection of the public observer transactions (design §§4.1 and 10).
//! The parent serializes and checks the authoritative state before acknowledging a frame.
//! Opt in to retry only for the surviving-supervisor experiment.

use std::{future::ready, time::Duration};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    BindingConflict, BudgetStatus, ChallengeRef, CloseRequest, Deferral, Dispatch, DispatchRequest,
    Durability, FailureKind, FinalizeRetry, Issuance, JournalId, LinkStatus, LocationStatus,
    MediaType, Method, NonceStatus, Observation, ObservationId, ObservationKind, Observer,
    OrderOrigin, OrderStatus, PinBinding, PinPurpose, Plan, Purpose, Receipt, Rejection, Relation,
    Settlement, Stage, UnsentProof,
};

use super::{
    BUDGET, CREATION, Call, Exchange, Fact, Head, Run, SUBMISSION, SUCCESSOR,
    adapters::Inventory,
    dns,
    fixture::{authorization_expiry, expiry},
    journal_id, peer, pipe, primary,
};

pub(super) struct Journal<'a>(pub &'a Inventory);

pub(super) fn busy() -> Deferral {
    Deferral::new(Duration::from_secs(60)).unwrap()
}

impl Journal<'_> {
    fn plan(&self, plan: &Plan) -> Exchange {
        let b = &self.0.bindings;
        let x = self.0.identify(plan.operation(), plan.origin());
        let (method, purpose, path) = x.route();
        assert_eq!(plan.scope(), b.routing.scope());
        assert_eq!(plan.correlation(), &self.0.correlation);
        assert_eq!(plan.journal(), journal_id());
        assert_eq!(plan.attempt(), x.id());
        assert_eq!(plan.attempt_limit(), BUDGET);
        assert_eq!((plan.method(), plan.purpose()), (method, purpose));
        assert_eq!(plan.target(), &b.target(path));
        assert_eq!(
            plan.endpoint_revision(),
            (purpose != Purpose::Directory).then_some(1)
        );
        assert_eq!(
            plan.claim(),
            (method == Method::Post).then_some(b.account.claim())
        );
        assert_eq!(
            plan.account_url(),
            (method == Method::Post).then_some(b.account.url())
        );
        assert!(plan.terms_consent().is_none() && !plan.uses_external_binding());
        let cutoff = match x.1 {
            Call::Authorization
            | Call::RecheckAuthorization
            | Call::Submit
            | Call::OtherLeaf
            | Call::Retry
            | Call::Approved
            | Call::Download => Some(expiry()),
            Call::Challenge | Call::Acknowledge | Call::UnapprovedAck => {
                Some(authorization_expiry())
            }
            _ => None,
        };
        assert_eq!(plan.expires_at(), cutoff);
        assert_eq!(plan.binding().is_some(), x.submission());
        match (x.1, plan.issuance()) {
            (Call::Discover | Call::Nonce | Call::Refresh, None) => {}
            (Call::Create, Some(Issuance::Create(input))) => {
                assert_eq!(input.names(), &b.names);
                assert!(input.profile().is_none());
            }
            (Call::Unapproved | Call::Read, Some(Issuance::ReadOrder(reference))) => {
                b.check_reference(reference);
                assert!(reference.details().is_none());
            }
            (_, Some(Issuance::Finalize { order, csr })) if x.submission() => {
                assert_eq!(self.0.check_binding(plan.binding().unwrap()), x);
                let source = if x.0 == 1 {
                    CREATION
                } else {
                    Exchange(x.0, Call::Read)
                };
                b.check_order(order.observation(), source, self.0.at, &OrderStatus::Ready);
                x.csr().check(csr);
                assert_eq!(csr.names(), &b.names);
            }
            (
                Call::Authorization | Call::RecheckAuthorization,
                Some(Issuance::ReadAuthorization(reference)),
            ) => {
                let source = if x.0 == 1 {
                    CREATION
                } else {
                    Exchange(x.0, Call::Read)
                };
                b.check_order(reference.order(), source, self.0.at, &OrderStatus::Pending);
                assert_eq!(reference.url(), plan.target());
            }
            (Call::Inspect, Some(Issuance::InspectAuthorization(reference))) => {
                let source = Exchange(x.0, Call::Read);
                b.check_order(reference.order(), source, self.0.at, &OrderStatus::Invalid);
                assert_eq!(reference.url(), plan.target());
            }
            (Call::Challenge, Some(Issuance::ReadChallenge(reference))) => {
                self.check_challenge(x, reference);
            }
            (Call::UnapprovedAck | Call::Acknowledge, Some(Issuance::Acknowledge(approval))) => {
                self.check_challenge(x, approval.challenge());
            }
            (Call::Download, Some(Issuance::Download(request))) => {
                let source = Exchange(x.0, Call::Read);
                b.check_order(
                    request.certificate().order(),
                    source,
                    self.0.at,
                    &OrderStatus::Valid,
                );
                assert_eq!(request.certificate().url(), plan.target());
                assert_eq!(request.formats(), certwright::Formats::PemChain);
                assert_eq!(request.budget(), &primary::budget(b));
            }
            _ => panic!("missing or mismatched issuance coordinates"),
        }
        x
    }

    fn check_challenge(&self, x: Exchange, reference: &ChallengeRef) {
        let source = if x.0 == 1 || x.1 == Call::Challenge {
            Call::Authorization
        } else {
            Call::RecheckAuthorization
        };
        dns::check_authorization(
            self.0,
            reference.authorization_observation(),
            Exchange(x.0, source),
            false,
        );
        assert_eq!(
            reference.authorization().url(),
            reference.authorization_observation().url()
        );
        assert_eq!(reference.url(), &self.0.bindings.target(peer::CHALLENGE));
    }

    fn offer_challenge(fact: Fact, reference: &ChallengeRef) -> bool {
        let auth = reference.authorization_observation();
        pipe::ask(
            fact,
            &[
                reference
                    .authorization()
                    .order()
                    .observed_by()
                    .attempt()
                    .as_bytes(),
                auth.observed_by().attempt().as_bytes(),
                auth.url().as_str().as_bytes(),
                reference.url().as_str().as_bytes(),
            ],
        )
    }

    fn authorize(fact: Fact, issuance: Option<&Issuance>) -> bool {
        // A nonce child carries no resource binding. For a submission the parent checks
        // the observing attempt as well as the revision, which may repeat across clients.
        match issuance {
            Some(Issuance::ReadOrder(known)) => {
                let source = known.intent().creation();
                pipe::ask(
                    fact,
                    &[
                        source.journal().as_bytes(),
                        source.attempt().as_bytes(),
                        known.url().as_str().as_bytes(),
                    ],
                )
            }
            Some(Issuance::Finalize { order, csr }) => {
                let view = order.observation();
                let source = view.observed_by();
                pipe::ask(
                    fact,
                    &[
                        source.journal().as_bytes(),
                        source.attempt().as_bytes(),
                        &view.revision().to_be_bytes(),
                        view.reference().url().as_str().as_bytes(),
                        view.details().finalize().as_str().as_bytes(),
                        csr.der(),
                    ],
                )
            }
            Some(Issuance::InspectAuthorization(reference)) => {
                let view = reference.order();
                let source = view.observed_by();
                pipe::ask(
                    fact,
                    &[
                        source.journal().as_bytes(),
                        source.attempt().as_bytes(),
                        &view.revision().to_be_bytes(),
                        view.reference().url().as_str().as_bytes(),
                        reference.url().as_str().as_bytes(),
                    ],
                )
            }
            Some(Issuance::ReadAuthorization(reference)) => pipe::ask(
                fact,
                &[
                    reference.order().observed_by().attempt().as_bytes(),
                    reference.url().as_str().as_bytes(),
                ],
            ),
            Some(Issuance::ReadChallenge(reference)) => Self::offer_challenge(fact, reference),
            Some(Issuance::Acknowledge(approval)) => {
                Self::offer_challenge(fact, approval.challenge())
            }
            Some(Issuance::Download(request)) => primary::offer(fact, request),
            _ => pipe::ask(fact, &[]),
        }
    }
}

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        journal_id()
    }

    fn durability(&self) -> Durability {
        // Test double for workers backed by one surviving parent. No disk store,
        // authenticated recovery or claim about the loss of that parent.
        self.0.durability
    }

    fn supports_issuance(&self) -> bool {
        true
    }

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        let x = self.plan(plan);
        assert_eq!(x.1, Call::Download);
        assert!(Self::authorize(Fact::Budget(x), plan.issuance()));
        ready(Ok(BudgetStatus::Available))
    }

    fn close_finalization_retry(
        &self,
        prior: &PinBinding,
    ) -> impl Future<Output = AdapterResult<()>> + Send {
        let x = self.0.check_binding(prior);
        assert_eq!(x, SUBMISSION);
        let closed = pipe::ask(
            Fact::CloseRetry(x),
            &[prior.journal().as_bytes(), prior.attempt().as_bytes()],
        );
        ready(closed.then_some(()).ok_or(AdapterError::PolicyDenied))
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        let x = self.0.identify(request.operation(), request.origin());
        assert_eq!(request.scope(), self.0.bindings.routing.scope());
        assert_eq!(request.journal(), journal_id());
        assert_eq!(request.attempt_limit(), BUDGET);
        assert_eq!(request.pin_intent().is_some(), x.submission());
        let accepted = if let Some(intent) = request.pin_intent() {
            assert_eq!(self.0.check_intent(intent), x);
            let PinPurpose::Finalize(submission) = intent.purpose() else {
                panic!("unexpected pin intent")
            };
            let prior = submission.retry_of();
            pipe::ask(
                Fact::Allocate(x),
                &[
                    request.journal().as_bytes(),
                    intent.operation().as_bytes(),
                    submission.order().as_str().as_bytes(),
                    submission.target().as_str().as_bytes(),
                    &submission.revision().to_be_bytes(),
                    submission.csr_digest().as_bytes(),
                    submission.leaf_fingerprint().as_bytes(),
                    prior.as_ref().map_or(&[][..], |id| id.as_bytes()),
                ],
            )
        } else {
            pipe::ask(Fact::Allocate(x), &[])
        };
        ready(if accepted {
            let allocation = request.allocated(x.id());
            if let Some(binding) = allocation.binding() {
                assert_eq!(self.0.check_binding(binding), x);
            }
            Ok(allocation)
        } else {
            Err(AdapterError::PolicyDenied)
        })
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        let x = self.plan(request.plan());
        ready(Ok(
            if Self::authorize(Fact::Admit(x), request.plan().issuance()) {
                if self.0.run == Run::Retry && x == SUCCESSOR {
                    self.0.repeat_predecessor_release();
                }
                request.grant()
            } else if x.1 == Call::Download {
                Admission::BudgetExhausted
            } else if x.submission() {
                Admission::Defer(busy())
            } else {
                Admission::Deny
            },
        ))
    }

    fn dispatch(
        &self,
        request: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let plan = request.plan();
        let x = self.plan(plan);
        assert_eq!(request.witness().is_some(), x.submission());
        assert_eq!(request.witness(), self.0.pin.lock().unwrap().as_ref());
        let issuance = plan.issuance().cloned();
        let decision = request.record(x.grant());
        let Dispatch::Recorded(receipt) = &decision else {
            panic!("unexpected local dispatch refusal")
        };
        assert!(Self::authorize(
            Fact::Debit(x, receipt.body_limit()),
            issuance.as_ref()
        ));
        ready(Ok(decision))
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        let x = self.plan(request.plan());
        let expected = if x.1 == Call::Download {
            FailureKind::BudgetExhausted
        } else if x.submission() {
            FailureKind::Deferred(busy())
        } else {
            FailureKind::PolicyDenied
        };
        assert_eq!(request.reason(), expected);
        pipe::commit(Fact::Fenced(x));
        ready(Ok(request.closed()))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let x = self.plan(event.plan());
        let Receipt::Headers(head) = event.receipt() else {
            panic!("unexpected framing refusal")
        };
        assert_eq!(head.target(), event.plan().target());
        assert_eq!(head.scope(), self.0.bindings.routing.scope());
        assert_eq!(head.observed_at(), self.0.at);
        if x.1 == Call::Nonce {
            assert!(head.no_store());
            assert_eq!(head.info().media_type(), MediaType::Missing);
        } else if x.1 == Call::Download {
            assert_eq!(head.info().media_type(), MediaType::PemChain);
        } else if x == SUBMISSION && self.0.run.bad_nonce() {
            assert_eq!(head.status(), 400);
            assert_eq!(head.info().media_type(), MediaType::ProblemJson);
        } else {
            assert_eq!(head.info().media_type(), MediaType::Json);
        }
        if x.1 != Call::Discover {
            assert_eq!(head.nonce_status(), NonceStatus::Valid);
        }
        let order = event.conflicting_order_location();
        let selection = event.conflicting_challenge();
        match event.kind() {
            ObservationKind::Headers => {
                let info = head.info();
                let fact = |kind| Fact::Headers(x, head.status(), kind);
                // Send the API's actual source and resolved comparison target in the
                // same transaction as the head. Only the supervisor can acknowledge it.
                let suspend = |kind, source: ObservationId, target: &str| {
                    assert!(pipe::ask(
                        fact(kind),
                        &[
                            source.journal().as_bytes(),
                            source.attempt().as_bytes(),
                            target.as_bytes(),
                        ]
                    ));
                };
                match (order, selection) {
                    (Some(source), None) => {
                        assert_eq!(info.location_status(), LocationStatus::Valid);
                        suspend(Head::OrderConflict, source, info.location().unwrap());
                    }
                    (None, Some(source)) => {
                        assert!(info.location().is_none());
                        assert_eq!(info.link_status(), LinkStatus::Valid);
                        let [link] = info.links() else {
                            panic!("expected exactly one parent link")
                        };
                        assert_eq!(link.relations(), &[Relation::Up]);
                        suspend(Head::ParentConflict, source, link.target());
                    }
                    (None, None) => {
                        if let Some(url) = info.location() {
                            assert_eq!(x, CREATION);
                            assert!(url.eq(self.0.bindings.target(peer::ORDER).as_str()));
                            assert!(pipe::ask(fact(Head::Located), &[url.as_bytes()]));
                        } else {
                            pipe::commit(fact(Head::Ordinary));
                        }
                    }
                    (Some(_), Some(_)) => panic!("a head cannot suspend two resources"),
                }
            }
            ObservationKind::Quarantine(source) => {
                assert!(order.is_none() && selection.is_none());
                assert_eq!(x.1, Call::Read);
                assert_eq!(source, CREATION.observation());
                assert_ne!(source, x.observation());
                assert_eq!(head.status(), 200);
                assert!(pipe::ask(
                    Fact::Quarantine(x, CREATION),
                    &[
                        source.journal().as_bytes(),
                        source.attempt().as_bytes(),
                        event.plan().attempt().as_bytes(),
                    ]
                ));
            }
            ObservationKind::Rejected(Rejection::BadNonce) => {
                assert_eq!(x, SUBMISSION);
                assert_eq!(head.status(), 400);
                assert!(order.is_none() && selection.is_none());
                pipe::commit(Fact::BadNonce(x));
            }
            _ => panic!("unexpected observer event"),
        }
        ready(Ok(()))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let x = self.plan(settlement.plan());
        let row = settlement.attempt();
        assert_eq!(row.id, x.id());
        assert!(row.dispatched() && row.handed_off() && row.headers_recorded && !row.settled);
        assert_eq!(
            row.parent,
            (x.1 == Call::Nonce).then(|| Exchange(x.0, Call::Refresh).id())
        );
        assert_eq!(row.retry_of, (x == SUCCESSOR).then(|| SUBMISSION.id()));
        assert!(row.retry_handoff.is_none());
        assert_eq!(settlement.body_limit(), x.grant());
        assert!(!settlement.may_have_lost_hold());
        if x.submission() {
            let pin = row.pin.as_ref().unwrap();
            assert_eq!(pin.registry, self.0.bindings.account.claim().registry());
            assert_eq!(pin.id, Some(x.pin()));
            assert!(pin.released.is_none());
            if x == SUBMISSION {
                // RFC 8555 §§6.5 and 6.7. Require the complete top-level refusal.
                let refusal = row.rejection.unwrap();
                assert!(refusal.acknowledged && refusal.reason == Rejection::BadNonce);
                assert_eq!((row.status, row.stage), (Some(400), Stage::BodyComplete));
                assert!(row.issuance.order().is_none());
                assert!(
                    row.problem
                        .as_ref()
                        .unwrap()
                        .problem_type()
                        .eq("urn:ietf:params:acme:error:badNonce")
                );
            } else {
                assert!(row.rejection.is_none() && row.problem.is_none());
                assert_eq!((row.status, row.stage), (Some(200), Stage::Validated));
                let order = row.issuance.order().unwrap();
                self.0.bindings.check_reference(order.reference());
                assert_eq!(order.origin(), OrderOrigin::Finalized);
                assert_eq!(order.observed_by(), x.observation());
                assert_eq!(order.observed_at(), self.0.at);
                assert_eq!(order.revision(), 2);
                assert_eq!(order.details().finalize(), settlement.plan().target());
                assert_eq!(order.details().status(), &OrderStatus::Processing);
                assert_eq!(row.issuance.creation(), Some(CREATION.observation()));
            }
        } else {
            assert!(row.rejection.is_none() && row.pin.is_none());
            assert_eq!(settlement.finalize_retry(), FinalizeRetry::NoReservation);
        }
        if !x.submission()
            && let Some(order) = row.issuance.order()
        {
            self.0
                .bindings
                .check_order(order, x, self.0.at, &self.0.run.status());
            assert_eq!(row.issuance.creation(), Some(CREATION.observation()));
        }
        assert_eq!(
            row.issuance.authorization().is_some(),
            matches!(
                x.1,
                Call::Authorization | Call::RecheckAuthorization | Call::Inspect
            )
        );
        assert_eq!(row.issuance.challenge().is_some(), x.1 == Call::Challenge);
        if row.issuance.binding_conflict().is_some() {
            assert_eq!(
                row.issuance.binding_conflict(),
                Some(BindingConflict::Confirmed)
            );
            assert_eq!(row.issuance.creation(), Some(CREATION.observation()));
            assert!(row.issuance.order().is_none());
        }
        let fact = Fact::Settle(
            x,
            row.effect,
            row.body_bytes,
            settlement.failure(),
            settlement.finalize_retry(),
        );
        if x.1 == Call::Inspect {
            assert_eq!(row.stage, Stage::Validated);
            dns::settle_inspection(self.0, row.issuance.authorization().unwrap(), x, fact);
        } else if x.1 == Call::Download {
            let primary = row.issuance.primary().unwrap();
            assert_eq!(row.stage, Stage::Validated);
            assert_eq!(primary.observed_by(), x.observation());
            assert_eq!(primary.source(), settlement.plan().target());
            assert!(pipe::ask(fact, &[primary.digest().as_bytes()]));
        } else {
            pipe::commit(fact);
        }
        ready(Ok(()))
    }
}
