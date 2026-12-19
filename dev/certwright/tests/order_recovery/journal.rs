//! Worker-side projection of the public observer transactions (design §§4.1 and 10).
//! The parent serializes and checks the authoritative state before acknowledging a frame.
//! Leave automatic retry disabled. The fixture accepts no other issuance operation.

use std::{future::ready, time::Duration};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    BindingConflict, ChallengeRef, CloseRequest, Deferral, Dispatch, DispatchRequest, FailureKind,
    FinalizeRetry, Issuance, JournalId, LinkStatus, LocationStatus, MediaType, Method, NonceStatus,
    Observation, ObservationId, ObservationKind, Observer, Plan, Purpose, Receipt, Relation,
    Settlement, UnsentProof,
};

use super::{
    BUDGET, CREATION, Call, Exchange, Fact, Head, SUBMISSION,
    adapters::Inventory,
    dns,
    fixture::{Csr, authorization_expiry, expiry},
    journal_id, peer, pipe,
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
            Call::Authorization | Call::RecheckAuthorization | Call::Submit | Call::OtherLeaf => {
                Some(expiry())
            }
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
            (Call::Submit | Call::OtherLeaf, Some(Issuance::Finalize { order, csr })) => {
                assert_eq!(self.0.check_binding(plan.binding().unwrap()), x);
                let source = if x == SUBMISSION {
                    CREATION
                } else {
                    Exchange(x.0, Call::Read)
                };
                b.check_order(order.observation(), source, self.0.at, false);
                Csr::for_exchange(x).check(csr);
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
                b.check_order(reference.order(), source, self.0.at, true);
                assert_eq!(reference.url(), plan.target());
            }
            (Call::Challenge, Some(Issuance::ReadChallenge(reference))) => {
                self.check_challenge(x, reference);
            }
            (Call::UnapprovedAck | Call::Acknowledge, Some(Issuance::Acknowledge(approval))) => {
                self.check_challenge(x, approval.challenge());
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
            _ => pipe::ask(fact, &[]),
        }
    }
}

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        journal_id()
    }

    fn supports_issuance(&self) -> bool {
        true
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
            let csr = Csr::for_exchange(x);
            pipe::ask(
                Fact::Allocate(x),
                &[csr.digest().as_bytes(), csr.leaf().as_bytes()],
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
                request.grant()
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
        let expected = if x.submission() {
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
        assert!(row.retry_of.is_none() && row.rejection.is_none() && row.pin.is_none());
        assert_eq!(settlement.body_limit(), x.grant());
        assert!(!settlement.may_have_lost_hold());
        assert_eq!(settlement.finalize_retry(), FinalizeRetry::NoReservation);
        if let Some(order) = row.issuance.order() {
            self.0
                .bindings
                .check_order(order, x, self.0.at, self.0.run.pending_order());
            assert_eq!(row.issuance.creation(), Some(CREATION.observation()));
        }
        assert_eq!(
            row.issuance.authorization().is_some(),
            matches!(x.1, Call::Authorization | Call::RecheckAuthorization)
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
        pipe::commit(Fact::Settle(
            x,
            row.effect,
            row.body_bytes,
            settlement.failure(),
        ));
        ready(Ok(()))
    }
}
