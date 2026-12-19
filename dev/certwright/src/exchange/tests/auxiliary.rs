//! RFC 8555 §7.2. A nonce request is a separate exchange under the admitted parent's budget.

use std::{
    collections::VecDeque,
    future::ready,
    sync::{Arc, Mutex},
};

use crate::{
    AdapterResult, AttemptId, AttemptOrigin, BodyBytes, BodyLimits, Certainty, Client, Dispatched,
    Durability, FailureKind, FramingPolicy, IsolatedRegistry, JournalId, Limits, Method, Observer,
    PinReservation, Purpose, Received, Registry, RoutingPolicy, Stage, Target, Transport,
    VolatileObserver, transport::RequestSpec,
};

use super::super::{Attempt, Conditions, Exchange};
use super::{Control, Fixture, ManualClock, OPAQUE, SECOND, Script, drive, reservations::claim};

type TestClient = Client<Peer, VolatileObserver, ManualClock>;

struct Peer(Mutex<VecDeque<(Method, u16)>>);

impl Transport for Peer {
    type Body = ();

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, _: &RoutingPolicy) -> bool {
        true
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<()>>> + Send {
        let (expected, status) = self.0.lock().unwrap().pop_front().unwrap();
        assert_eq!(request.method(), expected);
        assert_eq!(request.payload().len(), 0);
        assert_eq!(request.purpose(), Purpose::NewNonce);
        let target = request.target().clone();
        assert_eq!(target.as_str(), "https://ca.example/nonce");
        let fields = [
            ("Replay-Nonce", b"bm9uY2U".as_slice()),
            ("Cache-Control", b"no-store"),
        ];
        ready(request.respond(&target, status, fields, ()))
    }

    fn read(&self, (): (), _: BodyLimits) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        std::future::poll_fn(|_| panic!("no nonce success or HEAD has a body"))
    }
}

fn client(f: &Fixture, replies: Vec<(Method, u16)>) -> (TestClient, Arc<IsolatedRegistry>) {
    let scope = f.client.scope();
    let registry = Arc::new(
        IsolatedRegistry::new(
            scope.clone(),
            claim(scope),
            JournalId::new([1; 16]).unwrap(),
            super::delay(),
        )
        .unwrap(),
    );
    let observer = VolatileObserver::for_account(registry.clone()).unwrap();
    assert_eq!(observer.durability(), Durability::Volatile);
    let client = Client::new(
        Peer(Mutex::new(replies.into())),
        observer,
        ManualClock(Arc::new(Control::default())),
        Limits::new(SECOND, SECOND)
            .unwrap()
            .with_concurrency(1)
            .unwrap(),
        RoutingPolicy::new(scope.clone()),
        f.client.identity.clone(),
    );
    (client, registry)
}

fn child<'a>(
    client: &'a TestClient,
    op: &'a crate::OperationContext<'a>,
    parent: AttemptId,
    method: Method,
) -> Result<Exchange<'a, Peer, VolatileObserver, ManualClock, ()>, FailureKind> {
    let nonce = Target::parse("https://ca.example/nonce", client.limits()).unwrap();
    let spec = RequestSpec {
        method,
        purpose: Purpose::NewNonce,
        target: &nonce,
        payload: &[],
        body_limit: if method == Method::Head {
            0
        } else {
            client.limits.nonce_error_bytes()
        },
    };
    drive(Exchange::allocate(
        client,
        op,
        &spec,
        Conditions {
            origin: AttemptOrigin::NonceFor(parent),
            directory: client.cached_directory().unwrap(),
            nonce_for_registration: true,
            ..Conditions::default()
        },
    ))
}

#[test]
fn two_nonce_debits_exhaust_the_parent_even_when_the_ledger_checks_last() {
    for status in [405, 501] {
        let f = Fixture::new(Script::default());
        let (client, registry) = client(&f, vec![(Method::Head, status), (Method::Get, 204)]);
        let mut op = f.operation();
        op.deadline = client.deadline_after(SECOND).unwrap();
        op.attempt_limit = 2;
        let target = Target::parse("https://ca.example/account", client.limits()).unwrap();
        let spec = RequestSpec {
            method: Method::Post,
            purpose: Purpose::NewAccount,
            target: &target,
            payload: OPAQUE,
            body_limit: 1_024,
        };
        let exchange = drive(Exchange::allocate(
            &client,
            &op,
            &spec,
            Conditions {
                claim: Some(claim(op.scope)),
                registration: true,
                directory: Some(client.install_fixture(super::ENDPOINTS).unwrap()),
                ..Conditions::default()
            },
        ))
        .unwrap();
        let parent = exchange.plan.attempt();
        assert!(matches!(
            child(&client, &op, parent, Method::Head),
            Err(FailureKind::PolicyDenied)
        ));
        let mut attempt = Attempt::new(&exchange.plan, Certainty::Unsent);
        let binding = exchange.plan.binding().unwrap();
        let PinReservation::Pinned(witness) =
            drive(registry.reserve_account_key(&claim(op.scope), binding)).unwrap()
        else {
            panic!("expected registration pin")
        };
        attempt.witness = Some(witness);
        let permit = drive(exchange.admit(&mut attempt.summary)).unwrap();
        for method in [Method::Head, Method::Get] {
            let item = child(&client, &op, parent, method).unwrap();
            assert!(item.plan.binding().is_none());
            assert!(item.plan.claim().is_none());
            let mut aux = Attempt::new(&item.plan, Certainty::NotApplicable);
            assert_eq!(aux.summary.parent, Some(parent));
            assert_ne!(aux.summary.id, parent);
            drive(item.run(&mut aux, &[], |bytes| {
                assert_eq!(bytes.len(), 0);
                Ok(())
            }))
            .unwrap();
            assert_eq!(aux.summary.stage, Stage::Validated);
            assert!(aux.summary.headers_recorded && aux.summary.settled);
            assert_eq!(aux.summary.body_bytes, Some(0));
        }
        assert!(matches!(
            child(&client, &op, parent, Method::Get),
            Err(FailureKind::PolicyDenied)
        ));
        let decision = drive(exchange.send(permit, &mut attempt, OPAQUE, |_, _| Ok(())));
        assert_eq!(decision, Err(FailureKind::BudgetExhausted));
        assert!(!attempt.summary.dispatched());
        drive(registry.release_pin(binding, &attempt.release.unwrap())).unwrap();
        assert!(client.transport.0.lock().unwrap().is_empty());
    }
}

#[test]
fn an_inventory_cannot_be_linked_to_a_fresh_ledger_even_after_drop() {
    let f = Fixture::new(Script::default());
    let (client, registry) = client(&f, Vec::new());
    assert!(VolatileObserver::for_account(registry.clone()).is_err());
    drop(client);
    assert!(VolatileObserver::for_account(registry).is_err());
}
