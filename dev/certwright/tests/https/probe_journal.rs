//! A TLS-only dispatch uses the ordinary journal even when no HTTP resource is read.

use std::{
    future::poll_fn,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use certwright::{
    AdapterError, AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest,
    AttemptOrigin, Client, CloseRequest, CorrelationToken, Dispatch, DispatchRequest, FailureKind,
    HttpWrite, JournalId, Method, NeverCancel, Observation, Observer, OperationContext,
    OperationId, ProductVersion, Purpose, Settlement, Stage, TokioClock, TransportIdentity,
    UnsentProof, VolatileObserver,
};
use certwright_mock::{Barrier, MockServer};
use tokio::runtime::Builder;

use super::{HYBRID, connector};
use crate::{LOOPBACK, Pinned, SeqCst, TIMEOUT, cancellation, data, fixed, limits, routes, script};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    Deny,
    CancelAfterDebit,
    LoseSettlement,
    Complete,
}

struct Journal<'a> {
    inner: VolatileObserver,
    cut: Cut,
    signal: &'a cancellation::Signal,
    events: &'a Mutex<Vec<&'static str>>,
}

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        self.events.lock().unwrap().push("allocate");
        assert_eq!(request.origin(), AttemptOrigin::Initial);
        assert!(request.pin_intent().is_none());
        self.inner.allocate(request).await
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        self.events.lock().unwrap().push("admit");
        let plan = request.plan();
        assert_eq!(
            (plan.method(), plan.purpose()),
            (Method::TlsProbe, Purpose::NewOrder)
        );
        assert_eq!(plan.body_limit(), 0);
        assert!(plan.claim().is_none() && plan.account_url().is_none());
        assert!(plan.binding().is_none() && plan.issuance().is_none());
        assert!(plan.endpoint_revision().is_none() && plan.predecessor().is_none());
        assert!(plan.revocation().is_none() && !plan.uses_external_binding());
        if self.cut == Cut::Deny {
            return Ok(Admission::Deny);
        }
        self.inner.admit(request).await
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        self.events.lock().unwrap().push("dispatch");
        assert_eq!(request.plan().method(), Method::TlsProbe);
        assert!(request.witness().is_none());
        let decision = self.inner.dispatch(request).await?;
        assert!(matches!(&decision, Dispatch::Recorded(receipt) if receipt.body_limit() == 0));
        if self.cut == Cut::CancelAfterDebit {
            self.signal.stop();
        }
        Ok(decision)
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.events.lock().unwrap().push("close");
        assert_eq!(request.reason(), FailureKind::PolicyDenied);
        self.inner.close_unsent(request).await
    }

    async fn observe(&self, _: Observation<'_>) -> AdapterResult<()> {
        panic!("TLS cannot produce HTTP evidence");
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        self.events.lock().unwrap().push("settle");
        let row = settlement.attempt();
        assert!(row.dispatched() && !row.settled);
        assert_eq!(row.http_write(), HttpWrite::NotStarted);
        assert_eq!((settlement.body_limit(), settlement.body_charge()), (0, 0));
        assert!(!settlement.may_have_lost_hold());
        if self.cut == Cut::CancelAfterDebit {
            assert_eq!(settlement.failure(), Some(FailureKind::Cancelled));
            assert_eq!((row.stage, row.tls), (Stage::Dispatched, None));
            assert!(!row.handed_off());
        } else {
            assert_eq!(settlement.failure(), None);
            assert_eq!((row.stage, row.tls), (Stage::TlsProbe, Some(HYBRID)));
        }
        self.inner.settle(settlement).await?;
        if self.cut == Cut::LoseSettlement {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }
}

#[test]
fn admission_debit_and_settlement_remain_distinct_without_http() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for cut in [
        Cut::Deny,
        Cut::CancelAfterDebit,
        Cut::LoseSettlement,
        Cut::Complete,
    ] {
        let peer = MockServer::start().unwrap();
        let policy = routes(&peer.origin(), &limits());
        let pinned = Pinned::new(vec![LOOPBACK]);
        let adapter = connector(&peer, &policy, false, &pinned);
        let signal = cancellation::Signal::default();
        let events = Mutex::default();
        let observer = Journal {
            inner: VolatileObserver::new(JournalId::new([2; 16]).unwrap(), policy.scope().clone()),
            cut,
            signal: &signal,
            events: &events,
        };
        let client = Client::new(
            adapter,
            observer,
            TokioClock::new(),
            limits(),
            policy,
            TransportIdentity::new(ProductVersion::new("probe/1").unwrap(), None),
        );
        let op = OperationContext {
            scope: client.scope(),
            operation: OperationId::new([1; 16]).unwrap(),
            correlation: &CorrelationToken::new("synthetic").unwrap(),
            deadline: client.deadline_after(TIMEOUT).unwrap(),
            cancellation: &signal,
            attempt_limit: 1,
            commit_timeout: Duration::from_secs(1),
        };
        let connected = matches!(cut, Cut::LoseSettlement | Cut::Complete);
        if connected {
            peer.enqueue(script(&peer, b"", b"")).unwrap();
        }
        let target = op.scope.directory().target();
        let result = rt.block_on(client.probe_tls(&op, Purpose::NewOrder, target));
        let expected = match cut {
            Cut::Deny => Some(FailureKind::PolicyDenied),
            Cut::CancelAfterDebit => Some(FailureKind::Cancelled),
            Cut::LoseSettlement => Some(FailureKind::Observer),
            Cut::Complete => None,
        };
        assert_eq!(result.as_ref().err().map(|f| f.kind), expected);
        let evidence = match &result {
            Ok(done) => &done.evidence,
            Err(error) => &*error.evidence,
        };
        assert_eq!(evidence.attempts.len(), 1);
        let row = evidence.decisive_attempt().unwrap();
        assert_eq!(row.tls, connected.then_some(HYBRID));
        assert_eq!(
            row.settled,
            matches!(cut, Cut::CancelAfterDebit | Cut::Complete)
        );
        let trace: &[_] = if cut == Cut::Deny {
            &["allocate", "admit", "close"]
        } else {
            &["allocate", "admit", "dispatch", "settle"]
        };
        assert_eq!(events.lock().unwrap().as_slice(), trace);
        assert_eq!(pinned.calls.load(SeqCst), usize::from(connected));
        if connected {
            assert_eq!(peer.wait_done(1, TIMEOUT).unwrap().request_bytes, 0);
        }
        assert_eq!(peer.shutdown().unwrap().requests, 0);
    }
}

#[test]
fn probes_neither_publish_a_directory_nor_bypass_an_existing_hold() {
    let peer = MockServer::start().unwrap();
    let route = routes(&peer.origin(), &limits());
    let pinned = Pinned::new(vec![LOOPBACK]);
    let client = cancellation::client(connector(&peer, &route, false, &pinned), route);
    let body = data(&peer);
    // RFC 8555 §6.7 and RFC 9110 §15.6.4. The delay applies to subsequent probes too.
    let problem = br#"{"type":"urn:ietf:params:acme:error:serverInternal","status":503}"#;
    let busy = format!(
        "HTTP/1.1 503 Busy\r\nRetry-After: 120\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\n\r\n",
        problem.len()
    );
    for step in [
        script(&peer, fixed(body.len()).as_bytes(), &body),
        script(&peer, b"", b""),
        script(&peer, busy.as_bytes(), problem),
    ] {
        peer.enqueue(step).unwrap();
    }
    let token = CorrelationToken::new("synthetic").unwrap();
    let op = |id| OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: &token,
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let directory = client.scope().directory();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let before = client.directory(&op(1), directory).await.unwrap().value;
        let result = client
            .probe_tls(&op(2), Purpose::NewNonce, directory.target())
            .await
            .unwrap();
        assert_eq!(result.value, HYBRID);
        let after = client.cached_directory().unwrap().unwrap();
        assert_eq!(before.endpoint_revision(), after.endpoint_revision());
        assert_eq!(before.observed_at(), after.observed_at());
        let failed = client.directory(&op(3), directory).await.unwrap_err();
        assert_eq!(failed.kind, FailureKind::Unavailable);
        assert_eq!(
            failed.evidence.decisive_attempt().unwrap().status,
            Some(503)
        );
        let refused = client
            .probe_tls(&op(4), Purpose::Directory, directory.target())
            .await
            .unwrap_err();
        assert!(matches!(refused.kind, FailureKind::Deferred(_)));
        assert!(!refused.evidence.decisive_attempt().unwrap().dispatched());
    });
    assert_eq!(pinned.calls.load(SeqCst), 3);
    let journal = peer.shutdown().unwrap();
    assert_eq!((journal.connections, journal.requests), (3, 2));
    assert_eq!(journal.events[1].request_bytes, 0);
}

// The waiting operation can stop its predecessor synchronously when the
// predecessor returns its slot, after the settlement callback has completed.
struct CancelOnWake(Arc<cancellation::Signal>);

impl Wake for CancelOnWake {
    fn wake(self: Arc<Self>) {
        self.0.stop();
    }
}

#[test]
fn a_waiter_can_cancel_probe_delivery_during_slot_release() {
    let peer = MockServer::start().unwrap();
    let at = Barrier::BeforeHandshake;
    let id = peer
        .enqueue(script(&peer, b"", b"").pause_at(at).unwrap())
        .unwrap();
    let route = routes(&peer.origin(), &limits());
    let pinned = Pinned::new(vec![LOOPBACK]);
    let client = cancellation::client(connector(&peer, &route, false, &pinned), route);
    let signal = Arc::new(cancellation::Signal::default());
    let active = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([1; 16]).unwrap(),
        correlation: &CorrelationToken::new("probe").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &*signal,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let waiting = OperationContext {
        operation: OperationId::new([2; 16]).unwrap(),
        cancellation: &NeverCancel,
        deadline: active.deadline.clone(),
        ..active
    };
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let failure = rt.block_on(async {
        let directory = client.scope().directory();
        let mut probe = Box::pin(client.probe_tls(&active, Purpose::Directory, directory.target()));
        poll_fn(|cx| {
            assert!(probe.as_mut().poll(cx).is_pending());
            if pinned.calls.load(SeqCst) == 1 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        peer.wait_paused(id, at, TIMEOUT).unwrap();
        let waker = Waker::from(Arc::new(CancelOnWake(Arc::clone(&signal))));
        let mut waiter = std::pin::pin!(client.directory(&waiting, directory));
        assert!(
            waiter
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!active.cancellation.is_cancelled());
        peer.release(id, at).unwrap();
        probe.await.unwrap_err()
    });
    assert_eq!(failure.kind, FailureKind::Cancelled);
    assert!(failure.evidence.cancellation_requested);
    let row = failure.evidence.decisive_attempt().unwrap();
    assert!(row.settled && row.handed_off() && row.dispatched());
    assert_eq!(row.http_write(), HttpWrite::NotStarted);
    assert_eq!(row.tls, Some(HYBRID));
    assert_eq!(peer.wait_done(id, TIMEOUT).unwrap().request_bytes, 0);
    assert_eq!(peer.shutdown().unwrap().connections, 1);
}
