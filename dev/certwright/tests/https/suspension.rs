//! Check settlement before a final head and while withholding a body grant.

use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Poll, Waker},
    time::Duration,
};

use certwright::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, Client,
    CloseRequest, CorrelationToken, Deferral, Dispatch, DispatchRequest, Failure, FailureKind,
    HttpWrite, HttpsTransport, JournalId, NegotiatedTls, NeverCancel, Observation, ObservationKind,
    Observer, OperationContext, OperationId, ProductVersion, Receipt, RoutingPolicy, Settlement,
    TokioClock, Transport, TransportIdentity, UnsentProof, VolatileObserver,
};
use certwright_mock::{MockError, MockServer, Outcome, TlsVersion};
use tokio::runtime::Builder;

use super::{LOOPBACK, Pinned, TIMEOUT, connection, limits, routes, run_observed, script};

struct Probe<'a> {
    inner: VolatileObserver,
    check: Check<'a>,
}

enum Check<'a> {
    Paused {
        waiter: &'a Mutex<Option<Waker>>,
        released: &'a AtomicBool,
    },
    MissingHead(&'a OnceLock<(HttpWrite, Option<NegotiatedTls>, bool)>),
    Shared(&'a Origin),
}

// Two provider journals share only their caller's scheduling decision for one origin.
#[derive(Default)]
struct Origin {
    hold: OnceLock<Deferral>,
    uncertain: AtomicBool,
}

pub(super) fn missing_head(
    adapter: impl Transport,
    policy: &RoutingPolicy,
    kind: FailureKind,
    write: HttpWrite,
    tls: Option<NegotiatedTls>,
) -> Failure {
    let settlement = OnceLock::new();
    let observer = Probe {
        inner: VolatileObserver::new(JournalId::new([2; 16]).unwrap(), policy.scope().clone()),
        check: Check::MissingHead(&settlement),
    };
    let failure = run_observed(adapter, policy.clone(), limits(), observer).unwrap_err();
    connection::check_failure(&failure, kind, write);
    let row = failure.evidence.decisive_attempt().unwrap();
    assert_eq!(row.tls, tls);
    assert_eq!(
        settlement.into_inner(),
        Some((write, tls, write == HttpWrite::Possible))
    );
    failure
}

impl Observer for Probe<'_> {
    fn namespace(&self) -> JournalId {
        self.inner.namespace()
    }

    async fn allocate(&self, request: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        self.inner.allocate(request).await
    }

    async fn admit<'a>(&self, request: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        if let Check::Shared(origin) = self.check {
            if origin.uncertain.load(SeqCst) {
                return Ok(Admission::Deny);
            }
            if let Some(delay) = origin.hold.get() {
                return Ok(Admission::Defer(*delay));
            }
        }
        self.inner.admit(request).await
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        self.inner.dispatch(request).await
    }

    async fn close_unsent(&self, request: CloseRequest<'_>) -> AdapterResult<UnsentProof> {
        self.inner.close_unsent(request).await
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        if let Check::Shared(origin) = self.check {
            let Receipt::Headers(head) = event.receipt() else {
                panic!("expected a reliable hold");
            };
            assert!(matches!(head.status(), 429 | 503));
            let delay = Deferral::new(head.advice().delay().unwrap()).unwrap();
            self.inner.observe(event).await?;
            origin.hold.set(delay).unwrap();
            return Ok(());
        }
        let Check::Paused { waiter, released } = &self.check else {
            panic!("unexpected response observation");
        };
        assert_eq!(event.kind(), ObservationKind::Headers);
        self.inner.observe(event).await?;
        poll_fn(|cx| {
            let mut slot = waiter.lock().unwrap();
            if released.load(SeqCst) {
                Poll::Ready(())
            } else {
                *slot = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
        Ok(())
    }

    async fn settle(&self, request: Settlement<'_>) -> AdapterResult<()> {
        let row = request.attempt();
        match &self.check {
            Check::Shared(origin) => {
                let uncertain = request.may_have_lost_hold();
                self.inner.settle(request).await?;
                origin.uncertain.fetch_or(uncertain, SeqCst);
                return Ok(());
            }
            Check::Paused { released, .. } => assert!(released.load(SeqCst)),
            Check::MissingHead(settlement) => {
                assert!(row.dispatched() && row.handed_off() && !row.headers_recorded);
                assert!(row.status.is_none() && row.metadata.is_none());
                assert_eq!(request.body_limit(), limits().directory_body_bytes());
                settlement
                    .set((row.http_write(), row.tls, request.may_have_lost_hold()))
                    .unwrap();
            }
        }
        let bodyless = matches!(row.status, Some(204 | 304));
        assert_eq!(row.body_bytes, bodyless.then_some(0));
        assert_eq!(
            request.body_charge(),
            if bodyless { 0 } else { request.body_limit() }
        );
        self.inner.settle(request).await
    }
}

#[path = "origin.rs"]
mod origin;

#[test]
fn the_peer_observes_closure_only_after_acknowledgment_even_without_a_body_grant() {
    // RFC 9112 §6.3 and design §4.5. No response body or TLS close is sent by this peer.
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version).unwrap();
        for head in [
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n",
        ] {
            let id = peer
                .enqueue(script(&peer, head.as_bytes(), b"").await_client_close())
                .unwrap();
            let policy = routes(&peer.origin(), &limits());
            let transport = HttpsTransport::new(
                policy.clone(),
                Pinned::new(vec![LOOPBACK]),
                &[peer.root_der()],
            )
            .unwrap();
            let released = AtomicBool::new(false);
            let waiter = Mutex::new(None);
            let observer = Probe {
                inner: VolatileObserver::new(
                    JournalId::new([2; 16]).unwrap(),
                    policy.scope().clone(),
                ),
                check: Check::Paused {
                    waiter: &waiter,
                    released: &released,
                },
            };
            let identity = TransportIdentity::new(
                ProductVersion::new("hyper/1.13.1").unwrap(),
                Some(ProductVersion::new("socket-tests/1").unwrap()),
            );
            let client = Client::new(
                transport,
                observer,
                TokioClock::new(),
                limits(),
                policy,
                identity,
            );
            let op = OperationContext {
                scope: client.scope(),
                operation: OperationId::new([3; 16]).unwrap(),
                correlation: &CorrelationToken::new("suspension").unwrap(),
                deadline: client.deadline_after(TIMEOUT).unwrap(),
                cancellation: &NeverCancel,
                attempt_limit: 1,
                commit_timeout: TIMEOUT,
            };
            let mut work = pin!(client.directory(&op, client.scope().directory()));
            rt.block_on(poll_fn(|cx| {
                assert!(work.as_mut().poll(cx).is_pending());
                if waiter.lock().unwrap().is_some() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            assert_eq!(
                peer.wait_done(id, Duration::from_millis(50)),
                Err(MockError::Timeout)
            );
            released.store(true, SeqCst);
            let waker = waiter.lock().unwrap().take().unwrap();
            waker.wake();
            let failure = rt.block_on(work).unwrap_err();
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            assert!(failure.evidence.decisive_attempt().unwrap().settled);
            let event = peer.wait_done(id, TIMEOUT).unwrap();
            assert_eq!(event.outcome, Outcome::ClientClosed);
            assert_eq!(event.body_bytes, 0);
        }
        let journal = peer.shutdown().unwrap();
        assert_eq!((journal.requests, journal.connections), (3, 3));
    }
}
