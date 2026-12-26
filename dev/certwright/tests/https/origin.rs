//! A hold from a second provider can commit while the first is still resolving.

use std::{
    future::poll_fn,
    pin::pin,
    sync::atomic::{AtomicBool, Ordering::SeqCst},
    task::Poll,
    time::Duration,
};

use certwright::{
    AdapterResult, Client, CorrelationToken, DirectorySnapshot, FailureKind, HttpWrite,
    HttpsTransport, JournalId, Limits, NeverCancel, OperationContext, OperationId, Outcome,
    ProductVersion, ProviderId, ResolvedAddresses, Resolver, TlsPolicy, TokioClock, Transport,
    TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, TlsGroup};
use tokio::runtime::Builder;

use super::{Check, Origin, Probe};
use crate::{LOOPBACK, TIMEOUT, limits, routes, routes_for, script};

struct Lookup<'a>(&'a AtomicBool);

impl Resolver for Lookup<'_> {
    async fn resolve(&self, _: &str, limits: &Limits) -> AdapterResult<ResolvedAddresses> {
        self.0.store(true, SeqCst);
        tokio::task::yield_now().await;
        ResolvedAddresses::complete([LOOPBACK], limits)
    }
}

async fn discover<T: Transport>(
    client: &Client<T, Probe<'_>, TokioClock>,
    id: u8,
) -> Outcome<DirectorySnapshot> {
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: &CorrelationToken::new("shared").unwrap(),
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    client.directory(&op, client.scope().directory()).await
}

#[test]
fn a_late_tls_refusal_preserves_the_other_providers_hold() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for status in [429, 503] {
        let peer = MockServer::start_with_group(TlsGroup::X25519).unwrap();
        let common = Origin::default();
        let directory = routes(&peer.origin(), &limits());
        let pending = AtomicBool::new(false);
        let build = |id, policy| {
            let route = routes_for(
                ProviderId::new([id; 16]).unwrap(),
                directory.scope().directory(),
                LOOPBACK,
            )
            .with_tls_policy(policy);
            let probe = Probe {
                inner: VolatileObserver::new(
                    JournalId::new([id; 16]).unwrap(),
                    route.scope().clone(),
                ),
                check: Check::Shared(&common),
            };
            let https =
                HttpsTransport::new(route.clone(), Lookup(&pending), &[peer.root_der()]).unwrap();
            Client::new(
                https,
                probe,
                TokioClock::new(),
                limits(),
                route,
                TransportIdentity::new(
                    ProductVersion::new("hyper/1.13.1").unwrap(),
                    Some(ProductVersion::new("socket-tests/1").unwrap()),
                ),
            )
        };
        let strict = build(1, TlsPolicy::RequireHybrid);
        let compatible = build(2, TlsPolicy::PreferHybrid);
        let head =
            format!("HTTP/1.1 {status} Busy\r\nRetry-After: 120\r\nContent-Length: 0\r\n\r\n");
        for reply in [b"".as_slice(), head.as_bytes(), b""] {
            peer.enqueue(script(&peer, reply, b"")).unwrap();
        }
        rt.block_on(async {
            let first = discover(&strict, 1).await.unwrap_err();
            assert_eq!(
                first.evidence.attempts[0].http_write(),
                HttpWrite::NotStarted
            );
            assert!(!common.uncertain.load(SeqCst));
            pending.store(false, SeqCst);
            let mut late = pin!(discover(&strict, 2));
            poll_fn(|cx| {
                assert!(late.as_mut().poll(cx).is_pending());
                if pending.load(SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            let busy = discover(&compatible, 3).await.unwrap_err();
            assert_eq!(busy.evidence.attempts[0].status, Some(status));
            let stopped = late.await.unwrap_err();
            assert_eq!(
                stopped.evidence.attempts[0].http_write(),
                HttpWrite::NotStarted
            );
            let blocked = discover(&strict, 4).await.unwrap_err();
            let FailureKind::Deferred(delay) = blocked.kind else {
                panic!("expected the original delay")
            };
            assert_eq!(delay.delay(), Duration::from_secs(120));
            assert!(!blocked.evidence.attempts[0].dispatched());
        });
        let journal = peer.shutdown().unwrap();
        assert_eq!((journal.connections, journal.requests), (3, 1));
    }
}
