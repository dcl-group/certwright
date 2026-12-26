//! Synthetic HTTP/1 vectors for RFC 9112 §§3.2, 6.3, 7.1 and 9, and design §§4.3–4.5.
//! The peer never resolves a name or opens a socket. It can stop after any request byte.

use std::{
    error::Error as _,
    future::{Future, ready},
    io,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use hyper::Response;
use rustls::{AlertDescription, CertificateError, Error as TlsError};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    runtime::Builder,
    time::timeout,
};

use crate::{
    AdapterError, AdapterResult, Clock, DirectoryUrl, Limits, Method, ProviderId,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Target,
};

use super::{HttpsBody, HttpsError, HttpsTransport, Input, TokioClock, driver, handshake_error};

mod bounds;
mod cuts;
mod messages;

const TARGET: &str = "https://CA.example:00443/path?x=%2f&x=%2F&y=";
const AGENT: &str = concat!(
    "certwright/",
    env!("CARGO_PKG_VERSION"),
    " hyper/1.13.1 test/1"
);
const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
const HINT: &str = "HTTP/1.1 103 Early Hints\r\nLink: </test>\r\n\r\n";

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn run(test: impl Future<Output = ()>) {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(15), test).await.unwrap();
        });
}

#[derive(Default)]
struct Trace {
    request: Vec<u8>,
    write_polls: usize,
    reads: usize,
    delivered: usize,
    largest_read: usize,
    checks: usize,
    last_read_turn: usize,
    flushed: bool,
    dropped: bool,
    shutdown_polls: usize,
    stop: Option<AdapterError>,
    admitted: bool,
}

struct Peer {
    trace: Arc<Mutex<Trace>>,
    response: Vec<u8>,
    step: usize,
    split_at: usize,
    write_step: usize,
    block_after: usize,
    fail_after: usize,
    end: End,
}

#[derive(Clone, Copy)]
enum End {
    Clean,
    Truncated,
    Pending,
}

impl Peer {
    fn new(response: impl Into<Vec<u8>>) -> Self {
        Self {
            trace: Arc::default(),
            response: response.into(),
            step: usize::MAX,
            split_at: 0,
            write_step: usize::MAX,
            block_after: usize::MAX,
            fail_after: usize::MAX,
            end: End::Clean,
        }
    }

    fn trace(&self) -> Arc<Mutex<Trace>> {
        Arc::clone(&self.trace)
    }

    async fn send(
        self,
        method: Method,
        payload: &[u8],
        limits: &Limits,
        grant: usize,
    ) -> AdapterResult<Response<HttpsBody>> {
        let target = Target::parse(TARGET, limits).unwrap();
        let request = driver::request(method, &target, AGENT, payload, limits)?;
        let input = Input::new(limits, grant)?;
        let trace = self.trace();
        driver::send(self, input, request, || {
            let mut state = trace.lock().unwrap();
            state.checks = state.checks.checked_add(1).unwrap();
            state.stop.map_or(Ok(()), Err)
        })
        .await
    }

    async fn get(self, limits: &Limits, cap: usize) -> AdapterResult<HttpsBody> {
        self.send(Method::Get, &[], limits, cap)
            .await
            .map(Response::into_body)
    }

    async fn read(self, limits: &Limits, cap: usize) -> AdapterResult<Vec<u8>> {
        let trace = self.trace();
        let body = self.get(limits, cap).await?;
        trace.lock().unwrap().admitted = true;
        body.collect(cap, None).await
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.trace.lock().unwrap().dropped = true;
    }
}

impl AsyncRead for Peer {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.trace.lock().unwrap();
        if !state.flushed {
            return Poll::Pending;
        }
        let bytes = &self.response[state.delivered..];
        if bytes.is_empty() {
            return match self.end {
                End::Clean => Poll::Ready(Ok(())),
                End::Truncated => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                End::Pending => Poll::Pending,
            };
        }
        let mut n = bytes.len().min(dst.remaining()).min(self.step);
        if state.delivered < self.split_at {
            n = n.min(self.split_at.checked_sub(state.delivered).unwrap());
        }
        if !state.admitted {
            assert_ne!(
                state.checks, state.last_read_turn,
                "two reads on one driver turn"
            );
            state.last_read_turn = state.checks;
        }
        state.largest_read = state.largest_read.max(n);
        state.reads = state.reads.checked_add(1).unwrap();
        state.delivered = state.delivered.checked_add(n).unwrap();
        dst.put_slice(&bytes[..n]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.trace.lock().unwrap();
        assert_ne!(state.checks, 0);
        state.write_polls = state.write_polls.checked_add(1).unwrap();
        let sent = state.request.len();
        if sent >= self.block_after {
            return Poll::Pending;
        }
        if sent >= self.fail_after {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = bytes
            .len()
            .min(self.write_step)
            .min(self.block_after.checked_sub(sent).unwrap())
            .min(self.fail_after.checked_sub(sent).unwrap());
        state.request.extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.trace.lock().unwrap();
        if !state.request.is_empty() && !state.flushed {
            state.flushed = true;
            drop(state);
            cx.waker().wake_by_ref();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.trace.lock().unwrap();
        state.shutdown_polls = state.shutdown_polls.checked_add(1).unwrap();
        Poll::Ready(Ok(()))
    }
}

struct NoLookup;

impl Resolver for NoLookup {
    fn resolve(
        &self,
        _: &str,
        _: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

#[test]
fn only_local_certificate_validation_errors_select_the_certificate_category() {
    let invalid = io::ErrorKind::InvalidData;
    let rejected = TlsError::InvalidCertificate(CertificateError::UnknownIssuer);
    let lookalike = io::Error::new(invalid, rejected.to_string());
    assert_eq!(
        handshake_error(&io::Error::new(invalid, rejected)),
        AdapterError::TlsCertificate
    );
    // RFC 8446 §6.2. A peer alert describes a failure on the other side.
    let alert = TlsError::AlertReceived(AlertDescription::BadCertificate);
    for error in [
        lookalike,
        io::Error::new(invalid, alert),
        io::Error::new(invalid, TlsError::General("private-marker".into())),
        io::ErrorKind::UnexpectedEof.into(),
    ] {
        assert_eq!(handshake_error(&error), AdapterError::Failed);
    }
}

#[test]
fn both_policies_offer_only_the_intended_groups() {
    use crate::TlsPolicy;
    use rustls::{
        ClientConnection, NamedGroup, RootCertStore, crypto::aws_lc_rs, server::Acceptor,
    };

    // RFC 8446 §4.2.7 and RFC 10024 §7.1. Inspect the first flight independently
    // of server preference. No connection or certificate is needed for ClientHello.
    for policy in [TlsPolicy::PreferHybrid, TlsPolicy::RequireHybrid] {
        let config = super::tls_config(
            policy,
            aws_lc_rs::default_provider(),
            RootCertStore::empty(),
        )
        .unwrap();
        let mut client =
            ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
        let mut flight = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut flight).unwrap();
        }
        let mut acceptor = Acceptor::default();
        let mut bytes = flight.as_slice();
        while !bytes.is_empty() {
            assert_ne!(acceptor.read_tls(&mut bytes).unwrap(), 0);
        }
        let hello = acceptor.accept().unwrap().unwrap();
        let groups = hello.client_hello().named_groups().unwrap();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        if policy == TlsPolicy::RequireHybrid {
            assert_eq!(groups.len(), 1);
        } else {
            assert!(groups.contains(&NamedGroup::X25519));
        }
    }

    let mut provider = aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() != NamedGroup::X25519MLKEM768);
    let error =
        super::tls_config(TlsPolicy::RequireHybrid, provider, RootCertStore::empty()).unwrap_err();
    assert_eq!(error, HttpsError::TlsConfiguration);
}

#[test]
fn trust_configuration_fails_closed_without_a_runtime() {
    let scope = Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        1,
        DirectoryUrl::new(TARGET, &limits()).unwrap(),
    );
    let policy = RoutingPolicy::new(scope);
    let empty = HttpsTransport::new(policy.clone(), NoLookup, &[]).unwrap_err();
    let invalid = HttpsTransport::new(policy, NoLookup, &[b"private-marker"]).unwrap_err();
    assert_eq!(empty, HttpsError::EmptyRoots);
    assert_eq!(invalid, HttpsError::InvalidRoot);
    for err in [empty, invalid] {
        assert!(err.source().is_none());
        assert!(!format!("{err:?} {err}").contains("private-marker"));
    }
}

#[test]
fn due_timers_poll_ready_and_pending_timers_can_be_dropped() {
    let clock = TokioClock::default();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        pin!(clock.sleep_until(Duration::ZERO))
            .poll(&mut cx)
            .is_ready()
    );
    assert!(
        pin!(clock.sleep_until(Duration::from_secs(60)))
            .poll(&mut cx)
            .is_ready()
    );
    run(async {
        let clock = TokioClock::new();
        let at = clock.now().checked_add(Duration::from_millis(2)).unwrap();
        clock.sleep_until(at).await;
        assert!(clock.now() >= at);
        assert!(pin!(clock.sleep_until(at)).poll(&mut cx).is_ready());
        assert!(
            pin!(clock.sleep_until(Duration::MAX))
                .poll(&mut cx)
                .is_pending()
        );
        assert!(
            pin!(clock.sleep_until(Duration::from_secs(60)))
                .poll(&mut cx)
                .is_pending()
        );
    });
}
