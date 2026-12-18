//! Run one unsigned discovery with no socket, runtime, signing key or persistent store.
//!
//! The injected peer and frozen clock are only for this offline example. A network adapter
//! must enforce the approved addresses and TLS policy. Its clock must wake due sleepers.

use std::{
    error::Error,
    future::{pending, ready},
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Client, Clock, CorrelationToken,
    DirectoryUrl, Dispatched, FramingPolicy, JournalId, Limits, Method, NeverCancel,
    OperationContext, OperationId, ProductVersion, ProviderId, Purpose, Received, RoutingPolicy,
    Scope, Transport, TransportIdentity, VolatileObserver,
};

const DIRECTORY: &[u8] = br#"{
    "newNonce": "https://ca.example/nonce",
    "newAccount": "https://ca.example/account",
    "newOrder": "https://ca.example/order"
}"#;

struct OfflinePeer(RoutingPolicy);

impl OfflinePeer {
    fn response(&self, request: Dispatched<'_>) -> AdapterResult<Received<&'static [u8]>> {
        request.check()?;
        let expected = self.0.scope().directory().target();
        if request.target() != expected
            || request.method() != Method::Get
            || request.purpose() != Purpose::Directory
        {
            return Err(AdapterError::PolicyDenied);
        }
        let length = DIRECTORY.len().to_string();
        request.respond(
            expected,
            200,
            [
                ("Content-Type", b"application/json".as_slice()),
                ("Content-Length", length.as_bytes()),
            ],
            DIRECTORY,
        )
    }
}

impl Transport for OfflinePeer {
    type Body = &'static [u8];

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        &self.0 == routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        ready(self.response(request))
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        if body.len() > grant.max_bytes() {
            return ready(Err(AdapterError::InvalidResponse));
        }
        ready(grant.finish(body.to_vec()))
    }
}

struct FrozenClock;

impl Clock for FrozenClock {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    async fn sleep_until(&self, at: Duration) {
        if !at.is_zero() {
            pending::<()>().await;
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, Duration::from_secs(5))?;
    let directory = DirectoryUrl::new("https://ca.example/directory", &limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
    let routing = RoutingPolicy::new(scope.clone());
    let observer = VolatileObserver::new(JournalId::new([2; 16])?, scope);
    let identity = TransportIdentity::new(ProductVersion::new("offline/1")?, None);
    let client = Client::new(
        OfflinePeer(routing.clone()),
        observer,
        FrozenClock,
        limits,
        routing,
        identity,
    );
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([3; 16])?,
        correlation: &CorrelationToken::new("directory-demo")?,
        deadline: client.deadline_after(Duration::from_secs(10))?,
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: second,
    };

    // The local peer completes synchronously. In an asynchronous application, use .await.
    let mut fetch = pin!(client.directory(&op, client.scope().directory()));
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(result) = fetch.as_mut().poll(&mut context) else {
        return Err("the offline example unexpectedly blocked".into());
    };
    let discovery = result?;
    let cached = client
        .cached_directory()?
        .ok_or("directory was not cached")?;
    let attempt = discovery.evidence.decisive_attempt().ok_or("no attempt")?;
    if discovery.value.endpoint_revision() != 1
        || cached.endpoint_revision() != discovery.value.endpoint_revision()
        || discovery.evidence.attempts.len() != 1
        || !attempt.dispatched()
        || !attempt.headers_recorded
        || !attempt.settled
        || attempt.body_bytes != Some(DIRECTORY.len())
    {
        return Err("unexpected directory evidence".into());
    }
    Ok(())
}
