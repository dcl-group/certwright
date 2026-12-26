//! Shared in-memory adapters for the minimal, scheduler and MTC examples.
//! No sockets, DNS, background tasks or implicit trust roots.

use std::{
    error::Error,
    future::pending,
    pin::pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    Client, Clock, CorrelationToken, DirectoryUrl, Limits, NeverCancel, OperationContext,
    OperationId, ProviderId, RoutingPolicy, Scope, VolatileObserver,
};

pub(super) type Result<T> = std::result::Result<T, Box<dyn Error>>;

mod peer;
use peer::DIRECTORY;
pub(super) use peer::{Script, Step};

pub(super) fn routes(limits: &Limits) -> Result<RoutingPolicy> {
    let directory = DirectoryUrl::new(DIRECTORY, limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
    Ok(RoutingPolicy::new(scope))
}

// These local adapters must complete synchronously. A real application awaits the operation.
pub(super) fn run(work: impl Future<Output = Result<()>>) -> Result<()> {
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err("offline adapter unexpectedly suspended".into()),
    }
}

// The fixed IDs are unique only in each isolated run. A service assigns durable IDs.
pub(super) fn operation<'a, K: Send + Sync>(
    client: &'a Client<Script, VolatileObserver, DemoClock, K>,
    tag: &'a CorrelationToken,
    id: u8,
    attempt_limit: u32,
) -> Result<OperationContext<'a>> {
    Ok(OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16])?,
        correlation: tag,
        deadline: client.deadline_after(Duration::from_secs(10))?,
        cancellation: &NeverCancel,
        attempt_limit,
        commit_timeout: Duration::from_secs(1),
    })
}

pub(super) fn after(start: SystemTime, delay: Duration) -> Result<SystemTime> {
    start
        .checked_add(delay)
        .ok_or_else(|| "time overflow".into())
}

// RFC 4648 §5. Only fixed-size, public inputs from the synthetic issuance vectors.
pub(super) fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    let decoded = Base64UrlUnpadded::decode(text, &mut bytes).map_err(|_| "invalid fixture")?;
    Ok(decoded.try_into()?)
}

// Advance only between completed calls. During an exchange this clock is frozen.
// A production clock must register and wake concurrent sleepers.
#[derive(Clone)]
pub(super) struct DemoClock(Arc<Mutex<SystemTime>>);

impl DemoClock {
    pub(super) fn new() -> Result<Self> {
        // 2026-12-20T00:00:00Z, within the synthetic certificates' validity.
        let start = after(UNIX_EPOCH, Duration::from_hours(499_368))?;
        Ok(Self(Arc::new(Mutex::new(start))))
    }

    pub(super) fn advance_to(&self, at: SystemTime) -> Result<()> {
        let mut current = self.0.lock().map_err(|_| "clock unavailable")?;
        at.duration_since(*current)?;
        *current = at;
        Ok(())
    }
}

impl Clock for DemoClock {
    fn utc(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.utc().duration_since(UNIX_EPOCH).unwrap_or_default()
    }

    async fn sleep_until(&self, at: Duration) {
        if at > self.now() {
            pending::<()>().await;
        }
    }
}
