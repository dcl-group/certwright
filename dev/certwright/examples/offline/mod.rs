//! Shared in-memory adapters for the minimal and scheduler examples.
//! No sockets, DNS, background tasks or implicit trust roots.

use std::{
    collections::VecDeque,
    error::Error,
    future::{pending, ready},
    pin::pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Client, Clock, CorrelationToken,
    DirectoryUrl, Dispatched, FramingPolicy, Limits, Method, NeverCancel, OperationContext,
    OperationId, ProviderId, Purpose, Received, RoutingPolicy, Scope, Transport, VolatileObserver,
};

pub(super) type Result<T> = std::result::Result<T, Box<dyn Error>>;

// RFC 8555 §7.1.1 and RFC 9773 §3. Only this in-memory peer sees the URLs.
const DIRECTORY: &str = "https://ca.example/directory";
const DISCOVERY: &str = r#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/register",
    "newOrder":"https://ca.example/order","renewalInfo":"https://ca.example/renewal",
    "meta":{"termsOfService":"https://ca.example/terms"}
}"#;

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

pub(super) struct Step {
    purpose: Purpose,
    target: &'static str,
    status: u16,
    body: Vec<u8>,
    fields: Vec<(&'static str, &'static [u8])>,
}

impl Step {
    pub(super) fn new(
        purpose: Purpose,
        target: &'static str,
        status: u16,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            purpose,
            target,
            status,
            body: body.into(),
            fields: Vec::new(),
        }
    }

    pub(super) fn field(mut self, name: &'static str, value: &'static str) -> Self {
        self.fields.push((name, value.as_bytes()));
        self
    }
}

pub(super) struct Script {
    routing: RoutingPolicy,
    steps: Mutex<VecDeque<Step>>,
}

impl Script {
    pub(super) fn new(routing: &RoutingPolicy, steps: impl Into<VecDeque<Step>>) -> Self {
        let mut steps = steps.into();
        steps.push_front(Step::new(Purpose::Directory, DIRECTORY, 200, DISCOVERY));
        Self {
            routing: routing.clone(),
            steps: Mutex::new(steps),
        }
    }

    fn respond(&self, request: Dispatched<'_>) -> AdapterResult<Received<Vec<u8>>> {
        request.check()?;
        let step = self
            .steps
            .lock()
            .map_err(|_| AdapterError::Failed)?
            .pop_front()
            .ok_or(AdapterError::PolicyDenied)?;
        // RFC 8555 §§6.2–6.3, 7.2, 7.4.2 and RFC 9773 §4.1.
        let (method, accept) = match step.purpose {
            Purpose::Directory => (Method::Get, None),
            Purpose::RenewalInfo => (Method::Get, Some("application/json")),
            Purpose::NewNonce => (Method::Head, None),
            Purpose::Download => (Method::Post, Some("application/pem-certificate-chain")),
            _ => (Method::Post, None),
        };
        let target = request.target().clone();
        let has_body = !request.payload().is_empty();
        if (
            request.method(),
            request.purpose(),
            target.as_str(),
            request.accept(),
        ) != (method, step.purpose, step.target, accept)
            || has_body != (method == Method::Post)
        {
            return Err(AdapterError::PolicyDenied);
        }

        let length = step.body.len().to_string();
        let mut fields: Vec<(&str, &[u8])> = step.fields;
        if method != Method::Head {
            // RFC 8555 §6.7 and §7.4.2. The script has one error format.
            let media = match step.purpose {
                _ if step.status >= 400 => "application/problem+json",
                Purpose::Download => "application/pem-certificate-chain",
                _ => "application/json",
            };
            fields.push(("Content-Type", media.as_bytes()));
            fields.push(("Content-Length", length.as_bytes()));
        }
        request.respond(&target, step.status, fields, step.body)
    }
}

impl Transport for Script {
    type Body = Vec<u8>;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        policy == &self.routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        ready(self.respond(request))
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        ready(if body.len() <= grant.max_bytes() {
            grant.finish(body)
        } else {
            Err(AdapterError::InvalidResponse)
        })
    }
}
