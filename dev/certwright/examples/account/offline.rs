//! One in-memory dialogue for the example. There are no sockets or DNS lookups.
//! The script checks sequence and purpose only. The independent mock verifies signatures.

use std::{
    collections::VecDeque,
    future::{pending, ready},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Clock, Dispatched, FramingPolicy, Method,
    Purpose, Received, RoutingPolicy, Transport,
};

// RFC 8555 §§7.1.1, 7.1.2 and 7.3. We exercise the missing orders compatibility rule.
const DIRECTORY: &[u8] = br#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/register",
    "newOrder":"https://ca.example/order","meta":{"termsOfService":"https://ca.example/terms"}
}"#;
const ACCOUNT: &[u8] = br#"{"status":"valid"}"#;
const URL: &str = "https://ca.example/account/1";

enum Reply {
    Nonce(&'static [u8]),
    Directory,
    Created,
    Found,
    Read,
}

pub(super) struct Script {
    routing: RoutingPolicy,
    replies: Mutex<VecDeque<Reply>>,
}

type Body = Option<&'static [u8]>;

impl Script {
    pub(super) fn new(routing: RoutingPolicy) -> Self {
        Self {
            routing,
            replies: Mutex::new(VecDeque::from([
                Reply::Directory,
                Reply::Nonce(b"AA"),
                Reply::Created,
                Reply::Nonce(b"AQ"),
                Reply::Found,
                Reply::Nonce(b"Ag"),
                Reply::Read,
            ])),
        }
    }

    fn respond(&self, request: Dispatched<'_>) -> AdapterResult<Received<Body>> {
        request.check()?;
        let reply = self
            .replies
            .lock()
            .map_err(|_| AdapterError::Failed)?
            .pop_front()
            .ok_or(AdapterError::PolicyDenied)?;
        let expected = match reply {
            Reply::Directory => (
                Method::Get,
                Purpose::Directory,
                "https://ca.example/directory",
            ),
            Reply::Nonce(_) => (Method::Head, Purpose::NewNonce, "https://ca.example/nonce"),
            Reply::Created | Reply::Found => (
                Method::Post,
                Purpose::NewAccount,
                "https://ca.example/register",
            ),
            Reply::Read => (Method::Post, Purpose::ReadAccount, URL),
        };
        let target = request.target().clone();
        if (request.method(), request.purpose(), target.as_str()) != expected {
            return Err(AdapterError::PolicyDenied);
        }
        // RFC 8555 §§6.5 and 7.2. Each HEAD issues a distinct nonce.
        if let Reply::Nonce(value) = reply {
            return request.respond(&target, 200, [("Replay-Nonce", value)], None);
        }
        let mut fields = vec![("Content-Type", b"application/json".as_slice())];
        if matches!(reply, Reply::Created | Reply::Found) {
            fields.push(("Location", URL.as_bytes()));
        }
        let bytes = if matches!(reply, Reply::Directory) {
            DIRECTORY
        } else {
            ACCOUNT
        };
        let length = bytes.len().to_string();
        fields.push(("Content-Length", length.as_bytes()));
        // The script loses the body only after the 201 head has been acknowledged.
        let (status, body) = if matches!(reply, Reply::Created) {
            (201, None)
        } else {
            (200, Some(bytes))
        };
        request.respond(&target, status, fields, body)
    }
}

impl Transport for Script {
    type Body = Body;

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, policy: &RoutingPolicy) -> bool {
        policy == &self.routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Body>>> + Send {
        ready(self.respond(request))
    }

    fn read(
        &self,
        body: Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        ready(match body {
            Some(data) if data.len() <= grant.max_bytes() => grant.finish(data.to_vec()),
            Some(_) => Err(AdapterError::InvalidResponse),
            None => Err(AdapterError::Failed),
        })
    }
}

pub(super) struct FrozenClock;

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
