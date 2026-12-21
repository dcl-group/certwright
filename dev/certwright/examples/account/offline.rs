//! Two in-memory dialogues. There are no sockets or DNS lookups.
//! The script checks the exchanges. The independent mock verifies signatures and payloads.

use std::{
    future::{pending, ready},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, SystemTime},
};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Certainty, Clock, Dispatched, Evidence,
    FramingPolicy, Method, Purpose, Received, RoutingPolicy, Transport,
};

// RFC 8555 §§7.1.1, 7.1.2 and 7.3.4. We exercise the missing orders compatibility rule.
const DIRECTORY: &[u8] = br#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/register",
    "newOrder":"https://ca.example/order","meta":{"termsOfService":"https://ca.example/terms"}
}"#;
const EAB_DIRECTORY: &[u8] = br#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/register",
    "newOrder":"https://ca.example/order",
    "meta":{"termsOfService":"https://ca.example/terms","externalAccountRequired":true}
}"#;
const ACCOUNT: &[u8] = br#"{"status":"valid","contact":["mailto:ops@example.org"]}"#;
const OMITTED: &[u8] = br#"{"status":"valid"}"#;
const URL: &str = "https://ca.example/account/1";
// RFC 8555 §§6.7 and 7.3.1. Only the second problem establishes absence at lookup.
const FORBIDDEN: &[u8] = br#"{"type":"urn:ietf:params:acme:error:unauthorized","status":403}"#;
const ABSENT: &[u8] = br#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","status":400}"#;

#[derive(Clone, Copy)]
pub(super) enum Scenario {
    LostBody,
    Refusal,
}

#[derive(Clone, Copy)]
enum Reply {
    Nonce,
    Directory(&'static [u8]),
    Created,
    Found,
    Read(&'static [u8]),
    Clear,
    Forbidden,
    Absent,
}

#[derive(Clone)]
pub(super) struct Script {
    routing: RoutingPolicy,
    replies: &'static [(Reply, Option<&'static str>)],
    calls: Arc<AtomicUsize>,
}

type Body = Option<&'static [u8]>;

impl Script {
    pub(super) fn new(routing: RoutingPolicy, scenario: Scenario) -> Self {
        use Reply::{Absent, Clear, Created, Directory, Forbidden, Found, Nonce, Read};
        // RFC 8555 §§6.5 and 7.2. The client discards nonces from incomplete or error
        // responses. The first KID read also starts with a separate nonce pool.
        let replies: &[(Reply, Option<&str>)] = match scenario {
            Scenario::LostBody => &[
                (Directory(DIRECTORY), None),
                (Nonce, Some("AA")),
                (Created, Some("AQ")),
                (Nonce, Some("Ag")),
                (Found, Some("Aw")),
                (Nonce, Some("BA")),
                (Read(ACCOUNT), Some("BQ")),
                (Clear, Some("Bg")),
                (Read(OMITTED), Some("Bw")),
            ],
            Scenario::Refusal => &[
                (Directory(EAB_DIRECTORY), None),
                (Nonce, Some("AA")),
                (Forbidden, Some("AQ")),
                (Nonce, Some("Ag")),
                (Absent, Some("Aw")),
            ],
        };
        Self {
            routing,
            replies,
            calls: Arc::default(),
        }
    }

    // Both JWK operations use newAccount. Only registration owns a pin (design §6.2).
    pub(super) fn finish(&self, write: &Evidence, read: &Evidence) -> super::Result<()> {
        if self.calls.load(Relaxed) != self.replies.len() || write.operation == read.operation {
            return Err("unexpected exchange count or reused operation".into());
        }
        let mutation = write.decisive_attempt().ok_or("missing mutation")?;
        let follow_up = read.decisive_attempt().ok_or("missing reconciliation")?;
        let expected = match mutation.purpose {
            Purpose::UpdateContacts => Purpose::ReadAccount,
            Purpose::NewAccount => {
                let pin = mutation.pin.as_ref().ok_or("missing registration pin")?;
                if pin.id.is_none() || pin.released.is_some() {
                    return Err("lost the pending reservation".into());
                }
                Purpose::NewAccount
            }
            _ => return Err("unexpected mutation".into()),
        };
        if mutation.effect != Certainty::Unknown
            || follow_up.purpose != expected
            || follow_up.effect != Certainty::NotApplicable
            || follow_up.pin.is_some()
        {
            return Err("unexpected recovery history".into());
        }
        Ok(())
    }

    fn respond(&self, request: Dispatched<'_>) -> AdapterResult<Received<Body>> {
        request.check()?;
        let index = self.calls.fetch_add(1, Relaxed);
        let (reply, nonce) = *self.replies.get(index).ok_or(AdapterError::PolicyDenied)?;
        let expected = match reply {
            Reply::Directory(_) => (
                Method::Get,
                Purpose::Directory,
                "https://ca.example/directory",
            ),
            Reply::Nonce => (Method::Head, Purpose::NewNonce, "https://ca.example/nonce"),
            Reply::Created | Reply::Found | Reply::Forbidden | Reply::Absent => (
                Method::Post,
                Purpose::NewAccount,
                "https://ca.example/register",
            ),
            Reply::Read(_) => (Method::Post, Purpose::ReadAccount, URL),
            Reply::Clear => (Method::Post, Purpose::UpdateContacts, URL),
        };
        let target = request.target().clone();
        let has_body = !request.payload().is_empty();
        if (request.method(), request.purpose(), target.as_str()) != expected
            || has_body != (request.method() == Method::Post)
        {
            return Err(AdapterError::PolicyDenied);
        }
        // RFC 8555 §§6.5, 6.7, 7.2 and 7.3.
        let mut fields = Vec::new();
        if let Some(value) = nonce {
            fields.push(("Replay-Nonce", value.as_bytes()));
        }
        let (status, bytes) = match reply {
            Reply::Nonce => {
                fields.push(("Cache-Control", b"no-store"));
                return request.respond(&target, 200, fields, None);
            }
            Reply::Directory(body) | Reply::Read(body) => (200, body),
            Reply::Created => (201, ACCOUNT),
            Reply::Found => (200, ACCOUNT),
            Reply::Clear => (200, OMITTED),
            Reply::Forbidden => (403, FORBIDDEN),
            Reply::Absent => (400, ABSENT),
        };
        let media = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        fields.push(("Content-Type", media.as_bytes()));
        if matches!(reply, Reply::Created | Reply::Found) {
            fields.push(("Location", URL.as_bytes()));
        }
        let length = bytes.len().to_string();
        fields.push(("Content-Length", length.as_bytes()));
        // The script loses the body only after the 201 head has been acknowledged.
        let body = (status != 201).then_some(bytes);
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
