//! A fixed in-memory HTTPS dialogue with no network access.
use std::{collections::VecDeque, future::ready, sync::Mutex};

use certwright::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Dispatched, FramingPolicy, Method, Purpose,
    Received, RoutingPolicy, Transport,
};

// RFC 8555 §7.1.1 and RFC 9773 §3. Only this in-memory peer sees the URLs.
pub(super) const DIRECTORY: &str = "https://ca.example/directory";
const DISCOVERY: &str = r#"{
    "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/register",
    "newOrder":"https://ca.example/order","revokeCert":"https://ca.example/revoke","renewalInfo":"https://ca.example/renewal",
    "meta":{"termsOfService":"https://ca.example/terms","profiles":{"offline":"https://ca.example/profile"}}
}"#;

pub(crate) struct Step {
    pub(crate) accept: Option<&'static str>,
    purpose: Purpose,
    target: &'static str,
    status: u16,
    body: Vec<u8>,
    fields: Vec<(&'static str, &'static [u8])>,
}

impl Step {
    pub(crate) fn new(
        purpose: Purpose,
        target: &'static str,
        status: u16,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            accept: match purpose {
                Purpose::RenewalInfo => Some("application/json"),
                Purpose::Download => Some("application/pem-certificate-chain"),
                _ => None,
            },
            purpose,
            target,
            status,
            body: body.into(),
            fields: Vec::new(),
        }
    }

    pub(crate) fn field(mut self, name: &'static str, value: &'static str) -> Self {
        self.fields.push((name, value.as_bytes()));
        self
    }
}

pub(crate) struct Script {
    routing: RoutingPolicy,
    steps: Mutex<VecDeque<Step>>,
}

impl Script {
    pub(crate) fn new(routing: &RoutingPolicy, steps: impl Into<VecDeque<Step>>) -> Self {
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
        let method = match step.purpose {
            Purpose::Directory | Purpose::RenewalInfo => Method::Get,
            Purpose::NewNonce => Method::Head,
            _ => Method::Post,
        };
        let target = request.target().clone();
        let has_body = !request.payload().is_empty();
        if (
            request.method(),
            request.purpose(),
            target.as_str(),
            request.accept(),
        ) != (method, step.purpose, step.target, step.accept)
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
            if !fields
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
            {
                fields.push(("Content-Type", media.as_bytes()));
            }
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
