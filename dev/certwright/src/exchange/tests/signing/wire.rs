//! An in-memory transport oracle for the RFC 8555 §6.2 request projection.
//! The TLS peer independently verifies real signatures.

use std::{
    collections::VecDeque,
    future::ready,
    sync::{Arc, Mutex},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;

use crate::{
    AdapterError, AdapterResult, BodyBytes, BodyLimits, Dispatched, FramingPolicy, Method, Purpose,
    Received, RoutingPolicy, Transport,
};

use super::{Log, Mark};

pub(super) struct Wire {
    pub(super) queue: Mutex<VecDeque<Reply>>,
    pub(super) log: Arc<Log>,
}

pub(super) struct Reply {
    pub(super) method: Method,
    pub(super) status: u16,
    pub(super) nonce: Option<&'static str>,
    pub(super) expected: Option<&'static str>,
    pub(super) inspect: Option<fn(&Value, &Value)>,
    pub(super) extra: &'static [(&'static str, &'static [u8])],
    pub(super) bytes: &'static [u8],
    pub(super) stored: bool,
    pub(super) lost: bool,
    pub(super) allowance: Option<usize>,
}

impl Reply {
    pub(super) fn head(status: u16, nonce: Option<&'static str>) -> Self {
        Self {
            method: Method::Head,
            status,
            nonce,
            expected: None,
            inspect: None,
            extra: &[],
            bytes: &[],
            stored: false,
            lost: false,
            allowance: None,
        }
    }

    pub(super) fn get(nonce: Option<&'static str>) -> Self {
        Self {
            method: Method::Get,
            ..Self::head(204, nonce)
        }
    }

    pub(super) fn success(expected: &'static str, nonce: Option<&'static str>) -> Self {
        Self {
            method: Method::Post,
            expected: Some(expected),
            bytes: b"{}",
            ..Self::head(200, nonce)
        }
    }

    pub(super) fn rejection(expected: &'static str, nonce: Option<&'static str>) -> Self {
        // RFC 8555 §6.5 and design §5.2.
        Self {
            status: 400,
            bytes: br#"{"type":"urn:ietf:params:acme:error:badNonce"}"#,
            ..Self::success(expected, nonce)
        }
    }
}

fn segment(value: &Value) -> Vec<u8> {
    let encoded = value.as_str().unwrap();
    let mut buffer = vec![0; encoded.len()];
    let len = Base64UrlUnpadded::decode(encoded, &mut buffer)
        .unwrap()
        .len();
    buffer.truncate(len);
    buffer
}

fn verify_envelope(request: &Dispatched<'_>, expected: &str, inspect: Option<fn(&Value, &Value)>) {
    let envelope: Value = serde_json::from_slice(request.payload()).unwrap();
    let header: Value = serde_json::from_slice(&segment(&envelope["protected"])).unwrap();
    assert_eq!(envelope.as_object().unwrap().len(), 3);
    assert_eq!(header.as_object().unwrap().len(), 4);
    assert!(header["nonce"].eq(expected));
    assert!(header["url"].eq(request.target().as_str()));
    assert!(header["alg"].eq("ES256"));
    assert_eq!(segment(&envelope["signature"]).len(), 64);
    if request.purpose() == Purpose::NewAccount {
        assert!(header.get("kid").is_none());
        let key: Value = serde_json::from_str(super::JWK).unwrap();
        assert!(header["jwk"].eq(&key));
    } else {
        assert!(header.get("jwk").is_none());
        assert!(header["kid"].eq("https://ca.example/id"));
    }
    if matches!(
        request.purpose(),
        Purpose::ReadAccount
            | Purpose::ReadOrder
            | Purpose::ReadAuthorization
            | Purpose::ReadChallenge
            | Purpose::Download
            | Purpose::ListOrders
    ) {
        // RFC 8555 §6.3. The protected payload segment of a read must be empty.
        assert_eq!(envelope["payload"].as_str(), Some(""));
        return;
    }
    if request.purpose() == Purpose::Acknowledge {
        // RFC 8555 §7.5.1. The literal two-byte JSON object distinguishes this from a read.
        assert_eq!(segment(&envelope["payload"]), b"{}");
    }
    let payload: Value = serde_json::from_slice(&segment(&envelope["payload"])).unwrap();
    assert!(payload.is_object());
    if let Some(check) = inspect {
        check(&envelope, &payload);
    }
}

impl Transport for Wire {
    type Body = Reply;
    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }
    fn supports(&self, _: &RoutingPolicy) -> bool {
        true
    }

    fn preflight(&self) -> AdapterResult<()> {
        // Arm a one-shot clock boundary only after the parent and its HEAD were charged.
        if self.log.count(Mark::Debit) == 2
            && self.log.count(Mark::Sign) == 1
            && let Some(action) = self.log.at_handoff.lock().unwrap().take()
        {
            *self.log.control.next_sample.lock().unwrap() = Some(action);
        }
        Ok(())
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Reply>>> + Send {
        if request.method() == Method::Post {
            self.log
                .signed_starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let reply = self
            .queue
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected exchange");
        assert_eq!(request.method(), reply.method);
        if request.method() == Method::Post
            && let Some(action) = self.log.start_check.lock().unwrap().take()
        {
            *self.log.control.next_sample.lock().unwrap() = Some(action);
            let error = request.check().unwrap_err();
            assert_eq!(error, AdapterError::PolicyDenied);
            return ready(Err(error));
        }
        assert!(request.check().is_ok());
        if let Some(grant) = reply.allowance {
            assert_eq!(request.body_limit(), grant);
        }
        if request.purpose() == Purpose::Download {
            assert_eq!(request.accept(), Some(crate::protocol::PEM_CHAIN));
        } else {
            assert_eq!(request.accept(), None);
        }
        if let Some(expected) = reply.expected {
            verify_envelope(&request, expected, reply.inspect);
            if let Some((cap, allowance)) = self.log.response_budget {
                assert_eq!(request.body_limit(), cap.min(allowance).min(1_024));
            }
            self.log.note(Mark::Write).unwrap();
        } else if request.purpose() == Purpose::Directory {
            // RFC 8555 §7.1.1. A separate refresh can race a signed terms challenge.
            assert_eq!(request.method(), Method::Get);
            assert_eq!(request.payload().len(), 0);
            assert_eq!(request.body_limit(), 65_536);
        } else {
            assert_eq!(request.purpose(), Purpose::NewNonce);
            assert_eq!(request.payload().len(), 0);
            let budget = if request.method() == Method::Head {
                0
            } else {
                65_536
            };
            assert_eq!(request.body_limit(), reply.allowance.unwrap_or(budget));
        }
        if let Some((method, when)) = self.log.wire_deadline
            && method == reply.method
        {
            self.log.control.advance_to(when);
            return ready(Err(AdapterError::Deadline));
        }
        let mut fields = reply.extra.to_vec();
        if let Some(value) = reply.nonce {
            fields.push(("replay-nonce", value.as_bytes()));
        }
        if !reply.stored {
            fields.push(("cache-control", b"private, no-store"));
        }
        if !reply.bytes.is_empty() {
            let media: &[u8] = if reply.status >= 400 {
                b"application/problem+json"
            } else if request.purpose() == Purpose::Download {
                crate::protocol::PEM_CHAIN.as_bytes()
            } else {
                b"application/json"
            };
            fields.push(("content-type", media));
        }
        let target = request.target().clone();
        ready(request.respond(&target, reply.status, fields, reply))
    }

    fn read(
        &self,
        body: Reply,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        assert_ne!(body.method, Method::Head);
        assert_ne!(body.status, 204);
        if let Some((cap, allowance)) = self.log.response_budget {
            assert_eq!(limits.max_bytes(), cap.min(allowance).min(1_024));
        }
        self.log.note(Mark::Body).unwrap();
        ready(if body.lost {
            Err(AdapterError::Failed)
        } else {
            limits.finish(body.bytes.to_vec())
        })
    }
}
