//! Independent checks for mandatory JWS and request fields. RFC 8555 §§6.2–6.5,
//! 7.3, 7.4 and 7.5.1 and ACME Profiles draft 03 §4. No raw fields in diagnostics.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AdapterResult, BodyBytes, BodyLimits, Dispatched, FramingPolicy, HttpsBody, HttpsTransport,
    Method, Purpose, Received, RoutingPolicy, Transport,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Case, Loopback};

fn segment(value: &Value) -> Zeroizing<Vec<u8>> {
    let source = value.as_str().unwrap();
    let mut buffer = Zeroizing::new(vec![0; source.len()]);
    let n = Base64UrlUnpadded::decode(source, &mut buffer)
        .unwrap()
        .len();
    buffer.truncate(n);
    buffer
}

#[derive(Default)]
pub(super) struct Ledger {
    pub(super) kid: Option<String>,
    pub(super) case: Option<Case>,
    sent: BTreeMap<Purpose, usize>,
    settled: BTreeMap<Purpose, usize>,
}

fn increment(map: &mut BTreeMap<Purpose, usize>, purpose: Purpose) {
    let count = map.entry(purpose).or_default();
    *count = count.checked_add(1).unwrap();
}

impl Ledger {
    pub(super) fn settle(&mut self, purpose: Purpose) {
        increment(&mut self.settled, purpose);
    }

    pub(super) fn verify(&self, cases: &[Case]) {
        assert_eq!(self.sent, self.settled);
        let count = |purpose| self.sent.get(&purpose).copied().unwrap_or_default();
        assert_eq!(count(Purpose::NewAccount), 1);
        assert_eq!(count(Purpose::NewOrder), cases.len());
        let successes = cases.iter().filter(|case| !case.wrong).count();
        let triggers = cases
            .iter()
            .filter(|case| !case.reuse)
            .map(|case| case.names.len())
            .sum::<usize>();
        assert_eq!(count(Purpose::Acknowledge), triggers);
        assert_eq!(count(Purpose::Finalize), successes);
        let control = usize::from(cases.iter().any(|case| case.id == 1));
        assert_eq!(
            count(Purpose::Download),
            successes.checked_add(control).unwrap()
        );
        println!(
            "{} settled exchanges, {triggers} triggers and {successes} primary downloads",
            self.sent.values().sum::<usize>()
        );
    }

    fn check(&mut self, request: &Dispatched<'_>, port: u16) {
        request.check().unwrap();
        let target = request.target();
        assert!(target.host() == "localhost" && target.port() == port);
        let purpose = request.purpose();
        increment(&mut self.sent, purpose);
        if purpose == Purpose::Download {
            assert_eq!(request.accept(), Some("application/pem-certificate-chain"));
        } else {
            assert_eq!(request.accept(), None);
        }
        match request.method() {
            Method::Head => {
                assert_eq!(purpose, Purpose::NewNonce);
                return;
            }
            Method::Get => {
                assert_eq!(purpose, Purpose::Directory);
                return;
            }
            Method::Post => {}
            _ => panic!("unexpected HTTP method"),
        }
        let signed: Value = serde_json::from_slice(request.payload()).unwrap();
        assert_eq!(signed.as_object().unwrap().len(), 3);
        let header: Value = serde_json::from_slice(&segment(&signed["protected"])).unwrap();
        assert_eq!(header.as_object().unwrap().len(), 4);
        assert!(header["url"] == target.as_str() && header["alg"] == "ES256");
        assert!(header["nonce"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(segment(&signed["signature"]).len(), 64);
        let payload = segment(&signed["payload"]);
        if purpose == Purpose::NewAccount {
            assert!(header.get("kid").is_none() && header["jwk"]["crv"] == "P-256");
            let body: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(body["termsOfServiceAgreed"], true);
            if port == 14001 {
                assert_eq!(body.as_object().unwrap().len(), 2);
                let inner = &body["externalAccountBinding"];
                assert_eq!(inner.as_object().unwrap().len(), 3);
                let protected: Value =
                    serde_json::from_slice(&segment(&inner["protected"])).unwrap();
                assert!(
                    protected
                        .eq(&json!({"alg":"HS256","kid":"fixture-only","url":target.as_str()}))
                );
                let public: Value = serde_json::from_slice(&segment(&inner["payload"])).unwrap();
                assert!(public.eq(&header["jwk"]));
                assert_eq!(segment(&inner["signature"]).len(), 32);
            } else {
                assert_eq!(body.as_object().unwrap().len(), 1);
            }
            return;
        }
        assert!(
            header.get("jwk").is_none()
                && header["kid"].as_str() == self.kid.as_deref()
                && self.kid.is_some()
        );
        let case = self.case.unwrap();
        match purpose {
            Purpose::NewOrder => {
                let body: Value = serde_json::from_slice(&payload).unwrap();
                let ids = case
                    .names
                    .iter()
                    .map(|name| json!({"type":"dns","value":name}))
                    .collect::<Vec<_>>();
                assert!(body.eq(&json!({"identifiers":ids,"profile":case.profile})));
            }
            Purpose::Acknowledge => {
                assert!(!case.reuse && payload.as_slice() == b"{}");
            }
            Purpose::Finalize => {
                assert!(!case.wrong);
                let body: Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(body.as_object().unwrap().len(), 1);
                assert!(segment(&body["csr"]).as_slice() == case.csr());
            }
            Purpose::ReadAuthorization | Purpose::ReadOrder | Purpose::Download => {
                assert_eq!(payload.len(), 0);
            }
            _ => panic!("unexpected signed purpose"),
        }
    }
}

pub(super) struct Peer {
    pub(super) connector: HttpsTransport<Loopback>,
    pub(super) port: u16,
    pub(super) ledger: Arc<Mutex<Ledger>>,
}

impl Transport for Peer {
    type Body = HttpsBody;
    fn supports(&self, policy: &RoutingPolicy) -> bool {
        self.connector.supports(policy)
    }
    fn framing_policy(&self) -> FramingPolicy {
        self.connector.framing_policy()
    }
    fn preflight(&self) -> AdapterResult<()> {
        self.connector.preflight()
    }
    async fn start(&self, request: Dispatched<'_>) -> AdapterResult<Received<Self::Body>> {
        self.ledger.lock().unwrap().check(&request, self.port);
        self.connector.start(request).await
    }
    async fn read(&self, body: Self::Body, grant: BodyLimits) -> AdapterResult<BodyBytes> {
        self.connector.read(body, grant).await
    }
}
