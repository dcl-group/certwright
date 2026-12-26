//! Independent checks for mandatory JWS and request fields. RFC 8555 §§6.2–6.5,
//! 7.3–7.6, RFC 9773 §§4–5 and ACME Profiles draft 03 §4. No raw fields in diagnostics.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountKey, AdapterResult, AttemptId, AttemptSummary, AwsLcCrypto, AwsLcSigner, BodyBytes,
    BodyLimits, Crypto, Digest, DirectorySnapshot, Dispatched, Evidence, FramingPolicy, HttpsBody,
    HttpsTransport, Method, ObservationId, OrderObservation, OrderOrigin, Predecessor, Primary,
    Purpose, Receipt, Received, RoutingPolicy, Scope, Signature, Signer, Stage, Transport,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Case, Loopback, receipts::Handoff};

pub(super) struct CheckedSigner {
    pub(super) key: AwsLcSigner,
    pub(super) ledger: Arc<Mutex<Ledger>>,
}

impl Signer for CheckedSigner {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.key.public()
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        // RFC 7515 §5.1. Pair one signing operation with one exact POST, retaining
        // only a transient digest. An unsigned exchange must leave this slot empty.
        let digest = AwsLcCrypto.sha256(input)?;
        assert!(self.ledger.lock().unwrap().signed.replace(digest).is_none());
        self.key.sign(input).await
    }
}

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
    pub(super) directory: Option<DirectorySnapshot>,
    signed: Option<Digest>,
    pending: Vec<Handoff>,
    attempts: BTreeSet<AttemptId>,
    sent: BTreeMap<Purpose, usize>,
    settled: BTreeMap<Purpose, usize>,
    order: Option<OrderObservation>,
    predecessor: Option<Predecessor>,
    revoking: Option<Primary>,
    replacements: usize,
    echoes: BTreeMap<Purpose, usize>,
    verified: usize,
    committed: usize,
    revoked: usize,
    pending_members: usize,
    inspected_members: usize,
}

fn increment(map: &mut BTreeMap<Purpose, usize>, purpose: Purpose) {
    let count = map.entry(purpose).or_default();
    *count = count.checked_add(1).unwrap();
}

impl Ledger {
    pub(super) fn settle(
        &mut self,
        evidence: &Evidence,
        scope: &Scope,
        purpose: Purpose,
        stage: Stage,
    ) {
        assert!(evidence.binding_conflict.is_none() && !evidence.cancellation_requested);
        let [main, children @ ..] = evidence.attempts.as_slice() else {
            panic!("missing attempt")
        };
        assert!(main.parent.is_none() && evidence.decisive == Some(main.id));
        assert_eq!(main.purpose, purpose);
        if !children.is_empty() {
            let [nonce] = children else {
                panic!("unexpected auxiliary work")
            };
            assert_eq!(main.method, Method::Post);
            assert_eq!(nonce.parent, Some(main.id));
            assert_eq!(
                (nonce.purpose, nonce.method),
                (Purpose::NewNonce, Method::Head)
            );
        }
        // Allocation order is the reverse of handoff order when a nonce is needed.
        for row in &evidence.attempts {
            assert!(self.attempts.insert(row.id));
            let expected = if row.parent.is_none() {
                stage
            } else {
                Stage::Validated
            };
            self.pending.pop().unwrap().check(row, scope, expected);
            increment(&mut self.settled, row.purpose);
        }
        assert!(self.pending.is_empty() && self.signed.is_none());
        let observed = ObservationId::new(evidence.journal.unwrap(), main.id);
        if purpose == Purpose::NewOrder {
            let intent = main.issuance.order().unwrap().reference().intent();
            assert_eq!(intent.operation(), evidence.operation);
        }
        match purpose {
            Purpose::NewOrder | Purpose::ReadOrder | Purpose::Finalize => {
                self.order_receipt(main, observed);
            }
            Purpose::ReadAuthorization => {
                self.member_receipt(main, observed);
            }
            Purpose::Download if stage == Stage::Validated => {
                let primary = main.issuance.primary().unwrap();
                assert_eq!(primary.observed_by(), observed);
                assert_eq!(Some(primary.pem().len()), main.body_bytes);
            }
            _ => {}
        }
    }

    fn member_receipt(&mut self, row: &AttemptSummary, observed: ObservationId) {
        let Some(Receipt::Headers(head)) = &row.metadata else {
            panic!("missing authorization head")
        };
        let order = self.order.as_ref().unwrap();
        let facts = row.issuance.authorization().unwrap();
        assert_eq!(facts.creation(), order.reference().intent().creation());
        assert_eq!(facts.observed_by(), observed);
        assert_eq!(facts.observed_at(), head.observed_at());
        assert_eq!(facts.url(), head.target());
        assert!(order.details().authorizations().contains(facts.url()));
        if self.case.unwrap().id == 7 {
            let count = match order.details().status() {
                certwright::OrderStatus::Pending => {
                    assert_eq!(facts.status(), &certwright::AuthorizationStatus::Pending);
                    &mut self.pending_members
                }
                certwright::OrderStatus::Invalid => &mut self.inspected_members,
                _ => panic!("unexpected diagnostic parent"),
            };
            *count = count.checked_add(1).unwrap();
        }
    }

    fn order_receipt(&mut self, row: &AttemptSummary, observed: ObservationId) {
        let Some(Receipt::Headers(head)) = &row.metadata else {
            panic!("missing order head")
        };
        let order = row.issuance.order().unwrap();
        let reference = order.reference();
        let intent = reference.intent();
        assert_eq!(order.observed_by(), observed);
        assert_eq!(order.observed_at(), head.observed_at());
        assert_eq!(row.issuance.creation(), Some(intent.creation()));
        assert!(Some(intent.account().url().as_str()).eq(&self.kid.as_deref()));
        if row.purpose == Purpose::NewOrder {
            assert_eq!(order.origin(), OrderOrigin::Created);
            assert_eq!(intent.creation(), observed);
            assert!(head.info().location().eq(&Some(reference.url().as_str())));
        } else {
            let prior = self.order.as_ref().unwrap();
            assert_eq!(intent.creation(), prior.reference().intent().creation());
            assert_eq!(reference.url(), prior.reference().url());
            let origin = if row.purpose == Purpose::Finalize {
                OrderOrigin::Finalized
            } else {
                OrderOrigin::Read
            };
            assert_eq!(order.origin(), origin);
        }
        // RFC 9773 §5. Only a validated representation with the exact echo can
        // publish an order. Check that evidence for creation, each poll and finalization.
        if self.case.unwrap().id == 6 {
            let expected = self.predecessor.as_ref().unwrap();
            let prior = intent.predecessor().unwrap();
            assert!(
                prior.identifier() == expected.identifier() && prior.digest() == expected.digest()
            );
            assert!(prior.issuance() == expected.issuance() && prior.names() == expected.names());
            assert_eq!(prior.expires(), expected.expires());
            assert_eq!(prior.account().scope(), intent.account().scope());
            assert_eq!(prior.account().claim(), intent.account().claim());
            assert_eq!(prior.account().url(), intent.account().url());
            increment(&mut self.echoes, row.purpose);
        } else {
            assert!(intent.predecessor().is_none());
        }
        self.order = Some(order.clone());
    }

    pub(super) fn verified(&mut self, certificate: &Predecessor) {
        if self.case.unwrap().id == 5 {
            assert!(self.predecessor.replace(certificate.clone()).is_none());
        } else {
            assert_eq!(self.case.unwrap().id, 6);
            assert_ne!(
                self.predecessor.as_ref().unwrap().identifier(),
                certificate.identifier()
            );
        }
        self.verified = self.verified.checked_add(1).unwrap();
    }

    pub(super) fn commit_replacement(&mut self, original: &Primary) {
        assert_eq!(self.verified, 2);
        let prior = self.predecessor.as_ref().unwrap();
        assert!(prior.is_withdrawn());
        assert_eq!(prior.issuance(), original.budget().issuance());
        assert_eq!(
            prior.digest(),
            AwsLcCrypto.sha256(original.leaf_der()).unwrap()
        );
        assert!(self.revoking.replace(original.clone()).is_none());
        self.committed = self.committed.checked_add(1).unwrap();
    }

    pub(super) fn observed_revocation(&mut self) {
        assert!(self.revoking.take().is_some());
        self.revoked = self.revoked.checked_add(1).unwrap();
    }

    pub(super) fn verify(&self, cases: &[Case]) {
        assert_eq!(self.sent, self.settled);
        assert_eq!(self.attempts.len(), self.settled.values().sum::<usize>());
        assert!(self.pending.is_empty() && self.revoking.is_none());
        let count = |purpose| self.sent.get(&purpose).copied().unwrap_or_default();
        assert_eq!(count(Purpose::Directory), 1);
        assert_eq!(count(Purpose::NewAccount), 1);
        assert_eq!(count(Purpose::NewOrder), cases.len());
        let successes = cases.iter().filter(|case| !case.wrong).count();
        let triggers = cases
            .iter()
            .filter(|case| !case.reuse)
            .map(|case| if case.id == 7 { 1 } else { case.names.len() })
            .sum::<usize>();
        let diagnosis = cases.iter().any(|case| case.id == 7);
        assert_eq!(
            (self.pending_members, self.inspected_members),
            if diagnosis { (2, 3) } else { (0, 0) }
        );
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
        let renewal = usize::from(cases.iter().any(|case| case.id == 6));
        let gets = count(Purpose::RenewalInfo);
        let revocations = count(Purpose::RevokeCert);
        assert_eq!(
            (gets, self.replacements, revocations),
            (renewal, renewal, renewal)
        );
        assert_eq!((self.committed, self.revoked), (renewal, renewal));
        if renewal == 1 {
            assert_eq!(self.verified, 2);
            assert_eq!(self.echoes[&Purpose::NewOrder], 1);
            assert_eq!(self.echoes[&Purpose::Finalize], 1);
            assert!(self.echoes[&Purpose::ReadOrder] >= 2);
            println!(
                "{gets} unsigned ARI GET, {} replacement POST, {} checked echoes and {revocations} revocation POST",
                self.replacements,
                self.echoes.values().sum::<usize>()
            );
            println!(
                "{} independent certificate approvals, {} committed replacement and {} observed revocation",
                self.verified, self.committed, self.revoked
            );
        } else {
            assert!(self.echoes.is_empty() && self.verified == 0);
        }
    }

    fn check(&mut self, request: &Dispatched<'_>, port: u16) {
        request.check().unwrap();
        let target = request.target();
        assert!(target.host() == "localhost" && target.port() == port);
        let purpose = request.purpose();
        self.pending.push(Handoff::new(request));
        increment(&mut self.sent, purpose);
        let accept = match purpose {
            Purpose::Download => Some("application/pem-certificate-chain"),
            Purpose::RenewalInfo => Some("application/json"),
            _ => None,
        };
        assert_eq!(request.accept(), accept);
        match request.method() {
            Method::Head => {
                assert_eq!(purpose, Purpose::NewNonce);
                assert!(self.signed.is_none());
                assert!(request.payload().is_empty() && request.body_limit() == 0);
                assert_eq!(target, self.directory.as_ref().unwrap().data().new_nonce());
                return;
            }
            Method::Get => {
                assert!(self.signed.is_none());
                assert_eq!(request.payload().len(), 0);
                if purpose == Purpose::RenewalInfo {
                    // RFC 9773 §4.1. Preserve the advertised base and literal separator.
                    assert_eq!(self.case.unwrap().id, 5);
                    let base = self
                        .directory
                        .as_ref()
                        .unwrap()
                        .data()
                        .renewal_info()
                        .unwrap();
                    let id = self.predecessor.as_ref().unwrap().identifier();
                    assert!(
                        target
                            .as_str()
                            .eq(&format!("{}/{}", base.as_str(), id.as_str()))
                    );
                } else {
                    assert_eq!(purpose, Purpose::Directory);
                    assert_eq!(target, request.routing().scope().directory().target());
                }
                return;
            }
            Method::Post => {}
            _ => panic!("unexpected HTTP method"),
        }
        let signed: Value = serde_json::from_slice(request.payload()).unwrap();
        assert_eq!(signed.as_object().unwrap().len(), 3);
        let input = Zeroizing::new(format!(
            "{}.{}",
            signed["protected"].as_str().unwrap(),
            signed["payload"].as_str().unwrap()
        ));
        assert_eq!(
            self.signed.take(),
            Some(AwsLcCrypto.sha256(input.as_bytes()).unwrap())
        );
        let header: Value = serde_json::from_slice(&segment(&signed["protected"])).unwrap();
        assert_eq!(header.as_object().unwrap().len(), 4);
        assert!(header["url"] == target.as_str() && header["alg"] == "ES256");
        assert!(header["nonce"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(segment(&signed["signature"]).len(), 64);
        let payload = segment(&signed["payload"]);
        if purpose == Purpose::NewAccount {
            assert_eq!(
                target,
                self.directory.as_ref().unwrap().data().new_account()
            );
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
        self.check_payload(request, &payload);
    }

    fn check_payload(&mut self, request: &Dispatched<'_>, payload: &[u8]) {
        let case = self.case.unwrap();
        let directory = self.directory.as_ref().unwrap().data();
        let target = request.target();
        let purpose = request.purpose();
        match purpose {
            Purpose::NewOrder => {
                assert_eq!(target, directory.new_order());
                let ids = case
                    .names
                    .iter()
                    .map(|name| json!({"type":"dns","value":name}))
                    .collect::<Vec<_>>();
                let mut expected = json!({"identifiers":ids,"profile":case.profile});
                if case.id == 6 {
                    let prior = self.predecessor.as_ref().unwrap();
                    assert!(!prior.is_withdrawn());
                    expected["replaces"] = json!(prior.identifier().as_str());
                    self.replacements = self.replacements.checked_add(1).unwrap();
                }
                assert!(payload == serde_json::to_vec(&expected).unwrap());
            }
            Purpose::Acknowledge => {
                assert!(!case.reuse && payload == b"{}");
            }
            Purpose::Finalize => {
                assert!(!case.wrong);
                assert_eq!(target, self.order.as_ref().unwrap().details().finalize());
                let body: Value = serde_json::from_slice(payload).unwrap();
                assert_eq!(body.as_object().unwrap().len(), 1);
                assert!(segment(&body["csr"]).as_slice() == case.csr());
            }
            Purpose::RevokeCert => {
                // RFC 8555 §7.6, RFC 5280 §5.3.1. No embedded JWK or alternate leaf.
                assert_eq!(Some(target), directory.revoke_cert());
                let original = self.revoking.as_ref().unwrap();
                let body: Value = serde_json::from_slice(payload).unwrap();
                assert!(body.as_object().unwrap().len() == 2 && body["reason"] == 4);
                assert!(segment(&body["certificate"]).as_slice() == original.leaf_der());
                assert!(payload == serde_json::to_vec(&body).unwrap());
            }
            Purpose::ReadAuthorization | Purpose::ReadOrder | Purpose::Download => {
                assert_eq!(payload.len(), 0);
                let order = self.order.as_ref().unwrap();
                match purpose {
                    Purpose::ReadOrder => assert_eq!(target, order.reference().url()),
                    Purpose::Download => assert_eq!(Some(target), order.details().certificate()),
                    _ => assert!(order.details().authorizations().contains(target)),
                }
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
    fn tls_policy(&self) -> certwright::TlsPolicy {
        self.connector.tls_policy()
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
