//! The peer independently decodes and verifies signed requests. Both ends use AWS-LC.
//! The test runner adds only this test module in a disposable copy. No public raw POST API.

use std::{
    collections::HashSet,
    future::{poll_fn, ready},
    net::{IpAddr, Ipv4Addr},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use aws_lc_rs::{
    hmac::{self, HMAC_SHA256},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright_mock::{Barrier, MockServer, Outcome as PeerResult, Step, TlsVersion};
use tokio::runtime::Builder;
use zeroize::Zeroizing;

use crate::{
    AccountClaim, AccountId, AccountIdentity, AccountOrigin, AccountRole, AdapterResult,
    AwsLcCrypto, AwsLcSigner, BodyBytes, BodyLimits, Certainty, Client, CorrelationToken,
    DirectorySnapshot, DirectoryUrl, Dispatched, EabHandle, Evidence, ExternalAssociation,
    FailureKind, FramingPolicy, HttpsBody, HttpsTransport, IsolatedRegistry, Limits, Method,
    NeverCancel, OperationContext, OperationId, PendingAccount, ProductVersion, ProviderId,
    Purpose, Received, Registration as Enrollment, Registry, RegistryId, ReleaseKind,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Signer, Target, TokioClock, Transport,
    TransportIdentity,
    exchange::signed::{self, Access, Request},
};

use super::{Journal, Log, Mark, delay, journal_id, registration_with_eab};

const WAIT: Duration = Duration::from_secs(30);
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const ACCOUNT: &str = "/register?x=%2f&x=%2F";
const NONCE: &str = "/nonce";
const EXTERNAL: &str = "synthetic-01";
const REGISTERED: &[u8] = br#"{"status":"valid"}"#;

// The test's HTTPS authority is localhost with explicit roots and a fixed loopback address.
struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        assert!(name.eq_ignore_ascii_case("localhost"));
        ready(ResolvedAddresses::complete([IP], limits))
    }
}

type Host<T = HttpsTransport<Loopback>> = Client<T, Journal, TokioClock, AwsLcCrypto>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Retry,
    LastAccepted,
    Exhausted,
    Budget,
    Volatile,
    Lost,
}

impl Mode {
    fn refusals(self) -> usize {
        match self {
            Self::Retry | Self::Volatile => 1,
            Self::LastAccepted => 5,
            Self::Exhausted => 6,
            Self::Budget => 2,
            Self::Lost => 0,
        }
    }
}

fn step(peer: &MockServer, method: &str, path: &str, head: &str, body: &[u8]) -> Step {
    Step::new(method, &peer.authority(), path, head.as_bytes(), body)
        .unwrap()
        .timeout(WAIT)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
}

fn client(peer: &MockServer, log: Arc<Log>) -> Host {
    with_connector(peer, log, std::convert::identity)
}

fn with_connector<T: Transport>(
    peer: &MockServer,
    log: Arc<Log>,
    wrap: impl FnOnce(HttpsTransport<Loopback>) -> T,
) -> Host<T> {
    let limits = Limits::new(WAIT, WAIT)
        .unwrap()
        .with_concurrency(1)
        .unwrap();
    let url = DirectoryUrl::new(&format!("{}/directory", peer.origin()), &limits).unwrap();
    let scope = Scope::new(ProviderId::new([2; 16]).unwrap(), 10, url.clone());
    let mut routes = RoutingPolicy::new(scope);
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::ReadAccount,
        Purpose::UpdateContacts,
        Purpose::NewOrder,
    ] {
        routes = routes.with_address(purpose, url.target(), IP).unwrap();
    }
    let https = HttpsTransport::new(routes.clone(), Loopback, &[peer.root_der()]).unwrap();
    Client::new(
        wrap(https),
        Journal(log),
        TokioClock::new(),
        limits,
        routes,
        TransportIdentity::new(ProductVersion::new("hyper/1.13.1").unwrap(), None),
    )
    .with_crypto(AwsLcCrypto)
}

fn operation<'a>(
    client: &'a Host<impl Transport>,
    tag: &'a CorrelationToken,
    id: u8,
) -> OperationContext<'a> {
    OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: tag,
        deadline: client.deadline_after(WAIT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 4,
        commit_timeout: WAIT,
    }
}

async fn discover(client: &Host, peer: &MockServer) -> DirectorySnapshot {
    discover_at(client, peer, ACCOUNT).await
}

async fn discover_at(
    client: &Host<impl Transport>,
    peer: &MockServer,
    registration: &str,
) -> DirectorySnapshot {
    // RFC 8555 §7.1.1. Require the exact advertised case-sensitive registration URI.
    let origin = peer.origin();
    let body = format!(
        r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{registration}","newOrder":"{origin}/order","meta":{{"externalAccountRequired":true}}}}"#
    );
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    peer.enqueue(step(peer, "GET", "/directory", &head, body.as_bytes()))
        .unwrap();
    let tag = CorrelationToken::new("discovery").unwrap();
    let op = operation(client, &tag, 1);
    client
        .directory(&op, client.scope().directory())
        .await
        .unwrap()
        .value
}

fn credential() -> hmac::Key {
    // RFC 7518 §3.2. Only the local test provisioner sees these synthetic bytes.
    hmac::Key::new(HMAC_SHA256, &[0x35; 32])
}

fn base64(bytes: &[u8]) -> String {
    let mut output = vec![0; bytes.len().saturating_mul(2)];
    Base64UrlUnpadded::encode(bytes, &mut output)
        .unwrap()
        .to_owned()
}

fn expected(url: &str, jwk: &str) -> Zeroizing<String> {
    // RFC 8555 §7.3.4 and RFC 7515 §7.2.2. Construct the expected inner object
    // directly from the test script, independent of the client's JWS writer.
    let protected =
        base64(format!(r#"{{"alg":"HS256","kid":"{EXTERNAL}","url":"{url}"}}"#).as_bytes());
    let payload = base64(jwk.as_bytes());
    let tag = hmac::sign(&credential(), format!("{protected}.{payload}").as_bytes());
    let signature = base64(tag.as_ref());
    Zeroizing::new(format!(
        r#"{{"externalAccountBinding":{{"payload":"{payload}","protected":"{protected}","signature":"{signature}"}}}}"#
    ))
}

fn script(peer: &MockServer, mode: Mode, signer: &AwsLcSigner) {
    script_response(peer, mode, signer, REGISTERED);
}

fn script_response(peer: &MockServer, mode: Mode, signer: &AwsLcSigner, created: &[u8]) {
    // RFC 8555 sections 6.5 and 7.2. Each acquisition and each signed attempt consumes one step.
    let refused = "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\n\r\n";
    peer.enqueue(step(peer, "HEAD", NONCE, refused, &[]))
        .unwrap();
    let response = "HTTP/1.1 204 No Content\r\nReplay-Nonce: AQ\r\nCache-Control: no-store\r\n\r\n";
    peer.enqueue(
        step(peer, "GET", NONCE, response, &[])
            .issue_nonce("AQ")
            .unwrap(),
    )
    .unwrap();
    let key = signer.public().unwrap();
    let url = format!("{}{ACCOUNT}", peer.origin());
    let payload = expected(&url, key.jwk());
    let post = |nonce: &str, head: &str, body: &[u8]| {
        step(peer, "POST", ACCOUNT, head, body)
            .expect_jwk(
                &url,
                key.public_key().key_bytes(),
                nonce,
                payload.as_bytes(),
            )
            .unwrap()
            .expect_eab(EXTERNAL, credential(), 32)
            .unwrap()
    };
    let success =
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n";
    if mode == Mode::Lost {
        peer.enqueue(
            post("AQ", success, b"{}")
                .effect()
                .disconnect_at(Barrier::AfterEffect)
                .unwrap(),
        )
        .unwrap();
        return;
    }
    let problem = br#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;
    // RFC 8555 §6.5. Even the last rejected POST receives a valid fresh replacement.
    // The local budget and the six-POST ceiling are independent stopping conditions.
    let mut current = "AQ";
    for next in ["Ag", "Aw", "BA", "BQ", "Bg", "Bw"]
        .into_iter()
        .take(mode.refusals())
    {
        let rejection = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nReplay-Nonce: {next}\r\nContent-Length: {}\r\n\r\n",
            problem.len()
        );
        peer.enqueue(
            post(current, &rejection, problem)
                .issue_nonce(next)
                .unwrap(),
        )
        .unwrap();
        current = next;
    }
    if matches!(mode, Mode::Retry | Mode::LastAccepted) {
        let fresh = if mode == Mode::Retry { "Aw" } else { "Bw" };
        let accepted = format!(
            "HTTP/1.1 201 Created\r\nLocation: {}/acct/%61?ref=%2F\r\nContent-Type: application/json\r\nReplay-Nonce: {fresh}\r\nContent-Length: {}\r\n\r\n",
            peer.origin(),
            created.len(),
        );
        peer.enqueue(
            post(current, &accepted, created)
                .issue_nonce(fresh)
                .unwrap()
                .effect(),
        )
        .unwrap();
    }
}

// RFC 8555 sections 6.2 and 6.5. This checks KID signing and partition selection. The stub
// represents accepted payloads only and has no order creation or account policy.
async fn bound(
    client: &Host,
    peer: &MockServer,
    directory: &DirectorySnapshot,
    signer: &AwsLcSigner,
    claim: &AccountClaim,
    registry: &IsolatedRegistry,
    kid: &Target,
) {
    peer.wait_done(5, WAIT).unwrap();
    let first = peer.journal();
    assert_eq!((first.requests, first.effects), (5, 1));
    registry
        .record_confirmation(client.scope(), claim, kid)
        .unwrap();
    // The JWK success also carried a valid nonce. The new partition must start cold.
    let response = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReplay-Nonce: BA\r\n\r\n";
    peer.enqueue(
        step(peer, "HEAD", NONCE, response, &[])
            .issue_nonce("BA")
            .unwrap(),
    )
    .unwrap();
    let target = directory.data().new_order();
    let point = signer.public().unwrap().public_key().key_bytes();
    let tag = CorrelationToken::new("key-reference").unwrap();
    for (id, nonce, name, attempts) in [(3, "BA", "one.example", 2), (4, "BQ", "two.example", 1)] {
        let payload = format!(r#"{{"identifiers":[{{"type":"dns","value":"{name}"}}]}}"#);
        let fresh = if id == 3 { "BQ" } else { "Bg" };
        let success = format!(
            "HTTP/1.1 201 Created\r\nReplay-Nonce: {fresh}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n"
        );
        peer.enqueue(
            step(peer, "POST", "/order", &success, b"{}")
                .expect_kid(
                    target.as_str(),
                    point,
                    kid.as_str(),
                    nonce,
                    payload.as_bytes(),
                )
                .unwrap()
                .issue_nonce(fresh)
                .unwrap()
                .effect(),
        )
        .unwrap();
        let op = operation(client, &tag, id);
        let request = Request {
            directory,
            claim,
            signer,
            registry,
            consent: None,
            account_guard: None,
            target,
            purpose: Purpose::NewOrder,
            access: Access::Account {
                kid,
                payload: payload.as_bytes(),
            },
            effect: Certainty::Unsent,
            body_limit: 1_024,
        };
        let accepted = signed::execute(client, &op, request, |received| {
            assert_eq!(received.head.status(), 201);
            assert!(received.body == b"{}");
            assert_eq!(received.original, Some(kid));
            assert!(received.expected_eab.is_none());
            Ok(crate::exchange::Decoded::confirmed(()))
        })
        .await
        .unwrap();
        assert_eq!(accepted.evidence.attempts.len(), attempts);
        assert!(
            accepted
                .evidence
                .attempts
                .iter()
                .all(|row| row.pin.is_none())
        );
    }
}

struct Registration {
    signer: AwsLcSigner,
    claim: AccountClaim,
    inventory: IsolatedRegistry,
    external: EabHandle,
}

impl Registration {
    fn new(client: &Host<impl Transport>, url: &Target) -> Self {
        let signer =
            AwsLcSigner::new(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
                .unwrap();
        let fingerprint = signer
            .public()
            .unwrap()
            .fingerprint(client.crypto())
            .unwrap();
        let claim = AccountClaim::new(
            RegistryId::new([4; 16]).unwrap(),
            client.scope(),
            AccountId::new([5; 16]).unwrap(),
            fingerprint,
        );
        let inventory =
            IsolatedRegistry::new(client.scope().clone(), claim.clone(), journal_id(), delay())
                .unwrap();
        let external = EabHandle::new(
            client.scope().clone(),
            url.clone(),
            fingerprint,
            EXTERNAL,
            Arc::new(credential()),
            32,
            client.limits(),
        )
        .unwrap();
        Self {
            signer,
            claim,
            inventory,
            external,
        }
    }
    fn request<'a>(
        &'a self,
        directory: &'a DirectorySnapshot,
    ) -> Request<'a, AwsLcSigner, IsolatedRegistry> {
        Request {
            directory,
            claim: &self.claim,
            signer: &self.signer,
            registry: &self.inventory,
            consent: None,
            account_guard: None,
            access: Access::Register {
                external: Some(&self.external),
                encode: &registration_with_eab,
            },
            target: directory.data().new_account(),
            purpose: Purpose::NewAccount,
            effect: Certainty::Unsent,
            body_limit: 1_024,
        }
    }
}

async fn exercise(version: TlsVersion, mode: Mode) {
    let peer = MockServer::start_with(version).unwrap();
    let log = Arc::new(Log {
        volatile: mode == Mode::Volatile,
        permit_lifetime: Some(WAIT),
        ..Log::default()
    });
    let client = client(&peer, log.clone());
    let directory = discover(&client, &peer).await;
    let registration = Registration::new(&client, directory.data().new_account());
    script(&peer, mode, &registration.signer);
    let tag = CorrelationToken::new("signed-peer").unwrap();
    let mut op = operation(&client, &tag, 2);
    if matches!(mode, Mode::LastAccepted | Mode::Exhausted) {
        op.attempt_limit = 10;
    }
    let request = registration.request(&directory);
    // This private check qualifies signed transport. It grants no account capability.
    let kid = Target::parse(
        &format!("{}/acct/%61?ref=%2F", peer.origin()),
        client.limits(),
    )
    .unwrap();
    let result = signed::execute(&client, &op, request, |received| {
        if received.head.status() == 201
            && received.body == REGISTERED
            && received.head.info().location() == Some(kid.as_str())
            && received.original.is_none()
            && received.expected_eab.is_some()
        {
            Ok(crate::exchange::Decoded::confirmed(()))
        } else {
            Err(FailureKind::InvalidResponse)
        }
    })
    .await;
    match mode {
        Mode::Retry => {
            check_series(&result.unwrap().evidence, mode);
            bound(
                &client,
                &peer,
                &directory,
                &registration.signer,
                &registration.claim,
                &registration.inventory,
                &kid,
            )
            .await;
        }
        Mode::LastAccepted => check_series(&result.unwrap().evidence, mode),
        Mode::Exhausted | Mode::Budget => {
            let failure = result.unwrap_err();
            let reason = if mode == Mode::Budget {
                FailureKind::BudgetExhausted
            } else {
                FailureKind::Acme
            };
            assert_eq!(failure.kind, reason);
            assert_eq!(failure.effect, Certainty::Rejected);
            check_series(&failure.evidence, mode);
        }
        Mode::Volatile | Mode::Lost => {
            let failure = result.unwrap_err();
            if mode == Mode::Volatile {
                assert_eq!(failure.kind, FailureKind::Acme);
                assert_eq!(failure.effect, Certainty::Rejected);
            } else {
                assert_eq!(failure.effect, Certainty::Unknown);
            }
            check_series(&failure.evidence, mode);
        }
    }
    check_journal(peer, version, mode, &log);
}

fn check_series(evidence: &Evidence, mode: Mode) {
    let [first, head, get, retries @ ..] = evidence.attempts.as_slice() else {
        panic!("a cold attempt requires both nonce exchanges in this script")
    };
    assert_eq!((head.method, get.method), (Method::Head, Method::Get));
    for child in [head, get] {
        assert_eq!(child.parent, Some(first.id));
        assert!(child.pin.is_none() && child.retry_of.is_none());
    }
    let mut ids = HashSet::new();
    for row in &evidence.attempts {
        assert!(ids.insert(row.id));
        assert!(row.handed_off() && row.settled);
        assert_eq!(
            row.headers_recorded,
            mode != Mode::Lost || row.method != Method::Post
        );
    }
    let posts = match mode {
        Mode::Volatile | Mode::Lost => 1,
        Mode::Budget | Mode::Retry => 2,
        Mode::LastAccepted | Mode::Exhausted => 6,
    };
    let mut pins = HashSet::new();
    let mut prior = None;
    for (index, row) in std::iter::once(first).chain(retries).enumerate() {
        assert_eq!(row.method, Method::Post);
        assert!(row.parent.is_none());
        assert_eq!(row.retry_of, prior);
        prior = Some(row.id);
        let pin = row.pin.as_ref().unwrap();
        assert!(pins.insert(pin.id.unwrap()));
        if mode == Mode::Lost {
            assert_eq!(row.effect, Certainty::Unknown);
            assert!(row.status.is_none() && row.metadata.is_none());
            assert!(row.rejection.is_none() && row.problem.is_none());
            assert_eq!(pin.released, None);
            continue;
        }
        assert_eq!(pin.released, Some(ReleaseKind::Settled));
        if index < mode.refusals() {
            assert_eq!(row.status, Some(400));
            assert_eq!(row.effect, Certainty::Rejected);
            assert!(row.rejection.unwrap().acknowledged && row.problem.is_some());
        } else {
            assert!(matches!(mode, Mode::LastAccepted | Mode::Retry));
            assert_eq!(row.status, Some(201));
            assert_eq!(row.effect, Certainty::Confirmed);
            assert!(row.rejection.is_none() && row.problem.is_none());
        }
    }
    assert_eq!(pins.len(), posts);
    assert_eq!(evidence.decisive, prior);
}

fn check_journal(peer: MockServer, version: TlsVersion, mode: Mode, log: &Log) {
    let (count, effects): (usize, &[usize]) = match mode {
        Mode::Retry => (8, &[5, 7, 8]),
        Mode::LastAccepted => (9, &[9]),
        Mode::Exhausted => (9, &[]),
        Mode::Budget => (5, &[]),
        Mode::Lost => (4, &[4]),
        Mode::Volatile => (4, &[]),
    };
    verify_operations(
        peer,
        version,
        log,
        count,
        effects,
        mode.refusals(),
        mode == Mode::Lost,
    );
}

fn verify_operations(
    peer: MockServer,
    version: TlsVersion,
    log: &Log,
    count: usize,
    effects: &[usize],
    rejections: usize,
    interrupted_reply: bool,
) {
    peer.wait_done(count, WAIT).unwrap();
    let journal = peer.shutdown().unwrap();
    assert_eq!(journal.connections, count);
    assert_eq!(journal.requests, count);
    assert_eq!(journal.exhausted, 0);
    assert_eq!(journal.effects, effects.len());
    assert_eq!(log.count(Mark::Allocate), count);
    assert_eq!(log.count(Mark::Admit), count);
    assert_eq!(log.count(Mark::Debit), count);
    assert_eq!(log.count(Mark::Settle), count);
    assert_eq!(log.count(Mark::Reject), rejections);
    for event in journal.events {
        assert_eq!(event.tls, Some(version));
        assert!(event.request && event.sni_present && event.resumed == Some(false));
        let last = event.id == count;
        assert_eq!(event.effect, effects.contains(&event.id));
        if last && interrupted_reply {
            assert_eq!(event.outcome, PeerResult::Abrupt);
            assert_eq!(event.response_bytes, 0);
        } else {
            // The one-shot client can close immediately after a complete delimited response.
            assert!(event.response_bytes > 0);
            assert!(matches!(
                event.outcome,
                PeerResult::Complete | PeerResult::Disconnected
            ));
        }
    }
}

// RFC 8555 sections 6.5 and 7.2, RFC 9112 §7.1 and design §4.3. Whitespace after
// a problem remains legal JSON (RFC 8259 §2). Split HTTP chunks and TLS writes differently.
fn nonce_problem(peer: &MockServer, size: usize, chunked: bool) -> Step {
    let mut body = br#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#.to_vec();
    body.resize(size, b' ');
    let framing = if chunked {
        let mut encoded = Vec::new();
        for piece in body.chunks(8191) {
            encoded.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            encoded.extend_from_slice(piece);
            encoded.extend_from_slice(b"\r\n");
        }
        encoded.extend_from_slice(b"0\r\n\r\n");
        body = encoded;
        String::from("Transfer-Encoding: chunked")
    } else {
        format!("Content-Length: {size}")
    };
    let head = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nReplay-Nonce: AQ\r\n{framing}\r\n\r\n"
    );
    step(peer, "GET", NONCE, &head, &body)
        .fragment_size(997)
        .unwrap()
}

async fn nonce_limit(version: TlsVersion, size: usize, chunked: bool) {
    let peer = MockServer::start_with(version).unwrap();
    let log = Arc::new(Log {
        permit_lifetime: Some(WAIT),
        ..Log::default()
    });
    let client = client(&peer, log.clone());
    let directory = discover(&client, &peer).await;
    let registration = Registration::new(&client, directory.data().new_account());
    let refused = "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\n\r\n";
    peer.enqueue(step(&peer, "HEAD", NONCE, refused, &[]))
        .unwrap();
    peer.enqueue(nonce_problem(&peer, size, chunked)).unwrap();
    let tag = CorrelationToken::new("nonce-limit").unwrap();
    let op = operation(&client, &tag, 2);
    let request = registration.request(&directory);
    let failure = signed::execute(&client, &op, request, |_| {
        Ok(crate::exchange::Decoded::confirmed(()))
    })
    .await
    .unwrap_err();
    let accepted = size <= 65_536;
    let reason = if accepted {
        FailureKind::Acme
    } else {
        FailureKind::InvalidResponse
    };
    assert_eq!(failure.kind, reason);
    assert_eq!(failure.effect, Certainty::Unsent);
    let [parent, head, get] = failure.evidence.attempts.as_slice() else {
        panic!("one unsent parent and two nonce exchanges expected");
    };
    assert!(!parent.dispatched());
    assert_eq!(
        parent.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Fenced)
    );
    assert_eq!((head.method, get.method), (Method::Head, Method::Get));
    for child in [head, get] {
        assert_eq!(child.parent, Some(parent.id));
        assert!(child.headers_recorded && child.settled && child.pin.is_none());
    }
    assert_eq!(failure.evidence.decisive, Some(get.id));
    assert_eq!(get.status, Some(400));
    assert_eq!(get.body_bytes, accepted.then_some(size));
    assert_eq!(failure.problem.is_some(), accepted);
    assert!(get.rejection.is_none());
    assert_eq!(log.count(Mark::Reject), 0);
    assert_eq!(log.count(Mark::Allocate), 4);
    assert_eq!(log.count(Mark::Admit), 4);
    assert_eq!(log.count(Mark::Debit), 3);
    assert_eq!(log.count(Mark::Settle), 3);
    assert_eq!(log.count(Mark::Close), 1);
    peer.wait_done(3, WAIT).unwrap();
    let seen = peer.shutdown().unwrap();
    assert_eq!((seen.connections, seen.requests, seen.effects), (3, 3, 0));
    assert_eq!(seen.exhausted, 0);
}

#[test]
fn the_nonce_get_problem_limit_applies_to_both_wire_encodings() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for chunked in [false, true] {
            for size in [65_535, 65_536, 65_537] {
                runtime.block_on(nonce_limit(version, size, chunked));
            }
        }
    }
}

#[test]
fn rejection_and_eab_over_both_tls_versions() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        runtime.block_on(exercise(version, Mode::Retry));
    }
}

#[test]
fn the_sixth_post_can_succeed_but_a_lower_budget_still_wins() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for mode in [Mode::LastAccepted, Mode::Exhausted, Mode::Budget] {
            runtime.block_on(exercise(version, mode));
        }
    }
}

#[test]
fn volatile_rejection_and_lost_delivery_stop() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for mode in [Mode::Volatile, Mode::Lost] {
            runtime.block_on(exercise(version, mode));
        }
    }
}

// Count calls at the connector boundary, including the read of an already buffered body.
// The existing cases above still use HttpsTransport directly.
struct CountReads {
    inner: HttpsTransport<Loopback>,
    log: Arc<Log>,
}

impl Transport for CountReads {
    type Body = HttpsBody;

    fn framing_policy(&self) -> FramingPolicy {
        self.inner.framing_policy()
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        self.inner.supports(routing)
    }

    fn preflight(&self) -> AdapterResult<()> {
        self.inner.preflight()
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        self.inner.start(request)
    }

    fn read(
        &self,
        body: Self::Body,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        self.log.note(Mark::Body).unwrap();
        self.inner.read(body, limits)
    }
}

fn script_empty_path(
    peer: &MockServer,
    suffix: &str,
    registration: &Registration,
) -> (usize, usize) {
    let absolute = format!("{}{suffix}", peer.origin());
    let key = registration.signer.public().unwrap();
    let body = expected(&absolute, key.jwk());
    let issued = "HTTP/1.1 204 No Content\r\nReplay-Nonce: AQ\r\nCache-Control: no-store\r\n\r\n";
    peer.enqueue(
        step(peer, "HEAD", NONCE, issued, &[])
            .issue_nonce("AQ")
            .unwrap(),
    )
    .unwrap();
    let head = format!(
        "HTTP/1.1 201 Created\r\nLocation: {}/acct/1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        peer.origin(),
        REGISTERED.len()
    );
    let id = peer
        .enqueue(
            step(peer, "POST", &format!("/{suffix}"), &head, REGISTERED)
                .expect_jwk(
                    &absolute,
                    key.public_key().key_bytes(),
                    "AQ",
                    body.as_bytes(),
                )
                .unwrap()
                .expect_eab(EXTERNAL, credential(), 32)
                .unwrap()
                .effect(),
        )
        .unwrap();
    (id, head.len().checked_add(REGISTERED.len()).unwrap())
}

async fn empty_path(version: TlsVersion, suffix: &str, acknowledge: bool) {
    // RFC 8555 sections 6.4, 7.3.4 and RFC 9112 §3.2.1. The slash belongs only to origin-form.
    // The independently constructed outer and inner expectations both use the absolute URL.
    let peer = MockServer::start_with(version).unwrap();
    let log = Arc::new(Log {
        pause_signed_observation: Some(Mark::Head),
        permit_lifetime: Some(WAIT),
        ..Log::default()
    });
    let client = with_connector(&peer, log.clone(), |inner| CountReads {
        inner,
        log: log.clone(),
    });
    let directory = discover_at(&client, &peer, suffix).await;
    assert_eq!(log.count(Mark::Body), 1);
    let account = directory.data().new_account();
    let registration = Registration::new(&client, account);
    let (id, response_bytes) = script_empty_path(&peer, suffix, &registration);
    let tag = CorrelationToken::new("one-write").unwrap();
    let op = operation(&client, &tag, 2);
    {
        let mut future = pin!(signed::execute(
            &client,
            &op,
            registration.request(&directory),
            |received| {
                assert_eq!(received.head.status(), 201);
                assert!(received.body == REGISTERED);
                assert!(received.expected_eab.is_some());
                Ok(crate::exchange::Decoded::confirmed(()))
            }
        ));
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            if log.count(Mark::Head) == 3 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        // The entire scripted response fits in one write. Even when the peer has finished,
        // the client may not resume the message before its header receipt is acknowledged.
        let observed = peer.wait_done(id, WAIT).unwrap();
        assert_eq!(observed.outcome, PeerResult::Complete);
        assert!(observed.effect && observed.request);
        assert_eq!(observed.tls, Some(version));
        assert_eq!(observed.response_bytes, response_bytes);
        assert_eq!(observed.body_bytes, REGISTERED.len());
        assert_eq!(log.count(Mark::Body), 1);
        assert_eq!(log.count(Mark::Settle), 2);
        if acknowledge {
            log.control.release();
            let result = future.await.unwrap();
            let attempt = result.evidence.decisive_attempt().unwrap();
            assert!(attempt.headers_recorded && attempt.settled);
            assert_eq!(attempt.body_bytes, Some(REGISTERED.len()));
            assert_eq!(attempt.effect, Certainty::Confirmed);
            assert_eq!(
                attempt.pin.as_ref().unwrap().released,
                Some(ReleaseKind::Settled)
            );
        }
    }
    let expected = if acknowledge { (2, 3) } else { (1, 2) };
    assert_eq!((log.count(Mark::Body), log.count(Mark::Settle)), expected);
    for marker in [Mark::Allocate, Mark::Admit, Mark::Debit] {
        assert_eq!(log.count(marker), 3);
    }
    let closed = peer.shutdown().unwrap();
    assert_eq!(
        (closed.requests, closed.connections, closed.effects),
        (3, 3, 1)
    );
}

#[test]
fn empty_paths_preserve_signed_bytes_and_wait_for_the_receipt() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for suffix in ["", "?", "?x=%2f&x=%2F&x="] {
            for acknowledge in [false, true] {
                runtime.block_on(empty_path(version, suffix, acknowledge));
            }
        }
    }
}

// RFC 8555 §6.5 and §7.3.4. Exercise the public operation with the durable test
// observer. Every outer signature changes while the peer requires one exact inner MAC.
#[test]
fn public_registration_binds_the_original_credential_on_the_sixth_post() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        runtime.block_on(enroll_with_retry(version, false));
    }
}

// RFC 8555 §§6.5 and 7.3.2. The public KID operation has no pin and no EAB.
#[test]
fn public_contact_change_retries_only_the_rejected_kid_request() {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        runtime.block_on(enroll_with_retry(version, true));
    }
}

async fn enroll_with_retry(version: TlsVersion, update: bool) {
    let peer = MockServer::start_with(version).unwrap();
    let log = Arc::new(Log {
        permit_lifetime: Some(WAIT),
        ..Log::default()
    });
    let client = client(&peer, log.clone());
    let directory = discover(&client, &peer).await;
    let url = directory.data().new_account();
    let registration = Registration::new(&client, url);
    let binding = expected(url.as_str(), registration.signer.public().unwrap().jwk());
    let created = Zeroizing::new(format!(
        r#"{{"status":"valid",{}"#,
        binding.strip_prefix('{').unwrap()
    ));
    script_response(
        &peer,
        Mode::LastAccepted,
        &registration.signer,
        created.as_bytes(),
    );
    let identity = AccountIdentity::new(
        &directory,
        &registration.signer,
        &registration.inventory,
        &registration.claim,
    )
    .require_external_association();
    let pending = PendingAccount::new(&identity).with_eab(&registration.external);
    let tag = CorrelationToken::new("durable-enrollment").unwrap();
    let mut op = operation(&client, &tag, 2);
    // One nonce HEAD, the eligible GET and six signed attempts exactly.
    op.attempt_limit = 8;
    let result = client
        .register_account(&op, &pending, Enrollment::new())
        .await
        .unwrap();
    check_series(&result.evidence, Mode::LastAccepted);
    assert_eq!(result.value.origin(), AccountOrigin::Created);
    let reference = result.value.usable().unwrap().as_unconfirmed().reference();
    assert_eq!(reference.association(), ExternalAssociation::Reflected);
    assert!(
        reference
            .url()
            .as_str()
            .eq(&format!("{}/acct/%61?ref=%2F", peer.origin()))
    );
    let registry = &registration.inventory;
    assert_eq!(
        registry
            .account_role(client.scope(), &registration.claim)
            .await
            .unwrap(),
        AccountRole::Pending
    );
    registry
        .record_confirmation(client.scope(), &registration.claim, reference.url())
        .unwrap();
    let role = registry
        .account_role(client.scope(), &registration.claim)
        .await
        .unwrap();
    assert_eq!(role.active_target().unwrap(), reference.url());
    if update {
        let active = result.value.usable().unwrap();
        let point = registration
            .signer
            .public()
            .unwrap()
            .public_key()
            .key_bytes();
        update_contacts(&client, &peer, point, &identity, active).await;
        verify_operations(peer, version, &log, 12, &[9, 12], 6, false);
    } else {
        check_journal(peer, version, Mode::LastAccepted, &log);
    }
}

// RFC 8555 sections 6.2–6.5 and 7.3.2. Validate every protected target, exact payload and
// nonce at the independent peer. Discard the JWK partition after registration.
async fn update_contacts(
    client: &Host,
    peer: &MockServer,
    point: &[u8],
    identity: &AccountIdentity<'_, AwsLcSigner, IsolatedRegistry>,
    active: &crate::Confirmed,
) {
    let kid = active.as_unconfirmed().reference().url();
    let fresh = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReplay-Nonce: CA\r\n\r\n";
    peer.enqueue(
        step(peer, "HEAD", NONCE, fresh, &[])
            .issue_nonce("CA")
            .unwrap(),
    )
    .unwrap();
    let post = |nonce, header: &str, body: &[u8]| {
        step(peer, "POST", "/acct/%61?ref=%2F", header, body)
            .expect_kid(
                kid.as_str(),
                point,
                kid.as_str(),
                nonce,
                br#"{"contact":[]}"#,
            )
            .unwrap()
    };
    let problem = br#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;
    let rejection = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nReplay-Nonce: CQ\r\nContent-Length: {}\r\n\r\n",
        problem.len()
    );
    peer.enqueue(post("CA", &rejection, problem).issue_nonce("CQ").unwrap())
        .unwrap();
    let echoed = br#"{"status":"valid","contact":[]}"#;
    let success = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        echoed.len()
    );
    peer.enqueue(post("CQ", &success, echoed).effect()).unwrap();

    let tag = CorrelationToken::new("durable-update").unwrap();
    let mut op = operation(client, &tag, 3);
    op.attempt_limit = 3;
    let account = crate::Account::new(identity, active);
    let response = client
        .update_contacts(&op, &account, crate::ContactUpdate::clear(client.scope()))
        .await
        .unwrap();
    let [first, child, second] = response.evidence.attempts.as_slice() else {
        panic!("expected two contact attempts and one nonce acquisition")
    };
    for row in [first, child, second] {
        assert!(row.dispatched() && row.handed_off() && row.headers_recorded && row.settled);
        assert!(row.pin.is_none());
    }
    assert_eq!(child.parent, Some(first.id));
    assert_eq!(child.method, Method::Head);
    assert_eq!(child.purpose, Purpose::NewNonce);
    assert_eq!(first.purpose, Purpose::UpdateContacts);
    assert_eq!(second.purpose, Purpose::UpdateContacts);
    assert_eq!(first.effect, Certainty::Rejected);
    let rejected = first.rejection.unwrap();
    assert_eq!(rejected.reason, crate::Rejection::BadNonce);
    assert!(rejected.acknowledged);
    assert_ne!(first.id, second.id);
    assert_eq!(second.retry_of, Some(first.id));
    assert_eq!(second.effect, Certainty::Confirmed);
    assert_eq!(response.evidence.decisive, Some(second.id));
    assert_eq!(response.value.origin(), AccountOrigin::Updated);
    assert!(response.value.usable().is_some());
    assert_eq!(response.value.contacts().unwrap().as_slice().len(), 0);
}
