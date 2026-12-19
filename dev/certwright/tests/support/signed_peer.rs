//! The peer independently decodes and verifies signed requests. Both ends use AWS-LC.
//! The test runner adds only this test module in a disposable copy. No public raw POST API.

use std::{
    collections::HashSet,
    future::ready,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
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
    AccountClaim, AccountId, AdapterResult, AwsLcCrypto, AwsLcSigner, Certainty, Client,
    CorrelationToken, DirectorySnapshot, DirectoryUrl, EabHandle, Evidence, FailureKind,
    HttpsTransport, IsolatedRegistry, Limits, Method, NeverCancel, OperationContext, OperationId,
    ProductVersion, ProviderId, Purpose, RegistryId, ReleaseKind, ResolvedAddresses, Resolver,
    RoutingPolicy, Scope, Signer, Target, TokioClock, TransportIdentity,
    exchange::signed::{self, Access, Request},
};

use super::{Journal, Log, Mark, delay, journal_id};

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

type Host = Client<HttpsTransport<Loopback>, Journal, TokioClock, AwsLcCrypto>;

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
        Purpose::NewOrder,
    ] {
        routes = routes.with_address(purpose, url.target(), IP).unwrap();
    }
    let https = HttpsTransport::new(routes.clone(), Loopback, &[peer.root_der()]).unwrap();
    Client::new(
        https,
        Journal(log),
        TokioClock::new(),
        limits,
        routes,
        TransportIdentity::new(ProductVersion::new("hyper/1.13.1").unwrap(), None),
    )
    .with_crypto(AwsLcCrypto)
}

fn operation<'a>(client: &'a Host, tag: &'a CorrelationToken, id: u8) -> OperationContext<'a> {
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
    // RFC 8555 §7.1.1. Require the exact advertised case-sensitive registration URI.
    let origin = peer.origin();
    let body = format!(
        r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{ACCOUNT}","newOrder":"{origin}/order","meta":{{"externalAccountRequired":true}}}}"#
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
            REGISTERED.len(),
        );
        peer.enqueue(
            post(current, &accepted, REGISTERED)
                .issue_nonce(fresh)
                .unwrap()
                .effect(),
        )
        .unwrap();
    }
}

fn encode(eab: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    let mut body = Zeroizing::new(br#"{"externalAccountBinding":"#.to_vec());
    body.extend_from_slice(eab.ok_or(FailureKind::InvalidInput)?);
    body.push(b'}');
    Ok(body)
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
            target,
            purpose: Purpose::NewOrder,
            access: Access::Account {
                kid,
                payload: payload.as_bytes(),
            },
            effect: Certainty::Unsent,
            body_limit: 1_024,
        };
        let accepted = signed::execute(client, &op, request, |head, bytes| {
            assert_eq!(head.status(), 201);
            assert!(bytes == b"{}");
            Ok(())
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

async fn exercise(version: TlsVersion, mode: Mode) {
    let peer = MockServer::start_with(version).unwrap();
    let log = Arc::new(Log {
        volatile: mode == Mode::Volatile,
        permit_lifetime: Some(WAIT),
        ..Log::default()
    });
    let client = client(&peer, log.clone());
    let directory = discover(&client, &peer).await;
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
    let url = directory.data().new_account();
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
    script(&peer, mode, &signer);
    let tag = CorrelationToken::new("signed-peer").unwrap();
    let mut op = operation(&client, &tag, 2);
    if matches!(mode, Mode::LastAccepted | Mode::Exhausted) {
        op.attempt_limit = 10;
    }
    let request = Request {
        directory: &directory,
        claim: &claim,
        signer: &signer,
        registry: &inventory,
        access: Access::Register {
            external: Some(&external),
            encode: &encode,
        },
        target: url,
        purpose: Purpose::NewAccount,
        effect: Certainty::Unsent,
        body_limit: 1_024,
    };
    // This private check qualifies signed transport. It grants no account capability.
    let kid = Target::parse(
        &format!("{}/acct/%61?ref=%2F", peer.origin()),
        client.limits(),
    )
    .unwrap();
    let result = signed::execute(&client, &op, request, |head, bytes| {
        if head.status() == 201
            && bytes == REGISTERED
            && head.info().location() == Some(kid.as_str())
        {
            Ok(())
        } else {
            Err(FailureKind::InvalidResponse)
        }
    })
    .await;
    match mode {
        Mode::Retry => {
            check_series(&result.unwrap().evidence, mode);
            bound(
                &client, &peer, &directory, &signer, &claim, &inventory, &kid,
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
        Mode::Volatile => assert_eq!(result.unwrap_err().effect, Certainty::Rejected),
        Mode::Lost => assert_eq!(result.unwrap_err().effect, Certainty::Unknown),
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
        assert!(row.handed_off() && row.headers_recorded && row.settled);
    }
    let posts = if matches!(mode, Mode::Budget | Mode::Retry) {
        2
    } else {
        6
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
    peer.wait_done(count, WAIT).unwrap();
    let journal = peer.shutdown().unwrap();
    assert_eq!(journal.connections, count);
    assert_eq!(journal.requests, count);
    assert_eq!(journal.exhausted, 0);
    assert_eq!(journal.effects, effects.len());
    assert_eq!(log.count(Mark::Debit), count);
    assert_eq!(log.count(Mark::Settle), count);
    assert_eq!(log.count(Mark::Reject), mode.refusals());
    for event in journal.events {
        assert_eq!(event.tls, Some(version));
        assert!(event.request && event.sni_present);
        let last = event.id == count;
        assert_eq!(event.effect, effects.contains(&event.id));
        if last && mode == Mode::Lost {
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
