//! Exercise the public verifier over isolated TLS using independently signed bytes.

#[path = "signed/vectors.rs"]
mod vectors;

use std::{
    error::Error,
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};

use certwright_mock::{Barrier, MockError, MockServer, Outcome, Step};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName},
};

use vectors::{
    ACK, DUPLICATE, FIRST, HOST, KID, LARGE, POINT, READ, RETRY, SUBSTITUTE, TARGET, UNKNOWN, URL,
    Vector, WRONG_SIGNER,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type Client = StreamOwned<ClientConnection, TcpStream>;
const WAIT: Duration = Duration::from_secs(5);
// RFC 8555 §6.2 and RFC 9112 §§2.1, 6.3.
const MEDIA: &str = "Content-Type: application/jose+json\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

fn send(peer: &MockServer, head: &str, body: &[u8]) -> TestResult<Client> {
    assert!(peer.addr().ip().is_loopback());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(peer.root_der().to_vec()))?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connection = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    let socket = TcpStream::connect_timeout(&peer.addr(), WAIT)?;
    socket.set_read_timeout(Some(WAIT))?;
    socket.set_write_timeout(Some(WAIT))?;
    let mut tls = StreamOwned::new(connection, socket);
    tls.write_all(head.as_bytes())?;
    tls.write_all(body)?;
    tls.flush()?;
    Ok(tls)
}

fn post(peer: &MockServer, target: &str, fields: &str, body: &[u8]) -> TestResult<Client> {
    let len = body.len();
    let head =
        format!("POST {target} HTTP/1.1\r\nHost: {HOST}\r\n{fields}Content-Length: {len}\r\n\r\n");
    send(peer, &head, body)
}

fn delivered(tls: Client, head: &[u8], body: &[u8]) -> TestResult {
    let mut reply = Vec::new();
    tls.take(4096).read_to_end(&mut reply)?;
    assert!(
        reply
            .strip_prefix(head)
            .is_some_and(|suffix| suffix == body)
    );
    Ok(())
}

fn envelope(vector: Vector) -> Vec<u8> {
    wire(vector, vector.payload)
}

fn wire(vector: Vector, payload: &str) -> Vec<u8> {
    let Vector {
        protected,
        signature,
        ..
    } = vector;
    format!(r#"{{"signature":"{signature}","payload":"{payload}","protected":"{protected}"}}"#)
        .into_bytes()
}

// RFC 8555 §§6.5 and 7.2. The caller deliberately controls both the raw
// response bytes and whether the script grants their value to the ledger.
fn head(nonce: &str) -> String {
    format!("HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nReplay-Nonce: {nonce}\r\n\r\n")
}

fn acquire(peer: &MockServer, step: Step) -> TestResult<(usize, Client)> {
    let id = peer.enqueue(step)?;
    let tls = send(
        peer,
        &format!("HEAD /nonce HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
        b"",
    )?;
    Ok((id, tls))
}

fn issue(peer: &MockServer, nonce: &str) -> TestResult {
    let response = head(nonce);
    let step = Step::new("HEAD", HOST, "/nonce", response.as_bytes(), b"")?.issue_nonce(nonce)?;
    let (id, tls) = acquire(peer, step)?;
    delivered(tls, response.as_bytes(), b"")?;
    assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Complete);
    Ok(())
}

fn step() -> Result<Step, MockError> {
    Step::new("POST", HOST, TARGET, OK, b"")
}

fn read_step(vector: Vector) -> Result<Step, MockError> {
    step()?.expect_kid(URL, &POINT, KID, vector.nonce, b"")
}

fn reject(peer: &MockServer, step: Step, target: &str, fields: &str, body: &[u8]) -> TestResult {
    let id = peer.enqueue(step.effect().pause_at(Barrier::BeforeEffect)?)?;
    let _tls = post(peer, target, fields, body)?;
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(event.outcome, Outcome::Mismatch);
    assert!(event.request && !event.effect && event.paused.is_none());
    assert_eq!(event.response_bytes, 0);
    Ok(())
}

#[test]
fn rejection_and_replacement_are_verified_separately_before_the_only_effect() -> TestResult {
    // RFC 8555 §§6.5, 6.7 and 7.3. The second signature covers the same
    // payload with the exact replacement in the new protected segment.
    let peer = MockServer::start()?;
    issue(&peer, FIRST.nonce)?;
    let problem = br#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;
    let reply = format!(
        "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: {}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\n\r\n",
        RETRY.nonce,
        problem.len()
    );
    let rejected = Step::new("POST", HOST, TARGET, reply.as_bytes(), problem)?
        .expect_jwk(URL, &POINT, FIRST.nonce, b"{}")?
        .issue_nonce(RETRY.nonce)?
        .fragment_size(1)?
        .status(400)?;
    let first = peer.enqueue(rejected)?;
    delivered(
        post(&peer, TARGET, MEDIA, &envelope(FIRST))?,
        reply.as_bytes(),
        problem,
    )?;
    let event = peer.wait_done(first, WAIT)?;
    assert_eq!((event.outcome, event.effect), (Outcome::Complete, false));

    let retry = step()?
        .expect_jwk(URL, &POINT, RETRY.nonce, b"{}")?
        .effect()
        .pause_at(Barrier::BeforeEffect)?
        .pause_at(Barrier::AfterEffect)?
        .disconnect_at(Barrier::AfterEffect)?;
    let next = peer.enqueue(retry)?;
    let tls = post(&peer, TARGET, MEDIA, &envelope(RETRY))?;
    peer.wait_paused(next, Barrier::BeforeEffect, WAIT)?;
    assert_eq!(peer.journal().effects, 0);
    peer.release(next, Barrier::BeforeEffect)?;
    peer.wait_paused(next, Barrier::AfterEffect, WAIT)?;
    assert_eq!(peer.journal().effects, 1);
    drop(tls);
    peer.release(next, Barrier::AfterEffect)?;
    let event = peer.wait_done(next, WAIT)?;
    assert_eq!((event.outcome, event.response_bytes), (Outcome::Abrupt, 0));
    let used = step()?.expect_jwk(URL, &POINT, RETRY.nonce, b"{}")?;
    reject(&peer, used, TARGET, MEDIA, &envelope(RETRY))?;
    let journal = peer.shutdown()?;
    assert_eq!((journal.requests, journal.effects), (4, 1));
    Ok(())
}

#[test]
fn exact_account_reads_and_acknowledgments_have_different_payloads() -> TestResult {
    // RFC 8555 §§6.3 and 7.5.1. Preserve the empty payload and the braces.
    let peer = MockServer::start()?;
    issue(&peer, READ.nonce)?;
    let response = head(ACK.nonce);
    let read = Step::new("POST", HOST, TARGET, response.as_bytes(), b"")?
        .expect_kid(URL, &POINT, KID, READ.nonce, b"")?
        .issue_nonce(ACK.nonce)?;
    let first = peer.enqueue(read)?;
    delivered(
        post(&peer, TARGET, MEDIA, &envelope(READ))?,
        response.as_bytes(),
        b"",
    )?;
    assert_eq!(peer.wait_done(first, WAIT)?.outcome, Outcome::Complete);
    let ack = step()?
        .expect_kid(URL, &POINT, KID, ACK.nonce, b"{}")?
        .expect_sni("localhost")?
        .expect_body(&envelope(ACK))?
        .effect();
    let second = peer.enqueue(ack)?;
    delivered(post(&peer, TARGET, MEDIA, &envelope(ACK))?, OK, b"")?;
    assert!(peer.wait_done(second, WAIT)?.effect);
    let journal = peer.shutdown()?;
    assert_eq!((journal.requests, journal.effects), (3, 1));
    let debug = format!("{journal:?}");
    for value in [
        URL,
        KID,
        READ.nonce,
        ACK.nonce,
        ACK.protected,
        ACK.signature,
    ] {
        assert!(!debug.contains(value));
    }
    Ok(())
}

#[test]
fn a_nonce_requires_an_explicit_fully_flushed_grant_on_this_worker() -> TestResult {
    // RFC 8555 §§6.5 and 7.2. An unmarked raw field grants nothing.
    let other = MockServer::start()?;
    issue(&other, READ.nonce)?;
    let peer = MockServer::start()?;
    let raw = head(READ.nonce);
    let unmarked = Step::new("HEAD", HOST, "/nonce", raw.as_bytes(), b"")?;
    let (id, tls) = acquire(&peer, unmarked)?;
    delivered(tls, raw.as_bytes(), b"")?;
    assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Complete);
    reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;

    // Use a different value so the preceding refusal cannot mask early issuance.
    let partial = head(ACK.nonce);
    let end = partial.len().saturating_sub(1);
    let cut = Step::new("HEAD", HOST, "/nonce", partial.as_bytes(), b"")?
        .issue_nonce(ACK.nonce)?
        .disconnect_at(Barrier::AfterHeadBytes(end))?;
    let (id, _tls) = acquire(&peer, cut)?;
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(
        (event.outcome, event.response_bytes),
        (Outcome::Abrupt, end)
    );
    let ack = step()?.expect_kid(URL, &POINT, KID, ACK.nonce, b"{}")?;
    reject(&peer, ack, TARGET, MEDIA, &envelope(ACK))?;

    // A mismatched signed request also cannot issue the response grant.
    issue(&peer, FIRST.nonce)?;
    let response = head(RETRY.nonce);
    let wrong = Step::new("POST", HOST, TARGET, response.as_bytes(), b"")?
        .issue_nonce(RETRY.nonce)?
        .expect_jwk(URL, &POINT, FIRST.nonce, b"")?;
    reject(&peer, wrong, TARGET, MEDIA, &envelope(FIRST))?;
    let retry = step()?.expect_jwk(URL, &POINT, RETRY.nonce, b"{}")?;
    reject(&peer, retry, TARGET, MEDIA, &envelope(RETRY))?;
    assert_eq!(peer.shutdown()?.effects, 0);

    let id = other.enqueue(read_step(READ)?.effect())?;
    delivered(post(&other, TARGET, MEDIA, &envelope(READ))?, OK, b"")?;
    assert!(other.wait_done(id, WAIT)?.effect);
    assert_eq!(other.shutdown()?.effects, 1);
    Ok(())
}

#[test]
fn bad_signatures_and_repeated_grants_cannot_resurrect_a_nonce() -> TestResult {
    // RFC 8555 §6.5 and RFC 7518 §3.4. Change only the signature.
    let peer = MockServer::start()?;
    issue(&peer, READ.nonce)?;
    let mut body = envelope(READ);
    let changed = body.get_mut(br#"{"signature":""#.len()).unwrap();
    *changed = if *changed == b'A' { b'B' } else { b'A' };
    reject(&peer, read_step(READ)?, TARGET, MEDIA, &body)?;
    issue(&peer, READ.nonce)?;
    reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;
    assert_eq!(peer.shutdown()?.effects, 0);
    Ok(())
}

#[test]
fn a_different_issued_nonce_is_spent_but_cannot_replace_the_reserved_one() -> TestResult {
    let peer = MockServer::start()?;
    issue(&peer, FIRST.nonce)?;
    issue(&peer, RETRY.nonce)?;
    let retry = || step()?.expect_jwk(URL, &POINT, RETRY.nonce, b"{}");
    reject(&peer, retry()?, TARGET, MEDIA, &envelope(FIRST))?;
    let original = step()?.expect_jwk(URL, &POINT, FIRST.nonce, b"{}")?;
    reject(&peer, original, TARGET, MEDIA, &envelope(FIRST))?;
    let id = peer.enqueue(retry()?.effect())?;
    delivered(post(&peer, TARGET, MEDIA, &envelope(RETRY))?, OK, b"")?;
    assert!(peer.wait_done(id, WAIT)?.effect);
    assert_eq!(peer.shutdown()?.effects, 1);
    Ok(())
}

#[test]
fn signed_but_mismatched_account_target_key_or_fields_never_reach_a_barrier() -> TestResult {
    // RFC 8555 §§6.2–6.5. Use valid independent signatures, even for
    // escaped duplicate protected fields and forbidden b64:true.
    let alternate = "/c%43?x=%2F&x=&";
    for (vector, target, expected) in [
        (
            SUBSTITUTE,
            TARGET,
            step()?.expect_jwk(URL, &POINT, SUBSTITUTE.nonce, b"{}")?,
        ),
        (WRONG_SIGNER, TARGET, read_step(WRONG_SIGNER)?),
        (
            READ,
            TARGET,
            step()?.expect_jwk(URL, &POINT, READ.nonce, b"")?,
        ),
        (
            FIRST,
            TARGET,
            step()?.expect_kid(URL, &POINT, KID, FIRST.nonce, b"{}")?,
        ),
        (
            READ,
            TARGET,
            step()?.expect_kid(URL, &POINT, KID.trim_end_matches('?'), READ.nonce, b"")?,
        ),
        (
            READ,
            TARGET,
            step()?.expect_kid(URL, &POINT, KID, READ.nonce, b"{}")?,
        ),
        (ACK, TARGET, read_step(ACK)?),
        (READ, alternate, read_step(READ)?),
        (
            READ,
            alternate,
            Step::new("POST", HOST, alternate, OK, b"")?.expect_kid(
                &format!("https://{HOST}{alternate}"),
                &POINT,
                KID,
                READ.nonce,
                b"",
            )?,
        ),
        (DUPLICATE, TARGET, read_step(DUPLICATE)?),
        (UNKNOWN, TARGET, read_step(UNKNOWN)?),
    ] {
        let peer = MockServer::start()?;
        issue(&peer, vector.nonce)?;
        reject(&peer, expected, target, MEDIA, &envelope(vector))?;
        assert_eq!(peer.shutdown()?.effects, 0);
    }
    Ok(())
}

#[test]
fn envelope_and_content_type_must_be_unambiguous() -> TestResult {
    // RFC 7515 §7.2.2 and RFC 8555 §6.2. Reuse an intact signed input.
    for extra in [
        r#""header":{}"#,
        r#""signatures":[]"#,
        r#""p\u0061yload":"""#,
    ] {
        let peer = MockServer::start()?;
        issue(&peer, READ.nonce)?;
        let mut body = envelope(READ);
        body.splice(1..1, format!("{extra},").bytes());
        reject(&peer, read_step(READ)?, TARGET, MEDIA, &body)?;
        reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;
        assert_eq!(peer.shutdown()?.effects, 0);
    }
    for fields in [
        "",
        "Content-Type: application/json\r\n",
        "Content-Type: application/jose+json; charset=UTF-8\r\n",
        "Content-Type: application/jose+json\r\nCONTENT-TYPE: application/jose+json\r\n",
        "Content-Type: application/jose+json\r\nContent-Encoding: gzip\r\n",
    ] {
        let peer = MockServer::start()?;
        issue(&peer, READ.nonce)?;
        reject(&peer, read_step(READ)?, TARGET, fields, &envelope(READ))?;
        reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;
        assert_eq!(peer.shutdown()?.effects, 0);
    }
    Ok(())
}

#[test]
fn buffered_surplus_after_a_signed_request_prevents_effect_and_replay() -> TestResult {
    // RFC 8555 §6.5 and design §14.3. Offer the envelope and surplus in one TLS write.
    let peer = MockServer::start()?;
    issue(&peer, READ.nonce)?;
    let id = peer.enqueue(read_step(READ)?.effect())?;
    let mut body = envelope(READ);
    let len = body.len();
    let head =
        format!("POST {TARGET} HTTP/1.1\r\nHost: {HOST}\r\n{MEDIA}Content-Length: {len}\r\n\r\n");
    body.push(b'x');
    let _tls = send(&peer, &head, &body)?;
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(event.outcome, Outcome::InvalidRequest);
    assert!(!event.effect && event.response_bytes == 0);
    reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;
    assert_eq!(peer.shutdown()?.effects, 0);
    Ok(())
}

#[test]
fn a_late_octet_during_a_signed_pause_prevents_the_effect_and_replay() -> TestResult {
    // RFC 9112 §6.3 and design §14.3. Synchronize on the extra byte.
    let peer = MockServer::start()?;
    issue(&peer, READ.nonce)?;
    let id = peer.enqueue(read_step(READ)?.effect().pause_at(Barrier::BeforeEffect)?)?;
    let mut tls = post(&peer, TARGET, MEDIA, &envelope(READ))?;
    peer.wait_paused(id, Barrier::BeforeEffect, WAIT)?;
    let observed = peer.journal().events.last().unwrap().request_bytes;
    tls.write_all(b"x")?;
    tls.flush()?;
    let required = observed.saturating_add(1);
    assert_eq!(
        peer.wait_request_bytes(id, required, WAIT)?.request_bytes,
        required
    );
    peer.release(id, Barrier::BeforeEffect)?;
    assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::InvalidRequest);
    reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;
    let journal = peer.shutdown()?;
    assert_eq!((journal.requests, journal.effects), (3, 0));
    Ok(())
}

#[test]
fn the_complete_signed_body_can_fill_the_one_mib_request_budget() -> TestResult {
    // RFC 7515 §5.2 and RFC 8259 §2. Signing input includes every encoded
    // payload byte. Trailing outer JSON whitespace fills the exact limit.
    let peer = MockServer::start()?;
    issue(&peer, LARGE.nonce)?;
    let payload = format!("{}{{}}", "   ".repeat(262_000));
    let mut body = wire(
        LARGE,
        &format!("{}{}", "ICAg".repeat(262_000), LARGE.payload),
    );
    assert!(body.len() <= 1_048_576);
    body.resize(1_048_576, b' ');
    let signed = step()?.expect_kid(URL, &POINT, KID, LARGE.nonce, payload.as_bytes())?;
    let id = peer.enqueue(signed.effect())?;
    delivered(post(&peer, TARGET, MEDIA, &body)?, OK, b"")?;
    assert!(peer.wait_done(id, WAIT)?.effect);
    assert_eq!(peer.shutdown()?.effects, 1);
    Ok(())
}

#[test]
fn an_envelope_seen_before_issuance_cannot_be_authorized_retroactively() -> TestResult {
    // RFC 8555 §6.5. Even a future scripted reply cannot revive this request.
    let peer = MockServer::start()?;
    reject(&peer, read_step(READ)?, TARGET, MEDIA, &envelope(READ))?;
    issue(&peer, READ.nonce)?;
    let id = peer.enqueue(read_step(READ)?.effect())?;
    let _tls = post(&peer, TARGET, MEDIA, &envelope(READ))?;
    assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Mismatch);
    assert_eq!(peer.shutdown()?.effects, 0);
    Ok(())
}

#[test]
fn signed_scripts_pin_the_method_absolute_target_and_public_point() -> TestResult {
    // RFC 8555 §6.4 and RFC 9112 §3.2.1. An absent path gains a slash
    // only in origin-form, including when the query marker is empty.
    for (url, target) in [
        ("HTTPS://localhost", "/"),
        ("https://localhost?", "/?"),
        ("https://localhost?x=%2f&x=", "/?x=%2f&x="),
    ] {
        let _ = Step::new("POST", "localhost", target, OK, b"")?.expect_jwk(
            url,
            &POINT,
            FIRST.nonce,
            b"{}",
        )?;
    }
    for url in [
        "http://localhost:443/c%43?x=%2f&x=&",
        "https://localhost/c%43?x=%2f&x=&",
        "https://LOCALHOST:443/c%43?x=%2f&x=&",
        "https://localhost:443/cC?x=%2f&x=&",
        "https://localhost:443/c%43?x=%2F&x=&",
        "https://localhost:443/c%43?x=%2f&x=&#",
    ] {
        assert!(step()?.expect_jwk(url, &POINT, FIRST.nonce, b"{}").is_err());
    }
    let get = Step::new("GET", HOST, TARGET, OK, b"")?;
    assert!(get.expect_jwk(URL, &POINT, FIRST.nonce, b"{}").is_err());
    let mut invalid = [0; 65];
    invalid[0] = 4;
    for point in [&invalid[..], &POINT[..64], &POINT[..33], &[2; 65], &[4; 66]] {
        assert!(step()?.expect_jwk(URL, point, FIRST.nonce, b"{}").is_err());
    }
    let signed = read_step(READ)?;
    assert!(signed.expect_jwk(URL, &POINT, READ.nonce, b"{}").is_err());
    for id in [
        "",
        "http://a",
        "https:///empty",
        "https://u@a/",
        "https://a/#",
    ] {
        assert!(
            step()?
                .expect_kid(URL, &POINT, id, READ.nonce, b"")
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn a_signed_expectation_is_charged_to_the_existing_script_budget() -> TestResult {
    // Local script cap. Include the already parsed public point, expected
    // URL, account, nonce and payload in addition to the raw HTTP fields.
    let peer = MockServer::start()?;
    let full = vec![0; 4_194_304];
    let make = |reply: &[u8]| Step::new("POST", HOST, TARGET, b"", reply);
    for _ in 0..3 {
        peer.enqueue(make(&full)?)?;
    }
    let overhead = 4 * (4 + HOST.len() + TARGET.len())
        + URL.len()
        + POINT.len()
        + KID.len()
        + ACK.nonce.len()
        + 2;
    let remaining = full.len() - overhead;
    let signed = |size| make(&full[..size])?.expect_kid(URL, &POINT, KID, ACK.nonce, b"{}");
    assert_eq!(peer.enqueue(signed(remaining + 1)?), Err(MockError::Limit));
    assert_eq!(peer.enqueue(signed(remaining)?), Ok(4));
    assert_eq!(peer.shutdown()?.connections, 0);
    Ok(())
}
