//! Public controller tests using I/O over real loopback sockets and explicit test roots.

use std::{
    env,
    error::Error,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use certwright_mock::{Alpn, Barrier, MockError, MockServer, Outcome, Step, TlsGroup, TlsVersion};
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned,
    SupportedProtocolVersion,
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{CertificateDer, ServerName},
    version::{TLS12, TLS13},
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type Client = StreamOwned<ClientConnection, TcpStream>;
const WAIT: Duration = Duration::from_secs(5);

// RFC 9112 §§2.1, 3.2.1, 6.3. Values are synthetic and never involve DNS.
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";

fn connect(address: SocketAddr, root: &[u8], name: &str) -> TestResult<Client> {
    negotiate(address, root, name, &[&TLS13, &TLS12], b"http/1.1")
}

fn negotiate(
    address: SocketAddr,
    root: &[u8],
    name: &str,
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[u8],
) -> TestResult<Client> {
    open(
        address,
        client_config(root, versions, alpn, None)?,
        name,
        alpn,
    )
}

fn client_config(
    root: &[u8],
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[u8],
    only_group: Option<&'static dyn SupportedKxGroup>,
) -> TestResult<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root.to_vec()))?;
    let mut provider = aws_lc_rs::default_provider();
    if let Some(group) = only_group {
        provider.kx_groups = vec![group];
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 7301 §3.1. Offer exactly one application protocol.
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

fn open(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    name: &str,
    alpn: &[u8],
) -> TestResult<Client> {
    assert!(address.ip().is_loopback());
    let mut conn = ClientConnection::new(config, ServerName::try_from(name.to_owned())?)?;
    let mut socket = TcpStream::connect_timeout(&address, WAIT)?;
    socket.set_read_timeout(Some(WAIT))?;
    socket.set_write_timeout(Some(WAIT))?;
    conn.complete_io(&mut socket)?;
    assert_eq!(conn.alpn_protocol(), Some(alpn));
    Ok(StreamOwned::new(conn, socket))
}

fn send(peer: &MockServer, request: &[u8]) -> TestResult<Client> {
    let mut tls = connect(peer.addr(), peer.root_der(), "localhost")?;
    tls.write_all(request)?;
    tls.flush()?;
    Ok(tls)
}

fn receive(tls: Client) -> io::Result<Vec<u8>> {
    let mut reply = Vec::new();
    tls.take(4 * 1024 * 1024 + 1).read_to_end(&mut reply)?;
    Ok(reply)
}

fn ordinary() -> Result<Step, MockError> {
    Step::new("GET", "localhost", "/", OK, b"{}")
}

#[test]
fn tls13_group_restriction_requires_an_exact_match_before_http() -> TestResult {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};

    // RFC 10024 §7.1 and RFC 8446 §§4.2.1, 4.2.7–4.2.8. Each client permits one group.
    for (group, id, allowed, denied) in [
        (TlsGroup::X25519MlKem768, 0x11ec, X25519MLKEM768, X25519),
        (TlsGroup::X25519, 0x001d, X25519, X25519MLKEM768),
    ] {
        let peer = MockServer::start_with_group(group)?;
        assert_eq!(group.iana_id(), id);
        for config in [
            client_config(peer.root_der(), &[&TLS13], b"http/1.1", Some(denied))?,
            client_config(peer.root_der(), &[&TLS13], b"http/1.1", Some(SECP256R1))?,
            client_config(peer.root_der(), &[&TLS13], b"http/1.1", Some(SECP384R1))?,
            client_config(peer.root_der(), &[&TLS12], b"http/1.1", Some(X25519))?,
        ] {
            let step = peer.enqueue(ordinary()?.effect())?;
            assert!(open(peer.addr(), config, "localhost", b"http/1.1").is_err());
            let event = peer.wait_done(step, WAIT)?;
            assert_eq!(event.outcome, Outcome::TlsFailed);
            assert_eq!((event.tls, event.group), (None, None));
            assert!(!event.request && !event.effect && event.request_bytes == 0);
        }

        let step = peer.enqueue(ordinary()?.effect().pause_at(Barrier::BeforeRequest)?)?;
        let config = client_config(peer.root_der(), &[&TLS13], b"http/1.1", Some(allowed))?;
        let mut tls = open(peer.addr(), config, "localhost", b"http/1.1")?;
        let negotiated = tls.conn.negotiated_key_exchange_group().unwrap();
        assert_eq!(u16::from(negotiated.name()), id);
        peer.wait_paused(step, Barrier::BeforeRequest, WAIT)?;
        let paused = *peer.journal().events.last().unwrap();
        assert_eq!(
            (paused.tls, paused.group),
            (Some(TlsVersion::Tls13), Some(group))
        );
        assert!(!paused.request && !paused.effect && paused.request_bytes == 0);
        peer.release(step, Barrier::BeforeRequest)?;
        tls.write_all(GET)?;
        tls.flush()?;
        assert!(receive(tls)? == [OK, b"{}"].concat());
        let event = peer.wait_done(step, WAIT)?;
        assert_eq!(event.outcome, Outcome::Complete);
        assert_eq!((event.tls, event.group), (paused.tls, paused.group));
        let journal = peer.shutdown()?;
        assert_eq!(
            (journal.connections, journal.requests, journal.effects),
            (5, 1, 1)
        );
    }
    Ok(())
}

#[test]
fn default_peer_records_the_actual_group_even_without_http() -> TestResult {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1};

    // RFC 8446 §4.2.7. Different clients negotiate different groups on the same server.
    let peer = MockServer::start()?;
    for (group, id) in [(SECP256R1, 0x0017), (SECP384R1, 0x0018)] {
        let step = peer.enqueue(ordinary()?.disconnect_at(Barrier::BeforeRequest)?)?;
        let config = client_config(peer.root_der(), &[&TLS13], b"http/1.1", Some(group))?;
        let _tls = open(peer.addr(), config, "localhost", b"http/1.1")?;
        let event = peer.wait_done(step, WAIT)?;
        assert_eq!(event.outcome, Outcome::Abrupt);
        assert_eq!(event.tls, Some(TlsVersion::Tls13));
        let observed = event.group.unwrap();
        assert_eq!(observed.iana_id(), id);
        assert!(matches!(observed, TlsGroup::Other { .. }));
        assert_eq!(
            MockServer::start_with_group(observed).unwrap_err(),
            MockError::Invalid
        );
        assert!(!event.request && !event.effect && event.request_bytes == 0);
    }
    Ok(())
}

#[test]
fn the_resumption_fixture_distinguishes_fresh_and_reused_sessions() -> TestResult {
    // A positive control for RFC 5246 §7.3 and RFC 8446 §4.6.1. Read the entire
    // response to process TLS 1.3 tickets before reconnecting with the same cache.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for resumable in [false, true] {
            let peer = if resumable {
                MockServer::start_with_resumption(version)?
            } else {
                MockServer::start_with(version)?
            };
            let config = client_config(peer.root_der(), &[&TLS13, &TLS12], b"http/1.1", None)?;
            for expected in [false, resumable] {
                let id = peer.enqueue(ordinary()?)?;
                let mut tls = open(peer.addr(), Arc::clone(&config), "localhost", b"http/1.1")?;
                assert_eq!(
                    tls.conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
                    expected
                );
                let group = tls
                    .conn
                    .negotiated_key_exchange_group()
                    .map(|g| u16::from(g.name()));
                assert_eq!(group.is_none(), expected && version == TlsVersion::Tls12);
                tls.write_all(GET)?;
                tls.flush()?;
                assert!(receive(tls)?.ends_with(b"{}"));
                let event = peer.wait_done(id, WAIT)?;
                assert!(event.request && event.sni_present);
                assert_eq!(event.tls, Some(version));
                assert_eq!(event.group.map(TlsGroup::iana_id), group);
                assert_eq!(event.resumed, Some(expected));
            }
            assert_eq!(peer.shutdown()?.connections, 2);
        }
    }
    Ok(())
}

#[test]
fn ipv6_loopback_uses_a_literal_certificate_and_no_server_name() -> TestResult {
    // RFC 6066 §3 and RFC 5280 §4.2.1.6. No V4 fallback or resolver is involved.
    let peer = MockServer::start_ipv6(TlsVersion::Tls13)?;
    assert_eq!(peer.addr().ip(), std::net::Ipv6Addr::LOCALHOST);
    let host = peer.addr().to_string();
    let id = peer.enqueue(Step::new("GET", &host, "/", OK, b"{}")?)?;
    let mut tls = connect(peer.addr(), peer.root_der(), "::1")?;
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())?;
    tls.flush()?;
    assert!(receive(tls)?.ends_with(b"{}"));
    let event = peer.wait_done(id, WAIT)?;
    assert!(event.request && !event.sni_present);
    assert_eq!(event.resumed, Some(false));
    Ok(())
}

#[test]
fn fresh_explicit_trust_and_versions() -> TestResult {
    // TLS 1.2 and 1.3 (RFC 5246, RFC 8446). Check DNS and IP subject
    // alternative names independently (RFC 5280 §4.2.1.6).
    assert!(CryptoProvider::get_default().is_none());
    for (version, protocol) in [
        (TlsVersion::Tls12, ProtocolVersion::TLSv1_2),
        (TlsVersion::Tls13, ProtocolVersion::TLSv1_3),
    ] {
        let peer = MockServer::start_with(version)?;
        let other = MockServer::start()?;
        assert!(peer.addr().ip().is_loopback());
        assert!(!peer.root_der().is_empty() && peer.root_der() != other.root_der());
        for (root, name) in [
            (other.root_der(), "localhost"),
            (peer.root_der(), "wrong.invalid"),
        ] {
            let id = peer.enqueue(ordinary()?.effect())?;
            assert!(connect(peer.addr(), root, name).is_err());
            assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::TlsFailed);
        }
        let id = peer.enqueue(ordinary()?.expect_sni("localhost")?)?;
        let tls = send(&peer, GET)?;
        assert_eq!(tls.conn.protocol_version(), Some(protocol));
        assert!(receive(tls)? == [OK, b"{}"].concat());
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(
            (event.outcome, event.tls),
            (Outcome::Complete, Some(version))
        );

        let host = peer.addr().to_string();
        let id = peer.enqueue(Step::new("HEAD", &host, "/?", OK, b"")?)?;
        let mut tls = connect(peer.addr(), peer.root_der(), "127.0.0.1")?;
        write!(tls, "HEAD /? HTTP/1.1\r\nHost: {host}\r\n\r\n")?;
        tls.flush()?;
        assert!(receive(tls)? == OK);
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Complete);
        let journal = peer.shutdown()?;
        assert_eq!(
            (journal.connections, journal.requests, journal.effects),
            (4, 2, 0)
        );
        assert_eq!(other.shutdown()?.connections, 0);
    }
    assert!(CryptoProvider::get_default().is_none());
    Ok(())
}

#[test]
fn disallowed_versions_protocols_and_sni_stop_before_http() -> TestResult {
    // TLS negotiation (RFC 8446 §4.2.1), ALPN (RFC 7301 §3.2), SNI (RFC 6066 §3).
    for (allowed, denied) in [(TlsVersion::Tls12, &TLS13), (TlsVersion::Tls13, &TLS12)] {
        let peer = MockServer::start_with(allowed)?;
        let id = peer.enqueue(ordinary()?.effect())?;
        assert!(
            negotiate(
                peer.addr(),
                peer.root_der(),
                "localhost",
                &[denied],
                b"http/1.1"
            )
            .is_err()
        );
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::TlsFailed);
        let id = peer.enqueue(ordinary()?.effect())?;
        assert!(
            negotiate(
                peer.addr(),
                peer.root_der(),
                "localhost",
                &[&TLS13, &TLS12],
                b"h2"
            )
            .is_err()
        );
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::TlsFailed);
        let id = peer.enqueue(ordinary()?.expect_sni("localhost")?.effect())?;
        let tls = connect(peer.addr(), peer.root_der(), "127.0.0.1")?;
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Mismatch);
        drop(tls);
        let journal = peer.shutdown()?;
        assert_eq!(
            (journal.requests, journal.effects, journal.request_bytes),
            (0, 0, 0)
        );
    }
    Ok(())
}

#[test]
fn unsupported_framing_and_partial_requests_cannot_trigger_effects() -> TestResult {
    // RFC 9112 §§3.2, 6.3, 8 and RFC 9110 §§7.6.1, 7.8. Check the independent journal.
    let peer = MockServer::start()?;
    for request in [
        b"GET / HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: foo, UpGrAdE\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048577\r\n\r\n",
    ] {
        let id = peer.enqueue(ordinary()?.effect())?;
        let tls = send(&peer, request)?;
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(event.outcome, Outcome::InvalidRequest);
        assert_eq!(event.request_bytes, request.len());
        drop(tls);
    }
    let id = peer.enqueue(ordinary()?.effect())?;
    let partial = b"GET / HTTP/1.1\r\nHost: local";
    drop(send(&peer, partial)?);
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(event.outcome, Outcome::Disconnected);
    assert_eq!(event.request_bytes, partial.len());
    let journal = peer.shutdown()?;
    assert_eq!(
        (journal.requests, journal.effects, journal.response_bytes),
        (0, 0, 0)
    );
    Ok(())
}

#[test]
fn extra_plaintext_in_the_final_body_record_fails_before_the_effect() -> TestResult {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version)?;
        // RFC 9112 §6.3 and design §14.3. Exceed the head scratch space to force a body read,
        // even if the kernel coalesces every write. Put the extra octet in the final record.
        let head = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65537\r\n\r\n";
        let expected = vec![b'x'; 65_537];
        let step = || -> Result<Step, MockError> {
            Ok(Step::new("POST", "localhost", "/", OK, b"{}")?
                .expect_body(&expected)?
                .effect())
        };
        let id = peer.enqueue(step()?)?;
        let mut tls = send(&peer, head)?;
        tls.write_all(&expected[..65_536])?;
        tls.write_all(b"xy")?;
        tls.flush()?;
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(event.outcome, Outcome::InvalidRequest);
        assert_eq!(event.request_bytes, head.len() + expected.len() + 1);
        assert!(!event.request && !event.effect);
        drop(tls);

        let id = peer.enqueue(step()?)?;
        let mut tls = send(&peer, head)?;
        tls.write_all(&expected)?;
        tls.flush()?;
        assert!(receive(tls)?.ends_with(b"{}"));
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(event.outcome, Outcome::Complete);
        assert!(event.request && event.effect);
        let journal = peer.shutdown()?;
        assert_eq!((journal.requests, journal.effects), (1, 1));
    }
    Ok(())
}

#[test]
fn extra_plaintext_during_the_effect_pause_prevents_acceptance() -> TestResult {
    // RFC 9112 §6.3 and design §14.3. The first request is complete and the
    // effect has not happened. Deliver the next record while that decision is held.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version)?;
        for body in [b"".as_slice(), b"x"] {
            let request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let bytes = [request.as_bytes(), body].concat();
            let id = peer.enqueue(
                Step::new("POST", "localhost", "/", OK, b"{}")?
                    .expect_body(body)?
                    .effect()
                    .pause_at(Barrier::BeforeEffect)?,
            )?;
            let mut tls = send(&peer, &bytes)?;
            peer.wait_paused(id, Barrier::BeforeEffect, WAIT)?;
            assert_eq!(peer.journal().events[id - 1].request_bytes, bytes.len());
            tls.write_all(b"extra")?;
            tls.flush()?;
            // Wait for the worker to see the octet so release cannot outrun TCP delivery.
            let held = peer.wait_request_bytes(id, bytes.len() + 1, WAIT)?;
            assert_eq!(held.paused, Some(Barrier::BeforeEffect));
            assert!(held.request && !held.effect);
            peer.release(id, Barrier::BeforeEffect)?;
            let event = peer.wait_done(id, WAIT)?;
            assert_eq!(event.outcome, Outcome::InvalidRequest);
            assert!(event.request && !event.effect);
            assert_eq!(event.request_bytes, bytes.len() + 1);
            assert_eq!(event.response_bytes, 0);
            assert_eq!(peer.wait_request_bytes(id, bytes.len() + 2, WAIT)?, event);
        }
        let journal = peer.shutdown()?;
        assert_eq!(
            (journal.requests, journal.effects, journal.response_bytes),
            (2, 0, 0)
        );
    }
    Ok(())
}

#[test]
fn exact_wire_expectations_are_single_use_and_redacted() -> TestResult {
    // RFC 9110 §§5.5, 7.2, 10.1.5 and RFC 9112 §§3.1, 3.2.1.
    let peer = MockServer::start()?;
    let marker = "HIDDEN-TEST-VALUE";
    let target = format!("/path?x=%2f&x={marker}");
    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: LocalHost:443\r\nUser-Agent: agent/1\r\nContent-Length: {}\r\n\r\n{marker}",
        marker.len()
    );
    let script = || -> Result<Step, MockError> {
        Step::new("POST", "LocalHost:443", &target, OK, marker.as_bytes())?
            .expect_header("user-agent", b"agent/1")?
            .expect_no_header("X-Private")?
            .expect_body(marker.as_bytes())?
            .effect()
            .purpose(17)
            .status(200)
    };
    for changed in [
        request.replace("POST", "post"),
        request.replace("LocalHost", "localhost"),
        request.replace(":443", ""),
        request.replace("%2f", "%2F"),
        request.replace("x=%2f&", ""),
        request.replace("agent/1", "agent/2"),
        request.replace("agent/1", "agent/1\r\nUser-Agent: agent/1"),
        request.replace("agent/1", "agent/1\r\nx-PRIVATE:"),
        request.replace("agent/1", "agent/1\r\nX-Private: value"),
        request.replace("\r\n\r\nH", "\r\n\r\nh"),
    ] {
        let id = peer.enqueue(script()?)?;
        let tls = send(&peer, changed.as_bytes())?;
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(event.outcome, Outcome::Mismatch);
        assert!(event.request && !event.effect && event.response_bytes == 0);
        assert_eq!(event.request_bytes, changed.len());
        drop(tls);
    }
    let step = script()?;
    let formatted = format!("{step:?} {peer:?}");
    let id = peer.enqueue(step)?;
    let mut tls = connect(peer.addr(), peer.root_der(), "localhost")?;
    for byte in request.as_bytes() {
        tls.write_all(std::slice::from_ref(byte))?;
        tls.flush()?;
    }
    assert!(receive(tls)? == [OK, marker.as_bytes()].concat());
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(
        (event.purpose, event.status, event.effect),
        (17, Some(200), true)
    );
    let error = Step::new("GET", marker, marker, b"", b"").unwrap_err();
    let journal = peer.shutdown()?;
    assert_eq!((journal.requests, journal.effects), (11, 1));
    assert_eq!(journal.body_bytes, marker.len());
    assert!(error.source().is_none());
    let output = format!("{formatted} {event:?} {journal:?} {error} {error:?}");
    for hidden in [
        marker,
        "LocalHost",
        "%2f",
        "agent/1",
        "Content-Length",
        "X-Private",
    ] {
        assert!(!output.contains(hidden));
    }
    Ok(())
}

#[test]
fn raw_faults_survive_coalesced_and_fragmented_writes() -> TestResult {
    // Informational heads (RFC 9110 §15.2), duplicate fields (§5.2), coding
    // conflicts (RFC 9112 §6.3), trailers (§7.1.2), and truncation (§8).
    let vectors: &[(&[u8], &[u8])] = &[
        (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"{}"),
        (b"HTTP/1.1 429 Rate Limited\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\n", b"x"),
        (b"HTTP/1.1 503 Busy\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", b"0\r\n\r\n"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n", b"0\r\n\r\n"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n", b"1\r\nx\r\n0\r\nX-End: a\r\n\r\n"),
        (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, identity\r\n\r\n", b"abc"),
        (b"HTTP/1.1 204 No Content\nContent-Length: 1\n\n", b"x"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"2\r\nx"),
        (b"HTTP/1.1 429 Busy\r\nContent-Length: 8\r\n\r\n", b"ab"),
        (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: example\r\n\r\n", b""),
        (b"malformed\0\xff", b""),
    ];
    let peer = MockServer::start()?;
    let mut total = 0_usize;
    for &(head, body) in vectors {
        let expected = [head, body].concat();
        for fragment in [1, 16_384] {
            let id = peer.enqueue(
                Step::new("GET", "localhost", "/", head, body)?.fragment_size(fragment)?,
            )?;
            assert!(receive(send(&peer, GET)?)? == expected);
            let event = peer.wait_done(id, WAIT)?;
            assert_eq!(event.outcome, Outcome::Complete);
            assert_eq!(event.response_bytes, expected.len());
            assert_eq!(event.body_bytes, body.len());
            total = total.checked_add(expected.len()).unwrap();
        }
    }
    let journal = peer.shutdown()?;
    assert_eq!(journal.response_bytes, total);
    assert_eq!(journal.requests, vectors.len().checked_mul(2).unwrap());
    assert_eq!(journal.effects, 0);
    Ok(())
}

#[test]
fn tls_records_confirm_coalescing_and_one_byte_delivery() -> TestResult {
    // RFC 5246 §§6.2.1, 6.2.3. TLS 1.2 exposes record type and length even
    // after negotiation. Count records without assuming TCP packet boundaries.
    const APPLICATION_DATA: u8 = 23;
    const ALERT: u8 = 21;
    let peer = MockServer::start_with(TlsVersion::Tls12)?;
    for interim_count in [4, 5] {
        // RFC 9110 §15.2. Keep the final head and first body byte together.
        let mut head = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(interim_count);
        head.extend_from_slice(OK);
        let size = head.len().checked_add(2).unwrap();
        for (limit, records) in [(size, 1), (1, size)] {
            let id = peer
                .enqueue(Step::new("GET", "localhost", "/", &head, b"{}")?.fragment_size(limit)?)?;
            let mut socket = send(&peer, GET)?.sock;
            for index in 0..=records {
                let mut header = [0; 5];
                socket.read_exact(&mut header)?;
                assert_eq!(
                    header[0],
                    if index == records {
                        ALERT
                    } else {
                        APPLICATION_DATA
                    }
                );
                let length = u64::from(u16::from_be_bytes([header[3], header[4]]));
                assert!((1..=18_432).contains(&length));
                assert_eq!(
                    io::copy(&mut (&mut socket).take(length), &mut io::sink())?,
                    length
                );
            }
            assert_eq!(socket.read(&mut [0])?, 0);
            assert_eq!(peer.wait_done(id, WAIT)?.response_bytes, size);
        }
    }
    assert_eq!(peer.shutdown()?.connections, 4);
    Ok(())
}

#[test]
fn pauses_expose_exact_offsets_and_release_only_once() -> TestResult {
    // RFC 9110 §15.2 and RFC 9112 §§2.1, 6.3. Split an informational
    // status line, then stop after the final head and within the body.
    let head = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
    let body = b"data";
    let peer = MockServer::start()?;
    let id = peer.enqueue(
        Step::new("POST", "localhost", "/apply", head, body)?
            .effect()
            .pause_at(Barrier::AfterBody(2))?
            .pause_at(Barrier::AfterHead)?
            .pause_at(Barrier::BeforeRequest)?
            .pause_at(Barrier::BeforeEffect)?
            .pause_at(Barrier::AfterEffect)?
            .pause_at(Barrier::AfterHeadBytes(7))?,
    )?;
    assert_eq!(
        peer.release(id, Barrier::BeforeRequest),
        Err(MockError::NotPaused)
    );
    let request = b"POST /apply HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
    let mut tls = send(&peer, request)?;
    for (point, requests, effects) in [
        (Barrier::BeforeRequest, 0, 0),
        (Barrier::BeforeEffect, 1, 0),
        (Barrier::AfterEffect, 1, 1),
    ] {
        peer.wait_paused(id, point, WAIT)?;
        let journal = peer.journal();
        assert_eq!(
            (journal.requests, journal.effects, journal.response_bytes),
            (requests, effects, 0)
        );
        assert_eq!(peer.release(2, point), Err(MockError::NotPaused));
        peer.release(id, point)?;
        assert_eq!(peer.release(id, point), Err(MockError::NotPaused));
    }
    let mut received = Vec::new();
    for (point, bytes) in [
        (Barrier::AfterHeadBytes(7), 7),
        (Barrier::AfterHead, head.len()),
        (Barrier::AfterBody(2), head.len().checked_add(2).unwrap()),
    ] {
        peer.wait_paused(id, point, WAIT)?;
        let journal = peer.journal();
        assert_eq!(journal.response_bytes, bytes);
        assert_eq!(journal.body_bytes, bytes.saturating_sub(head.len()));
        assert_eq!(journal.events[0].paused, Some(point));
        let offset = received.len();
        received.resize(bytes, 0);
        tls.read_exact(&mut received[offset..])?;
        peer.release(id, point)?;
    }
    received.extend_from_slice(&receive(tls)?);
    assert!(received == [head.as_slice(), body.as_slice()].concat());
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(
        (event.outcome, event.request_bytes),
        (Outcome::Complete, request.len())
    );
    assert_eq!(
        peer.wait_paused(id, Barrier::AfterEffect, WAIT),
        Err(MockError::NotPaused)
    );
    assert_eq!(peer.shutdown()?.effects, 1);
    Ok(())
}

#[test]
fn authenticated_end_differs_from_abrupt_and_early_closure() -> TestResult {
    // RFC 9112 §6.3 and §9.8, TLS closure in RFC 5246 §7.2.1 and RFC 8446 §6.1.
    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version)?;
        for abrupt in [false, true] {
            let step = Step::new("GET", "localhost", "/", head, b"suffix")?;
            let id = peer.enqueue(if abrupt { step.abrupt() } else { step })?;
            let mut tls = send(&peer, GET)?;
            let expected = [head.as_slice(), b"suffix"].concat();
            let mut bytes = vec![0; expected.len()];
            tls.read_exact(&mut bytes)?;
            assert!(bytes == expected);
            let end = tls.read(&mut [0]);
            let event = peer.wait_done(id, WAIT)?;
            if abrupt {
                assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                assert_eq!(event.outcome, Outcome::Abrupt);
            } else {
                assert_eq!(end?, 0);
                assert_eq!(event.outcome, Outcome::Complete);
            }
        }
        let id = peer.enqueue(ordinary()?.disconnect_at(Barrier::BeforeHandshake)?)?;
        assert!(connect(peer.addr(), peer.root_der(), "localhost").is_err());
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Abrupt);
        let id = peer.enqueue(ordinary()?.disconnect_at(Barrier::AfterBody(1))?)?;
        let mut tls = send(&peer, GET)?;
        let mut reply = Vec::new();
        let end = tls.read_to_end(&mut reply);
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert!(reply == [OK, b"{"].concat());
        assert_eq!(peer.wait_done(id, WAIT)?.body_bytes, 1);
        let journal = peer.shutdown()?;
        assert_eq!((journal.connections, journal.requests), (4, 3));
    }
    Ok(())
}

#[test]
fn fifo_exhaustion_cannot_replay_an_effect() -> TestResult {
    let peer = MockServer::start()?;
    let first = peer.enqueue(ordinary()?.effect().purpose(1))?;
    let second = peer.enqueue(Step::new("GET", "localhost", "/two", OK, b"{}")?.purpose(2))?;
    assert!(receive(send(&peer, GET)?)? == [OK, b"{}"].concat());
    assert_eq!(peer.wait_done(first, WAIT)?.outcome, Outcome::Complete);
    let mismatch = send(&peer, GET)?;
    assert_eq!(peer.wait_done(second, WAIT)?.outcome, Outcome::Mismatch);
    drop(mismatch);
    let extra = send(&peer, GET)?;
    assert_eq!(peer.wait_done(3, WAIT)?.outcome, Outcome::Exhausted);
    drop(extra);
    let fourth = peer.enqueue(ordinary()?.purpose(4))?;
    assert_eq!(fourth, 4);
    assert!(receive(send(&peer, GET)?)? == [OK, b"{}"].concat());
    assert_eq!(peer.wait_done(fourth, WAIT)?.outcome, Outcome::Complete);
    let journal = peer.shutdown()?;
    let order: Vec<_> = journal.events.iter().map(|e| (e.id, e.purpose)).collect();
    assert_eq!(order, [(1, 1), (2, 2), (3, 0), (4, 4)]);
    assert_eq!(
        (journal.requests, journal.effects, journal.exhausted),
        (4, 1, 1)
    );
    assert_eq!(journal.body_bytes, 4);
    Ok(())
}

#[test]
fn shutdown_and_drop_interrupt_live_connections() -> TestResult {
    let peer = MockServer::start()?;
    let id = peer.enqueue(ordinary()?.effect().pause_at(Barrier::AfterHead)?)?;
    let tls = send(&peer, GET)?;
    peer.wait_paused(id, Barrier::AfterHead, WAIT)?;
    assert_eq!(
        peer.wait_done(id, Duration::from_millis(1)),
        Err(MockError::Timeout)
    );
    let journal = peer.shutdown()?;
    assert_eq!(
        (journal.requests, journal.effects, journal.body_bytes),
        (1, 1, 0)
    );
    assert_eq!(journal.events[0].outcome, Outcome::Stopped);
    assert_eq!(journal.events[0].paused, None);
    assert!(receive(tls).is_err());

    let peer = MockServer::start()?;
    let address = peer.addr();
    let id = peer.enqueue(ordinary()?.pause_at(Barrier::BeforeHandshake)?)?;
    let mut socket = TcpStream::connect_timeout(&address, WAIT)?;
    socket.set_read_timeout(Some(WAIT))?;
    peer.wait_paused(id, Barrier::BeforeHandshake, WAIT)?;
    drop(peer);
    assert_eq!(socket.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn incomplete_reads_and_forgotten_pauses_expire_without_holding_the_worker() -> TestResult {
    let peer = MockServer::start()?;
    let limit = Duration::from_millis(500);
    let id = peer.enqueue(ordinary()?.timeout(limit)?)?;
    let socket = TcpStream::connect_timeout(&peer.addr(), WAIT)?;
    assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::TimedOut);
    drop(socket);
    let id = peer.enqueue(ordinary()?.timeout(limit)?.effect())?;
    let partial = b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\nabc";
    let tls = send(&peer, partial)?;
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(event.outcome, Outcome::TimedOut);
    assert_eq!(event.request_bytes, partial.len());
    assert!(!event.request && !event.effect);
    drop(tls);
    let id = peer.enqueue(
        ordinary()?
            .timeout(limit)?
            .pause_at(Barrier::AfterEffect)?
            .effect(),
    )?;
    let tls = send(&peer, GET)?;
    peer.wait_paused(id, Barrier::AfterEffect, WAIT)?;
    let event = peer.wait_done(id, WAIT)?;
    assert_eq!(event.outcome, Outcome::TimedOut);
    assert!(event.request && event.effect && event.paused.is_none());
    assert_eq!(
        peer.release(id, Barrier::AfterEffect),
        Err(MockError::NotPaused)
    );
    drop(tls);
    let id = peer.enqueue(ordinary()?)?;
    assert!(receive(send(&peer, GET)?)? == [OK, b"{}"].concat());
    assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::Complete);
    let journal = peer.shutdown()?;
    assert_eq!(
        (journal.connections, journal.requests, journal.effects),
        (4, 2, 1)
    );
    Ok(())
}

// Reap the child even if the parent test fails at a barrier.
struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn killing_a_separate_client_preserves_effect_and_peer() -> TestResult {
    const PORT: &str = "CERTWRIGHT_MOCK_TEST_CHILD_PORT";
    if let Ok(value) = env::var(PORT) {
        // This subprocess receives only a loopback port and the public test root.
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, value.parse::<u16>()?));
        let mut root = Vec::new();
        io::stdin().take(4096).read_to_end(&mut root)?;
        let mut tls = connect(address, &root, "localhost")?;
        tls.write_all(b"POST /apply HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")?;
        tls.flush()?;
        tls.read_exact(&mut [0])?;
        return Err("unexpected reply to a paused worker".into());
    }

    let peer = MockServer::start()?;
    let point = Barrier::AfterEffect;
    let id = peer.enqueue(
        Step::new("POST", "localhost", "/apply", OK, b"{}")?
            .effect()
            .pause_at(point)?
            .disconnect_at(point)?,
    )?;
    let mut child = Worker(
        Command::new(env::current_exe()?)
            .args([
                "--exact",
                "killing_a_separate_client_preserves_effect_and_peer",
            ])
            .env(PORT, peer.addr().port().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    child
        .0
        .stdin
        .take()
        .ok_or("worker stdin unavailable")?
        .write_all(peer.root_der())?;
    peer.wait_paused(id, point, WAIT)?;
    assert!(child.0.try_wait()?.is_none());
    child.0.kill()?;
    assert!(!child.0.wait()?.success());
    assert_eq!(peer.journal().effects, 1);
    peer.release(id, point)?;
    let first = peer.wait_done(id, WAIT)?;
    assert_eq!(first.outcome, Outcome::Abrupt);
    assert!(first.effect && first.response_bytes == 0);
    let next = peer.enqueue(ordinary()?)?;
    assert!(receive(send(&peer, GET)?)? == [OK, b"{}"].concat());
    assert_eq!(peer.wait_done(next, WAIT)?.outcome, Outcome::Complete);
    let journal = peer.shutdown()?;
    assert_eq!(
        (journal.requests, journal.effects, journal.connections),
        (2, 1, 2)
    );
    Ok(())
}

#[test]
fn a_large_intermediate_uses_multiple_tls_records_with_explicit_trust() -> TestResult {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with_large_chain(version)?;
        let id = peer.enqueue(ordinary()?)?;
        let tls = send(&peer, GET)?;
        let certificates = tls.conn.peer_certificates().unwrap();
        assert_eq!(certificates.len(), 2);
        assert!(certificates[1].len() > 32_768);
        assert_eq!(receive(tls)?, [OK, b"{}"].concat());
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(
            (event.tls, event.outcome),
            (Some(version), Outcome::Complete)
        );
    }
    Ok(())
}

#[test]
fn authenticated_tls_end_can_precede_a_tcp_half_close() -> TestResult {
    // RFC 5246 §7.2.1 and RFC 8446 §6.1. Confirm EOF at TLS while the underlying
    // TCP peer still waits for the client and has sent no FIN.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version)?;
        let step = ordinary()?.notify_then_await_client_close();
        let id = peer.enqueue(step)?;
        let mut tls = send(&peer, GET)?;
        let mut response = Vec::new();
        (&mut tls).take(1024).read_to_end(&mut response)?;
        assert!(response == [OK, b"{}"].concat());
        assert_eq!(peer.journal().events[id - 1].outcome, Outcome::Active);
        tls.sock.set_nonblocking(true)?;
        let pending = tls.sock.peek(&mut [0_u8]);
        assert!(matches!(pending, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        drop(tls);
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::ClientClosed);
    }
    Ok(())
}

#[test]
fn the_peer_observes_client_closure_separately_from_server_timeout() -> TestResult {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version)?;
        for finish in [None, Some(true), Some(false)] {
            let id = peer.enqueue(ordinary()?.effect().await_client_close())?;
            let mut tls = send(&peer, GET)?;
            let mut response = vec![0; OK.len() + 2];
            tls.read_exact(&mut response)?;
            assert!(response == [OK, b"{}"].concat());
            assert_eq!(peer.journal().events[id - 1].outcome, Outcome::Active);
            match finish {
                None => drop(tls),
                Some(true) => {
                    tls.conn.send_close_notify();
                    tls.flush()?;
                }
                Some(false) => {
                    tls.write_all(b"X")?;
                    tls.flush()?;
                }
            }
            let expected = if finish == Some(false) {
                Outcome::InvalidRequest
            } else {
                Outcome::ClientClosed
            };
            let event = peer.wait_done(id, WAIT)?;
            assert_eq!(event.outcome, expected);
            // Once the response is visible, another octet cannot undo or repeat the effect.
            assert!(event.request && event.effect);
        }

        let id = peer.enqueue(
            ordinary()?
                .await_client_close()
                .timeout(Duration::from_secs(1))?,
        )?;
        let _still_open = send(&peer, GET)?;
        assert_eq!(peer.wait_done(id, WAIT)?.outcome, Outcome::TimedOut);
        let journal = peer.shutdown()?;
        assert_eq!((journal.requests, journal.effects), (4, 3));
    }
    Ok(())
}

#[test]
fn a_tls_close_before_http_is_distinct_from_disconnection_or_a_partial_request() -> TestResult {
    // RFC 5246 §7.2.1 and RFC 8446 §6.1. Only a TLS alert authenticates the end.
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with(version)?;
        for (partial, notify) in [(false, true), (false, false), (true, true)] {
            let id = peer.enqueue(ordinary()?.pause_at(Barrier::BeforeRequest)?)?;
            let mut tls = connect(peer.addr(), peer.root_der(), "localhost")?;
            peer.wait_paused(id, Barrier::BeforeRequest, WAIT)?;
            if partial {
                tls.write_all(b"G")?;
            }
            if notify {
                tls.conn.send_close_notify();
                tls.flush()?;
            } else {
                tls.sock.shutdown(std::net::Shutdown::Write)?;
            }
            peer.release(id, Barrier::BeforeRequest)?;
            let event = peer.wait_done(id, WAIT)?;
            assert_eq!(event.outcome, Outcome::Disconnected);
            assert_eq!(
                event.close_notify_before_request,
                (!partial).then_some(notify)
            );
            assert_eq!(
                (event.request_bytes, event.response_bytes),
                (usize::from(partial), 0)
            );
        }
        assert_eq!(peer.shutdown()?.requests, 0);
    }
    Ok(())
}

#[test]
fn http2_negotiation_ends_before_request_processing() -> TestResult {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let peer = MockServer::start_with_alpn(version, Alpn::Http2Only)?;
        let id = peer.enqueue(Step::new("GET", "localhost", "/", OK, b"ok")?)?;
        let _tls = negotiate(
            peer.addr(),
            peer.root_der(),
            "localhost",
            &[&TLS13, &TLS12],
            b"h2",
        )?;
        let event = peer.wait_done(id, WAIT)?;
        assert_eq!(event.outcome, Outcome::UnsupportedProtocol);
        assert_eq!(event.tls, Some(version));
        assert_eq!(event.request_bytes, 0);
        assert_eq!(peer.shutdown()?.requests, 0);
    }
    Ok(())
}
