//! Management of disposable Pebble v2.10.3 peers. All sockets are literal IPv4 loopback.
//! Only the test peer's management API is used here. The ACME path uses the public client.

use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned, crypto::aws_lc_rs,
    pki_types::CertificateDer,
};
use serde_json::Value;

pub(super) const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub(super) const WAIT: Duration = Duration::from_secs(10);

pub(super) fn root() -> Vec<u8> {
    let bytes = std::fs::read("/input/root.der").unwrap();
    // Pebble v2.10.3 test/certs/pebble.minica.pem. Pin the TLS fixture before trusting it.
    assert_eq!(
        ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, &bytes).as_ref(),
        &[
            0x51, 0xeb, 0x79, 0x79, 0x9d, 0x8e, 0xd3, 0x2a, 0x3d, 0xc8, 0x68, 0x54, 0xbf, 0x2c,
            0xfa, 0x36, 0xa0, 0x22, 0xa3, 0x2e, 0x4a, 0x77, 0x6e, 0x8e, 0xaa, 0x5c, 0xaa, 0x98,
            0xdf, 0xfa, 0xb5, 0xbf
        ],
    );
    bytes
}

fn connect(port: u16) -> TcpStream {
    let peer = SocketAddr::from((HOST, port));
    let stream = TcpStream::connect_timeout(&peer, WAIT).unwrap();
    assert_eq!(stream.peer_addr().unwrap(), peer);
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream
}

// Both Go management services support HTTP/1.0 and close-delimited responses.
// RFC 9112 §6.3. Never redirect, follow links or include the response in diagnostics.
fn result(mut stream: impl Read + Write, header: &str, body: &[u8]) -> Vec<u8> {
    const CAP: u64 = 128 * 1024;
    stream.write_all(header.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.take(CAP).read_to_end(&mut response).unwrap();
    assert!(response.len() < 131_072);
    assert!(response.starts_with(b"HTTP/1.0 200 ") || response.starts_with(b"HTTP/1.1 200 "));
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        .checked_add(4)
        .unwrap();
    response.split_off(end)
}

pub(super) fn manage(path: &str, value: &Value) -> Vec<u8> {
    // pebble-challtestsrv v2.10.3 README, DNS-01 and Request History.
    assert!(matches!(
        path,
        "set-txt" | "clear-txt" | "dns-request-history" | "clear-request-history"
    ));
    let data = serde_json::to_vec(value).unwrap();
    let request = format!(
        "POST /{path} HTTP/1.0\r\nHost: localhost:8055\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        data.len()
    );
    result(connect(8055), &request, &data)
}

fn management_get(port: u16, path: &str) -> Vec<u8> {
    // Pebble v2.10.3 README, CA certificates. Use the independent, authenticated management
    // service for trust anchors. Never accept a root from the downloaded chain as trusted.
    assert!((14000..=14002).contains(&port));
    let management = port.checked_add(1000).unwrap();
    let mut trust = RootCertStore::empty();
    trust.add(CertificateDer::from(root())).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(trust)
        .with_no_client_auth();
    let connection =
        ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
    let stream = StreamOwned::new(connection, connect(management));
    result(
        stream,
        &format!(
            "GET /{path} HTTP/1.0\r\nHost: localhost:{management}\r\nConnection: close\r\n\r\n"
        ),
        &[],
    )
}

pub(super) fn save_issuer(port: u16) -> Vec<u8> {
    let bytes = management_get(port, "roots/0");
    assert!(bytes.starts_with(b"-----BEGIN CERTIFICATE-----"));
    std::fs::write(format!("/work/evidence/root-{port}.pem"), &bytes).unwrap();
    bytes
}

// Pebble v2.10.3 wfe/wfe.go handleCertStatusBySerial and core/types.go Chain.
// Compare the entire original leaf block. A matching serial alone is insufficient.
pub(super) fn check_status(serial: u64, chain: &[u8], revoked: bool) {
    let data = management_get(14002, &format!("cert-status-by-serial/{serial:x}"));
    let reply: Value = serde_json::from_slice(&data).unwrap();
    assert!(reply["Serial"].eq(&format!("{serial:x}")));
    let pem = reply["Certificate"].as_str().unwrap();
    assert!(
        pem.starts_with("-----BEGIN CERTIFICATE-----\n")
            && pem.ends_with("-----END CERTIFICATE-----\n")
            && pem.matches("-----BEGIN CERTIFICATE-----").count() == 1
            && chain.starts_with(pem.as_bytes())
    );
    if revoked {
        // RFC 5280 §5.3.1, superseded.
        assert!(reply["Status"] == "Revoked" && reply["Reason"] == 4);
        assert!(reply["RevokedAt"].as_str().is_some_and(|s| !s.is_empty()));
    } else {
        assert!(reply["Status"].eq("Valid"));
        assert!(reply.get("Reason").is_none() && reply.get("RevokedAt").is_none());
    }
}
