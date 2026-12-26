//! The peer independently checks every protected URL, payload, ES256 signature and nonce.

use base64ct::{Base64, Encoding};
use certwright::{CertificateProperties, Formats, MediaType, Primary};
use certwright_mock::{MockServer, Outcome, Step};

use super::{Result, WAIT, fixture};

// RFC 8555 §§7.4.2 and 9.1, MTC draft 09 §9.2 and TAI draft 08 §§7.3–7.4.
// Design §11.2 fixes the local order. Do not derive the wire oracle from Formats::accept.
const PEM: &str = "application/pem-certificate-chain";
const EXTENDED: &str = "application/pem-certificate-chain-with-properties";
const FLEXIBLE: &str =
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain";

// TAI draft 08 §§4 and 7–7.3. Synthetic ID 32473.1 from the public property vectors.
// Use CRLF before the LF-terminated leaf to detect normalization of the original response.
const PROPERTIES: &[u8] = b"\x00\x08\x00\x00\x00\x04\x81\xfd\x59\x01";
const HEADER: &str = "-----BEGIN CERTIFICATE PROPERTIES-----\r\n\
    AAgAAAAEgf1ZAQ==\r\n\
    -----END CERTIFICATE PROPERTIES-----\r\n";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Representation {
    Ordinary,
    Extended,
}

impl Representation {
    pub(super) fn body(self) -> String {
        match self {
            Self::Ordinary => fixture::LEAF.to_owned(),
            Self::Extended => format!("{HEADER}{}", fixture::LEAF),
        }
    }

    pub(super) fn check(self, primary: &Primary) -> Result<()> {
        let (media, properties) = match self {
            Self::Ordinary => (MediaType::PemChain, None),
            Self::Extended => (MediaType::PemChainWithProperties, Some(PROPERTIES)),
        };
        assert_eq!(primary.media_type(), media);
        if primary.properties().map(CertificateProperties::as_bytes) != properties {
            return Err("unexpected certificate properties".into());
        }
        if let Some(list) = primary.properties() {
            let id = list.trust_anchor_id().ok_or("missing anchor hint")?;
            if id.as_bytes() != b"\x81\xfd\x59\x01" {
                return Err("unexpected anchor hint".into());
            }
        }
        let encoded: String = fixture::LEAF
            .lines()
            .filter(|s| !s.starts_with('-'))
            .collect();
        let mut buffer = vec![0; encoded.len()];
        let leaf = Base64::decode(&encoded, &mut buffer).map_err(|_| "invalid leaf fixture")?;
        assert!(primary.leaf_der() == leaf && primary.certificates().eq([leaf]));
        Ok(())
    }
}

fn reply(
    server: &MockServer,
    method: &str,
    path: &str,
    status: u16,
    fields: &str,
    body: &str,
) -> Result<Step> {
    let head = format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n{fields}\r\n",
        body.len(),
    );
    let step = Step::new(
        method,
        &server.authority(),
        path,
        head.as_bytes(),
        body.as_bytes(),
    )?
    .timeout(WAIT)?
    .expect_sni("localhost")?;
    Ok(step)
}

// RFC 8555 §§6.5 and 7.2. The first KID operation starts cold after registration.
fn nonce(server: &MockServer, value: &str) -> Result<()> {
    let fields = format!("Replay-Nonce: {value}\r\nCache-Control: no-store\r\n");
    server.enqueue(
        reply(server, "HEAD", "/nonce", 200, &fields, "")?
            .expect_no_header("accept")?
            .expect_body(b"")?
            .issue_nonce(value)?,
    )?;
    Ok(())
}

pub(super) fn script(
    server: &MockServer,
    point: &[u8],
    formats: Formats,
    response: Representation,
    body: &str,
) -> Result<()> {
    // RFC 8555 §§7.1.1 and 7.3 and ACME Profiles draft 03 §3.
    let origin = server.origin();
    let kid = format!("{origin}/account/1");
    let json = "Content-Type: application/json\r\n";
    let directory = format!(
        r#"{{
            "newNonce":"{origin}/nonce","newAccount":"{origin}/register",
            "newOrder":"{origin}/create","meta":{{"profiles":{{"test-mtc":"Synthetic"}}}}
        }}"#
    );
    server.enqueue(reply(server, "GET", "/directory", 200, json, &directory)?.expect_body(b"")?)?;
    nonce(server, "AQ")?;
    let fields = format!("{json}Location: {kid}\r\nReplay-Nonce: Ag\r\n");
    let account = format!(r#"{{"status":"valid","orders":"{origin}/orders"}}"#);
    server.enqueue(
        reply(server, "POST", "/register", 201, &fields, &account)?
            .expect_jwk(&format!("{origin}/register"), point, "AQ", b"{}")?
            .issue_nonce("Ag")?
            .effect(),
    )?;

    // RFC 8555 §§7.1.3 and 7.4 and ACME Profiles draft 03 §4. Already authorized.
    nonce(server, "Aw")?;
    let create = br#"{"identifiers":[{"type":"dns","value":"leaf.test"}],"profile":"test-mtc"}"#;
    let order = format!(
        r#""identifiers":[{{"type":"dns","value":"leaf.test"}}],"profile":"test-mtc",
            "expires":"2099-01-01T00:00:00Z","authorizations":["{origin}/auth/1"],
            "finalize":"{origin}/finalize/1""#
    );
    let ready = format!(r#"{{"status":"ready",{order}}}"#);
    let fields = format!("{json}Location: {origin}/order/1\r\nReplay-Nonce: BA\r\n");
    server.enqueue(
        reply(server, "POST", "/create", 201, &fields, &ready)?
            .expect_kid(&format!("{origin}/create"), point, &kid, "Aw", create)?
            .issue_nonce("BA")?
            .effect(),
    )?;
    let finalize = format!(r#"{{"csr":"{}"}}"#, fixture::CSR);
    let valid = format!(r#"{{"status":"valid",{order},"certificate":"{origin}/cert/%31"}}"#);
    let fields = format!("{json}Location: {origin}/order/1\r\nReplay-Nonce: BQ\r\n");
    server.enqueue(
        reply(server, "POST", "/finalize/1", 200, &fields, &valid)?
            .expect_kid(
                &format!("{origin}/finalize/1"),
                point,
                &kid,
                "BA",
                finalize.as_bytes(),
            )?
            .issue_nonce("BQ")?
            .effect(),
    )?;

    // RFC 8555 §§6.3 and 7.4.2. One signed POST-as-GET with exactly one Accept field.
    let accept = match formats {
        Formats::PemChain => PEM,
        Formats::MtcFlexible => FLEXIBLE,
        Formats::MtcStrict => EXTENDED,
        _ => return Err("unexpected download policy".into()),
    };
    let media = match response {
        Representation::Ordinary => PEM,
        Representation::Extended => EXTENDED,
    };
    let fields = format!("Content-Type: {media}\r\nReplay-Nonce: Bg\r\n");
    server.enqueue(
        reply(server, "POST", "/cert/%31", 200, &fields, body)?
            .expect_kid(&format!("{origin}/cert/%31"), point, &kid, "BQ", b"")?
            .expect_header("accept", accept.as_bytes())?
            .issue_nonce("Bg")?,
    )?;
    Ok(())
}

pub(super) fn finish(server: MockServer) -> Result<()> {
    server.wait_done(7, WAIT)?;
    let journal = server.shutdown()?;
    assert!(journal.connections == 7 && journal.requests == 7 && journal.exhausted == 0);
    assert!(journal.effects == 3 && journal.events.len() == 7);
    for event in journal.events {
        assert_eq!(event.tls, Some(certwright_mock::TlsVersion::Tls13));
        assert_eq!(event.group, Some(certwright_mock::TlsGroup::X25519MlKem768));
        assert!(event.request && event.effect == matches!(event.id, 3 | 5 | 6));
        // A client may close the socket immediately after receiving the complete body.
        assert!(matches!(
            event.outcome,
            Outcome::Complete | Outcome::Disconnected
        ));
    }
    Ok(())
}
