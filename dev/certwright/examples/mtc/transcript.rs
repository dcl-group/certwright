//! Fixed synthetic ACME responses for the MTC example.

use certwright::{Purpose, RoutingPolicy};

use super::{
    fixture,
    offline::{Script, Step},
};

// MTC draft 09 §§9.1–9.2, Trust Anchor IDs draft 08 §§7–7.4 and RFC 8555 §9.1.
// The example properties carry the synthetic relative OID 32473.1.
const ACCEPT: &str =
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain";
const EXTENDED: &str = "application/pem-certificate-chain-with-properties";
const HEADER: &str = "-----BEGIN CERTIFICATE PROPERTIES-----\nAAgAAAAEgf1ZAQ==\n-----END CERTIFICATE PROPERTIES-----\n";
const PRIMARY: &str = "https://ca.example/cert/primary";
const MORE: &str = "https://ca.example/cert/other";
const FINALIZE: &str = "https://ca.example/finalize/1";

fn download(url: &'static str, status: u16, body: impl Into<Vec<u8>>) -> Step {
    let mut step = Step::new(Purpose::Download, url, status, body);
    step.accept = Some(ACCEPT);
    step
}

pub(super) fn peer(routes: &RoutingPolicy) -> Script {
    // RFC 8555 §§7.1.3, 7.2–7.4 and ACME Profiles draft 03 §4.
    let fields = format!(
        r#""identifiers":[{{"type":"dns","value":"leaf.test"}}],
        "profile":"offline","expires":"2027-01-01T00:00:00Z",
        "authorizations":["https://ca.example/auth/1"],"finalize":"{FINALIZE}""#
    );
    let ready = format!(r#"{{"status":"ready",{fields}}}"#);
    let valid = format!(r#"{{"status":"valid",{fields},"certificate":"{PRIMARY}"}}"#);
    let nonce = |value| {
        Step::new(Purpose::NewNonce, "https://ca.example/nonce", 200, "")
            .field("Cache-Control", "no-store")
            .field("Replay-Nonce", value)
    };
    Script::new(
        routes,
        [
            nonce("AA"),
            Step::new(
                Purpose::NewAccount,
                "https://ca.example/register",
                201,
                r#"{"status":"valid"}"#,
            )
            .field("Location", "https://ca.example/accounts/1")
            .field("Replay-Nonce", "AQ"),
            nonce("Ag"),
            Step::new(Purpose::NewOrder, "https://ca.example/order", 201, ready)
                .field("Location", "https://ca.example/orders/1")
                .field("Replay-Nonce", "Aw"),
            Step::new(Purpose::Finalize, FINALIZE, 200, valid).field("Replay-Nonce", "BA"),
            download(PRIMARY, 200, fixture::LEAF)
                .field("Link", "<other>; rel=acme-optional-alternate")
                .field("Replay-Nonce", "BQ"),
            download(MORE, 202, "pending")
                .field("Content-Type", "text/plain")
                .field("Retry-After", "30")
                .field("Replay-Nonce", "Bg"),
            download(MORE, 200, format!("{HEADER}{}", fixture::LEAF))
                .field("Content-Type", EXTENDED)
                .field("Replay-Nonce", "Bw"),
        ],
    )
}
