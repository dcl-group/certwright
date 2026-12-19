//! A bounded in-memory transcript. No target is resolved and no challenge is published.

use certwright::{AdapterError, AdapterResult, Dispatched, Method, Purpose};

// RFC 8555 §§7.4, 7.4.2 and 9.1. The primary is the synthetic leaf and issuer in flow.json.
pub(super) const LOCATION: &str = "https://127.0.0.1/orders/%31?slot=1";
pub(super) const PEM: &str = "application/pem-certificate-chain";
pub(super) const CHAIN: &[u8] = include_bytes!("inputs/chain.pem");
pub(super) const EXCHANGES: usize = 19;

// RFC 8555 §7.1.2.1. A distinct investigation can find the same names at another URL.
const PAGE: &[u8] = br#"{"orders":["https://127.0.0.1/prior/%32"]}"#;

type Reply = (&'static str, &'static [u8], Option<&'static str>);

pub(super) fn step(index: usize, request: &Dispatched<'_>) -> AdapterResult<Reply> {
    // RFC 7515 §7.2.2, RFC 8555 §§6.3, 7.4 and 7.5.1. Compare this client's compact
    // payload member. The signed peer suite independently verifies complete envelopes.
    let expected = match request.purpose() {
        Purpose::NewOrder => include_str!("inputs/create"),
        Purpose::Acknowledge => "e30",
        Purpose::Finalize => include_str!("inputs/finalize"),
        _ => "",
    };
    let payload = str::from_utf8(request.payload())
        .ok()
        .and_then(|body| body.split_once(r#""payload":""#))
        .and_then(|(_, rest)| rest.split_once('"'));
    if request.method() != Method::Post || !matches!(payload, Some((value, _)) if value == expected)
    {
        return Err(AdapterError::PolicyDenied);
    }

    // RFC 8555 §§6.5 and 7. Each response supplies a distinct nonce for the next KID request.
    let order = "/orders/%31?slot=1";
    let (path, body, nonce): (_, &[u8], _) = match (index, request.purpose()) {
        (7, Purpose::NewOrder) => ("/order", include_bytes!("inputs/order-pending"), "Bw"),
        (8, Purpose::ReadAuthorization) => ("/auth/%41", include_bytes!("inputs/reused"), "CA"),
        (9, Purpose::ReadAuthorization) => {
            ("/auth/wild", include_bytes!("inputs/wild-pending"), "CQ")
        }
        (10, Purpose::Acknowledge) => {
            ("/challenge/wild", include_bytes!("inputs/processing"), "Cg")
        }
        (11, Purpose::ReadChallenge) => {
            ("/challenge/wild", include_bytes!("inputs/validated"), "Cw")
        }
        (12, Purpose::ReadAuthorization) => {
            ("/auth/wild", include_bytes!("inputs/wild-valid"), "DA")
        }
        (13, Purpose::ReadOrder) => (order, include_bytes!("inputs/order-ready"), "DQ"),
        (14, Purpose::Finalize) => (
            "/finalize/%31",
            include_bytes!("inputs/order-processing"),
            "Dg",
        ),
        (15, Purpose::ReadOrder) => (order, include_bytes!("inputs/order-valid"), "Dw"),
        (16, Purpose::Download) => ("/certificate/%31", CHAIN, "EA"),
        (17, Purpose::ListOrders) => ("/list", PAGE, "EQ"),
        (18, Purpose::ReadOrder) => ("/prior/%32", include_bytes!("inputs/order-ready"), "Eg"),
        _ => return Err(AdapterError::PolicyDenied),
    };
    Ok((path, body, Some(nonce)))
}
