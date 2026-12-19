//! Independent byte expectations. No client encoder or decoder builds these scripts.

use certwright_mock::{Barrier, Event, MockServer, Outcome, Step};

use super::{Call, Exchange, Run, WAIT};

// RFC 8555 §§6.4 and 7.1.1. Preserve the query and both escape spellings in every JWS.
pub(super) const DIR: &str = "/directory";
pub(super) const NONCE: &str = "/nonce";
pub(super) const ENROLL: &str = "/new-account?x=%2f&x=%2F";
pub(super) const ACCOUNT: &str = "/acct/1?view=%2B&view=%2b";
pub(super) const DIFFERENT: &str = "/acct/1?view=%2B&view=%2B";
pub(super) const TERMS: &str = "/terms?revision=1";
pub(super) const ORDERS: &str = "/acct/1/orders";

// RFC 8555 §§7.3, 7.3.1 and 7.3.2. The read uses zero octets (§6.3).
const REGISTER: &[u8] = br#"{"termsOfServiceAgreed":true}"#;
const LOOKUP: &[u8] = br#"{"onlyReturnExisting":true}"#;
const UPDATE: &[u8] = br#"{"contact":["mailto:alerts%2B1@recovery.invalid"]}"#;
pub(super) const CONTACT: &str = "mailto:alerts%2B1@recovery.invalid";
pub(super) const ABSENT: &str = "urn:ietf:params:acme:error:accountDoesNotExist";

// The mock serves connections serially. Its one signed effect can enqueue work for later
// acceptance. Lookup responses depend on whether that work has actually been applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Remote {
    Empty,
    Queued,
    Registered,
    Updated,
}

fn step(server: &MockServer, method: &str, path: &str, head: &str, body: &[u8]) -> Step {
    // The local HTTP/1.1 profile requires both fields (RFC 9110 §§7.6.1 and 12.5.3).
    Step::new(method, &server.authority(), path, head.as_bytes(), body)
        .unwrap()
        .timeout(WAIT)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
        .expect_header("accept-encoding", b"identity")
        .unwrap()
        .await_client_close()
}

fn directory(origin: &str) -> String {
    // RFC 8555 §7.1.1. Only the supported operations are advertised in this fixture.
    format!(
        r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}{ENROLL}","newOrder":"{origin}/new-order","meta":{{"termsOfService":"{origin}{TERMS}"}}}}"#
    )
}

fn account(origin: &str, read: bool) -> String {
    // RFC 8555 §§7.1.2 and 7.3.2. Omit the contact echo until the explicit read.
    let contacts = if read {
        r#","contact":["mailto:alerts%2B1@recovery.invalid"]"#
    } else {
        ""
    };
    format!(r#"{{"status":"valid","orders":"{origin}{ORDERS}"{contacts}}}"#)
}

// Deterministic, distinct grants for this worker-loss test only (RFC 8555 §§6.5 and 7.2).
// The second value is on the POST response. It must not be used by a reopened client or
// cross from the pending key to the active account partition.
fn grants(call: Call) -> (&'static str, &'static str) {
    match call {
        Call::Register => ("AA", "AQ"),
        Call::EarlyLookup => ("Ag", "Aw"),
        Call::Lookup => ("BA", "BQ"),
        Call::Update => ("Bg", "Bw"),
        Call::Read => ("CA", "CQ"),
        _ => panic!("unexpected signed operation"),
    }
}

fn post(server: &MockServer, point: &[u8], call: Call, run: Run, remote: Remote) -> Step {
    let (nonce, next) = grants(call);
    let origin = server.origin();
    let kid = format!("{origin}{ACCOUNT}");
    // RFC 8555 §§6.2–6.5 and 7.3–7.3.2. Check both the signed URL and HTTP target.
    let (path, payload, code) = match (call, remote) {
        (Call::Register, Remote::Empty) => (ENROLL, REGISTER, 201),
        (Call::EarlyLookup | Call::Lookup, Remote::Queued) => (ENROLL, LOOKUP, 400),
        (Call::EarlyLookup | Call::Lookup, Remote::Registered) => (ENROLL, LOOKUP, 200),
        (Call::Update, Remote::Registered) => (ACCOUNT, UPDATE, 200),
        (Call::Read, Remote::Updated) => (ACCOUNT, b"".as_slice(), 200),
        _ => panic!("unexpected POST"),
    };
    let (body, media) = if code == 400 {
        (
            format!(r#"{{"type":"{ABSENT}","status":400}}"#),
            "application/problem+json",
        )
    } else {
        (account(&origin, call == Call::Read), "application/json")
    };
    let location = if run == Run::Conflict {
        // A single escape spelling changes the binding (RFC 8555 §6.4 and design §6.2).
        format!("Location: {origin}{DIFFERENT}\r\n")
    } else if path == ENROLL && code != 400 {
        format!("Location: {kid}\r\n")
    } else {
        String::new()
    };
    let head = format!(
        "HTTP/1.1 {code} Status\r\nContent-Type: {media}\r\nReplay-Nonce: {next}\r\n{location}Content-Length: {}\r\n\r\n",
        body.len()
    );
    let response = step(server, "POST", path, &head, body.as_bytes())
        .issue_nonce(next)
        .unwrap();
    let signed = if path == ENROLL {
        response.expect_jwk(&format!("{origin}{path}"), point, nonce, payload)
    } else {
        response.expect_kid(&kid, point, &kid, nonce, payload)
    }
    .unwrap();
    match (call, run) {
        (Call::Register, Run::Lost) | (Call::Update, Run::LostUpdate) => signed
            .effect()
            .pause_at(Barrier::AfterEffect)
            .unwrap()
            .disconnect_at(Barrier::AfterEffect)
            .unwrap(),
        (Call::Update, Run::DelayedUpdate) => signed
            .effect()
            .pause_at(Barrier::BeforeEffect)
            .unwrap()
            .disconnect_at(Barrier::AfterEffect)
            .unwrap(),
        (Call::Register, Run::Headers) => signed
            .effect()
            .status(code)
            .unwrap()
            .pause_at(Barrier::AfterHead)
            .unwrap()
            .disconnect_at(Barrier::AfterHead)
            .unwrap(),
        (Call::Register, Run::Queued) => {
            signed.effect().disconnect_at(Barrier::AfterEffect).unwrap()
        }
        (Call::Register, Run::Truncated) => signed
            .effect()
            .status(code)
            .unwrap()
            .disconnect_at(Barrier::AfterBody(1))
            .unwrap(),
        (Call::Register | Call::Update, _) => signed.effect().status(code).unwrap(),
        _ => signed.status(code).unwrap(),
    }
}

pub(super) fn enqueue(
    server: &MockServer,
    point: &[u8],
    run: Run,
    exchange: Exchange,
    remote: Remote,
) -> usize {
    let expectation = match exchange {
        Exchange::Primary(call) if call == run.directory() => {
            let body = directory(&server.origin());
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            step(server, "GET", DIR, &head, body.as_bytes())
                .expect_body(&[])
                .unwrap()
                .status(200)
                .unwrap()
        }
        Exchange::Nonce(call) => {
            // RFC 8555 §7.2. HEAD grants a fresh nonce and has no body.
            let (nonce, _) = grants(call);
            let head = format!(
                "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReplay-Nonce: {nonce}\r\n\r\n"
            );
            step(server, "HEAD", NONCE, &head, &[])
                .expect_body(&[])
                .unwrap()
                .status(200)
                .unwrap()
                .issue_nonce(nonce)
                .unwrap()
        }
        Exchange::Primary(call) => post(server, point, call, run, remote),
    };
    server
        .enqueue(expectation.purpose(u16::from(exchange.number())))
        .unwrap()
}

pub(super) fn check(
    server: &MockServer,
    id: usize,
    run: Run,
    exchange: Exchange,
    remote: &mut Remote,
) -> Event {
    let event = server.wait_done(id, WAIT).unwrap();
    assert_eq!(event.purpose, u16::from(exchange.number()));
    assert!(event.request && event.request_bytes > 0);
    if event.effect {
        *remote = match (*remote, exchange) {
            (Remote::Empty, Exchange::Primary(Call::Register)) if run == Run::Queued => {
                Remote::Queued
            }
            (Remote::Empty, Exchange::Primary(Call::Register)) => Remote::Registered,
            (Remote::Registered, Exchange::Primary(Call::Update)) => Remote::Updated,
            _ => panic!("unexpected peer effect"),
        };
    } else {
        assert!(!matches!(
            exchange,
            Exchange::Primary(Call::Register | Call::Update)
        ));
    }
    match (exchange, run) {
        (Exchange::Primary(Call::Register), Run::Lost | Run::Queued)
        | (Exchange::Primary(Call::Update), Run::LostUpdate | Run::DelayedUpdate) => {
            assert_eq!(event.outcome, Outcome::Abrupt);
            assert_eq!(
                (event.status, event.response_bytes, event.body_bytes),
                (None, 0, 0)
            );
        }
        (Exchange::Primary(Call::Register), Run::Headers | Run::Truncated) => {
            assert_eq!(event.outcome, Outcome::Abrupt);
            assert!(event.response_bytes > 0);
            assert_eq!(event.body_bytes, usize::from(run == Run::Truncated));
        }
        _ => assert_eq!(event.outcome, Outcome::ClientClosed),
    }
    event
}
