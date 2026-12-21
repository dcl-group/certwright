//! Independent, exact HTTP and JWS expectations (RFC 8555 §§6.2–6.5 and 7.4).

use certwright_mock::{Barrier, Event, MockServer, Outcome, Step};

use super::{CREATION, Call, Exchange, Head, Run, SUBMISSION, WAIT, fixture::ORIGINAL, primary};

// RFC 8555 §§6.4 and 7.1.1–3. Preserve escape spelling, duplicate query keys and order.
pub(super) const DIR: &str = "/directory";
pub(super) const NONCE: &str = "/nonce";
pub(super) const ACCOUNT: &str = "/accts/1?i=%2F&i=%2f";
pub(super) const NEW: &str = "/new-order?x=%2b";
pub(super) const ORDER: &str = "/orders/%31?view=%2B&view=%2b";
pub(super) const AUTHORIZATION: &str = "/authz/1";
pub(super) const CHALLENGE: &str = "/challenges/%31?token=%2F&token=%2f";

// RFC 9110 §10.2.2 and RFC 8555 §§7.1 and 7.4. These are comparison values only.
pub(super) const OTHER_ORDER: &str = "/orders/%32?view=%2B&view=%2b";
pub(super) const OTHER_PARENT: &str = "/authz/2";

// Synthetic literal token (RFC 8555 §8.4). Its length is 1 mod 4, valid for a token.
pub(super) const TOKEN: &str = "RjU80vqbI81BhMAQ8X_0u45zt";
pub(super) const FINALIZE: &str = "/finalize/1?csr=%2f&csr=%2F";

// RFC 8555 §§7.1.3 and 7.4. No client codec constructs the expected payload.
const CREATE: &str = r#"{"identifiers":[{"type":"dns","value":"restart.test"}]}"#;

// RFC 8555 §§6.5 and 6.7. Only the original finalize POST receives this complete problem.
pub(super) const BAD_NONCE: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;

fn step(server: &MockServer, method: &str, path: &str, head: &str, body: &str) -> Step {
    // RFC 9110 §§7.6.1 and 12.5.3, local single-use HTTP/1.1 policy.
    Step::new(
        method,
        &server.authority(),
        path,
        head.as_bytes(),
        body.as_bytes(),
    )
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

fn order(origin: &str, status: &str, conflict: bool) -> String {
    // RFC 8555 §§7.1.3, 7.1.6 and 7.4. Model a stale ready read after an accepted
    // submission. The response alone cannot rule out a delayed effect (design §10.3).
    let name = if conflict {
        "other.test"
    } else {
        "restart.test"
    };
    let certificate = if status == "valid" {
        format!(r#","certificate":"{origin}{}""#, primary::PATH)
    } else {
        String::new()
    };
    format!(
        r#"{{"status":"{status}","expires":"2030-01-01T00:00:00Z","identifiers":[{{"type":"dns","value":"{name}"}}],"authorizations":["{origin}{AUTHORIZATION}"],"finalize":"{origin}{FINALIZE}"{certificate}}}"#
    )
}

// RFC 8555 §§7.1.4–5 and 7.5.1. The first reconciliation can still see pending
// everywhere. The next one sees processing at the same challenge URL.
fn challenge(origin: &str, processing: bool) -> String {
    let status = if processing { "processing" } else { "pending" };
    format!(
        r#"{{"type":"dns-01","url":"{origin}{CHALLENGE}","status":"{status}","token":"{TOKEN}"}}"#
    )
}

fn authorization(origin: &str, processing: bool) -> String {
    let challenge = challenge(origin, processing);
    format!(
        r#"{{"identifier":{{"type":"dns","value":"restart.test"}},"status":"pending","expires":"2029-01-01T00:00:00Z","challenges":[{challenge}]}}"#
    )
}

fn post(server: &MockServer, point: &[u8], run: Run, x: Exchange) -> Step {
    let origin = server.origin();
    let kid = format!("{origin}{ACCOUNT}");
    let order_status = run.status();
    let status = order_status.as_str();
    // RFC 8555 §§6.3, 7.1.2 and 7.4. Account contacts change independently of order
    // permissions. Neither the order read nor the account refresh may carry JSON.
    let (path, payload, body, slot) = match x.1 {
        Call::Refresh => (
            ACCOUNT,
            String::new(),
            format!(
                r#"{{"status":"valid","contact":["mailto:worker{}@example.invalid"]}}"#,
                x.0
            ),
            1_u8,
        ),
        Call::Create => (NEW, CREATE.to_owned(), order(&origin, status, false), 2),
        Call::Read => (
            ORDER,
            String::new(),
            order(
                &origin,
                status,
                matches!(run, Run::Conflict | Run::QuarantineCut),
            ),
            2,
        ),
        Call::Submit | Call::Approved | Call::Retry => (
            FINALIZE,
            format!(r#"{{"csr":"{}"}}"#, ORIGINAL.encoded),
            if x == SUBMISSION && run.bad_nonce() {
                BAD_NONCE.to_owned()
            } else {
                order(&origin, "processing", false)
            },
            // Only a live retry can spend slot 4 from this worker's 400 response.
            if x.1 == Call::Retry { 4 } else { 3 },
        ),
        Call::Authorization => (
            AUTHORIZATION,
            String::new(),
            authorization(&origin, false),
            3,
        ),
        // RFC 8555 §§6.7, 7.1.4–6 and 8.4. The peer rejected the original validation.
        Call::Inspect => (
            AUTHORIZATION,
            String::new(),
            format!(
                r#"{{"identifier":{{"type":"dns","value":"restart.test"}},"status":"invalid","challenges":[{{"type":"dns-01","url":"{origin}{CHALLENGE}","status":"invalid","token":"{TOKEN}","error":{{"type":"urn:ietf:params:acme:error:incorrectResponse"}}}}]}}"#
            ),
            3,
        ),
        Call::Challenge => (
            CHALLENGE,
            String::new(),
            challenge(&origin, run == Run::ReconcileProcessing),
            4,
        ),
        Call::RecheckAuthorization => (
            AUTHORIZATION,
            String::new(),
            authorization(&origin, run == Run::ReconcileProcessing),
            5,
        ),
        // RFC 8555 §§7.5.1 and 8.4. Exactly two bytes, unlike either read.
        Call::Acknowledge => (CHALLENGE, "{}".to_owned(), challenge(&origin, true), 4),
        Call::Download => (primary::PATH, String::new(), primary::pem(server), 3),
        _ => panic!("unexpected signed operation"),
    };
    // Design §16.15. Only a complete order can confirm the Location discrepancy.
    let fields = match run.head(x.1) {
        Head::Ordinary => String::new(),
        Head::Located => format!("Location: {origin}{ORDER}\r\n"),
        Head::OrderConflict => format!("Location: {origin}{OTHER_ORDER}\r\n"),
        Head::ParentConflict => format!("Link: <{OTHER_PARENT}>; rel=\"up\"\r\n"),
    };
    // RFC 8555 §§6.5 and 7.2. Distinct test-only nonces, starting cold per process.
    let nonce = format!("n{:02x}{slot}", x.0);
    let next = format!("n{:02x}{}", x.0, slot.checked_add(1).unwrap());
    let (code, media) = match x {
        SUBMISSION if run.bad_nonce() => (400, "application/problem+json"),
        CREATION => (201, "application/json"),
        Exchange(_, Call::Download) => (200, primary::MEDIA),
        _ => (200, "application/json"),
    };
    let head = format!(
        "HTTP/1.1 {code} Status\r\nContent-Type: {media}\r\nReplay-Nonce: {next}\r\n{fields}Content-Length: {}\r\n\r\n",
        body.len()
    );
    let response = step(server, "POST", path, &head, &body)
        .issue_nonce(&next)
        .unwrap()
        .expect_kid(
            &format!("{origin}{path}"),
            point,
            &kid,
            &nonce,
            payload.as_bytes(),
        )
        .unwrap();
    response_step(response, run, x, code)
}

fn response_step(response: Step, run: Run, x: Exchange, code: u16) -> Step {
    let response = if x.1 == Call::Download {
        response
            .expect_header("accept", primary::MEDIA.as_bytes())
            .unwrap()
    } else {
        response
    };
    let response =
        if matches!(x.1, Call::Create | Call::Acknowledge) || (x.submission() && code == 200) {
            response.effect()
        } else {
            response
        };
    let response = if run.pause() == Some((x.1, Barrier::AfterEffect)) {
        response
    } else {
        response.status(code).unwrap()
    };
    if let Some((cut, at)) = run.pause()
        && x.1 == cut
    {
        response.pause_at(at).unwrap().disconnect_at(at).unwrap()
    } else if x == CREATION && run == Run::Truncated {
        response.disconnect_at(Barrier::AfterBody(1)).unwrap()
    } else {
        response
    }
}

pub(super) fn enqueue(server: &MockServer, point: &[u8], run: Run, x: Exchange) -> usize {
    let response = match x.1 {
        Call::Discover => {
            // RFC 8555 §7.1.1. No discovery response nonce.
            let origin = server.origin();
            let body = format!(
                r#"{{"newNonce":"{origin}{NONCE}","newAccount":"{origin}/new-account","newOrder":"{origin}{NEW}"}}"#
            );
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            step(server, "GET", DIR, &head, &body)
                .expect_body(&[])
                .unwrap()
                .status(200)
                .unwrap()
        }
        Call::Nonce => {
            // RFC 8555 §7.2. Only a fresh HEAD can supply the first nonce to each worker.
            let nonce = format!("n{:02x}1", x.0);
            let head = format!(
                "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReplay-Nonce: {nonce}\r\n\r\n"
            );
            step(server, "HEAD", NONCE, &head, "")
                .expect_body(&[])
                .unwrap()
                .status(200)
                .unwrap()
                .issue_nonce(&nonce)
                .unwrap()
        }
        _ => post(server, point, run, x),
    };
    server
        .enqueue(response.purpose(u16::from_be_bytes([x.0, x.1 as u8])))
        .unwrap()
}

pub(super) fn done(server: &MockServer, id: usize, run: Run, x: Exchange) -> Event {
    let event = server.wait_done(id, WAIT).unwrap();
    assert_eq!(event.id, id);
    assert_eq!(event.purpose.to_be_bytes(), [x.0, x.1 as u8]);
    assert!(event.request && event.request_bytes > 0);
    assert_eq!(
        event.effect,
        matches!(
            x.1,
            Call::Create | Call::Acknowledge | Call::Retry | Call::Approved
        ) || (x == SUBMISSION && !run.bad_nonce())
    );
    if x == SUBMISSION && run.bad_nonce() {
        assert_eq!(event.status, Some(400));
        assert_eq!(event.body_bytes, BAD_NONCE.len());
    }
    if let Some((cut, at)) = run.pause()
        && x.1 == cut
    {
        assert_eq!(event.outcome, Outcome::Abrupt);
        assert_eq!(event.body_bytes, 0);
        assert_eq!(event.response_bytes == 0, at == Barrier::AfterEffect);
    } else if x == CREATION && run == Run::Truncated {
        assert_eq!(event.outcome, Outcome::Abrupt);
        assert_eq!(event.body_bytes, 1);
    } else {
        assert_eq!(event.outcome, Outcome::ClientClosed);
        assert_eq!(event.body_bytes == 0, x.1 == Call::Nonce);
    }
    event
}
