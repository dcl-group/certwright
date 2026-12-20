//! Design §§8.3, 10.1 and 15.2 (BOUNDS). Two independent HTTPS clients submit
//! competing reservations to one surviving application. Only the supervisor can
//! acknowledge a transaction, sign, forfeit a dead worker's grant or attach a primary.

use std::{
    env,
    io::{self, BufReader, Read},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use certwright_mock::{Barrier, MockServer, Outcome, Step, TlsVersion};
use serde_json::{Value, json};

use super::{EXPIRY, NOW, VERSIONS, issuer::Issued, service::pipe};

#[path = "bounds/client.rs"]
mod client;
#[path = "bounds/projection.rs"]
mod projection;
#[path = "bounds/store.rs"]
mod store;

use store::Store;

const WAIT: Duration = Duration::from_secs(30);
const WORKER: &str = "CERTWRIGHT_BOUNDS_WORKER";
const MIB: usize = 1_048_576;
const CAP: usize = 8 * MIB;
const HTTP: usize = 10;
const FIRST: usize = 3 * MIB / 4;
const SECOND: usize = MIB - FIRST;
const PREFIX: usize = 32;

// RFC 8555 §§6.4 and 7.4.2, RFC 8288 §3. These two edges differ only in query spelling.
const ACCOUNT: &str = "/accounts/1";
const ORDER: &str = "/orders/1";
const PRIMARY: &str = "/cert/1";
const LEFT: &str = "/issuer?a=%2F";
const RIGHT: &str = "/issuer?a=%2f";
const MEDIA: &str = "application/pem-certificate-chain";

fn number(row: &Value, name: &str) -> usize {
    usize::try_from(row[name].as_u64().unwrap()).unwrap()
}

fn text<'a>(row: &'a Value, name: &str) -> &'a str {
    row[name].as_str().unwrap()
}

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Channel {
    input: BufReader<ChildStdout>,
    output: ChildStdin,
}

impl Worker {
    fn spawn() -> (Self, Channel) {
        let mut worker = Self(
            Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "bounds::two_workers_share_the_last_mib_across_process_loss",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env_clear()
                .env(WORKER, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let channel = Channel {
            input: BufReader::new(worker.0.stdout.take().unwrap()),
            output: worker.0.stdin.take().unwrap(),
        };
        (worker, channel)
    }

    fn interrupt(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none());
        self.0.kill().unwrap();
        let status = self.0.wait().unwrap();
        assert!(!status.success());
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), Some(9));
        }
    }
}

impl Channel {
    fn reply(&mut self, value: &Value) {
        pipe::write(
            &mut self.output,
            &serde_json::to_vec(value).unwrap(),
            pipe::FRAME,
        )
        .unwrap();
    }

    #[track_caller]
    fn receive(&mut self) -> Value {
        serde_json::from_slice(&pipe::read(&mut self.input, pipe::FRAME).unwrap()).unwrap()
    }

    #[track_caller]
    fn expect(&mut self, event: &str) -> Value {
        let row = self.receive();
        assert!(row["event"] == event, "expected {event}");
        row
    }

    // The shared account key stays here. Do not retain signed inputs in the store.
    fn ready(&mut self, peer: &Peer, store: &mut Store, path: &str) -> Value {
        pipe::invite(&mut self.input, &mut self.output).unwrap();
        let spki: PublicKeyX509Der<'_> = peer.key.public_key().as_der().unwrap();
        self.reply(
            &json!({"port":peer.server.addr().port(), "root":peer.server.root_der(),
            "public":spki.as_ref(), "path":path, "state":store.load()}),
        );
        let mut signatures = 0_usize;
        for _ in 0..64 {
            let row = self.receive();
            match text(&row, "event") {
                "sign" => {
                    signatures = signatures.checked_add(1).unwrap();
                    let bytes = pipe::read(&mut self.input, pipe::FRAME).unwrap();
                    let sig = peer.key.sign(&SystemRandom::new(), &bytes).unwrap();
                    pipe::write(&mut self.output, sig.as_ref(), 64).unwrap();
                }
                "primary" => self.reply(&store.accept(&row, &peer.issued)),
                "reserve" => {
                    assert!(row["path"].eq(path));
                    assert_eq!(signatures, if path == LEFT { 4 } else { 3 });
                    return row;
                }
                _ => self.reply(&store.apply(&row)),
            }
        }
        panic!("missing reservation");
    }

    fn reserve(&mut self, store: &mut Store, pending: &Value, expected: usize) {
        let amount = store.offer(pending);
        assert_eq!(amount, expected);
        self.reply(&json!(amount));
        let debit = self.expect("dispatch");
        assert!(debit["id"] == pending["id"] && debit["grant"] == amount);
        store.apply(&debit);
        // Keep the worker inside dispatch until both reservations have committed.
    }
}

struct Peer {
    server: MockServer,
    key: EcdsaKeyPair,
    issued: Issued,
}

impl Peer {
    fn new(tls: TlsVersion) -> Self {
        Self {
            server: MockServer::start_with(tls).unwrap(),
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            issued: Issued::new(),
        }
    }

    // RFC 8555 §§6.2–6.5, 7.1, 7.2 and 7.4.2. Check the exact KID, protected
    // target, empty payload, nonce, signature and certificate Accept independently.
    fn step(&self, path: &str, body: &str, used: Option<&str>, next: Option<&str>) -> Step {
        let method = match path {
            "/directory" => "GET",
            "/nonce" => "HEAD",
            _ => "POST",
        };
        let download = matches!(path, PRIMARY | LEFT | RIGHT);
        let media = if download { MEDIA } else { "application/json" };
        let links = if path == PRIMARY {
            format!("Link: <{LEFT}>; rel=alternate, <{RIGHT}>; rel=alternate\r\n")
        } else {
            String::new()
        };
        let nonce = next.map_or_else(String::new, |n| format!("Replay-Nonce: {n}\r\n"));
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{links}{nonce}\r\n",
            body.len()
        );
        // Deliver just a prefix to the first worker. Leave the declared length intact.
        let bytes = if path == LEFT {
            &body.as_bytes()[..PREFIX]
        } else {
            body.as_bytes()
        };
        let mut step = Step::new(
            method,
            &self.server.authority(),
            path,
            head.as_bytes(),
            bytes,
        )
        .unwrap()
        .timeout(WAIT)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap();
        if let Some(n) = next {
            step = step.issue_nonce(n).unwrap();
        }
        if download {
            step = step.expect_header("accept", MEDIA.as_bytes()).unwrap();
        }
        let origin = self.server.origin();
        if let Some(n) = used {
            step.expect_kid(
                &format!("{origin}{path}"),
                self.key.public_key().as_ref(),
                &format!("{origin}{ACCOUNT}"),
                n,
                b"",
            )
            .unwrap()
        } else {
            step.expect_body(&[]).unwrap()
        }
    }

    fn script(&self) {
        let origin = self.server.origin();
        let directory = format!(
            r#"{{"newNonce":"{origin}/nonce","newAccount":"{origin}/register","newOrder":"{origin}/order"}}"#
        );
        let order = format!(
            r#"{{
            "status":"valid","expires":"2030-01-02T00:00:00Z",
            "identifiers":[{{"type":"dns","value":"example.org"}},{{"type":"dns","value":"*.example.org"}}],
            "authorizations":["{origin}/auth/apex","{origin}/auth/wild"],
            "finalize":"{origin}/finalize/1","certificate":"{origin}{PRIMARY}"
        }}"#
        );
        let queue = |step| self.server.enqueue(step).unwrap();
        for [head, account, read] in [["AQ", "Ag", "Aw"], ["BQ", "Bg", "Bw"]] {
            queue(self.step("/directory", &directory, None, None));
            queue(self.step("/nonce", "", None, Some(head)));
            queue(self.step(ACCOUNT, r#"{"status":"valid"}"#, Some(head), Some(account)));
            queue(self.step(ORDER, &order, Some(account), Some(read)));
            if read == "Aw" {
                queue(self.step(PRIMARY, &self.issued.pem, Some(read), Some("BA")));
            }
        }
        let partial = self
            .step(LEFT, &self.issued.pem, Some("BA"), None)
            .pause_at(Barrier::AfterBody(PREFIX))
            .unwrap()
            .await_client_close();
        assert_eq!(queue(partial), 10);
        assert_eq!(
            queue(self.step(RIGHT, &self.issued.alternate(), Some("Bw"), None)),
            11
        );
    }
}

fn compete(
    peer: &Peer,
    mut a: Channel,
    mut b: Channel,
    cut: &mpsc::SyncSender<()>,
    killed: &mpsc::Receiver<()>,
) {
    let mut store = Store::new(peer.issued.pem.len());
    let left = a.ready(peer, &mut store, LEFT);
    let right = b.ready(peer, &mut store, RIGHT);
    // Both clients are now blocked inside Observer::dispatch with the full MiB
    // requested. A stale balance would grant three quarters to both.
    assert_ne!(left["id"].as_u64(), right["id"].as_u64());
    assert_eq!(peer.server.journal().requests, 9);
    assert_eq!(
        peer.server.wait_done(5, WAIT).unwrap().body_bytes,
        peer.issued.pem.len()
    );
    store.check(7 * MIB, 0, 8);
    a.reserve(&mut store, &left, FIRST);
    store.check(7 * MIB, FIRST, 9);
    b.reserve(&mut store, &right, SECOND);
    store.check(7 * MIB, MIB, HTTP);

    a.reply(&Value::Null);
    store.apply(&a.expect("headers"));
    // Buffer the body prefix before acknowledging headers. Wait for the
    // worker's first pending HTTPS body poll before killing the process.
    let at = Barrier::AfterBody(PREFIX);
    peer.server.wait_paused(10, at, WAIT).unwrap();
    a.reply(&Value::Null);
    let paused = a.expect("reading");
    assert_eq!(number(&paused, "limit"), FIRST);
    assert_eq!(peer.server.journal().requests, 10);
    cut.send(()).unwrap();
    killed.recv_timeout(WAIT).unwrap();
    peer.server.release(10, at).unwrap();
    let interrupted = peer.server.wait_done(10, WAIT).unwrap();
    assert_eq!(
        (interrupted.outcome, interrupted.body_bytes),
        (Outcome::ClientClosed, PREFIX)
    );

    // Reopen the authenticated committed image, never a worker's local counter.
    let mut store = store.reopen();
    let held = store.check(7 * MIB, MIB, HTTP);
    store.forfeit(&left);
    let forfeited = store.check(7 * MIB + FIRST, SECOND, HTTP);
    b.reply(&Value::Null);
    store.apply(&b.expect("headers"));
    b.reply(&Value::Null);
    let settle = b.expect("settle");
    let actual = peer.server.wait_done(11, WAIT).unwrap().body_bytes;
    assert_eq!(actual, peer.issued.alternate().len());
    assert!(settle["id"] == right["id"] && settle["spent"] == actual);
    assert!(actual > 0 && actual < SECOND);
    store.apply(&settle);
    let final_spent = (7 * MIB + FIRST).checked_add(actual).unwrap();
    let committed = store.check(final_spent, 0, HTTP);
    assert_eq!(CAP.checked_sub(final_spent), SECOND.checked_sub(actual));
    for _ in 0..2 {
        store = store.reopen();
        store.apply(&settle);
        assert!(store.check(final_spent, 0, HTTP).eq(&committed));
    }
    b.reply(&Value::Null);
    b.expect("reload");
    b.reply(&json!([held, forfeited, committed]));

    // HTTP credit is exhausted despite the proven byte refund. Require a real
    // refusal before a nonce, signature or another connection.
    for event in ["allocate", "admit", "close"] {
        let next = b.expect(event);
        b.reply(&store.apply(&next));
    }
    b.expect("done");
    let final_state = store.check(final_spent, 0, HTTP);
    assert!(final_state["primary"].eq(&committed["primary"]));
    peer.issued.approve(text(&final_state["primary"], "body"));
    b.reply(&final_state);
    assert!(io::copy(&mut b.input.take(2048), &mut io::sink()).unwrap() < 2048);
}

#[test]
fn two_workers_share_the_last_mib_across_process_loss() {
    if env::var_os(WORKER).is_some() {
        client::run();
        return;
    }
    for tls in VERSIONS {
        let peer = Peer::new(tls);
        peer.script();
        thread::scope(|scope| {
            let began = Instant::now();
            let (mut first, a) = Worker::spawn();
            let (mut second, b) = Worker::spawn();
            let (cut, pending) = mpsc::sync_channel(1);
            let (killed, resume) = mpsc::sync_channel(1);
            let (done, finished) = mpsc::sync_channel(1);
            let shared = &peer;
            let script = scope.spawn(move || {
                compete(shared, a, b, &cut, &resume);
                done.send(()).unwrap();
            });
            pending
                .recv_timeout(WAIT.saturating_sub(began.elapsed()))
                .unwrap();
            first.interrupt();
            killed.send(()).unwrap();
            finished
                .recv_timeout(WAIT.saturating_sub(began.elapsed()))
                .unwrap();
            script.join().unwrap();
            assert!(super::service::finished(&mut second.0, began));
        });
        let log = peer.server.shutdown().unwrap();
        assert_eq!(
            (log.connections, log.requests, log.events.len()),
            (11, 11, 11)
        );
        assert_eq!((log.exhausted, log.effects), (0, 0));
        for event in log.events {
            assert_eq!(event.tls, Some(tls));
            assert!(event.request && event.sni_present && event.resumed == Some(false));
            if event.id != 10 {
                assert_eq!(event.outcome, Outcome::Complete);
            }
        }
    }
}
