//! Independent issuance input and exact peer expectations. The worker never builds a script.

use std::{fmt::Write, process::Command, time::Duration};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{AwsLcCrypto, Crypto, Digest};
use certwright_mock::{MockServer, Outcome, Step, TlsVersion};
use serde_json::{Value, json};

use super::{
    EXPIRY, NOW,
    issuer::Issued,
    service::{Decision, Exit, Supervisor},
    session, worker,
};

const WAIT: Duration = Duration::from_secs(30);
const ACCOUNT: &str = "/accounts/1";
const ORDER: &str = "/orders/1";
const PRIMARY: &str = "/cert/1";
const REVOKE: &str = "/revoke";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Work {
    Collect,
    Active,
    Retired,
}

#[derive(Clone, Copy)]
pub(super) enum Boundary {
    Before,
    After,
    Cancel,
}

pub(super) type Cut = (&'static str, &'static str, Boundary);

pub(super) struct Trial {
    pub(super) server: MockServer,
    pub(super) store: Supervisor,
    pub(super) issued: Issued,
    pub(super) at: u64,
    pub(super) root: Vec<u8>,
    pub(super) approval: Option<Digest>,
    pub(super) rejection: Option<&'static str>,
    tls: TlsVersion,
    nonce: u8,
    wire: Vec<&'static str>,
}

impl Trial {
    pub(super) fn new(tls: TlsVersion) -> Self {
        let server = MockServer::start_with(tls).unwrap();
        let mut store = Supervisor::new().unwrap();
        let origin = server.origin();
        let root = server.root_der().to_vec();
        let binding =
            session::Binding::new(worker::routes(&origin), store.public(), &origin, EXPIRY)
                .unwrap();
        let seed = binding
            .seed(NOW, AwsLcCrypto.sha256(&root).unwrap())
            .unwrap();
        store.seed(&seed).unwrap();
        assert!(store.seed(&seed).is_err());
        Self {
            server,
            store,
            issued: Issued::new(),
            at: NOW,
            root,
            approval: None,
            rejection: None,
            tls,
            nonce: 0,
            wire: Vec::new(),
        }
    }

    fn fresh(&mut self) -> String {
        self.nonce = self.nonce.checked_add(1).unwrap();
        Base64UrlUnpadded::encode(&[self.nonce], &mut [0; 2])
            .unwrap()
            .to_owned()
    }

    fn step(&self, method: &str, path: &str, body: &str, nonce: Option<&str>) -> Step {
        let problem = path == REVOKE && self.rejection.is_some();
        let mut fields = if problem {
            "Content-Type: application/problem+json\r\n".to_owned()
        } else if path == PRIMARY {
            "Content-Type: application/pem-certificate-chain\r\n".to_owned()
        } else if path == REVOKE {
            String::new()
        } else {
            "Content-Type: application/json\r\n".to_owned()
        };
        if let Some(value) = nonce {
            write!(fields, "Replay-Nonce: {value}\r\n").unwrap();
        }
        let status = if problem { 400 } else { 200 };
        let head = format!(
            "HTTP/1.1 {status} Response\r\n{fields}Cache-Control: no-store\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let step = Step::new(
            method,
            &self.server.authority(),
            path,
            head.as_bytes(),
            body.as_bytes(),
        )
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .status(status)
        .unwrap()
        .timeout(WAIT)
        .unwrap();
        if let Some(value) = nonce {
            step.issue_nonce(value).unwrap()
        } else {
            step
        }
    }

    fn post(&self, path: &str, payload: &str, body: &str, used: &str, next: Option<&str>) -> Step {
        let origin = self.server.origin();
        self.step("POST", path, body, next)
            .expect_kid(
                &format!("{origin}{path}"),
                self.store.public().public_key().key_bytes(),
                &format!("{origin}{ACCOUNT}"),
                used,
                payload.as_bytes(),
            )
            .unwrap()
    }

    fn queue(&mut self, call: &'static str, step: Step) {
        self.wire.push(call);
        assert_eq!(self.server.enqueue(step).unwrap(), self.wire.len());
    }

    // RFC 8555 §§6.3–6.5, 7.1, 7.4.2 and 7.6. Each worker starts with an empty nonce pool.
    fn script(&mut self, work: Work, count: usize) {
        if count == 0 {
            return;
        }
        let origin = self.server.origin();
        let directory = format!(
            r#"{{"newNonce":"{origin}/nonce","newAccount":"{origin}/register","newOrder":"{origin}/order","revokeCert":"{origin}/revoke"}}"#
        );
        self.queue(
            "directory",
            self.step("GET", "/directory", &directory, None)
                .expect_body(&[])
                .unwrap(),
        );
        if count == 1 {
            return;
        }
        let first = self.fresh();
        self.queue(
            "nonce",
            self.step("HEAD", "/nonce", "", Some(&first))
                .expect_body(&[])
                .unwrap(),
        );
        if count == 2 {
            return;
        }
        let second = self.fresh();
        let account = if work == Work::Retired {
            "retired"
        } else {
            "account"
        };
        self.queue(
            account,
            self.post(ACCOUNT, "", r#"{"status":"valid"}"#, &first, Some(&second)),
        );
        if count == 3 {
            return;
        }
        if work != Work::Collect {
            assert_eq!(count, 4);
            let post = self.post(
                REVOKE,
                &self.issued.payload(),
                self.rejection.unwrap_or(""),
                &second,
                None,
            );
            self.queue(
                "revoke",
                if self.rejection.is_some() {
                    post
                } else {
                    post.effect()
                },
            );
            return;
        }
        let order = format!(
            r#"{{
            "status":"valid","expires":"2030-01-02T00:00:00Z",
            "identifiers":[{{"type":"dns","value":"example.org"}},{{"type":"dns","value":"*.example.org"}}],
            "authorizations":["{origin}/auth/apex","{origin}/auth/wild"],
            "finalize":"{origin}/finalize/1","certificate":"{origin}{PRIMARY}"
        }}"#
        );
        let third = self.fresh();
        self.queue("order", self.post(ORDER, "", &order, &second, Some(&third)));
        if count == 4 {
            return;
        }
        assert_eq!(count, 5);
        let get = self
            .post(PRIMARY, "", &self.issued.pem, &third, None)
            .expect_header("accept", b"application/pem-certificate-chain")
            .unwrap();
        self.queue("primary", get);
    }

    pub(super) fn approve(&mut self) {
        let rows = self.store.records().unwrap();
        let mut accepted = rows.iter().filter(|row| row["event"] == "primary");
        let primary = accepted.next().unwrap();
        assert!(accepted.next().is_none());
        let body = primary["body"].as_str().unwrap();
        self.approval = Some(self.issued.approve(body));
        assert_eq!(primary["size"], body.len());
        let digest = AwsLcCrypto.sha256(body.as_bytes()).unwrap();
        assert!(primary["digest"].eq(&json!(digest.as_bytes())));
        assert!(primary["issuance"].eq(&rows[0]["issuance"]));
    }

    pub(super) fn run(&mut self, work: Work, count: usize, cut: Option<Cut>) -> Exit {
        self.script(work, count);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "restart_worker",
            "--nocapture",
            "--test-threads=1",
        ]);
        let mut job = json!({"port":self.server.addr().port(),"root":self.root,"at":self.at,"retired":work==Work::Retired});
        if work != Work::Collect {
            job["approved"] = json!(self.approval.unwrap().as_bytes());
        }
        let mut pending = cut;
        let result = self
            .store
            .run(&mut command, &job, |event| {
                let Some((name, call, boundary)) = pending else {
                    return Decision::CONTINUE;
                };
                if event["event"] != name || (!call.is_empty() && event["call"] != call) {
                    return Decision::CONTINUE;
                }
                pending = None;
                Decision {
                    commit: !matches!(boundary, Boundary::Before),
                    kill: !matches!(boundary, Boundary::Cancel),
                    cancel: matches!(boundary, Boundary::Cancel),
                }
            })
            .unwrap();
        assert!(pending.is_none(), "worker missed the selected transaction");
        if !self.wire.is_empty() {
            self.server.wait_done(self.wire.len(), WAIT).unwrap();
        }
        let view = self.server.journal();
        assert_eq!(
            (view.requests, view.connections),
            (self.wire.len(), self.wire.len())
        );
        result
    }

    pub(super) fn matching(&mut self, event: &str, call: &str) -> Vec<Value> {
        self.store
            .records()
            .unwrap()
            .into_iter()
            .filter(|row| row["event"] == event && (call.is_empty() || row["call"] == call))
            .collect()
    }

    pub(super) fn finish(mut self, withheld: &[usize], effects: usize, signatures: usize) {
        let debits = self.matching("dispatch", "");
        assert_eq!(self.store.signatures, signatures);
        assert_eq!(
            debits.len(),
            self.wire.len().checked_add(withheld.len()).unwrap()
        );
        let events = self.server.shutdown().unwrap();
        assert_eq!((events.exhausted, events.effects), (0, effects));
        let sent = debits
            .iter()
            .enumerate()
            .filter(|(index, _)| !withheld.contains(index));
        for ((_, row), (call, wire)) in sent.zip(self.wire.into_iter().zip(&events.events)) {
            assert!(
                row["call"] == call && wire.request && wire.sni_present && wire.request_bytes > 0
            );
            assert_eq!(wire.effect, call == "revoke" && wire.status == Some(200));
            if call == "revoke" {
                assert!(row["approval"]["leaf"].eq(&json!(self.approval.unwrap().as_bytes())));
                assert_eq!(row["approval"]["superseded"], true);
            }
            assert_eq!(wire.tls, Some(self.tls));
            assert_eq!(wire.resumed, Some(false));
            assert!(matches!(
                wire.outcome,
                Outcome::Complete | Outcome::Disconnected | Outcome::Abrupt
            ));
        }
    }
}
