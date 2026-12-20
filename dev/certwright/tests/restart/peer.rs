//! Independent issuance input and exact peer expectations. The worker never builds a script.

use std::{
    fmt::Write,
    process::Command,
    time::{Duration, Instant},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{AwsLcCrypto, Crypto, Digest};
use certwright_mock::{Barrier, MockServer, Outcome, Step, TlsVersion};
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
    Visit,
    Record,
    Active,
    Retired,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Boundary {
    Before,
    After,
    Cancel,
}

pub(super) type Cut = (&'static str, &'static str, Boundary);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Response {
    Normal,
    DifferentAccount,
    AccountStatus(&'static str),
    InvalidOrder,
    DifferentFinalize,
}

pub(super) struct Trial {
    pub(super) server: MockServer,
    pub(super) store: Supervisor,
    pub(super) issued: Issued,
    pub(super) at: u64,
    pub(super) root: Vec<u8>,
    pub(super) approval: Option<Digest>,
    pub(super) rejection: Option<&'static str>,
    pub(super) limited: Option<(u16, Option<u32>)>,
    pub(super) offer: bool,
    pub(super) alternate: String,
    pub(super) disconnect: Option<Barrier>,
    pub(super) response: Response,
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
        let issued = Issued::new();
        Self {
            server,
            store,
            alternate: issued.alternate(),
            offer: false,
            issued,
            at: NOW,
            root,
            approval: None,
            rejection: None,
            limited: None,
            disconnect: None,
            response: Response::Normal,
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
        let hold = self.limited.filter(|_| path == PRIMARY);
        let problem = hold.is_some() || path == REVOKE && self.rejection.is_some();
        let mut fields = if problem {
            "Content-Type: application/problem+json\r\n".to_owned()
        } else if matches!(path, PRIMARY | session::ALTERNATE) {
            "Content-Type: application/pem-certificate-chain\r\n".to_owned()
        } else if path == REVOKE {
            String::new()
        } else {
            "Content-Type: application/json\r\n".to_owned()
        };
        if path == ACCOUNT && self.response == Response::DifferentAccount {
            fields.push_str("Location: /accounts/other\r\n");
        }
        if path == PRIMARY && self.offer && !problem {
            write!(
                fields,
                "Link: <{}>; rel=\"alternate\"\r\n",
                session::ALTERNATE
            )
            .unwrap();
        }
        if let Some(value) = nonce {
            write!(fields, "Replay-Nonce: {value}\r\n").unwrap();
        }
        // RFC 8555 §6.6 and RFC 9110 §10.2.3. Keep the body-only limit distinct.
        let (status, body) = if let Some((code, delay)) = hold {
            if let Some(seconds) = delay {
                write!(fields, "Retry-After: {seconds}\r\n").unwrap();
            }
            (code, r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#)
        } else {
            (if problem { 400 } else { 200 }, body)
        };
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
        let step = if matches!(call, "primary" | "alternate" | "revoke")
            && let Some(boundary) = self.disconnect.take()
        {
            step.disconnect_at(boundary).unwrap()
        } else {
            step
        };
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
        let status = match self.response {
            Response::AccountStatus(value) => value,
            _ => "valid",
        };
        let body = json!({"status":status}).to_string();
        self.queue(
            account,
            self.post(ACCOUNT, "", &body, &first, Some(&second)),
        );
        if count == 3 {
            return;
        }
        if matches!(work, Work::Active | Work::Retired) {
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
        let finalize = if self.response == Response::DifferentFinalize {
            2
        } else {
            1
        };
        let mut order = json!({
            "status":"valid","expires":"2030-01-02T00:00:00Z",
            "identifiers":[{"type":"dns","value":"example.org"},{"type":"dns","value":"*.example.org"}],
            "authorizations":[format!("{origin}/auth/apex"), format!("{origin}/auth/wild")],
            "finalize":format!("{origin}/finalize/{finalize}"),
        });
        if self.response == Response::InvalidOrder {
            order["status"] = json!("invalid");
        } else {
            order["certificate"] = json!(format!("{origin}{PRIMARY}"));
        }
        let order = order.to_string();
        let third = self.fresh();
        self.queue("order", self.post(ORDER, "", &order, &second, Some(&third)));
        if count == 4 {
            return;
        }
        assert_eq!(count, 5);
        let (call, url, pem) = if work == Work::Visit {
            ("alternate", session::ALTERNATE, &self.alternate)
        } else {
            ("primary", PRIMARY, &self.issued.pem)
        };
        let get = self
            .post(url, "", pem, &third, None)
            .expect_header("accept", b"application/pem-certificate-chain")
            .unwrap();
        self.queue(call, get);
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
        job["visit"] = json!(work == Work::Visit);
        if work == Work::Record {
            let fetch = self.matching("primary", "")[0]["id"].as_u64().unwrap();
            job["acceptance"] = self.issued.decision(self.approval.unwrap(), fetch);
        }
        if matches!(work, Work::Active | Work::Retired) {
            job["approved"] = json!(self.approval.unwrap().as_bytes());
        }
        let mut pending = cut;
        let started = Instant::now();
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
        assert!(
            pending.is_none(),
            "worker missed {cut:?} on {:?} after {:?}, outcome {result:?}, {} of {} requests",
            self.tls,
            started.elapsed(),
            self.server.journal().requests,
            self.wire.len()
        );
        // A worker that reached its cut or sent a report cannot initiate another request.
        // Every expected call here reached peer acceptance before the cut.
        assert_eq!(
            self.server.journal().requests,
            self.wire.len(),
            "worker outcome {result:?}"
        );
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
        let rows = self.store.records().unwrap();
        let debits = self.matching("dispatch", "");
        check_journal(&rows, &debits, withheld);
        assert_eq!(self.store.signatures, signatures);
        assert_eq!(
            debits.len(),
            self.wire.len().checked_add(withheld.len()).unwrap()
        );
        let events = self.server.shutdown().unwrap();
        assert_eq!((events.exhausted, events.effects), (0, effects));
        assert_eq!(events.events.len(), self.wire.len());
        assert_eq!(events.requests, self.wire.len());
        let sent = debits
            .iter()
            .enumerate()
            .filter(|(index, _)| !withheld.contains(index));
        for ((_, row), (call, wire)) in sent.zip(self.wire.into_iter().zip(&events.events)) {
            assert!(
                row["call"] == call && wire.request && wire.sni_present && wire.request_bytes > 0
            );
            let id = row["id"].as_u64().unwrap();
            if let Some(head) = receipt(&rows, id, "headers") {
                assert_eq!(head["status"], wire.status.unwrap());
            }
            if let Some(done) = receipt(&rows, id, "settle") {
                assert_eq!(done["handed_off"], true);
                if matches!(
                    done["result"].as_str(),
                    Some("validated" | "revoked" | "rejected")
                ) {
                    assert_eq!(done["spent"], wire.body_bytes);
                }
            }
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

fn receipt<'a>(rows: &'a [Value], id: u64, event: &str) -> Option<&'a Value> {
    let mut found = rows
        .iter()
        .filter(|row| row["id"] == id && row["event"] == event);
    let row = found.next();
    assert!(found.next().is_none(), "duplicate journal event");
    row
}

fn check_journal(rows: &[Value], debits: &[Value], withheld: &[usize]) {
    // Every debit has exactly one allocation and matching admission in the same journal.
    let mut next = 2u64;
    let mut intent = None;
    for (index, row) in rows.iter().enumerate() {
        if row["event"] == "intent" {
            let op = row["op"].as_u64().unwrap();
            assert_eq!(op, u64::try_from(index).unwrap().checked_add(1).unwrap());
            intent = Some(op);
        }
        if row["event"] == "allocate" {
            let op = intent.unwrap();
            assert_eq!(row["op"], op);
            if let Some(parent) = row["parent"].as_u64() {
                let root = receipt(&rows[..index], parent, "admit").unwrap();
                assert_eq!(root["op"], op);
            } else {
                assert_eq!(rows[..index].last().unwrap()["event"], "intent");
            }
        }
        if row["event"] == "allocate" || row["event"] == "acceptance" {
            assert_eq!(row["id"], next);
            next = next.checked_add(1).unwrap();
        }
        if row["event"] == "headers" || row["event"] == "settle" {
            let id = row["id"].as_u64().unwrap();
            let dispatch = receipt(rows, id, "dispatch").unwrap();
            assert!(row["call"].eq(&dispatch["call"]));
        }
    }
    assert!(withheld.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(withheld.iter().all(|index| *index < debits.len()));
    for (index, debit) in debits.iter().enumerate() {
        let id = debit["id"].as_u64().unwrap();
        let admitted = receipt(rows, id, "admit").unwrap();
        let assigned = receipt(rows, id, "allocate").unwrap();
        assert!(assigned["op"].eq(&debit["op"]));
        for key in [
            "call",
            "op",
            "url",
            "method",
            "revision",
            "collection",
            "approval",
            "edge",
        ] {
            assert!(debit[key].eq(&admitted[key]));
        }
        assert!(receipt(rows, id, "close").is_none());
        let end = receipt(rows, id, "settle");
        if withheld.contains(&index) {
            assert!(receipt(rows, id, "headers").is_none());
            assert!(end.is_none_or(|row| row["result"] == "unsent" && row["spent"] == 0));
        }
        if let Some(row) = end {
            assert!(row["spent"].as_u64().unwrap() <= debit["grant"].as_u64().unwrap());
        }
    }
}
