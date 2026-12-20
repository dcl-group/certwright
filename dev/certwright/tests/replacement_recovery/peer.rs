//! Queue exact wire expectations independently of the grants and the worker's journal.

use std::{fmt::Write, process::Command};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{AwsLcCrypto, Crypto};
use certwright_mock::{Barrier, MockServer, Outcome, Step, TlsVersion};
use serde_json::{Value, json};

use super::{
    ACCOUNT, CERT_ID, NEW_ORDER, NOW, ORDER, WAIT,
    journal::find,
    pki,
    service::{Decision, Exit, Supervisor},
    worker::operation,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Script {
    NoIo,
    Refresh,
    AccountUnavailable,
    AccountLimited,
    AlreadyReplaced,
    Malformed,
    Truncated,
    LostReply,
    LostOrdinaryReply,
    Located,
    CompleteReplacement,
    MissingReplacementEcho,
    Ordinary,
    OrdinaryRead,
    ChangedFinalize,
    ChangedAuthorization,
    ChangedReplacementFinalize,
    ChangedReplacementAuthorization,
    ChangedEcho,
    MatchingEcho,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cut {
    Before(&'static str),
    After(&'static str),
    Continue,
}

pub(super) struct Trial {
    server: MockServer,
    store: Supervisor,
    tls: TlsVersion,
    wire: Vec<&'static str>,
    workers: u8,
    nonce: u8,
    pub(super) at: u64,
}

impl Trial {
    pub(super) fn new(tls: TlsVersion) -> Self {
        let server = MockServer::start_with(tls).unwrap();
        let mut store = Supervisor::new().unwrap();
        // One independently provisioned classic issuance. RFC 5280 §§4.1.2.2, 4.2.1.1.
        let [leaf, _] = pki::issued_chain(&pki::leaf(), pki::NAMES, &[0, 0x80], Some(&[1, 2, 3]));
        let digest = AwsLcCrypto.sha256(&leaf).unwrap();
        let fingerprint = store.public().fingerprint(&AwsLcCrypto).unwrap();
        store
            .seed(&json!({
                "event": "seed", "port": server.addr().port(), "root": server.root_der(),
                "account": format!("{}{ACCOUNT}", server.origin()), "key": fingerprint.as_bytes(),
                "leaf": leaf, "digest": digest.as_bytes(), "names": pki::NAMES,
                "expires": NOW + 31 * 86_400, "issuance": ([7_u8; 16]),
            }))
            .unwrap();
        Self {
            server,
            store,
            tls,
            wire: Vec::new(),
            workers: 0,
            nonce: 0,
            at: NOW,
        }
    }

    fn fresh(&mut self) -> String {
        self.nonce = self.nonce.checked_add(1).unwrap();
        Base64UrlUnpadded::encode(&[self.nonce], &mut [0; 2])
            .unwrap()
            .to_owned()
    }

    // RFC 8555 §§6.3–6.5, 6.7 and 7.4. The peer grants a distinct nonce even on
    // the final response. A new process must start cold and never spend that nonce.
    fn step(&self, method: &str, path: &str, status: u16, body: &str, nonce: Option<&str>) -> Step {
        let media = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        let mut head = format!(
            "HTTP/1.1 {status} Response\r\nContent-Type: {media}\r\nCache-Control: no-store\r\n"
        );
        // RFC 9110 §§10.2.3 and 15.6.4 and RFC 8555 §6.6. The account
        // scripts carry advice longer than the missing-hold recovery floor.
        if matches!(status, 503 | 403) {
            head.push_str("Retry-After: 90\r\n");
        }
        if status == 201 {
            write!(head, "Location: {}{ORDER}\r\n", self.server.origin()).unwrap();
        }
        if let Some(value) = nonce {
            write!(head, "Replay-Nonce: {value}\r\n").unwrap();
        }
        write!(head, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        let step = Step::new(
            method,
            &self.server.authority(),
            path,
            head.as_bytes(),
            body.as_bytes(),
        )
        .unwrap()
        .status(status)
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
        .timeout(WAIT)
        .unwrap();
        if let Some(value) = nonce {
            step.issue_nonce(value).unwrap()
        } else {
            step
        }
    }

    fn post(
        &self,
        path: &str,
        payload: &str,
        status: u16,
        body: &str,
        used: &str,
        next: &str,
    ) -> Step {
        let origin = self.server.origin();
        self.step("POST", path, status, body, Some(next))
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

    // RFC 8555 §§7.1.1–3, 7.4 and RFC 9773 §§3 and 5. These literals are independent
    // of the client's identifier encoder, request serializer and restoration code.
    fn script(&mut self, script: Script) {
        use Script::{AccountLimited, AccountUnavailable, NoIo, Refresh};
        if script == NoIo {
            return;
        }
        let origin = self.server.origin();
        let directory = format!(
            r#"{{"newNonce":"{origin}/nonce","newAccount":"{origin}/register","newOrder":"{origin}{NEW_ORDER}","renewalInfo":"{origin}/ari"}}"#
        );
        self.queue(
            "directory",
            self.step("GET", "/directory", 200, &directory, None)
                .expect_body(&[])
                .unwrap(),
        );
        let first = self.fresh();
        self.queue(
            "nonce",
            self.step("HEAD", "/nonce", 200, "", Some(&first))
                .expect_body(&[])
                .unwrap(),
        );
        let second = self.fresh();
        let (status, body) = match script {
            AccountUnavailable => (
                503,
                r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#,
            ),
            AccountLimited => (403, r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#),
            _ => (200, r#"{"status":"valid"}"#),
        };
        let account = self.post(ACCOUNT, "", status, body, &first, &second);
        self.queue("account", account);
        if !matches!(script, Refresh | AccountUnavailable | AccountLimited) {
            self.order(script, &second);
        }
    }

    fn order(&mut self, script: Script, used: &str) {
        use Script::{
            AlreadyReplaced, ChangedAuthorization, ChangedEcho, ChangedFinalize,
            ChangedReplacementAuthorization, ChangedReplacementFinalize, CompleteReplacement,
            Located, LostOrdinaryReply, LostReply, Malformed, MatchingEcho, MissingReplacementEcho,
            Ordinary, OrdinaryRead, Truncated,
        };
        let origin = self.server.origin();
        let identifiers = r#""identifiers":[{"type":"dns","value":"*.leaf.test"},{"type":"dns","value":"leaf.test"}]"#;
        let replaces = format!(r#","replaces":"{CERT_ID}""#);
        let echo = match script {
            Ordinary
            | LostOrdinaryReply
            | OrdinaryRead
            | ChangedFinalize
            | ChangedAuthorization
            | MissingReplacementEcho => "",
            ChangedEcho => r#","replaces":"AQID.AIE""#,
            _ => &replaces,
        };
        let finalize = match script {
            ChangedFinalize | ChangedReplacementFinalize => "second-finalize",
            _ => "finalize",
        };
        let wild = if matches!(
            script,
            ChangedAuthorization | ChangedReplacementAuthorization
        ) {
            "other"
        } else {
            "wild"
        };
        let order = format!(
            r#"{{"status":"ready",{identifiers},"authorizations":["{origin}/{wild}","{origin}/apex"],"finalize":"{origin}/{finalize}"{echo}}}"#
        );
        let third = self.fresh();
        if matches!(
            script,
            ChangedEcho
                | MatchingEcho
                | OrdinaryRead
                | ChangedFinalize
                | ChangedAuthorization
                | ChangedReplacementAuthorization
                | ChangedReplacementFinalize
        ) {
            let read = self.post(ORDER, "", 200, &order, used, &third);
            self.queue("read", read);
            return;
        }
        let (status, body) = match script {
            AlreadyReplaced => (
                409,
                r#"{"type":"urn:ietf:params:acme:error:alreadyReplaced","status":409}"#,
            ),
            Truncated | Malformed => (
                400,
                r#"{"type":"urn:ietf:params:acme:error:malformed","status":400}"#,
            ),
            _ => (201, order.as_str()),
        };
        let (call, hint) = if matches!(script, Ordinary | LostOrdinaryReply) {
            ("ordinary", "")
        } else {
            ("replace", replaces.as_str())
        };
        let payload = format!("{{{identifiers}{hint}}}");
        let post = self.post(NEW_ORDER, &payload, status, body, used, &third);
        let step = match script {
            LostReply | LostOrdinaryReply => {
                post.effect().disconnect_at(Barrier::AfterEffect).unwrap()
            }
            Located => post.effect().disconnect_at(Barrier::AfterHead).unwrap(),
            Truncated => post
                .disconnect_at(Barrier::AfterBody(body.len().checked_sub(1).unwrap()))
                .unwrap(),
            Ordinary | CompleteReplacement | MissingReplacementEcho => post.effect(),
            _ => post,
        };
        self.queue(call, step);
    }

    pub(super) fn run(&mut self, grant: &str, script: Script, mut cut: Cut) -> Exit {
        self.script(script);
        self.workers = self.workers.checked_add(1).unwrap();
        let limit = match grant {
            "review" => 0,
            "replace" => 2,
            "ordinary" | "read" => 1,
            _ => panic!("unexpected grant"),
        };
        let job = json!({
            "event": "lease", "worker": self.workers, "grant": grant, "at": self.at,
            "op": operation(self.workers, 3).as_bytes(), "limit": limit,
        });
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "replacement_worker",
            "--nocapture",
            "--test-threads=1",
        ]);
        // Stop only on the final scripted exchange, never on a prerequisite.
        let last_call = self.wire.last().copied().unwrap();
        let signatures = self.store.signatures;
        let result = self.store.run(&mut child, &job, |row| {
            let (Cut::Before(event) | Cut::After(event)) = cut else {
                return Decision::CONTINUE;
            };
            if row["event"] != event || row["call"] != last_call {
                return Decision::CONTINUE;
            }
            let commit = matches!(cut, Cut::After(_));
            cut = Cut::Continue;
            Decision {
                commit,
                kill: true,
                cancel: false,
            }
        });
        if script == Script::NoIo {
            assert_eq!(self.store.signatures, signatures);
            assert_eq!(
                self.count("dispatch"),
                self.wire.len(),
                "held worker dispatched an exchange"
            );
        }
        let result = result.unwrap();
        assert!(cut == Cut::Continue);
        if matches!(result, Exit::Reported(super::CREATED | super::RECONCILED)) {
            assert_eq!(self.count("snapshot"), 1);
        }
        let last = self.server.wait_done(self.wire.len(), WAIT).unwrap();
        let view = self.server.journal();
        assert_eq!(
            (view.requests, view.connections, view.exhausted),
            (self.wire.len(), self.wire.len(), 0)
        );
        match script {
            Script::LostReply | Script::LostOrdinaryReply => {
                assert_eq!((last.outcome, last.response_bytes), (Outcome::Abrupt, 0));
            }
            Script::Located => assert_eq!((last.outcome, last.body_bytes), (Outcome::Abrupt, 0)),
            Script::CompleteReplacement | Script::MissingReplacementEcho => {
                assert!(last.outcome == Outcome::Complete && last.body_bytes > 0);
            }
            Script::Truncated => assert!(last.outcome == Outcome::Abrupt && last.body_bytes > 0),
            _ => {}
        }
        result
    }

    pub(super) fn check_ordinary_hold(&mut self, settled: bool, until: u64) {
        let log = self.store.records().unwrap();
        let mut orders = log.iter().filter(|r| {
            r["event"] == "dispatch" && matches!(r["call"].as_str(), Some("replace" | "ordinary"))
        });
        let first = orders.next().unwrap();
        let debit = orders.next().unwrap();
        assert!(orders.next().is_none());
        assert!(first["call"] == "replace" && first["replaces"] == CERT_ID);
        let refusal = find(&log, &first["id"], "settle").unwrap();
        assert!(refusal["rejected"] == true && refusal["lost_hold"] == false);
        assert!(debit["call"] == "ordinary" && debit["replaces"].is_null());
        assert_eq!(find(&log, &debit["id"], "floor").unwrap()["until"], until);
        assert!(debit["op"].eq(&json!(operation(2, 3).as_bytes())));
        assert!(find(&log, &debit["id"], "headers").is_none());
        let done = find(&log, &debit["id"], "settle");
        assert_eq!(done.is_some(), settled);
        if let Some(row) = done {
            assert!(row["lost_hold"] == true && row["rejected"] == false);
        }
    }

    pub(super) fn check_replacement_location(&mut self, script: Script, cut: Cut) {
        let settled = cut != Cut::Before("settle");
        assert_eq!(self.count("settle"), if settled { 4 } else { 3 });
        let log = self.store.records().unwrap();
        let debit = log
            .iter()
            .find(|r| r["event"] == "dispatch" && r["call"] == "replace")
            .unwrap();
        assert!(debit["op"].eq(&json!(operation(1, 3).as_bytes())));
        assert!(debit["replaces"].eq(CERT_ID));
        self.check_location(&log, debit);
        let done = find(&log, &debit["id"], "settle");
        assert_eq!(done.is_some(), settled);
        if let Some(row) = done {
            assert!(row["rejected"] == false && row["lost_hold"] == false);
            if script == Script::CompleteReplacement {
                let record: Value =
                    serde_json::from_str(row["order_v1"].as_str().unwrap()).unwrap();
                self.check_binding(&record, debit);
            } else {
                assert!(row["order_v1"].is_null());
            }
        }
    }

    pub(super) fn check_ordinary_location(&mut self) {
        let log = self.store.records().unwrap();
        let debit = log
            .iter()
            .find(|r| r["event"] == "dispatch" && r["call"] == "ordinary")
            .unwrap();
        assert!(debit["op"].eq(&json!(operation(2, 3).as_bytes())));
        self.check_location(&log, debit);
    }

    fn check_location(&self, log: &[Value], debit: &Value) {
        let head = find(log, &debit["id"], "headers").unwrap();
        let url = format!("{}{ORDER}", self.server.origin());
        assert!(head["status"] == 201 && head["location"] == url);
        let saved: Value = serde_json::from_str(head["provisional"].as_str().unwrap()).unwrap();
        self.check_binding(&saved, debit);
    }

    fn check_binding(&self, saved: &Value, debit: &Value) {
        assert!(saved["url"].eq(&format!("{}{ORDER}", self.server.origin())));
        if debit["call"] == "replace" {
            assert!(saved["replaces"].eq(CERT_ID));
        } else {
            assert!(debit["call"] == "ordinary" && saved.get("replaces").is_none());
        }
        for (field, key) in [("intent", "op"), ("creation_attempt", "id")] {
            let bytes: [u8; 16] = serde_json::from_value(debit[key].clone()).unwrap();
            let mut buffer = [0; 22];
            let encoded = Base64UrlUnpadded::encode(&bytes, &mut buffer).unwrap();
            assert!(saved[field].eq(encoded));
        }
    }

    pub(super) fn count(&mut self, event: &str) -> usize {
        self.store
            .records()
            .unwrap()
            .iter()
            .filter(|row| row["event"] == event)
            .count()
    }

    pub(super) fn finish(mut self, workers: u8, requests: usize, closed: usize, effects: &[usize]) {
        assert_eq!(self.workers, workers);
        let log = self.store.records().unwrap();
        let count = |event: &str| log.iter().filter(|r| r["event"] == event).count();
        assert_eq!(count("lease"), usize::from(workers));
        assert_eq!(count("admit"), requests);
        assert_eq!(count("close"), closed);
        assert_eq!(count("allocate"), requests.checked_add(closed).unwrap());
        let debits: Vec<_> = log
            .iter()
            .filter(|row| row["event"] == "dispatch")
            .collect();
        let last = debits.last().unwrap();
        let snapshots = count("snapshot");
        if let Some(restriction) = find(&log, &last["id"], "quarantine") {
            let source = find(&log, &restriction["creation"], "dispatch").unwrap();
            assert!(last["call"] == "read" && last["id"] != source["id"]);
            assert!(matches!(
                source["call"].as_str(),
                Some("replace" | "ordinary")
            ));
            let head = find(&log, &source["id"], "headers").unwrap();
            assert!(head["status"] == 201 && head["location"] == last["url"]);
            assert_eq!((snapshots, count("quarantine")), (0, 1));
        } else if find(&log, &last["id"], "settle").is_some_and(|s| s["order_v1"].is_string()) {
            assert_eq!(snapshots, 1);
            let saved = log.last().unwrap();
            assert!(saved["event"] == "snapshot" && saved["observed"] == last["id"]);
            let record: Value = serde_json::from_str(saved["record"].as_str().unwrap()).unwrap();
            let mut created = debits.iter().filter(|row| {
                matches!(row["call"].as_str(), Some("replace" | "ordinary"))
                    && find(&log, &row["id"], "headers").is_some_and(|h| h["status"] == 201)
            });
            let origin = created.next().unwrap();
            assert!(created.next().is_none());
            self.check_binding(&record, origin);
        } else {
            assert_eq!(snapshots, 0);
        }
        let peer = self.server.shutdown().unwrap();
        assert_eq!(
            (self.wire.len(), debits.len(), peer.events.len()),
            (requests, requests, requests)
        );
        assert_eq!(
            (
                peer.requests,
                peer.connections,
                peer.effects,
                peer.exhausted
            ),
            (requests, requests, effects.len(), 0)
        );
        let signed = self
            .wire
            .iter()
            .filter(|&&c| !matches!(c, "directory" | "nonce"))
            .count();
        assert_eq!(self.store.signatures, signed);
        for ((row, call), event) in debits.iter().zip(self.wire).zip(peer.events) {
            assert!(
                row["call"] == call
                    && event.request
                    && event.sni_present
                    && event.request_bytes > 0
            );
            let allocation = find(&log, &row["id"], "allocate").unwrap();
            assert!(allocation["op"] == row["op"] && allocation["limit"] == row["limit"]);
            if call == "nonce" {
                let parent = find(&log, &allocation["parent"], "dispatch").unwrap();
                assert!(parent["call"] == "account" && parent["op"] == row["op"]);
            } else {
                assert!(allocation["parent"].is_null());
            }
            if event.response_bytes > 0 {
                let head = find(&log, &row["id"], "headers").unwrap();
                assert!(head["status"].eq(&json!(event.status)));
            } else {
                assert!(find(&log, &row["id"], "headers").is_none());
            }
            assert_eq!(event.effect, effects.contains(&event.id));
            assert_eq!((event.tls, event.resumed), (Some(self.tls), Some(false)));
            assert!(matches!(
                event.outcome,
                Outcome::Complete | Outcome::Abrupt | Outcome::Disconnected
            ));
        }
    }
}
