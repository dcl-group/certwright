//! Single-writer fixture. Each commit appends one complete, sealed and synced
//! snapshot. The supervisor retains the current file and key across worker loss.
//! Rewind and authenticate on every transaction. No worker-local state is trusted.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{CAP, EXPIRY, FIRST, HTTP, LEFT, MIB, PRIMARY, RIGHT, number, text};
use crate::{issuer::Issued, service::vault::Vault};

pub(super) struct Store(Vault);

pub(super) fn downloads(state: &Value) -> impl Iterator<Item = &Value> {
    state["rows"].as_array().unwrap().iter().filter(|row| {
        row["grant"].is_number() && matches!(row["path"].as_str(), Some(PRIMARY | LEFT | RIGHT))
    })
}

fn usage(state: &Value) -> (usize, usize, usize) {
    let (mut spent, mut held, mut count) = (0_usize, 0_usize, 0_usize);
    for row in downloads(state) {
        count = count.checked_add(1).unwrap();
        let grant = number(row, "grant");
        assert!((1..=MIB).contains(&grant));
        if row["spent"].is_number() {
            let charged = number(row, "spent");
            assert!(charged <= grant);
            spent = spent.checked_add(charged).unwrap();
        } else {
            held = held.checked_add(grant).unwrap();
        }
    }
    assert!(spent.checked_add(held).unwrap() <= number(state, "bytes"));
    assert!(count <= number(state, "http"));
    (spent, held, count)
}

fn attempt<'a>(state: &'a mut Value, event: &Value) -> &'a mut Value {
    state["rows"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["id"] == event["id"])
        .unwrap()
}

impl Store {
    fn commit(&mut self, state: &Value) {
        usage(state);
        let revision = u32::try_from(number(state, "revision")).unwrap();
        let expected = revision.checked_sub(1).unwrap();
        let encoded = Zeroizing::new(serde_json::to_vec(state).unwrap());
        self.0.append(expected, &encoded).unwrap();
    }

    pub(super) fn reopen(self) -> Self {
        Self(self.0.reopen().unwrap())
    }

    pub(super) fn new(body: usize) -> Self {
        // Synthetic prehistory of seven separately approved failed primary reads. Six lost
        // their whole allowance. The last completed with a malformed body.
        // Include the real primary's exact length in the initial seven MiB.
        let mut rows = Vec::new();
        for id in 2..=8 {
            let charged = if id == 8 {
                MIB.checked_sub(body).unwrap()
            } else {
                MIB
            };
            rows.push(json!({"id":id,"op":id,"path":PRIMARY,"grant":MIB,
                "spent":charged,"forfeited":id != 8}));
        }
        let mut store = Self(Vault::provision().unwrap());
        store.commit(
            &json!({"rows":rows,"expires":EXPIRY,"bytes":CAP,"http":HTTP,
            "issuance":9,"collection":8,"paths":3,"revision":1}),
        );
        store
    }

    pub(super) fn load(&mut self) -> Value {
        let records = self.0.load().unwrap();
        let state: Value = serde_json::from_slice(records.last().unwrap()).unwrap();
        assert_eq!(number(&state, "revision"), records.len());
        assert!(state["expires"] == EXPIRY && state["bytes"] == CAP && state["http"] == HTTP);
        state
    }

    fn save(&mut self, mut state: Value) {
        state["revision"] = json!(number(&state, "revision").checked_add(1).unwrap());
        self.commit(&state);
    }

    pub(super) fn check(&mut self, spent: usize, held: usize, count: usize) -> Value {
        let state = self.load();
        assert_eq!(usage(&state), (spent, held, count));
        assert!(state["primary"]["decision"].is_object());
        // Each worker also spent four separate setup dispatches outside this
        // collection (discovery, HEAD, account and order). Count the lost POST.
        assert_eq!(
            state["rows"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["grant"].is_number())
                .count(),
            count.checked_add(8).unwrap()
        );
        state
    }

    pub(super) fn accept(&mut self, publication: &Value, issued: &Issued) -> Value {
        let mut state = self.load();
        assert!(state["primary"].is_null());
        let row = attempt(&mut state, publication);
        let body = text(publication, "body");
        assert!(row["path"] == PRIMARY && row["spent"] == body.len());
        let approval = issued.approve(body);
        let mut decision = issued.decision(approval, row["id"].as_u64().unwrap());
        decision["revision"] = json!(number(&state, "revision").checked_add(1).unwrap());
        assert!(publication["digest"].eq(&decision["representation"]));
        state["primary"] = publication.clone();
        state["primary"]["decision"] = decision;
        self.save(state);
        self.load()
    }

    // The supervisor serializes offer, permit consumption and committed debit.
    // Cap each share at three quarters so both workers can make progress.
    pub(super) fn offer(&mut self, event: &Value) -> usize {
        let mut state = self.load();
        let row = attempt(&mut state, event);
        assert!(row["admitted"] == true && row["grant"].is_null());
        assert!(row["path"] == event["path"] && event["limit"] == MIB);
        let source = &state["primary"];
        assert!(source["id"] == event["source"] && source["digest"] == event["digest"]);
        assert!(
            state["expires"] == event["until"]
                && source["links"]
                    .as_array()
                    .unwrap()
                    .contains(&event["target"])
        );
        assert!(downloads(&state).all(|prior| prior["path"] != event["path"]));
        let (spent, held, count) = usage(&state);
        assert!(count < HTTP);
        CAP.checked_sub(spent)
            .unwrap()
            .checked_sub(held)
            .unwrap()
            .min(FIRST)
    }

    pub(super) fn forfeit(&mut self, lost: &Value) {
        let mut state = self.load();
        let row = attempt(&mut state, lost);
        assert!(row["path"] == LEFT && row["status"] == 200 && row["spent"].is_null());
        row["spent"] = row["grant"].clone();
        row["forfeited"] = json!(true);
        self.save(state);
    }

    pub(super) fn apply(&mut self, event: &Value) -> Value {
        let mut state = self.load();
        let mut reply = Value::Null;
        let (spent, held, used) = usage(&state);
        let available = used < HTTP && spent.checked_add(held).unwrap() < CAP;
        match text(event, "event") {
            "allocate" => {
                let rows = state["rows"].as_array_mut().unwrap();
                reply = json!(rows.len().checked_add(2).unwrap());
                rows.push(json!({"id":reply,"op":event["op"]}));
            }
            "admit" => {
                let row = attempt(&mut state, event);
                assert!(row["path"].is_null() && row["op"] == event["op"]);
                row["path"] = event["path"].clone();
                reply = json!(available);
                row["admitted"] = reply.clone();
            }
            "check" => {
                let row = attempt(&mut state, event);
                assert!(row["admitted"] == true && row["grant"].is_null());
                return json!(available);
            }
            "close" => {
                let row = attempt(&mut state, event);
                assert!(row["admitted"] == false && row["grant"].is_null() && row["path"] == LEFT);
                row["closed"] = json!(true);
            }
            "dispatch" => {
                let row = attempt(&mut state, event);
                assert!(row["admitted"] == true && row["grant"].is_null());
                row["grant"] = event["grant"].clone();
            }
            "headers" => {
                let row = attempt(&mut state, event);
                assert!(
                    row["grant"].is_number() && row["status"].is_null() && event["status"] == 200
                );
                row["status"] = event["status"].clone();
            }
            "settle" => {
                let row = attempt(&mut state, event);
                assert!(row["status"] == 200 && row["grant"] == event["grant"]);
                assert!(number(event, "spent") <= number(row, "grant"));
                if row["spent"].is_number() {
                    assert!(row["forfeited"].is_null() && row["spent"] == event["spent"]);
                    return Value::Null;
                }
                row["spent"] = event["spent"].clone();
            }
            _ => panic!("unexpected storage transaction"),
        }
        self.save(state);
        reply
    }
}
