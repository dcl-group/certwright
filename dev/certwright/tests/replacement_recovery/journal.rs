//! One lease, one account, one issuance. Recheck the surviving facts at admission and
//! dispatch. Allocation and closing an unsent attempt never spend a grant (design §§4.1, 10).

use std::{
    future::ready,
    sync::MutexGuard,
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptId,
    AttemptOrigin, BindingConflict, Certainty, CloseRequest, Dispatch, DispatchRequest, Durability,
    FailureKind, Issuance, JournalId, Method, Observation, ObservationId, ObservationKind,
    Observer, OperationId, OrderIntent, OrderObservation, OrderOrigin, OrderRecord, OrderReference,
    Plan, ProvisionalOrderRecord, Purpose, Receipt, RecordVersion, Rejection, Settlement, Stage,
    Target, UnsentProof,
};
use serde_json::{Value, json};

use super::{
    CERT_ID, HOLD, NEW_ORDER, ORDER, service,
    worker::{Worker, operation, version},
};

pub(super) struct Journal<'a>(pub(super) &'a Worker);

fn namespace() -> JournalId {
    JournalId::new([4; 16]).unwrap()
}

// Revision one is provisional. The supervisor's allocation sequence is strictly
// increasing and every order observation follows discovery and account refresh.
fn order_version(id: AttemptId) -> RecordVersion {
    let sequence = id.as_bytes()[0];
    assert!(sequence > 1 && id.as_bytes() == &[sequence; 16]);
    version(u64::from(sequence))
}

pub(super) fn find<'a>(log: &'a [Value], id: &Value, event: &str) -> Option<&'a Value> {
    log.iter().find(|r| r["id"] == *id && r["event"] == event)
}

fn replacement(log: &[Value]) -> Option<&Value> {
    log.iter()
        .find(|r| r["event"] == "dispatch" && r["call"] == "replace")
}

// A committed ObservationKind::Rejected is independent of the worker receiving
// its acknowledgment and of eventual cost settlement. The debit always survives.
fn refused(log: &[Value], id: &Value) -> bool {
    let (Some(head), Some(proof)) = (find(log, id, "headers"), find(log, id, "rejected")) else {
        return false;
    };
    proof["status"] == head["status"]
        && proof["call"] == "replace"
        && matches!(
            (head["status"].as_u64(), proof["reason"].as_str()),
            (Some(409), Some("alreadyReplaced")) | (Some(400), Some("malformed"))
        )
}

// Only the creation that returned this Location supplies the read binding.
// The replacement's refusal cannot supply the subsequent ordinary intent.
fn located(log: &[Value]) -> Option<(&Value, &Value)> {
    let first = replacement(log)?;
    let creation = if refused(log, &first["id"]) {
        log.iter()
            .find(|r| r["event"] == "dispatch" && r["call"] == "ordinary")?
    } else {
        first
    };
    let head = find(log, &creation["id"], "headers")?;
    (head["status"] == 201 && head["location"].is_string() && head["provisional"].is_string())
        .then_some((creation, head))
}

fn known_hold(log: &[Value], id: &Value) -> bool {
    find(log, id, "headers").is_some_and(|head| head.get("until").is_some())
        || find(log, id, "body_limit").is_some()
}

// Design §10.2. A lost settlement can hide a missing head or a body-only
// throttle. A complete refusal or a successful head rules out the latter.
fn needs_floor(log: &[Value], id: &Value) -> bool {
    if find(log, id, "floor").is_some() {
        return false;
    }
    if let Some(done) = find(log, id, "settle") {
        return done["lost_hold"].as_bool().unwrap();
    }
    find(log, id, "headers").is_none_or(|head| {
        head["problem_body"] == true && !known_hold(log, id) && !refused(log, id)
    })
}

impl Worker {
    // Design §10.3. A 201 rules out a missing throttle on this exchange. Its
    // Location alone cannot establish that the order matched the original intent.
    fn check_creation(&self, call: &str, settlement: &Settlement<'_>) {
        let row = settlement.attempt();
        let id = json!(row.id.as_bytes());
        let rejected = row.rejection.is_some_and(|r| r.acknowledged);
        assert_eq!(rejected, refused(&self.history(), &id));
        if rejected {
            assert_eq!(call, "replace");
            assert_eq!(
                (row.effect, row.stage),
                (Certainty::Rejected, Stage::BodyComplete)
            );
            assert!(row.body_bytes.is_some() && !settlement.may_have_lost_hold());
            return;
        }
        assert!(row.rejection.is_none());
        if row.status != Some(201) {
            assert_eq!(row.effect, Certainty::Unknown);
            assert!(row.issuance.order().is_none());
            assert!(settlement.may_have_lost_hold() || known_hold(&self.history(), &id));
            return;
        }
        assert!(!settlement.may_have_lost_hold());
        if let Some(view) = row.issuance.order() {
            assert_eq!(
                (row.effect, row.stage),
                (Certainty::Confirmed, Stage::Validated)
            );
            assert!(row.body_bytes.is_some());
            assert_eq!(view.origin(), OrderOrigin::Created);
            let prior = view.reference().intent().predecessor();
            assert_eq!(prior.is_some(), call == "replace");
            if let Some(prior) = prior {
                self.check_prior(prior);
            }
        } else {
            assert_eq!(row.effect, Certainty::Unknown);
            if row.body_bytes.is_some() {
                assert_eq!(row.stage, Stage::BodyComplete);
                assert_eq!(
                    row.issuance.binding_conflict(),
                    Some(BindingConflict::Provisional)
                );
            } else {
                assert_eq!(row.stage, Stage::Headers);
            }
        }
    }

    fn history(&self) -> MutexGuard<'_, Vec<Value>> {
        self.log.lock().unwrap()
    }

    pub(super) fn append(&self, row: Value) {
        assert!(!service::commit(&row).unwrap());
        self.history().push(row);
    }

    // All dispatches share this scope. Even discovery must respect every known
    // deadline and any missing hold, including one on a later ordinary order.
    pub(super) fn held(&self, at: u64) -> bool {
        let log = self.history();
        let Some(row) = replacement(&log) else {
            assert_eq!(self.job["worker"], 1, "missing original dispatch");
            return false;
        };
        // Join every recovery decision to the protected issuance, including refusals
        // without a Location. A matching ARI identifier alone is insufficient.
        assert!(row["op"].eq(&json!(operation(1, 3).as_bytes())));
        assert!(row["replaces"].eq(CERT_ID));
        assert!(row["digest"].eq(&json!(self.prior.digest().as_bytes())));
        assert!(row["issuance"].eq(&json!(self.prior.issuance().as_bytes())));

        let held = log
            .iter()
            .filter_map(|r| r.get("until"))
            .any(|until| at < until.as_u64().unwrap());
        let missing: Vec<_> = log
            .iter()
            .filter(|r| r["event"] == "dispatch" && needs_floor(&log, &r["id"]))
            .map(|r| r["id"].clone())
            .collect();
        drop(log);
        for id in &missing {
            self.append(
                json!({"event": "floor", "id": id, "until": at.checked_add(HOLD).unwrap()}),
            );
        }
        held || !missing.is_empty()
    }

    fn reference(&self, debit: &Value, location: &str) -> OrderReference {
        let op = OperationId::new(serde_json::from_value(debit["op"].clone()).unwrap()).unwrap();
        let id = AttemptId::new(serde_json::from_value(debit["id"].clone()).unwrap()).unwrap();
        let intent = OrderIntent::from_trusted(
            self.account.reference(),
            op,
            ObservationId::new(namespace(), id),
            self.prior.names().clone(),
            None,
            &self.limits,
        )
        .unwrap();
        let intent = if debit["call"] == "replace" {
            intent.with_replacement(&self.prior).unwrap()
        } else {
            assert!(debit["call"] == "ordinary" && debit["replaces"].is_null());
            intent
        };
        let url = Target::parse(location, &self.limits).unwrap();
        OrderReference::from_trusted(intent, &url, &self.routes, &self.limits).unwrap()
    }

    pub(super) fn quarantined(&self) -> bool {
        self.history().iter().any(|r| r["event"] == "quarantine")
    }

    pub(super) fn order_record(&self, view: &OrderObservation) -> String {
        assert_eq!(view.observed_by().journal(), namespace());
        let record = OrderRecord::from_observation(
            order_version(view.observed_by().attempt()),
            &self.account,
            view,
            &self.routes,
            &self.limits,
        )
        .unwrap();
        str::from_utf8(record.encode().unwrap().as_bytes())
            .unwrap()
            .to_owned()
    }

    pub(super) fn restore_location(&self) -> Option<OrderReference> {
        let log = self.history();
        let (debit, head) = located(&log)?;
        if debit["call"] == "replace" {
            // Withdrawal stops new replacements without erasing the expected echo.
            self.prior.withdraw();
        }
        let trusted = self.reference(debit, head["location"].as_str().unwrap());
        let record = ProvisionalOrderRecord::decode(
            head["provisional"].as_str().unwrap().as_bytes(),
            version(1),
            &self.account,
            &trusted,
            &self.routes,
            &self.limits,
        )
        .unwrap();
        // A worker can lose its acknowledgment after any checked creation or
        // read. Decode each surviving comparison against the preceding one.
        let mut reference = record.reference().clone();
        let mut revision = 1;
        for row in log.iter().filter(|row| row["order_v1"].is_string()) {
            let source = find(&log, &row["id"], "dispatch").unwrap();
            assert!(row["event"] == "settle" && row["call"] == source["call"]);
            if source["call"] == "read" {
                assert!(source["url"].eq(&head["location"]));
            } else {
                assert!(source["id"].eq(&debit["id"]));
            }
            let id = AttemptId::new(serde_json::from_value(row["id"].clone()).unwrap()).unwrap();
            let current = order_version(id);
            assert!(current.revision() > revision);
            revision = current.revision();
            let checked = OrderRecord::decode(
                row["order_v1"].as_str().unwrap().as_bytes(),
                current,
                &self.account,
                &reference,
                &self.routes,
                &self.limits,
            )
            .unwrap();
            reference = checked.reference().clone();
        }
        Some(reference)
    }

    fn permits(&self, call: &str, plan: &Plan) -> bool {
        let log = self.history();
        let op = json!(plan.operation().as_bytes());
        let used = log
            .iter()
            .filter(|r| r["event"] == "dispatch" && r["op"] == op)
            .count();
        if used >= usize::try_from(plan.attempt_limit()).unwrap() {
            return false;
        }
        let lease = u8::try_from(self.job["worker"].as_u64().unwrap()).unwrap();
        if call == "directory" {
            return plan.operation() == operation(lease, 1) && plan.attempt_limit() == 1;
        }
        if matches!(call, "nonce" | "account") {
            return plan.operation() == operation(lease, 2) && plan.attempt_limit() == 2;
        }
        if self.job["grant"] != call
            || self.job["op"] != op
            || self.job["limit"] != plan.attempt_limit()
        {
            return false;
        }
        let Some(first) = replacement(&log) else {
            return call == "replace" && plan.operation() == operation(1, 3);
        };
        if first["op"] == op {
            return false;
        }
        let id = &first["id"];
        match call {
            "ordinary" => {
                refused(&log, id)
                    && !log
                        .iter()
                        .any(|r| r["event"] == "dispatch" && r["call"] == "ordinary")
            }
            "read" => {
                located(&log).is_some_and(|(_, head)| head["location"] == plan.target().as_str())
            }
            _ => false,
        }
    }

    fn call(&self, plan: &Plan) -> &'static str {
        let account = self.account.reference();
        assert_eq!(plan.scope(), account.scope());
        assert_eq!(plan.journal(), namespace());
        assert!(plan.binding().is_none());
        let signed = plan.method() == Method::Post;
        assert_eq!(plan.claim(), signed.then_some(account.claim()));
        assert_eq!(plan.account_url(), signed.then_some(account.url()));
        let (call, path) = match (plan.purpose(), plan.method(), plan.issuance()) {
            (Purpose::Directory, Method::Get, None) => ("directory", "/directory"),
            (Purpose::NewNonce, Method::Head, None) => ("nonce", "/nonce"),
            (Purpose::ReadAccount, Method::Post, None) => ("account", super::ACCOUNT),
            (Purpose::NewOrder, Method::Post, Some(Issuance::Create(input))) => {
                assert_eq!(input.names(), self.prior.names());
                assert!(input.profile().is_none());
                if let Some(binding) = input.predecessor() {
                    self.check_prior(binding.certificate());
                    self.check_prior(plan.predecessor().unwrap());
                    assert!(!self.prior.is_withdrawn());
                    assert_eq!(plan.expires_at(), Some(self.prior.expires()));
                    ("replace", NEW_ORDER)
                } else {
                    assert!(plan.predecessor().is_none());
                    ("ordinary", NEW_ORDER)
                }
            }
            (Purpose::ReadOrder, Method::Post, Some(Issuance::ReadOrder(order))) => {
                assert!(plan.predecessor().is_none());
                let log = self.history();
                assert_eq!(
                    order.details().is_some(),
                    log.iter().any(|row| row["order_v1"].is_string())
                );
                let (creation, _) = located(&log).unwrap();
                let intent = order.intent();
                self.check_account(intent.account());
                assert_eq!(intent.names(), self.prior.names());
                assert!(intent.requested_profile().is_none());
                assert_eq!(intent.creation().journal(), namespace());
                assert!(creation["id"].eq(&json!(intent.creation().attempt().as_bytes())));
                assert!(creation["op"].eq(&json!(intent.operation().as_bytes())));
                if creation["call"] == "replace" {
                    self.check_prior(intent.predecessor().unwrap());
                } else {
                    assert!(intent.predecessor().is_none());
                }
                assert_eq!(order.url(), plan.target());
                ("read", ORDER)
            }
            _ => panic!("unexpected exchange"),
        };
        assert!(plan.target().as_str().eq(&format!("{}{path}", self.origin)));
        call
    }
}

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        namespace()
    }
    fn durability(&self) -> Durability {
        Durability::Durable
    }
    fn supports_issuance(&self) -> bool {
        true
    }

    fn allocate(
        &self,
        req: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        assert_eq!(req.journal(), namespace());
        assert_eq!(req.scope(), self.0.routes.scope());
        assert!(req.pin_intent().is_none());
        let parent = match req.origin() {
            AttemptOrigin::Initial => None,
            AttemptOrigin::NonceFor(parent) => Some(*parent.as_bytes()),
            _ => panic!("unexpected automatic retry"),
        };
        let count = self
            .0
            .history()
            .iter()
            .filter(|r| r["event"] == "allocate")
            .count();
        let id =
            AttemptId::new([u8::try_from(count.checked_add(1).unwrap()).unwrap(); 16]).unwrap();
        self.0.append(json!({
            "event": "allocate", "id": id.as_bytes(), "op": req.operation().as_bytes(),
            "limit": req.attempt_limit(), "parent": parent,
        }));
        ready(Ok(req.allocated(id)))
    }

    fn admit<'a>(
        &self,
        req: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        let p = req.plan();
        let call = self.0.call(p);
        if !self.0.permits(call, p) {
            return ready(Ok(Admission::Deny));
        }
        self.0.append(json!({
            "event": "admit", "id": p.attempt().as_bytes(), "op": p.operation().as_bytes(),
            "call": call, "url": p.target().as_str(), "method": p.method().as_str(),
            "limit": p.attempt_limit(),
            "replaces": p.predecessor().map(|prior| prior.identifier().as_str()),
            "digest": p.predecessor().map(|prior| *prior.digest().as_bytes()),
            "issuance": p.predecessor().map(|prior| *prior.issuance().as_bytes()),
        }));
        ready(Ok(req.grant()))
    }

    fn dispatch(
        &self,
        req: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        let p = req.plan();
        let call = self.0.call(p);
        assert!(self.0.permits(call, p));
        let id = json!(p.attempt().as_bytes());
        let mut debit = {
            let log = self.0.history();
            assert!(find(&log, &id, "dispatch").is_none() && find(&log, &id, "close").is_none());
            find(&log, &id, "admit").unwrap().clone()
        };
        assert!(debit["call"] == call && debit["url"] == p.target().as_str());
        assert!(
            debit["op"] == json!(p.operation().as_bytes()) && debit["limit"] == p.attempt_limit()
        );
        let limit = p.body_limit();
        let result = req.record(limit);
        assert!(matches!(result, Dispatch::Recorded(_)));
        debit["event"] = json!("dispatch");
        self.0.append(debit);
        ready(Ok(result))
    }

    fn close_unsent(
        &self,
        req: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        assert_eq!(req.reason(), FailureKind::PolicyDenied);
        let id = json!(req.plan().attempt().as_bytes());
        assert!(find(&self.0.history(), &id, "dispatch").is_none());
        self.0
            .append(json!({"event": "close", "id": id, "call": self.0.call(req.plan())}));
        ready(Ok(req.closed()))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let call = self.0.call(event.plan());
        let id = json!(event.plan().attempt().as_bytes());
        let receipt = event.receipt();
        let status = receipt.status();
        let mut row = json!({"event": "headers", "id": id, "call": call, "status": status});
        if let Receipt::Headers(head) = receipt {
            assert_eq!(head.target(), event.plan().target());
        }
        // Design §4.4, RFC 6585 §4, RFC 9110 §15.6.4 and RFC 8555 §6.6.
        // On this whole-second clock, persist advice or the caller's positive fallback.
        if matches!(status, 429 | 503) || event.kind() == ObservationKind::BodyLimit {
            let until = receipt.advice().earliest().unwrap_or_else(|| {
                receipt
                    .observed_at()
                    .checked_add(Duration::from_secs(HOLD))
                    .unwrap()
            });
            let elapsed = until.duration_since(UNIX_EPOCH).unwrap();
            assert_eq!(elapsed.subsec_nanos(), 0);
            row["until"] = json!(elapsed.as_secs());
        }
        match (event.kind(), receipt) {
            (ObservationKind::Headers, Receipt::Headers(head)) => {
                row["problem_body"] = json!(
                    event.plan().method() != Method::Head
                        && (400..=599).contains(&status)
                        && head.info().accepts_problem()
                );
                if matches!(call, "replace" | "ordinary")
                    && status == 201
                    && let Some(location) = head.info().location()
                {
                    let reference = self
                        .0
                        .reference(find(&self.0.history(), &id, "dispatch").unwrap(), location);
                    let record = ProvisionalOrderRecord::new(
                        version(1),
                        &self.0.account,
                        &reference,
                        head.observed_at(),
                        &self.0.routes,
                        &self.0.limits,
                    )
                    .unwrap();
                    row["location"] = json!(location);
                    row["provisional"] =
                        json!(str::from_utf8(record.encode().unwrap().as_bytes()).unwrap());
                }
            }
            (ObservationKind::FramingRefused, Receipt::FramingRefused(_)) => {}
            (ObservationKind::BodyLimit, Receipt::Headers(_)) => row["event"] = json!("body_limit"),
            (ObservationKind::Rejected(reason), Receipt::Headers(_)) => {
                // RFC 9773 §5 and RFC 8555 §6.7. No reflected problem text enters the journal.
                assert_eq!(call, "replace");
                row["event"] = json!("rejected");
                row["reason"] = match (status, reason) {
                    (409, Rejection::AlreadyReplaced) => json!("alreadyReplaced"),
                    (400, Rejection::MalformedOrder) => json!("malformed"),
                    _ => panic!("unexpected replacement refusal"),
                };
            }
            (ObservationKind::Quarantine(original), Receipt::Headers(_)) => {
                let log = self.0.history();
                let (creation, _) = located(&log).unwrap();
                assert!(call == "read" && original.journal() == namespace());
                assert!(
                    creation["id"] == json!(original.attempt().as_bytes()) && creation["id"] != id
                );
                row["event"] = json!("quarantine");
                row["creation"] = creation["id"].clone();
            }
            _ => panic!("unexpected observation"),
        }
        self.0.append(row);
        ready(Ok(()))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let row = settlement.attempt();
        let call = self.0.call(settlement.plan());
        assert!(row.dispatched() && row.handed_off() && row.retry_of.is_none());
        let rejected = row.rejection.is_some_and(|r| r.acknowledged);
        if matches!(call, "replace" | "ordinary") {
            self.0.check_creation(call, &settlement);
        }
        let checked = row.issuance.order().map(|view| {
            assert_eq!(view.observed_by().attempt(), row.id);
            self.0.order_record(view)
        });
        self.0.append(json!({
            "event": "settle", "id": row.id.as_bytes(), "call": call, "order_v1":checked,
            "rejected": rejected, "lost_hold": settlement.may_have_lost_hold(),
        }));
        ready(Ok(()))
    }
}
