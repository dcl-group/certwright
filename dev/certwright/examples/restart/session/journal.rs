//! One leased worker, one admitted operation and its nonce children. The supervisor
//! cannot issue another lease until this worker exits. The script accepts no automatic retry.

use std::{future::ready, time::UNIX_EPOCH};

use certwright::{
    AccountClaim, AccountKey, AccountRole, AccountStatus,
    AdapterError::{BudgetExhausted, Failed, PolicyDenied},
    AdapterResult, Admission, AdmissionRequest, Allocation, AllocationRequest, AttemptOrigin,
    BudgetStatus, Certainty, CloseRequest, Crypto, Dispatch, DispatchRequest, Durability,
    ExclusionWitness, Formats, Issuance, JournalId, Method, Observation, ObservationKind, Observer,
    OrderStatus, PinBinding, PinReservation, Plan, Purpose, Receipt, Registry, RegistryError,
    RegistryId, RegistryResult, Rejection, ReleaseProof, RevocationAccess, RevocationReason, Scope,
    Settlement, Signature, Signer, Stage, UnsentProof,
};
use serde_json::{Value, json};

use super::{
    Application, AwsLcCrypto, EXCHANGES, MAX_ATTEMPTS, REVOKED, STOP, UNCERTAIN, attempt, number,
    sequence, service, text,
};

pub(super) struct Journal<'a>(pub(super) &'a Application);

impl Signer for Application {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.key)
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(service::sign(input))
    }
}

impl Registry for Application {
    fn namespace(&self) -> RegistryId {
        self.binding.account.claim().registry()
    }

    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send {
        let known = &self.binding.account;
        ready(if known.scope() != scope || known.claim() != claim {
            Err(RegistryError::KeyConflict)
        } else if self.retired {
            Ok(AccountRole::Retired(known.url().clone()))
        } else {
            Ok(AccountRole::Active(known.url().clone()))
        })
    }

    fn reserve_account_key(
        &self,
        _: &AccountClaim,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn pin_csr_exclusion(
        &self,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn revalidate_pin(
        &self,
        _: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::InvalidBinding))
    }

    fn release_pin(
        &self,
        _: &PinBinding,
        _: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::InvalidBinding))
    }
}

pub(super) fn find<'a>(log: &'a [Value], id: u64, event: &str) -> Option<&'a Value> {
    log.iter()
        .find(|r| number(r, "id") == Ok(id) && text(r, "event") == Ok(event))
}

impl Application {
    // Recovery requires a separate application decision. A possible revocation is never
    // repeated. Missing hold information blocks until a fresh positive recovery floor elapses.
    pub(super) fn stop_status(&self) -> AdapterResult<Option<u8>> {
        let mut missing = Vec::new();
        {
            let log = self.log.lock().map_err(|_| Failed)?;
            for event in &*log {
                if event.get("blocked") == Some(&Value::Bool(true))
                    || event
                        .get("until_hold")
                        .and_then(Value::as_u64)
                        .is_some_and(|end| end > self.at)
                {
                    return Ok(Some(STOP));
                }
                if text(event, "event")? != "dispatch" {
                    continue;
                }
                let id = number(event, "id")?;
                let settled = find(&log, id, "settle");
                if text(event, "call")? == "revoke" {
                    match settled
                        .and_then(|row| row.get("result"))
                        .and_then(Value::as_str)
                    {
                        Some("revoked") => return Ok(Some(REVOKED)),
                        Some("unsent" | "rejected") => {}
                        _ => return Ok(Some(UNCERTAIN)),
                    }
                }
                let headers = find(&log, id, "headers");
                let lost_head_or_problem =
                    headers.is_none_or(|head| !matches!(number(head, "status"), Ok(200..=399)));
                // A committed hold remains authoritative through a lost settlement.
                // Its deadline is checked above when we visit that exact receipt.
                let known_hold = headers.is_some_and(|row| number(row, "until_hold").is_ok())
                    || find(&log, id, "body_limit").is_some();
                if (settled.is_none() && lost_head_or_problem
                    || settled.is_some_and(|r| r.get("lost_hold") == Some(&Value::Bool(true))))
                    && !known_hold
                    && find(&log, id, "recovery").is_none()
                {
                    missing.push(id);
                }
            }
        }
        if missing.is_empty() {
            return Ok(None);
        }
        // Design §10.2. Measure the floor from recovery, never from dispatch.
        let until = self.at.checked_add(300).ok_or(Failed)?;
        for id in missing {
            self.append(json!({"event":"recovery","id":id,"at":self.at,"until_hold":until}))?;
        }
        Ok(Some(STOP))
    }

    fn check_approval(&self, plan: &Plan) -> AdapterResult<()> {
        let b = &self.binding;
        if let Some(intent) = plan.revocation() {
            let record = intent.record();
            let account = record.account();
            let role = if self.retired {
                RevocationAccess::Retired
            } else {
                RevocationAccess::Active
            };
            let allowed = match intent.purpose() {
                Purpose::RevokeCert => {
                    intent.target() == &b.revoke
                        && intent.reason() == Some(RevocationReason::Superseded)
                }
                Purpose::ReadAccountForRevocation => {
                    self.retired && intent.target() == b.account.url() && intent.reason().is_none()
                }
                _ => false,
            };
            if !allowed
                || role != intent.access()
                || self.approved != Some(record.digest())
                || record.issuance() != b.grant.issuance()
                || account.scope() != b.account.scope()
                || account.claim() != b.account.claim()
                || account.url() != b.account.url()
            {
                return Err(PolicyDenied);
            }
        }
        Ok(())
    }

    fn permitted(&self, plan: &Plan) -> AdapterResult<&'static str> {
        let b = &self.binding;
        if plan.scope() != b.routes.scope()
            || plan.journal() != b.journal
            || plan.attempt_limit() != EXCHANGES
            || plan.binding().is_some()
        {
            return Err(PolicyDenied);
        }
        self.check_approval(plan)?;
        if let Some(download) = plan.download()
            && (download.budget() != &b.grant
                || download.formats() != Formats::PemChain
                || download.certificate().url() != &b.certificate
                || download
                    .certificate()
                    .order()
                    .reference()
                    .intent()
                    .creation()
                    != b.original.intent().creation())
        {
            return Err(PolicyDenied);
        }
        let target = plan.target();
        if plan.method() == Method::Post
            && (plan.claim() != Some(b.account.claim())
                || plan.account_url() != Some(b.account.url()))
        {
            return Err(PolicyDenied);
        }
        match (plan.purpose(), plan.method()) {
            (Purpose::Directory, Method::Get)
                if target == b.routes.scope().directory().target() =>
            {
                Ok("directory")
            }
            (Purpose::NewNonce, Method::Head | Method::Get) if target == &b.nonce => Ok("nonce"),
            (Purpose::ReadAccount, Method::Post) if !self.retired && target == b.account.url() => {
                Ok("account")
            }
            (Purpose::ReadAccountForRevocation, Method::Post)
                if plan.revocation().is_some() && target == b.account.url() =>
            {
                Ok("retired")
            }
            (Purpose::RevokeCert, Method::Post)
                if plan.revocation().is_some() && target == &b.revoke =>
            {
                Ok("revoke")
            }
            (Purpose::ReadOrder, Method::Post)
                if !self.retired
                    && target == b.original.url()
                    && matches!(plan.issuance(), Some(Issuance::ReadOrder(order)) if order.intent().creation() == b.original.intent().creation()) =>
            {
                Ok("order")
            }
            (Purpose::Download, Method::Post)
                if !self.retired
                    && !self.visit
                    && target == &b.certificate
                    && plan.download().is_some_and(|d| d.path().is_none()) =>
            {
                Ok("primary")
            }
            (Purpose::Download, Method::Post)
                if self.visit
                    && !self.retired
                    && target == &b.alternate
                    && plan.download().is_some_and(|d| d.path().is_some()) =>
            {
                Ok("alternate")
            }
            _ => Err(PolicyDenied),
        }
    }

    pub(super) fn collection_open(&self) -> AdapterResult<bool> {
        let log = self.log.lock().map_err(|_| Failed)?;
        let grant = &self.binding.grant;
        let (attempts, bytes) = self.remaining(&log)?;
        let expires = grant
            .expires()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failed)?;
        Ok(self.at < expires.as_secs() && attempts > 0 && bytes > 0)
    }

    fn allowance(&self, plan: &Plan) -> AdapterResult<usize> {
        self.permitted(plan)?;
        let log = self.log.lock().map_err(|_| Failed)?;
        self.check_selection(plan, &log)?;
        let operation = sequence(plan.operation().as_bytes())?;
        let mut used = 0;
        for row in &*log {
            if row.get("blocked") == Some(&Value::Bool(true))
                || row
                    .get("until_hold")
                    .and_then(Value::as_u64)
                    .is_some_and(|end| end > self.at)
            {
                return Err(PolicyDenied);
            }
            if text(row, "event")? != "dispatch" {
                continue;
            }
            if number(row, "op")? == operation {
                used = u32::checked_add(used, 1).ok_or(Failed)?;
            }
        }
        if used >= EXCHANGES {
            return Err(BudgetExhausted);
        }
        if plan.download().is_none() {
            return Ok(plan.body_limit());
        }
        let (attempts, available) = self.remaining(&log)?;
        if attempts == 0 || available == 0 {
            return Err(BudgetExhausted);
        }
        Ok(plan.body_limit().min(available))
    }

    pub(super) fn remaining(&self, log: &[Value]) -> AdapterResult<(u32, usize)> {
        let mut attempts = self.binding.grant.attempt_limit();
        let mut available = self.binding.grant.byte_limit();
        for row in log {
            if text(row, "event")? != "dispatch"
                || row.get("collection") != Some(&Value::Bool(true))
            {
                continue;
            }
            attempts = attempts.checked_sub(1).ok_or(Failed)?;
            let id = number(row, "id")?;
            let spent = match find(log, id, "settle") {
                Some(done) => number(done, "spent")?,
                None => number(row, "grant")?,
            };
            available = available
                .checked_sub(usize::try_from(spent).map_err(|_| Failed)?)
                .ok_or(Failed)?;
        }
        Ok((attempts, available))
    }
}

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        self.0.binding.journal
    }
    fn durability(&self) -> Durability {
        Durability::Durable
    }
    fn supports_issuance(&self) -> bool {
        true
    }
    fn supports_revocation(&self) -> bool {
        self.0.approved.is_some()
    }

    fn check_revocation(&self, plan: &Plan) -> impl Future<Output = AdapterResult<bool>> + Send {
        ready(Ok(
            plan.revocation().is_some() && self.0.permitted(plan).is_ok()
        ))
    }

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        ready(match self.0.allowance(plan) {
            Ok(_) => Ok(BudgetStatus::Available),
            Err(BudgetExhausted) => Ok(BudgetStatus::Exhausted),
            Err(PolicyDenied) => Ok(BudgetStatus::Denied),
            Err(e) => Err(e),
        })
    }

    fn allocate(
        &self,
        req: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        ready(self.allocate_one(req))
    }

    fn admit<'a>(
        &self,
        req: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        ready(self.admit_one(req))
    }

    fn dispatch(
        &self,
        req: DispatchRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Dispatch>> + Send {
        ready(self.debit(req))
    }

    fn close_unsent(
        &self,
        req: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        ready(self.closed(req.plan()).map(|()| req.closed()))
    }

    fn observe(
        &self,
        observation: Observation<'_>,
    ) -> impl Future<Output = AdapterResult<()>> + Send {
        ready(self.observe_one(&observation))
    }

    fn settle(&self, settlement: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        ready(self.settle_one(&settlement))
    }
}

impl Journal<'_> {
    fn allocate_one(&self, req: AllocationRequest<'_>) -> AdapterResult<Allocation> {
        let id = self.0.next()?;
        if id > u64::from(MAX_ATTEMPTS) {
            return Err(BudgetExhausted);
        }
        if req.pin_intent().is_some()
            || req.journal() != self.namespace()
            || req.scope() != self.0.binding.routes.scope()
            || req.attempt_limit() != EXCHANGES
        {
            return Err(PolicyDenied);
        }
        let op = sequence(req.operation().as_bytes())?;
        let parent = {
            let log = self.0.log.lock().map_err(|_| Failed)?;
            let intent = log
                .iter()
                .rev()
                .find(|row| row["event"] == "intent")
                .ok_or(Failed)?;
            if number(intent, "op")? != op {
                return Err(PolicyDenied);
            }
            match req.origin() {
                AttemptOrigin::Initial if log.last() == Some(intent) => None,
                AttemptOrigin::NonceFor(parent) => {
                    let parent = sequence(parent.as_bytes())?;
                    let row = find(&log, parent, "allocate").ok_or(Failed)?;
                    if number(row, "op")? != op || !row["parent"].is_null() {
                        return Err(PolicyDenied);
                    }
                    Some(parent)
                }
                _ => return Err(PolicyDenied),
            }
        };
        let row = req.allocated(attempt(id).map_err(|_| Failed)?);
        self.0
            .append(json!({"event":"allocate","id":id,"op":op,"parent":parent}))?;
        Ok(row)
    }

    fn admit_one<'a>(&self, req: AdmissionRequest<'a>) -> AdapterResult<Admission<'a>> {
        let p = req.plan();
        match self.0.allowance(p) {
            Ok(_) => {}
            Err(PolicyDenied) => return Ok(Admission::Deny),
            Err(BudgetExhausted) => return Ok(Admission::BudgetExhausted),
            Err(e) => return Err(e),
        }
        let id = sequence(p.attempt().as_bytes())?;
        let call = self.0.permitted(p)?;
        let op = sequence(p.operation().as_bytes())?;
        {
            let log = self.0.log.lock().map_err(|_| Failed)?;
            let allocation = find(&log, id, "allocate").ok_or(Failed)?;
            if number(allocation, "op")? != op || find(&log, id, "admit").is_some() {
                return Err(Failed);
            }
            if call == "nonce" {
                let parent = number(allocation, "parent")?;
                let signed = find(&log, parent, "admit").ok_or(Failed)?;
                if number(signed, "op")? != op
                    || find(&log, parent, "dispatch").is_some()
                    || find(&log, parent, "close").is_some()
                {
                    return Err(PolicyDenied);
                }
            }
        }
        self.0.append(
            json!({"event":"admit","id":id,"op":op,"call":call,"url":p.target().as_str(),
            "method":p.method().as_str(),"revision":p.endpoint_revision(),
            "at":self.0.at,"collection":p.download().is_some(), "edge":selection(p)?,
            "approval":p.revocation().map(|intent| json!({"retired": self.0.retired,
                "issuance":intent.record().issuance().as_bytes(), "leaf":intent.record().digest().as_bytes(),
                "superseded":intent.reason()==Some(RevocationReason::Superseded)}))}),
        )?;
        Ok(req.grant())
    }

    fn closed(&self, plan: &Plan) -> AdapterResult<()> {
        self.0
            .append(json!({"event":"close","id":sequence(plan.attempt().as_bytes())?}))
    }

    fn debit(&self, req: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let p = req.plan();
        let allowance = self.0.allowance(p);
        if let Err(denial) = allowance {
            self.closed(p)?;
            return match denial {
                BudgetExhausted => Ok(req.exhausted()),
                PolicyDenied => Ok(req.deny()),
                _ => Err(denial),
            };
        }
        let id = sequence(p.attempt().as_bytes())?;
        let mut dispatch = {
            let log = self.0.log.lock().map_err(|_| Failed)?;
            let row = find(&log, id, "admit").ok_or(Failed)?;
            if find(&log, id, "dispatch").is_some()
                || find(&log, id, "close").is_some()
                || text(row, "url")? != p.target().as_str()
                || text(row, "method")? != p.method().as_str()
                || row.get("edge") != Some(&selection(p)?)
            {
                return Err(Failed);
            }
            row.clone()
        };
        let digest = AwsLcCrypto.sha256(p.target().as_str().as_bytes())?;
        let revision = p
            .download()
            .map(|d| sequence(d.certificate().order().observed_by().attempt().as_bytes()))
            .transpose()?;
        let decision = req.record(allowance?);
        if let Dispatch::Recorded(receipt) = &decision {
            let fields = dispatch.as_object_mut().ok_or(Failed)?;
            fields.insert("event".to_owned(), json!("dispatch"));
            fields.insert("digest".to_owned(), json!(digest.as_bytes()));
            fields.insert("grant".to_owned(), json!(receipt.body_limit()));
            fields.insert("certificate".to_owned(), json!(revision));
            self.0.append(dispatch)?;
        } else {
            self.0.append(json!({"event":"close","id":id}))?;
        }
        Ok(decision)
    }

    fn observe_one(&self, event: &Observation<'_>) -> AdapterResult<()> {
        let receipt = event.receipt();
        let id = sequence(event.plan().attempt().as_bytes())?;
        let at = receipt
            .observed_at()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failed)?
            .as_secs();
        let hold =
            matches!(receipt.status(), 429 | 503) || event.kind() == ObservationKind::BodyLimit;
        // The script uses whole UTC seconds. Round any subsecond deadline up.
        let earliest = receipt
            .advice()
            .earliest()
            .and_then(|deadline| deadline.duration_since(UNIX_EPOCH).ok())
            .and_then(|elapsed| {
                elapsed
                    .as_secs()
                    .checked_add(u64::from(elapsed.subsec_nanos() != 0))
            });
        let until = if hold { earliest } else { None };
        // A checked Location on the account itself must agree with the KID.
        // Never learn an account binding from an error, a nonce or an order.
        let account_conflict = matches!(receipt, Receipt::Headers(head)
            if head.status() == 200
            && matches!(event.plan().purpose(), Purpose::ReadAccount | Purpose::ReadAccountForRevocation)
            && head.info().location().is_some_and(|url| url != self.0.binding.account.url().as_str()));
        let blocked = account_conflict
            || (hold && until.is_none())
            || event.conflicting_order_location().is_some()
            || matches!(
                event.kind(),
                ObservationKind::Quarantine(_)
                    | ObservationKind::Rejected(Rejection::UserActionRequired)
            );
        let action = match event.kind() {
            ObservationKind::Headers | ObservationKind::FramingRefused => "headers",
            ObservationKind::BodyLimit => "body_limit",
            ObservationKind::Quarantine(_) => "quarantine",
            ObservationKind::Rejected(Rejection::AlreadyRevoked) => "already_revoked",
            ObservationKind::Rejected(_) => "rejection",
            _ => return Err(Failed),
        };
        let (pem, details) = match receipt {
            Receipt::Headers(head) if head.info().accepts_pem_chain() => {
                (true, super::records::store_head(head))
            }
            _ => (false, Value::Null),
        };
        self.0.append(
            json!({"event":action,"id":id,"call":self.0.permitted(event.plan())?,"at":at,"status":receipt.status(),"pem":pem,
            "details":details, "until_hold":until,"blocked":blocked,
            "advice":earliest, "date_based":receipt.advice().retry_date().is_some()}),
        )
    }

    fn settle_one(&self, settlement: &Settlement<'_>) -> AdapterResult<()> {
        let row = settlement.attempt();
        let id = sequence(row.id.as_bytes())?;
        let result = if !row.handed_off() {
            "unsent"
        } else if row.purpose == Purpose::RevokeCert
            && (row.effect == Certainty::Confirmed
                || row
                    .rejection
                    .is_some_and(|r| r.acknowledged && r.reason == Rejection::AlreadyRevoked))
        {
            "revoked"
        } else if row.rejection.is_some_and(|r| r.acknowledged) {
            "rejected"
        } else if row.stage == Stage::Validated {
            "validated"
        } else {
            "unknown"
        };
        // RFC 8555 §§7.1.2–3 and 7.1.6. A terminal account or order must
        // survive even if the worker never receives this acknowledgment.
        let account = row.account_status.as_deref().map(|status| match status {
            AccountStatus::Valid => "valid",
            AccountStatus::Deactivated => "deactivated",
            AccountStatus::Revoked => "revoked",
            _ => "unknown",
        });
        let order = row.issuance.order();
        // A projection outside this demo's store profile needs manual reconciliation.
        let saved = order.and_then(|view| self.0.order_receipt(view, id).ok());
        let blocked = matches!(account, Some("deactivated" | "revoked"))
            || row.issuance.binding_conflict().is_some()
            || row.issuance.superseded_order().is_some()
            || (order.is_some() && saved.is_none())
            || order.is_some_and(|view| view.details().status() == &OrderStatus::Invalid);
        self.0.append(
            json!({"event":"settle","id":id,"call":self.0.permitted(settlement.plan())?,"result":result,"spent":settlement.body_charge(),
            "handed_off":row.handed_off(),"lost_hold":settlement.may_have_lost_hold(),
            "account_status":account, "order_v1":saved, "blocked":blocked}),
        )
    }
}

// This store has one authorized primary and at most one ordinary outgoing edge. Persist its
// revision and both original observations independently of the destination of a nonce child.
fn selection(plan: &Plan) -> AdapterResult<Value> {
    let Some(download) = plan.download() else {
        return Ok(Value::Null);
    };
    let Some(path) = download.path() else {
        return Ok(Value::Null);
    };
    let revision = sequence(
        download
            .certificate()
            .order()
            .observed_by()
            .attempt()
            .as_bytes(),
    )?;
    let selected = certwright::PathSelection::from_reference(
        super::version(13, revision).map_err(|_| Failed)?,
        path,
    );
    Ok(json!({
        "revision":selected.path.revision(), "primary":sequence(selected.primary.attempt().as_bytes())?,
        "source":sequence(selected.source.attempt().as_bytes())?, "digest":selected.source_digest.as_bytes(),
        "url":selected.url.as_str(), "relations":selected.relations.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
    }))
}

impl Application {
    fn check_selection(&self, plan: &Plan, log: &[Value]) -> AdapterResult<()> {
        let Some(download) = plan.download() else {
            return Ok(());
        };
        let latest = log
            .iter()
            .rev()
            .find(|row| row["event"] == "order")
            .ok_or(Failed)?;
        let revision = sequence(
            download
                .certificate()
                .order()
                .observed_by()
                .attempt()
                .as_bytes(),
        )?;
        let root = log.iter().find(|row| row["event"] == "primary");
        if revision != number(latest, "id")?
            || self.visit != download.path().is_some()
            || self.retired
            || self.approved.is_some()
        {
            return Err(PolicyDenied);
        }
        let Some(path) = download.path() else {
            return if root.is_none() {
                Ok(())
            } else {
                Err(PolicyDenied)
            };
        };
        let expected = root.ok_or(PolicyDenied)?;
        let source = path.source_attempt();
        if path.primary_attempt() != source
            || source.journal() != self.binding.journal
            || sequence(source.attempt().as_bytes())? != number(expected, "id")?
            || expected.get("digest") != Some(&json!(path.source_digest().as_bytes()))
            || path.source_metadata().target() != &self.binding.certificate
            || path.url() != &self.binding.alternate
            || path.relations() != [certwright::Relation::Alternate]
            || latest.get("path_v1").is_none()
            || log.iter().any(|row| row["event"] == "alternate")
        {
            return Err(PolicyDenied);
        }
        Ok(())
    }
}
