//! Join independent, ordered v1 records to their protected application history.
//! Only a completed artifact transaction attaches a receipt to the fetching attempt.

use std::collections::BTreeMap;

use certwright::{
    AccountRecord,
    AdapterError::{Failed, PolicyDenied},
    Alternate, AwsLcCrypto, CertificateRecord, CertificateRef, CollectionRecord, Crypto, Digest,
    OrderObservation, OrderRecord, OrderReference, OrderSnapshot, PathReceipt, PathRecord, Primary,
    ProvisionalOrderRecord,
};
use serde_json::{Value, json};

use super::{
    Application, Binding, EXCHANGES, Result, attempt, encoded, instant, journal::find, number,
    operation, sequence, text, version,
};

#[path = "records/artifacts.rs"]
mod artifacts;
#[path = "records/ledger.rs"]
mod ledger;

pub(super) use artifacts::store_head;

pub(super) struct Saved {
    pub(super) has_edge: bool,
    pub(super) visited: bool,
    pub(super) account: AccountRecord,
    pub(super) order: OrderReference,
    pub(super) leaf: Option<Vec<u8>>,
}

struct History {
    account: AccountRecord,
    order: OrderReference,
    certificates: BTreeMap<u64, CertificateRecord>,
}

fn digest(row: &Value, key: &str) -> Result<Digest> {
    Ok(Digest::new(serde_json::from_value(
        row.get(key).ok_or(Failed)?.clone(),
    )?))
}

impl Binding {
    fn account_record(&self, log: &[Value]) -> Result<AccountRecord> {
        let first = log.first().ok_or(Failed)?;
        Ok(AccountRecord::decode(
            text(first, "account")?.as_bytes(),
            version(5, 1)?,
            &self.account,
            &self.routes,
            &self.limits,
        )?)
    }

    fn history(&self, log: &[Value]) -> Result<History> {
        let first = log.first().ok_or(Failed)?;
        let account = self.account_record(log)?;
        let pending = ProvisionalOrderRecord::decode(
            text(first, "pending")?.as_bytes(),
            version(6, 1)?,
            &account,
            &self.original,
            &self.routes,
            &self.limits,
        )?;
        let mut order = pending.reference().clone();
        let mut certificates = BTreeMap::new();
        let mut settled = None;
        for row in log {
            if let Some(record) = row.get("order_v1").filter(|v| !v.is_null()) {
                let rev = number(row, "id")?;
                if text(row, "event")? != "settle"
                    || text(row, "call")? != "order"
                    || text(find(log, rev, "dispatch").ok_or(Failed)?, "call")? != "order"
                {
                    return Err(Failed.into());
                }
                let checked = OrderRecord::decode(
                    record.as_str().ok_or(Failed)?.as_bytes(),
                    version(6, rev)?,
                    &account,
                    &order,
                    &self.routes,
                    &self.limits,
                )?;
                order = checked.reference().clone();
                settled = Some(checked);
            }
            if text(row, "event")? != "order" {
                continue;
            }
            let rev = number(row, "id")?;
            let checked = settled.as_ref().ok_or(Failed)?;
            if certificates
                .last_key_value()
                .is_some_and(|(&last, _)| last >= rev)
                || checked.version() != version(6, rev)?
                || text(find(log, rev, "settle").ok_or(Failed)?, "result")? != "validated"
            {
                return Err(Failed.into());
            }
            let certificate = CertificateRecord::decode(
                text(row, "certificate")?.as_bytes(),
                version(7, rev)?,
                checked,
                &self.certificate,
                self.grant.issuance(),
                &self.routes,
                &self.limits,
            )?;
            certificates.insert(rev, certificate);
        }
        Ok(History {
            account,
            order,
            certificates,
        })
    }
}

impl Application {
    // Keep comparison fields with the order settlement, before any live
    // certificate handle or download result can be handed to the application.
    pub(super) fn order_receipt(&self, view: &OrderObservation, rev: u64) -> Result<String> {
        let b = &self.binding;
        if view.observed_by().journal() != b.journal
            || view.observed_by().attempt() != attempt(rev)?
        {
            return Err(Failed.into());
        }
        let account = b.account_record(&self.log.lock().map_err(|_| Failed)?)?;
        let record =
            OrderRecord::from_observation(version(6, rev)?, &account, view, &b.routes, &b.limits)?;
        let bytes = record.encode()?;
        if bytes.as_bytes().len() > b.limits.body_bytes() {
            return Err(PolicyDenied.into());
        }
        Ok(encoded(&bytes)?.to_owned())
    }

    pub(super) fn restore(&self) -> Result<Saved> {
        let log = self.log.lock().map_err(|_| Failed)?;
        let b = &self.binding;
        let history = b.history(&log)?;
        // Compare each saved projection with exactly the journal prefix it committed.
        // Later debits cannot be discarded just because their body commit was lost.
        for (index, row) in log.iter().enumerate() {
            if let Some(record) = row.get("collection_v1") {
                let prefix = log.get(..=index).ok_or(Failed)?;
                let verified = b.history(prefix)?.project(
                    b,
                    prefix,
                    number(row, "id")?,
                    Some(record.as_str().ok_or(Failed)?),
                )?;
                self.check_totals(&verified, prefix)?;
            } else if matches!(text(row, "event")?, "primary" | "alternate" | "acceptance") {
                return Err(Failed.into());
            }
        }
        let mut saved_leaf = None;
        let mut has_edge = false;
        let mut visited = false;
        if let Some((&rev, _)) = history.certificates.last_key_value() {
            let latest = log
                .iter()
                .filter(|row| {
                    row["event"] == "acceptance"
                        || (row["event"] == "dispatch" && row["collection"] == true)
                })
                .try_fold(rev, |prior, row| number(row, "id").map(|id| prior.max(id)))?;
            let current = history.project(b, &log, latest, None)?;
            self.check_totals(&current, &log)?;
            if let Some(primary) = current.primary() {
                let leaf = primary.certificates().next().ok_or(Failed)?;
                if self
                    .approved
                    .is_some_and(|expected| AwsLcCrypto.sha256(leaf) != Ok(expected))
                {
                    return Err(PolicyDenied.into());
                }
                saved_leaf = Some(leaf.to_vec());
                has_edge = !current.paths().is_empty();
                visited = !current.alternates().is_empty();
            }
        } else if log
            .iter()
            .any(|row| row["event"] == "dispatch" && row["collection"] == true)
        {
            return Err(Failed.into());
        }
        Ok(Saved {
            account: history.account,
            order: history.order,
            leaf: saved_leaf,
            has_edge,
            visited,
        })
    }

    fn check_totals(&self, saved: &CollectionRecord, log: &[Value]) -> Result<()> {
        let (attempts, bytes) = self.remaining(log)?;
        let grant = &self.binding.grant;
        if saved.attempts_used().checked_add(attempts) != Some(grant.attempt_limit())
            || saved.spent_bytes().checked_add(bytes) != Some(grant.byte_limit())
            || saved.reserved_bytes() != 0
            || saved.outstanding() != 0
        {
            return Err(Failed.into());
        }
        Ok(())
    }

    pub(super) fn save_order(
        &self,
        account: &AccountRecord,
        current: &OrderSnapshot,
        reference: &CertificateRef,
    ) -> Result<Option<CollectionRecord>> {
        let b = &self.binding;
        if reference.url() != &b.certificate {
            return Err(PolicyDenied.into());
        }
        let rev = sequence(current.observation().observed_by().attempt().as_bytes())?;
        let order = OrderRecord::from_observation(
            version(6, rev)?,
            account,
            current.observation(),
            &b.routes,
            &b.limits,
        )?;
        let certificate = CertificateRecord::from_reference(
            version(7, rev)?,
            &order,
            reference,
            b.grant.issuance(),
            &b.routes,
            &b.limits,
        )?;
        {
            let log = self.log.lock().map_err(|_| Failed)?;
            let saved = find(&log, rev, "settle").ok_or(Failed)?;
            if text(saved, "order_v1")?.as_bytes() != order.encode()?.as_bytes()
                || saved["blocked"] != false
            {
                return Err(PolicyDenied.into());
            }
        }
        let mut row =
            json!({"event":"order","id":rev,"certificate":encoded(&certificate.encode()?)?});
        if self.visit {
            // Pin a new edge and primary artifact revision to the freshly observed order.
            let mut rows = self.log.lock().map_err(|_| Failed)?.clone();
            let root = rows
                .iter()
                .find(|r| r["event"] == "primary")
                .ok_or(Failed)?;
            row.as_object_mut()
                .ok_or(Failed)?
                .insert("path_v1".to_owned(), b.advance_edge(root, &certificate)?);
            rows.push(row);
            return Ok(Some(self.publish(rows, Some(certificate))?));
        }
        self.append(row)?;
        Ok(None)
    }

    pub(super) fn save_primary(&self, response: &Primary) -> Result<()> {
        let b = &self.binding;
        let mut rows = self.log.lock().map_err(|_| Failed)?.clone();
        let data = b.history(&rows)?;
        let (&rev, cert) = data.certificates.last_key_value().ok_or(Failed)?;
        let edge = match response.paths() {
            [] => None,
            [path] if path.url() == &b.alternate => Some(PathRecord::from_reference(
                version(13, rev)?,
                cert,
                path,
                &b.routes,
                &b.limits,
            )?),
            _ => return Err(PolicyDenied.into()),
        };
        let versions = edge.as_ref().map(PathRecord::version);
        let (receipt, _) = PathReceipt::from_primary(
            version(11, rev)?,
            cert,
            version(12, 1)?,
            response,
            versions.as_slice(),
            &AwsLcCrypto,
        )?;
        let mut row = artifacts::publication("primary", &receipt, response.pem())?;
        if let Some(record) = edge {
            row.as_object_mut()
                .ok_or(Failed)?
                .insert("path_v1".to_owned(), json!(encoded(&record.encode()?)?));
        }
        rows.push(row);
        self.publish(rows, None)?;
        Ok(())
    }

    pub(super) fn save_alternate(&self, response: &Alternate) -> Result<()> {
        let mut rows = self.log.lock().map_err(|_| Failed)?.clone();
        let data = self.binding.history(&rows)?;
        let (&rev, cert) = data.certificates.last_key_value().ok_or(Failed)?;
        let (receipt, _) = PathReceipt::from_alternate(
            version(14, rev)?,
            cert,
            version(15, 1)?,
            response,
            &[],
            &AwsLcCrypto,
        )?;
        rows.push(artifacts::publication(
            "alternate",
            &receipt,
            response.pem(),
        )?);
        self.publish(rows, None)?;
        Ok(())
    }

    // A surviving supervisor can submit its independently verified decision. Store it
    // once with the exact representation. It confers no authority for a later request.
    pub(super) fn save_acceptance(&self, decision: &Value) -> Result<()> {
        let mut rows = self.log.lock().map_err(|_| Failed)?.clone();
        if let Some(previous) = rows.iter().find(|row| row["event"] == "acceptance") {
            if previous.get("decision") != Some(decision) {
                return Err(PolicyDenied.into());
            }
            return Ok(());
        }
        let id = self.next()?;
        rows.push(
            json!({"event":"acceptance","id":id,"at":self.at,"decision":decision,
            "issuance":self.binding.grant.issuance().as_bytes()}),
        );
        self.publish(rows, None)?;
        Ok(())
    }

    // The local projection and blob have no authority until one acknowledged append.
    fn publish(
        &self,
        mut rows: Vec<Value>,
        live: Option<CertificateRecord>,
    ) -> Result<CollectionRecord> {
        let b = &self.binding;
        let mut history = b.history(&rows)?;
        let id = number(rows.last().ok_or(Failed)?, "id")?;
        if let Some(parent) = live {
            // Only the fresh observation can authorize a local rebind. A decoded v1
            // order has no live attempt, even if its encoded bytes are identical.
            let original = parent.encode()?;
            let decoded = history.certificates.insert(id, parent).ok_or(Failed)?;
            if original.as_bytes() != decoded.encode()?.as_bytes() {
                return Err(Failed.into());
            }
        }
        let result = history.project(b, &rows, id, None)?;
        self.check_totals(&result, &rows)?;
        let mut record = rows.pop().ok_or(Failed)?;
        record.as_object_mut().ok_or(Failed)?.insert(
            "collection_v1".to_owned(),
            json!(encoded(&result.encode()?)?),
        );
        self.append(record)?;
        Ok(result)
    }
}
