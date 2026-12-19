//! Join independent, ordered v1 records to their protected application history.
//! Only a completed artifact transaction attaches a receipt to the fetching attempt.

use std::{collections::BTreeMap, time::UNIX_EPOCH};

use certwright::{
    AccountRecord,
    AdapterError::{Failed, PolicyDenied},
    AwsLcCrypto, CertificateRecord, CertificateRef, CollectionCharge, CollectionDebit,
    CollectionDispatch, CollectionOperation, CollectionRecord, CollectionSnapshot, Crypto, Digest,
    Formats, MediaType, Method, ObservationId, OrderRecord, OrderReference, OrderSnapshot, Primary,
    PrimaryArtifact, PrimaryReceipt, ProvisionalOrderRecord, Purpose, RecordVersion,
};
use serde_json::{Value, json};

use super::{
    Application, Binding, EXCHANGES, Result, attempt, encoded, instant, journal::find, number,
    operation, sequence, text, version,
};

pub(super) struct Saved {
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
    fn history(&self, log: &[Value]) -> Result<History> {
        let first = log.first().ok_or(Failed)?;
        let account = AccountRecord::decode(
            text(first, "account")?.as_bytes(),
            version(5, 1)?,
            &self.account,
            &self.routes,
            &self.limits,
        )?;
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
        for row in log.iter().filter(|v| text(v, "event") == Ok("order")) {
            let rev = number(row, "id")?;
            if certificates
                .last_key_value()
                .is_some_and(|(&last, _)| last >= rev)
                || text(find(log, rev, "settle").ok_or(Failed)?, "result")? != "validated"
            {
                return Err(Failed.into());
            }
            let checked = OrderRecord::decode(
                text(row, "order")?.as_bytes(),
                version(6, rev)?,
                &account,
                &order,
                &self.routes,
                &self.limits,
            )?;
            let certificate = CertificateRecord::decode(
                text(row, "certificate")?.as_bytes(),
                version(7, rev)?,
                &checked,
                &self.certificate,
                self.grant.issuance(),
                &self.routes,
                &self.limits,
            )?;
            order = checked.reference().clone();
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
    pub(super) fn restore(&self) -> Result<Saved> {
        let log = self.log.lock().map_err(|_| Failed)?;
        let history = self.binding.history(&log)?;
        let mut saved = log.iter().filter(|v| text(v, "event") == Ok("primary"));
        let completed = saved.next();
        if saved.next().is_some() {
            return Err(Failed.into());
        }
        let leaf = if let Some(record) = completed {
            let restored = history.collection(&self.binding, &log, record, true)?;
            self.check_totals(&restored, &log)?;
            let primary = restored.primary().ok_or(Failed)?;
            let leaf = primary.certificates().next().ok_or(Failed)?;
            if self
                .approved
                .is_some_and(|expected| AwsLcCrypto.sha256(leaf) != Ok(expected))
            {
                return Err(PolicyDenied.into());
            }
            Some(leaf.to_vec())
        } else {
            // Validate every earlier grant, even if the body never arrived or its commit was lost.
            history.ledger(&self.binding, &log, None)?;
            None
        };
        Ok(Saved {
            account: history.account,
            order: history.order,
            leaf,
        })
    }

    pub(super) fn check_totals(&self, saved: &CollectionRecord, log: &[Value]) -> Result<()> {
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
    ) -> Result<()> {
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
        self.append(
            json!({"event":"order","id":rev, "order":encoded(&order.encode()?)?,
            "certificate":encoded(&certificate.encode()?)?}),
        )?;
        Ok(())
    }

    pub(super) fn save_primary(&self, response: &Primary) -> Result<()> {
        let mut record = {
            let log = self.log.lock().map_err(|_| Failed)?;
            let history = self.binding.history(&log)?;
            let (_, cert) = history.certificates.last_key_value().ok_or(Failed)?;
            let (artifact, _) = PrimaryArtifact::from_primary(
                version(11, 1)?,
                cert,
                version(12, 1)?,
                response,
                &AwsLcCrypto,
            )?;
            let mut record = json!({
                "event":"primary", "id":sequence(artifact.fetch.attempt().as_bytes())?,
                "certificate":artifact.certificate.revision(), "at":artifact.observed_at.duration_since(UNIX_EPOCH)?.as_secs(),
                "target":artifact.target.as_bytes(), "digest":artifact.digest.as_bytes(),
                "size":artifact.size, "type":artifact.media_type, "body":std::str::from_utf8(response.pem())?,
            });
            let projection = history.collection(&self.binding, &log, &record, false)?;
            self.check_totals(&projection, &log)?;
            record.as_object_mut().ok_or(Failed)?.insert(
                "collection_v1".to_owned(),
                json!(encoded(&projection.encode()?)?),
            );
            record
        };
        // One issuance per approved job. A subsequent visit must reuse it.
        record.as_object_mut().ok_or(Failed)?.insert(
            "issuance".to_owned(),
            json!(self.binding.grant.issuance().as_bytes()),
        );
        self.append(record)?;
        Ok(())
    }
}

struct Rows<'a> {
    dispatch: Vec<CollectionDispatch<'a>>,
    debits: Vec<CollectionDebit>,
    operations: Vec<CollectionOperation<'a>>,
}

impl History {
    fn ledger<'a>(
        &'a self,
        b: &'a Binding,
        log: &[Value],
        receipt: Option<(u64, PrimaryReceipt)>,
    ) -> Result<Rows<'a>> {
        let mut rows = Rows {
            dispatch: Vec::new(),
            debits: Vec::new(),
            operations: Vec::new(),
        };
        let mut operations = BTreeMap::new();
        for row in log.iter().filter(|r| {
            text(r, "event") == Ok("dispatch") && r.get("collection") == Some(&Value::Bool(true))
        }) {
            let id = number(row, "id")?;
            let aid = attempt(id)?;
            let admitted = find(log, id, "admit").ok_or(Failed)?;
            let call = text(admitted, "call")?;
            let (method, purpose, target) = match (call, text(admitted, "method")?) {
                ("primary", "POST") => (Method::Post, Purpose::Download, &b.certificate),
                ("nonce", "HEAD") => (Method::Head, Purpose::NewNonce, &b.nonce),
                ("nonce", "GET") => (Method::Get, Purpose::NewNonce, &b.nonce),
                _ => return Err(Failed.into()),
            };
            let op = operation(number(admitted, "op")?)?;
            let cert = self
                .certificates
                .get(&number(row, "certificate")?)
                .ok_or(Failed)?;
            if text(admitted, "url")? != target.as_str()
                || text(row, "url")? != target.as_str()
                || number(row, "op")? != number(admitted, "op")?
                || text(row, "call")? != call
            {
                return Err(Failed.into());
            }
            let target_digest = digest(row, "digest")?;
            let reserved = usize::try_from(number(row, "grant")?)?;
            let charge = if let Some(done) = find(log, id, "settle") {
                CollectionCharge::Settled(usize::try_from(number(done, "spent")?)?)
            } else {
                // A new lease proves the old worker has exited. No refund on incomplete evidence.
                CollectionCharge::Forfeited
            };
            let primary = receipt.filter(|(fetch, _)| *fetch == id).map(|(_, r)| r);
            rows.dispatch.push(CollectionDispatch {
                id: ObservationId::new(b.journal, aid),
                operation: op,
                attempt_limit: EXCHANGES,
                account: &b.account,
                certificate: cert.version(),
                collection: b.grant.collection(),
                method,
                purpose,
                target,
                reserved,
                charge,
                primary,
            });
            rows.debits.push(CollectionDebit {
                attempt: aid,
                collection: b.grant.collection(),
                target: target_digest,
                reserved,
                charge,
            });
            operations.entry(op).or_insert(CollectionOperation {
                operation: op,
                attempt_limit: EXCHANGES,
                certificate: cert,
                nonce: Some(&b.nonce),
            });
        }
        rows.dispatch.sort_by_key(|r| r.id.attempt());
        rows.debits.sort_by_key(|r| r.attempt);
        rows.operations = operations.into_values().collect();
        if let Some((rev, parent)) = self.certificates.last_key_value() {
            if receipt.is_none() {
                let snapshot = rows.empty_artifact(b, version(10, *rev)?);
                CollectionRecord::new_with_history(
                    version(8, *rev)?,
                    parent,
                    &snapshot,
                    &rows.operations,
                    parent.observed_at(),
                    &b.routes,
                    &b.limits,
                    &AwsLcCrypto,
                )?;
            }
        } else if !rows.dispatch.is_empty() {
            return Err(Failed.into());
        }
        Ok(rows)
    }

    fn collection(
        &self,
        b: &Binding,
        log: &[Value],
        row: &Value,
        restoring: bool,
    ) -> Result<CollectionRecord> {
        let id = number(row, "id")?;
        let parent = self.certificates.last_key_value().ok_or(Failed)?.1;
        let head = find(log, id, "headers").ok_or(Failed)?;
        let settled = find(log, id, "settle").ok_or(Failed)?;
        if number(head, "status")? != 200
            || head.get("pem") != Some(&Value::Bool(true))
            || text(settled, "result")? != "validated"
            || text(row, "type")? != Formats::PemChain.accept()
            || (restoring && row.get("issuance") != Some(&json!(b.grant.issuance().as_bytes())))
        {
            return Err(Failed.into());
        }
        let bytes = text(row, "body")?.as_bytes();
        let receipt = PrimaryReceipt {
            artifact: version(11, 1)?,
            status: 200,
            observed_at: instant(number(head, "at")?)?,
            media_type: MediaType::PemChain,
            digest: AwsLcCrypto.sha256(bytes)?,
        };
        let artifact = PrimaryArtifact {
            version: version(11, 1)?,
            certificate: version(7, number(row, "certificate")?)?,
            issuance: b.grant.issuance(),
            collection: b.grant.collection(),
            target: digest(row, "target")?,
            fetch: ObservationId::new(b.journal, attempt(id)?),
            observed_at: instant(number(row, "at")?)?,
            media_type: Formats::PemChain.accept(),
            size: usize::try_from(number(row, "size")?)?,
            digest: digest(row, "digest")?,
            body: version(12, 1)?,
            acceptance: None,
        };
        let rows = self.ledger(b, log, Some((id, receipt)))?;
        let snapshot = CollectionSnapshot {
            artifact: Some(artifact),
            body: Some((artifact.body, bytes)),
            ..rows.empty_artifact(b, version(10, id)?)
        };
        let rev = version(8, id)?;
        Ok(if restoring {
            CollectionRecord::decode_with_history(
                text(row, "collection_v1")?.as_bytes(),
                rev,
                parent,
                &snapshot,
                &rows.operations,
                &b.routes,
                &b.limits,
                &AwsLcCrypto,
            )?
        } else {
            CollectionRecord::new_with_history(
                rev,
                parent,
                &snapshot,
                &rows.operations,
                artifact.observed_at,
                &b.routes,
                &b.limits,
                &AwsLcCrypto,
            )?
        })
    }
}

impl Rows<'_> {
    fn empty_artifact<'a>(
        &'a self,
        b: &'a Binding,
        ledger: RecordVersion,
    ) -> CollectionSnapshot<'a> {
        CollectionSnapshot {
            budget: b.grant,
            formats: Formats::PemChain,
            ledger,
            journal: b.journal,
            nonce: Some(&b.nonce),
            attempts: &self.dispatch,
            debits: &self.debits,
            artifact: None,
            body: None,
        }
    }
}
