//! Rebuild every attempted visit, including failed and interrupted work.
//! Only the complete publication of a body supplies a reverse artifact reference.

use std::collections::BTreeMap;

use certwright::{
    AdapterError::Failed, AlternateArtifact, AwsLcCrypto, CollectionCharge, CollectionDebit,
    CollectionDispatch, CollectionOperation, CollectionRecord, CollectionSnapshot, Formats, Method,
    ObservationId, PathAttempt, PathOperation, PathRecord, PathSelection, PathSnapshot, Purpose,
    Relation,
};
use serde_json::{Value, json};

use super::{
    Binding, EXCHANGES, History, Result, artifacts::Stored, attempt, digest, find, number,
    operation, text, version,
};

struct Rows<'a> {
    dispatch: Vec<CollectionDispatch<'a>>,
    debits: Vec<CollectionDebit>,
    operations: Vec<PathOperation<'a>>,
    attempts: Vec<PathAttempt<'a>>,
}

fn selection<'a>(
    b: &Binding,
    row: &Value,
    paths: &'a BTreeMap<u64, PathRecord>,
) -> Result<Option<PathSelection<'a>>> {
    let edge = row.get("edge").ok_or(Failed)?;
    if edge.is_null() {
        return Ok(None);
    }
    let id = number(edge, "revision")?;
    let path = paths.get(&id).ok_or(Failed)?;
    if text(edge, "url")? != path.url().as_str()
        || edge.get("relations") != Some(&json!([Relation::Alternate.as_str()]))
    {
        return Err(Failed.into());
    }
    Ok(Some(PathSelection {
        path: version(13, id)?,
        primary: ObservationId::new(b.journal, attempt(number(edge, "primary")?)?),
        source: ObservationId::new(b.journal, attempt(number(edge, "source")?)?),
        source_digest: digest(edge, "digest")?,
        url: path.url(),
        relations: &[Relation::Alternate],
    }))
}

impl History {
    fn ledger<'a>(
        &'a self,
        b: &'a Binding,
        log: &[Value],
        paths: &'a BTreeMap<u64, PathRecord>,
        root: Option<&Stored<'_>>,
        alternate: Option<&Stored<'_>>,
    ) -> Result<Rows<'a>> {
        let mut rows = Rows {
            dispatch: Vec::new(),
            debits: Vec::new(),
            operations: Vec::new(),
            attempts: Vec::new(),
        };
        let mut operations = BTreeMap::new();
        for row in log.iter().filter(|r| {
            text(r, "event") == Ok("dispatch") && r.get("collection") == Some(&Value::Bool(true))
        }) {
            let id = number(row, "id")?;
            let aid = attempt(id)?;
            let observed = ObservationId::new(b.journal, aid);
            let admitted = find(log, id, "admit").ok_or(Failed)?;
            let call = text(admitted, "call")?;
            let (method, purpose, target) = match (call, text(admitted, "method")?) {
                ("primary", "POST") => (Method::Post, Purpose::Download, &b.certificate),
                ("alternate", "POST") => (Method::Post, Purpose::Download, &b.alternate),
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
                || row.get("edge") != admitted.get("edge")
                || text(row, "method")? != method.as_str()
            {
                return Err(Failed.into());
            }
            let reserved = usize::try_from(number(row, "grant")?)?;
            let charge = if let Some(done) = find(log, id, "settle") {
                CollectionCharge::Settled(usize::try_from(number(done, "spent")?)?)
            } else {
                // A new lease proves the old worker has exited. No refund on incomplete evidence.
                CollectionCharge::Forfeited
            };
            let selected = selection(b, row, paths)?;
            rows.dispatch.push(CollectionDispatch {
                id: observed,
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
                primary: root.and_then(|artifact| artifact.reverse_for(observed)),
            });
            rows.debits.push(CollectionDebit {
                attempt: aid,
                collection: b.grant.collection(),
                target: digest(row, "digest")?,
                reserved,
                charge,
            });
            rows.attempts.push(PathAttempt {
                id: observed,
                selection: selected,
                alternate: alternate.and_then(|artifact| artifact.reverse_for(observed)),
            });
            operations.entry(op).or_insert(PathOperation {
                binding: CollectionOperation {
                    operation: op,
                    attempt_limit: EXCHANGES,
                    certificate: cert,
                    nonce: Some(&b.nonce),
                },
                budget: b.grant,
                formats: Formats::PemChain,
                path: selected.and_then(|p| paths.get(&p.path.revision())),
            });
        }
        rows.dispatch.sort_by_key(|r| r.id.attempt());
        rows.debits.sort_by_key(|r| r.attempt);
        rows.attempts.sort_by_key(|r| r.id.attempt());
        rows.operations = operations.into_values().collect();
        Ok(rows)
    }

    pub(super) fn project(
        &self,
        b: &Binding,
        log: &[Value],
        revision: u64,
        saved: Option<&str>,
    ) -> Result<CollectionRecord> {
        let (current, parent) = self.certificates.last_key_value().ok_or(Failed)?;
        let root = Stored::load(b, log, parent, "primary")?;
        let alternate = Stored::load(b, log, parent, "alternate")?;
        let paths = self.edges(b, log)?;
        let rows = self.ledger(b, log, &paths, root.as_ref(), alternate.as_ref())?;
        let collection = CollectionSnapshot {
            budget: b.grant,
            formats: Formats::PemChain,
            ledger: version(10, revision)?,
            journal: b.journal,
            nonce: Some(&b.nonce),
            attempts: &rows.dispatch,
            debits: &rows.debits,
            artifact: root.as_ref().map(|original| original.current),
            body: root
                .as_ref()
                .map(|original| (original.current.body, original.bytes)),
        };
        let other = alternate
            .as_ref()
            .map(|a| -> Result<_> {
                Ok(AlternateArtifact {
                    artifact: a.current,
                    body: (a.current.body, a.bytes),
                    receipt: a.receipt(b)?,
                })
            })
            .transpose()?;
        let edge = paths.get(current);
        let snapshot = PathSnapshot {
            collection,
            operations: &rows.operations,
            attempts: &rows.attempts,
            primary: root.as_ref().map(|a| a.receipt(b)).transpose()?,
            alternates: other.as_slice(),
            paths: edge.map_or(&[], std::slice::from_ref),
        };
        let key = version(8, revision)?;
        if let Some(bytes) = saved {
            Ok(CollectionRecord::decode_with_paths(
                bytes.as_bytes(),
                key,
                parent,
                &snapshot,
                &b.routes,
                &b.limits,
                &AwsLcCrypto,
            )?)
        } else {
            let observed = alternate
                .as_ref()
                .or(root.as_ref())
                .map_or(parent.observed_at(), |v| {
                    v.current.observed_at.max(parent.observed_at())
                });
            Ok(CollectionRecord::new_with_paths(
                key,
                parent,
                &snapshot,
                observed,
                &b.routes,
                &b.limits,
                &AwsLcCrypto,
            )?)
        }
    }
}
