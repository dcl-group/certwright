//! One ordinary primary, at most one explicitly enabled second path, no new issuer effect.
//! The store's narrow schema accepts exactly the two response shapes used by this application.

use std::time::UNIX_EPOCH;

use certwright::{
    AdapterError::{Failed, PolicyDenied},
    AwsLcCrypto, CertificateRecord, ContentCoding, Crypto, DownloadHead, Formats, FramingPolicy,
    IndexStatus, Link, LinkStatus, MediaType, NonceStatus, ObservationId, PathReceipt, PathRecord,
    PathRecordFields, PrimaryArtifact, PrimaryReceipt, ReceiptMetadata, RecordVersion, Relation,
    Target,
};
use serde_json::{Value, json};

use super::{
    Binding, History, Result, attempt, digest, encoded, find, instant, number, sequence, text,
    version,
};

const RELATIONS: &[Relation] = &[Relation::Alternate];

pub(in super::super) fn store_head(head: &ReceiptMetadata) -> Value {
    // Stay within the synthetic peer profile. An unexpected observation cannot supply an edge.
    let fields = DownloadHead::from_metadata(head);
    let framing = match fields.framing {
        FramingPolicy::RawHttp1 => "raw",
        FramingPolicy::NormalizedHttp1 => "normalized",
        _ => return Value::Null,
    };
    let link = match (fields.link_status, fields.link_count, fields.links) {
        (LinkStatus::Missing, 0, []) => Value::Null,
        (LinkStatus::Valid, 1, [link]) if link.relations() == RELATIONS => {
            json!({"url":link.target(),"relation":Relation::Alternate.as_str()})
        }
        _ => return Value::Null,
    };
    if fields.coding != ContentCoding::Missing
        || fields.nonce != NonceStatus::Missing
        || fields.index != IndexStatus::Missing
        || fields.media_type != MediaType::PemChain
    {
        return Value::Null;
    }
    json!({"framing":framing,"url":fields.target.as_str(),"no_store":fields.no_store,
        "link":link,"count":fields.link_count})
}

pub(super) fn publication(name: &str, receipt: &PathReceipt<'_>, bytes: &[u8]) -> Result<Value> {
    let a = receipt.original;
    Ok(json!({
        "event":name, "id":sequence(a.fetch.attempt().as_bytes())?,
        "certificate":a.certificate.revision(), "at":a.observed_at.duration_since(UNIX_EPOCH)?.as_secs(),
        "target":a.target.as_bytes(), "digest":a.digest.as_bytes(), "size":a.size, "type":a.media_type,
        "body":std::str::from_utf8(bytes)?, "issuance":a.issuance.as_bytes(),
        "leaf":receipt.leaf_digest.as_bytes(),
        "source":receipt.advertised_by.map(|id|sequence(id.attempt().as_bytes())).transpose()?,
        "edge":receipt.edges.first().map(RecordVersion::revision),
    }))
}

// Keep original publication, current revision and bytes separate. A later order observation
// advances a child revision without changing the historical fetch, body or source attempt.
pub(super) struct Stored<'a> {
    pub(super) original: PrimaryArtifact<'static>,
    pub(super) current: PrimaryArtifact<'static>,
    pub(super) bytes: &'a [u8],
    pub(super) reverse: PrimaryReceipt,
    details: &'a Value,
    row: &'a Value,
    target: &'a Target,
    links: Vec<Link>,
    edges: Vec<RecordVersion>,
}

fn revalidate(
    log: &[Value],
    row: &Value,
    original: &PrimaryArtifact<'static>,
    parent: &CertificateRecord,
) -> Result<PrimaryArtifact<'static>> {
    let mut revision = parent.version().revision();
    let mut acceptance = None;
    if text(row, "event")? == "primary" {
        let mut decisions = log.iter().filter(|r| r["event"] == "acceptance");
        if let Some(saved) = decisions.next() {
            let proof = saved.get("decision").ok_or(Failed)?;
            let id = number(saved, "id")?;
            if decisions.next().is_some()
                || id <= number(row, "id")?
                || saved.get("issuance") != row.get("issuance")
                || digest(proof, "leaf")? != digest(row, "leaf")?
                || digest(proof, "representation")? != original.digest
                || number(proof, "fetch")? != number(row, "id")?
                || number(saved, "at")? < number(row, "at")?
            {
                return Err(PolicyDenied.into());
            }
            // Retain which independent issuer the caller trusted. No issuer or
            // enrollment authority is reconstructed from this historical digest.
            let _issuer = digest(proof, "issuer")?;
            revision = revision.max(id);
            acceptance = Some(version(16, id)?);
        }
    }
    Ok(PrimaryArtifact {
        version: RecordVersion::new(original.version.id(), revision),
        certificate: parent.version(),
        acceptance,
        ..*original
    })
}

impl<'a> Stored<'a> {
    pub(super) fn load(
        b: &'a Binding,
        log: &'a [Value],
        parent: &CertificateRecord,
        name: &str,
    ) -> Result<Option<Self>> {
        let mut items = log.iter().filter(|v| text(v, "event") == Ok(name));
        let Some(row) = items.next() else {
            return Ok(None);
        };
        let id = number(row, "id")?;
        let head = find(log, id, "headers").ok_or(Failed)?;
        let settled = find(log, id, "settle").ok_or(Failed)?;
        let (key, target) = match name {
            "primary" => (11, &b.certificate),
            "alternate" => (14, &b.alternate),
            _ => return Err(Failed.into()),
        };
        let details = head.get("details").ok_or(Failed)?;
        if items.next().is_some()
            || number(head, "status")? != 200
            || head.get("pem") != Some(&Value::Bool(true))
            || text(details, "url")? != target.as_str()
            || text(head, "call")? != name
            || text(settled, "call")? != name
            || text(settled, "result")? != "validated"
            || text(row, "type")? != Formats::PemChain.accept()
            || row.get("issuance") != Some(&json!(b.grant.issuance().as_bytes()))
        {
            return Err(Failed.into());
        }
        let rev = number(row, "certificate")?;
        let bytes = text(row, "body")?.as_bytes();
        let original = PrimaryArtifact {
            version: version(key, rev)?,
            certificate: version(7, rev)?,
            issuance: b.grant.issuance(),
            collection: b.grant.collection(),
            target: digest(row, "target")?,
            fetch: ObservationId::new(b.journal, attempt(id)?),
            observed_at: instant(number(row, "at")?)?,
            media_type: Formats::PemChain.accept(),
            size: usize::try_from(number(row, "size")?)?,
            digest: digest(row, "digest")?,
            body: version(key.checked_add(1).ok_or(Failed)?, 1)?,
            acceptance: None,
        };
        let current = revalidate(log, row, &original, parent)?;
        let reverse = PrimaryReceipt {
            artifact: current.version,
            status: 200,
            observed_at: instant(number(head, "at")?)?,
            media_type: MediaType::PemChain,
            digest: AwsLcCrypto.sha256(bytes)?,
        };
        let mut links = Vec::new();
        let mut edges = Vec::new();
        let link = details.get("link").ok_or(Failed)?;
        if !link.is_null() {
            if name != "primary"
                || text(link, "url")? != b.alternate.as_str()
                || text(link, "relation")? != Relation::Alternate.as_str()
            {
                return Err(PolicyDenied.into());
            }
            links.push(Link::from_stored(&b.alternate, RELATIONS)?);
            edges.push(version(13, number(row, "edge")?)?);
        } else if !row.get("edge").is_some_and(Value::is_null) {
            return Err(Failed.into());
        }
        Ok(Some(Self {
            original,
            current,
            bytes,
            reverse,
            details,
            row,
            target,
            links,
            edges,
        }))
    }

    pub(super) fn receipt<'b>(&'b self, b: &'b Binding) -> Result<PathReceipt<'b>> {
        let framing = match text(self.details, "framing")? {
            "raw" => FramingPolicy::RawHttp1,
            "normalized" => FramingPolicy::NormalizedHttp1,
            _ => return Err(Failed.into()),
        };
        let advertised_by = match self.row.get("source").ok_or(Failed)? {
            Value::Null => None,
            source => Some(ObservationId::new(
                b.journal,
                attempt(source.as_u64().ok_or(Failed)?)?,
            )),
        };
        let head = DownloadHead {
            scope: b.routes.scope(),
            target: self.target,
            framing,
            status: self.reverse.status,
            observed_at: self.reverse.observed_at,
            media_type: self.reverse.media_type,
            coding: ContentCoding::Missing,
            nonce: NonceStatus::Missing,
            no_store: self
                .details
                .get("no_store")
                .and_then(Value::as_bool)
                .ok_or(Failed)?,
            index: IndexStatus::Missing,
            link_status: if self.links.is_empty() {
                LinkStatus::Missing
            } else {
                LinkStatus::Valid
            },
            link_count: usize::try_from(number(self.details, "count")?)?,
            resource_count: self.links.len(),
            links: &self.links,
        };
        Ok(PathReceipt {
            original: self.original,
            budget: b.grant,
            formats: Formats::PemChain,
            advertised_by,
            leaf_digest: digest(self.row, "leaf")?,
            head,
            edges: &self.edges,
        })
    }

    pub(super) fn reverse_for(&self, id: ObservationId) -> Option<PrimaryReceipt> {
        (id == self.original.fetch).then_some(self.reverse)
    }
}

impl Binding {
    fn edge_fields(&self, first: &Value) -> Result<PathRecordFields<'_>> {
        Ok(PathRecordFields {
            url: &self.alternate,
            source_attempt: ObservationId::new(self.journal, attempt(number(first, "id")?)?),
            observed_at: instant(number(first, "at")?)?,
            relations: RELATIONS,
            collection: self.grant.collection(),
        })
    }

    pub(super) fn advance_edge(&self, first: &Value, cert: &CertificateRecord) -> Result<Value> {
        let path = PathRecord::new(
            version(13, cert.version().revision())?,
            cert,
            self.edge_fields(first)?,
            &self.routes,
            &self.limits,
        )?;
        Ok(json!(encoded(&path.encode()?)?))
    }
}

impl History {
    pub(super) fn edges(
        &self,
        b: &Binding,
        log: &[Value],
    ) -> Result<std::collections::BTreeMap<u64, PathRecord>> {
        let mut paths = std::collections::BTreeMap::new();
        let mut first = None;
        for row in log {
            if text(row, "event")? == "primary" {
                first = Some(row);
            }
            if let Some(record) = row.get("path_v1") {
                let name = text(row, "event")?;
                let revision = match name {
                    "primary" => number(row, "certificate")?,
                    "order" => number(row, "id")?,
                    _ => return Err(Failed.into()),
                };
                let cert = self.certificates.get(&revision).ok_or(Failed)?;
                let checked = PathRecord::decode(
                    record.as_str().ok_or(Failed)?.as_bytes(),
                    version(13, revision)?,
                    cert,
                    b.edge_fields(first.ok_or(Failed)?)?,
                    &b.routes,
                    &b.limits,
                )?;
                if paths.insert(revision, checked).is_some() {
                    return Err(Failed.into());
                }
            }
        }
        Ok(paths)
    }
}
