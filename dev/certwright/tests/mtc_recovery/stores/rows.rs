//! Compact private transfer format for this one supervisor script. The receiver never
//! calls `Context::exercise`, generates missing PEM or takes journal facts from v1 JSON.
//! Every ID consists of 16 repeated octets. Every operation has one settled POST and
//! the same authenticated grant, creation journal, certificate and negotiation policy.

use std::time::{SystemTime, UNIX_EPOCH};

use certwright::{
    AlternateArtifact, AwsLcCrypto, CollectionBudget, CollectionCharge, CollectionDebit,
    CollectionDispatch, CollectionOperation, CollectionRecord, CollectionSnapshot, ContentCoding,
    Digest, DownloadHead, EncodedRecord, Formats, FramingPolicy, IndexStatus, Link, LinkStatus,
    MediaType, Method, MtcSnapshot, MtcVisit, MtcVisitOutcome, NonceStatus, ObservationId,
    OperationId, PathAttempt, PathOperation, PathReceipt, PathRecord, PathRecordFields,
    PathSelection, PathSnapshot, PendingSnapshot, PrimaryArtifact, PrimaryReceipt, Purpose,
    RecordVersion, Relation, Target,
};
use serde_json::{Value, json};

use super::super::{at, observation};
use super::{Context, coordinate, version};

fn tag(bytes: &[u8; 16]) -> u8 {
    assert_eq!(*bytes, [bytes[0]; 16]);
    bytes[0]
}

fn id(value: ObservationId) -> u8 {
    assert_eq!(value.journal(), observation(5).journal());
    tag(value.attempt().as_bytes())
}

fn key(value: RecordVersion) -> Value {
    json!([tag(value.id().as_bytes()), value.revision()])
}

fn seconds(value: SystemTime) -> u64 {
    value.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn settled(charge: CollectionCharge) -> usize {
    let CollectionCharge::Settled(n) = charge else {
        panic!("expected settled charge")
    };
    n
}

pub(super) fn document(bytes: &EncodedRecord) -> Value {
    Value::String(std::str::from_utf8(bytes.as_bytes()).unwrap().to_owned())
}

fn artifact(row: &PrimaryArtifact<'_>) -> Value {
    json!({
        "version": key(row.version), "parent": key(row.certificate),
        "target": row.target.as_bytes(), "fetch": id(row.fetch), "time": seconds(row.observed_at),
        "media": row.media_type, "size": row.size, "sha256": row.digest.as_bytes(),
        "body": key(row.body), "acceptance": row.acceptance.map(key),
    })
}

fn source(head: &PathReceipt<'_>, current: &PrimaryArtifact<'_>) -> Value {
    // The test script fixes these fields on every completed publication.
    let info = &head.head;
    assert_eq!(info.framing, FramingPolicy::RawHttp1);
    assert_eq!(info.coding, ContentCoding::Missing);
    assert_eq!(info.nonce, NonceStatus::Valid);
    assert!(info.no_store);
    assert_eq!(info.index, IndexStatus::Missing);
    assert_eq!(info.link_status, LinkStatus::Valid);
    assert_eq!(info.link_count, info.links.len());
    assert_eq!(info.resource_count, info.links.len());
    let links = head.head.links.iter().map(|link| json!({
        "url": link.target(),
        "relations": link.relations().iter().copied().map(Relation::as_str).collect::<Vec<_>>(),
    })).collect::<Vec<_>>();
    json!({
        "original": artifact(&head.original), "artifact": artifact(current),
        "via": head.advertised_by.map(id), "leaf": head.leaf_digest.as_bytes(),
        "url": head.head.target.as_str(), "time": seconds(head.head.observed_at),
        "status": head.head.status, "extended": head.head.media_type == MediaType::PemChainWithProperties,
        "links": links, "edges": head.edges.iter().copied().map(key).collect::<Vec<_>>(),
    })
}

fn visit(row: &MtcVisit) -> Value {
    let outcome = match row.outcome {
        MtcVisitOutcome::Completed => json!("completed"),
        MtcVisitOutcome::Unchanged => json!("unchanged"),
        MtcVisitOutcome::Pending {
            observed_at,
            next_poll,
            size,
        } => json!({
            "time": seconds(observed_at), "next": next_poll.map(seconds), "size": size,
        }),
        _ => panic!("unexpected visit"),
    };
    json!({"attempt": id(row.attempt), "sources": row.sources, "outcome": outcome})
}

fn dispatch(row: &CollectionDispatch<'_>, proof: &PathAttempt<'_>) -> Value {
    assert_eq!((row.method, row.purpose), (Method::Post, Purpose::Download));
    assert_eq!(row.id, proof.id);
    let selection = proof.selection.map(|s| {
        json!({
            "path": key(s.path), "primary": id(s.primary), "source": id(s.source),
            "digest": s.source_digest.as_bytes(),
        })
    });
    let receipt = row.primary.or(proof.alternate).map(|r| json!({
        "artifact": key(r.artifact), "status": r.status, "time": seconds(r.observed_at),
        "extended": r.media_type == MediaType::PemChainWithProperties, "digest": r.digest.as_bytes(),
    }));
    json!({
        "id": id(row.id), "operation": tag(row.operation.as_bytes()), "limit": row.attempt_limit,
        "url": row.target.as_str(), "reserved": row.reserved, "charged": settled(row.charge),
        "selection": selection, "receipt": receipt,
    })
}

pub(super) fn capture(cx: &Context, data: &MtcSnapshot<'_>, revision: u64) -> Value {
    let paths = data.paths;
    let collection = paths.collection;
    let grant = collection.budget;
    let mut sources = vec![source(
        &paths.primary.unwrap(),
        collection.artifact.as_ref().unwrap(),
    )];
    let mut bodies = vec![(collection.artifact.unwrap().fetch, collection.body.unwrap())];
    for row in paths.alternates {
        sources.push(source(&row.receipt, &row.artifact));
        bodies.push((row.artifact.fetch, row.body));
    }
    let attempts = collection
        .attempts
        .iter()
        .zip(paths.attempts)
        .map(|(row, proof)| dispatch(row, proof))
        .collect::<Vec<_>>();
    let operations = paths.operations.iter().map(|op| {
        assert_eq!(op.budget, grant);
        assert_eq!(op.formats, collection.formats);
        json!({"id": tag(op.binding.operation.as_bytes()), "limit": op.binding.attempt_limit,
            "certificate": key(op.binding.certificate.version()), "path": op.path.map(|p| key(p.version()))})
    }).collect::<Vec<_>>();
    let debits = collection
        .debits
        .iter()
        .map(|debit| {
            json!({
                "attempt": tag(debit.attempt.as_bytes()), "url_hash": debit.target.as_bytes(),
                "reserved": debit.reserved, "charged": settled(debit.charge),
            })
        })
        .collect::<Vec<_>>();
    let [pending] = data.pending else {
        panic!("expected one timer")
    };
    let mut rows = json!({
        "revision": revision, "account": document(&cx.account.encode().unwrap()),
        "certificate": document(&cx.parent.encode().unwrap()),
        "grant": {
            "collection": tag(grant.collection().as_bytes()), "issuance": tag(grant.issuance().as_bytes()),
            "expires": seconds(grant.expires()), "attempts": grant.attempt_limit(),
            "bytes": grant.byte_limit(), "slots": grant.path_limit(), "formats": collection.formats.accept(),
        },
        "sources": sources, "attempts": attempts, "operations": operations,
        "ledger": key(collection.ledger), "debits": debits,
        "visits": data.visits.iter().map(visit).collect::<Vec<_>>(),
        "pending": {"url": pending.target.as_str(), "attempt": id(pending.attempt),
            "time": seconds(pending.observed_at), "next": pending.next_poll.map(seconds)},
        "paths": paths.paths.iter().map(|p| document(&p.encode().unwrap())).collect::<Vec<_>>(),
    });
    for (fetch, (blob, pem)) in bodies {
        rows[format!("body-{}", id(fetch))] = json!({
            "version": key(blob), "pem": std::str::from_utf8(pem).unwrap(),
        });
    }
    rows
}

// Parsing below is restricted to the supervisor's authenticated, bounded test messages.
pub(super) fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}
fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}
fn size(value: &Value) -> usize {
    usize::try_from(number(value)).unwrap()
}
fn byte(value: &Value) -> u8 {
    u8::try_from(number(value)).unwrap()
}
fn array(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}
fn digest(value: &Value) -> Digest {
    Digest::new(serde_json::from_value(value.clone()).unwrap())
}
fn obs(value: &Value) -> ObservationId {
    observation(byte(value))
}
fn time(value: &Value) -> SystemTime {
    at(number(value))
}
fn record(value: &Value) -> RecordVersion {
    RecordVersion::new(version(byte(&value[0])).id(), number(&value[1]))
}
fn media(row: &Value) -> MediaType {
    if row["extended"] == true {
        MediaType::PemChainWithProperties
    } else {
        MediaType::PemChain
    }
}

fn grant(cx: &Context, row: &Value) -> CollectionBudget {
    assert_eq!(row["formats"], Formats::MtcFlexible.accept());
    let limits = cx
        .limits
        .clone()
        .with_collection_paths(size(&row["slots"]))
        .unwrap()
        .with_collection_bytes(size(&row["bytes"]))
        .unwrap();
    let budget = CollectionBudget::new(
        version(byte(&row["collection"])).id(),
        version(byte(&row["issuance"])).id(),
        time(&row["expires"]),
        u32::try_from(number(&row["attempts"])).unwrap(),
        &limits,
    )
    .unwrap();
    assert_eq!(budget, cx.budget());
    budget
}

fn metadata(row: &Value, budget: CollectionBudget) -> PrimaryArtifact<'_> {
    PrimaryArtifact {
        version: record(&row["version"]),
        certificate: record(&row["parent"]),
        issuance: budget.issuance(),
        collection: budget.collection(),
        target: digest(&row["target"]),
        fetch: obs(&row["fetch"]),
        observed_at: time(&row["time"]),
        media_type: text(&row["media"]),
        size: size(&row["size"]),
        digest: digest(&row["sha256"]),
        body: record(&row["body"]),
        acceptance: (!row["acceptance"].is_null()).then(|| record(&row["acceptance"])),
    }
}

struct Source {
    url: Target,
    links: Vec<Link>,
    edges: Vec<RecordVersion>,
}

impl Source {
    fn new(cx: &Context, row: &Value) -> Self {
        let target = |value| Target::parse(text(value), &cx.limits).unwrap();
        let links = array(&row["links"])
            .iter()
            .map(|link| {
                let relations = array(&link["relations"])
                    .iter()
                    .map(|name| {
                        [Relation::OptionalAlternate, Relation::Alternate]
                            .into_iter()
                            .find(|relation| relation.as_str() == text(name))
                            .unwrap()
                    })
                    .collect::<Vec<_>>();
                Link::from_stored(&target(&link["url"]), &relations).unwrap()
            })
            .collect();
        Self {
            url: target(&row["url"]),
            links,
            edges: array(&row["edges"]).iter().map(record).collect(),
        }
    }

    fn publication<'a>(
        &'a self,
        cx: &'a Context,
        row: &'a Value,
        budget: CollectionBudget,
    ) -> PathReceipt<'a> {
        PathReceipt {
            original: metadata(&row["original"], budget),
            budget,
            formats: Formats::MtcFlexible,
            advertised_by: row["via"].as_u64().map(|_| obs(&row["via"])),
            leaf_digest: digest(&row["leaf"]),
            head: DownloadHead {
                scope: cx.routing.scope(),
                target: &self.url,
                framing: FramingPolicy::RawHttp1,
                status: u16::try_from(number(&row["status"])).unwrap(),
                observed_at: time(&row["time"]),
                media_type: media(row),
                coding: ContentCoding::Missing,
                nonce: NonceStatus::Valid,
                no_store: true,
                index: IndexStatus::Missing,
                link_status: LinkStatus::Valid,
                link_count: self.links.len(),
                resource_count: self.links.len(),
                links: &self.links,
            },
            edges: &self.edges,
        }
    }
}

fn edges(cx: &Context, receipts: &[PathReceipt<'_>], documents: &[Value]) -> Vec<PathRecord> {
    let mut paths = Vec::new();
    for receipt in receipts {
        for (link, &key) in receipt.head.links.iter().zip(receipt.edges) {
            let url = Target::parse(link.target(), &cx.limits).unwrap();
            let fields = PathRecordFields {
                url: &url,
                source_attempt: receipt.original.fetch,
                observed_at: receipt.head.observed_at,
                relations: link.relations(),
                collection: receipt.budget.collection(),
            };
            let bytes = text(&documents[paths.len()]).as_bytes();
            paths.push(
                PathRecord::decode(bytes, key, &cx.parent, fields, &cx.routing, &cx.limits)
                    .unwrap(),
            );
        }
    }
    assert_eq!(paths.len(), documents.len());
    paths
}

fn transition(row: &Value) -> MtcVisit {
    let saved = &row["outcome"];
    let outcome = match saved.as_str() {
        Some("completed") => MtcVisitOutcome::Completed,
        Some("unchanged") => MtcVisitOutcome::Unchanged,
        None => MtcVisitOutcome::Pending {
            observed_at: time(&saved["time"]),
            next_poll: saved["next"].as_u64().map(at),
            size: size(&saved["size"]),
        },
        _ => panic!("unexpected transition"),
    };
    MtcVisit {
        attempt: obs(&row["attempt"]),
        sources: size(&row["sources"]),
        outcome,
    }
}

fn operation<'a>(
    cx: &'a Context,
    paths: &'a [PathRecord],
    row: &Value,
    budget: CollectionBudget,
) -> PathOperation<'a> {
    assert_eq!(record(&row["certificate"]), cx.parent.version());
    PathOperation {
        binding: CollectionOperation {
            operation: OperationId::new([byte(&row["id"]); 16]).unwrap(),
            attempt_limit: u32::try_from(number(&row["limit"])).unwrap(),
            certificate: &cx.parent,
            nonce: None,
        },
        budget,
        formats: Formats::MtcFlexible,
        path: (!row["path"].is_null()).then(|| {
            paths
                .iter()
                .find(|p| p.version() == record(&row["path"]))
                .unwrap()
        }),
    }
}

fn attempt<'a>(
    cx: &'a Context,
    paths: &'a [PathRecord],
    row: &Value,
    target: &'a Target,
    budget: CollectionBudget,
) -> (CollectionDispatch<'a>, PathAttempt<'a>) {
    let id = obs(&row["id"]);
    let via = &row["selection"];
    let selection = (!via.is_null()).then(|| {
        let path = paths
            .iter()
            .find(|p| p.version() == record(&via["path"]))
            .unwrap();
        PathSelection {
            path: path.version(),
            primary: obs(&via["primary"]),
            source: obs(&via["source"]),
            source_digest: digest(&via["digest"]),
            url: target,
            relations: path.relations(),
        }
    });
    let r = &row["receipt"];
    let receipt = (!r.is_null()).then(|| PrimaryReceipt {
        artifact: record(&r["artifact"]),
        status: u16::try_from(number(&r["status"])).unwrap(),
        observed_at: time(&r["time"]),
        media_type: media(r),
        digest: digest(&r["digest"]),
    });
    let dispatch = CollectionDispatch {
        id,
        operation: OperationId::new([byte(&row["operation"]); 16]).unwrap(),
        attempt_limit: u32::try_from(number(&row["limit"])).unwrap(),
        account: cx.account.reference(),
        certificate: cx.parent.version(),
        collection: budget.collection(),
        method: Method::Post,
        purpose: Purpose::Download,
        target,
        reserved: size(&row["reserved"]),
        charge: CollectionCharge::Settled(size(&row["charged"])),
        primary: receipt.filter(|_| selection.is_none()),
    };
    (
        dispatch,
        PathAttempt {
            id,
            selection,
            alternate: receipt.filter(|_| selection.is_some()),
        },
    )
}

pub(super) fn restore(rows: &Value) -> CollectionRecord {
    let cx = Context::new(Formats::MtcFlexible);
    assert!(rows["account"].eq(&document(&cx.account.encode().unwrap())));
    assert!(rows["certificate"].eq(&document(&cx.parent.encode().unwrap())));
    let budget = grant(&cx, &rows["grant"]);
    let supplied = array(&rows["sources"]);
    let sources = supplied
        .iter()
        .map(|row| Source::new(&cx, row))
        .collect::<Vec<_>>();
    let receipts = sources
        .iter()
        .zip(supplied)
        .map(|(source, row)| source.publication(&cx, row, budget))
        .collect::<Vec<_>>();
    let mut artifacts = receipts.iter().zip(supplied).map(|(&receipt, row)| {
        let artifact = metadata(&row["artifact"], budget);
        let blob = &rows[format!("body-{}", id(artifact.fetch))];
        AlternateArtifact {
            artifact,
            body: (record(&blob["version"]), text(&blob["pem"]).as_bytes()),
            receipt,
        }
    });
    let root = artifacts.next().unwrap();
    let alternates = artifacts.collect::<Vec<_>>();
    let paths = edges(&cx, &receipts, array(&rows["paths"]));
    let operations = array(&rows["operations"])
        .iter()
        .map(|row| operation(&cx, &paths, row, budget))
        .collect::<Vec<_>>();
    let attempts = array(&rows["attempts"]);
    let targets = attempts
        .iter()
        .map(|r| Target::parse(text(&r["url"]), &cx.limits).unwrap())
        .collect::<Vec<_>>();
    let (dispatches, proofs): (Vec<_>, Vec<_>) = attempts
        .iter()
        .zip(&targets)
        .map(|(row, target)| attempt(&cx, &paths, row, target, budget))
        .unzip();
    let debits = array(&rows["debits"])
        .iter()
        .map(|row| CollectionDebit {
            attempt: obs(&row["attempt"]).attempt(),
            collection: budget.collection(),
            target: digest(&row["url_hash"]),
            reserved: size(&row["reserved"]),
            charge: CollectionCharge::Settled(size(&row["charged"])),
        })
        .collect::<Vec<_>>();
    let visits = array(&rows["visits"])
        .iter()
        .map(transition)
        .collect::<Vec<_>>();
    let timer = &rows["pending"];
    let pending = PendingSnapshot {
        target: &Target::parse(text(&timer["url"]), &cx.limits).unwrap(),
        attempt: obs(&timer["attempt"]),
        observed_at: time(&timer["time"]),
        next_poll: timer["next"].as_u64().map(at),
    };
    let snapshot = MtcSnapshot {
        paths: PathSnapshot {
            collection: CollectionSnapshot {
                budget,
                formats: Formats::MtcFlexible,
                ledger: record(&rows["ledger"]),
                journal: observation(5).journal(),
                nonce: None,
                attempts: &dispatches,
                debits: &debits,
                artifact: Some(root.artifact),
                body: Some(root.body),
            },
            operations: &operations,
            attempts: &proofs,
            primary: Some(root.receipt),
            alternates: &alternates,
            paths: &paths,
        },
        visits: &visits,
        pending: &[pending],
    };
    let version = coordinate(number(&rows["revision"]));
    if let Some(portable) = rows.get("collection") {
        super::check(&cx, &snapshot, version, text(portable).as_bytes())
    } else {
        CollectionRecord::new_mtc(
            version,
            &cx.parent,
            &snapshot,
            at(61),
            &cx.routing,
            &cx.limits,
            &AwsLcCrypto,
        )
        .unwrap()
    }
}
