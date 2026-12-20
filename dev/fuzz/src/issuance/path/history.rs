//! Two protected publications, independently of either JSON input (design §§8 and 10.1).
//! The alternate fetch sorts first by opaque attempt ID. Only the primary advertises it.

use std::{sync::OnceLock, time::Duration};

use certwright::{
    AccountKey, AdapterResult, AlternateArtifact, AttemptId, CertificateRecord, Clock,
    CollectionBudget, CollectionCharge, CollectionDebit, CollectionDispatch, CollectionOperation,
    CollectionSnapshot, ContentCoding, Crypto, Digest, DownloadHead, Formats, FramingPolicy,
    IndexStatus, JournalId, Link, LinkStatus, MediaType, Method, NonceStatus, ObservationId,
    OperationId, OrderRecord, PathAttempt, PathOperation, PathReceipt, PathRecord,
    PathRecordFields, PathSelection, PathSnapshot, PrimaryArtifact, PrimaryReceipt, PublicKey,
    Purpose, RecordId, RecordVersion, Relation, Signature, Target,
};

use crate::{
    Frozen, SECOND,
    account::{MAX_INPUT, wire::issuance},
    issuance::{
        CERTIFICATE, Reply,
        chain::{self, LEFT, RIGHT},
    },
    measured,
};

use super::{History, Parent};

pub(super) fn version(tag: u8, revision: u64) -> RecordVersion {
    RecordVersion::new(RecordId::new([tag; 16]).unwrap(), revision)
}

fn parent() -> &'static Parent {
    static PARENT: OnceLock<Parent> = OnceLock::new();
    PARENT.get_or_init(|| {
        let wire = chain::valid_order();
        let replies = [
            Reply::new(Purpose::NewOrder, &wire),
            Reply::new(Purpose::ReadOrder, &wire),
        ];
        issuance(&replies, |s| {
            let current = chain::reconciled(s, &replies);
            let limits = s
                .client
                .limits()
                .clone()
                .with_collection_paths(2)
                .unwrap()
                .with_collection_bytes(2 * MAX_INPUT)
                .unwrap();
            let account =
                measured(|| s.snapshot.record(version(90, 5), s.routes, &limits)).unwrap();
            let order = measured(|| {
                OrderRecord::from_observation(
                    version(91, 7),
                    &account,
                    current.observation(),
                    s.routes,
                    &limits,
                )
            })
            .unwrap();
            let certificate = measured(|| {
                CertificateRecord::from_reference(
                    version(92, 4),
                    &order,
                    current.certificate().unwrap(),
                    RecordId::new([93; 16]).unwrap(),
                    s.routes,
                    &limits,
                )
            })
            .unwrap();
            Parent {
                account: account.reference().clone(),
                certificate,
                limits,
                routes: s.routes.clone(),
            }
        })
    })
}

// Distinct sentinels for the two exact target spellings, two original PEM bodies
// and common DER leaf. A different byte sequence matches none of those entries.
pub(super) struct Inputs<'a>([&'a [u8]; 5]);

pub(super) fn digest(tag: u8) -> Digest {
    Digest::new([tag; 32])
}

impl Crypto for Inputs<'_> {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest> {
        Ok(digest(
            (1..=5)
                .zip(self.0)
                .find_map(|(id, expected)| (bytes == expected).then_some(id))
                .unwrap_or(0),
        ))
    }

    fn validate_key(&self, _: &PublicKey) -> AdapterResult<()> {
        panic!("record recovery must not validate keys")
    }

    fn verify_es256(&self, _: &AccountKey, _: &[u8], _: &Signature) -> AdapterResult<()> {
        panic!("record recovery must not verify signatures")
    }
}

// RFC 8555 §§7.4.2 and 9.1, RFC 8288 §3. Each head publishes one exact resource link.
// The second destination differs only in the case of one escape and stays unfetched.
pub(super) fn with_history<R>(input: &[u8], check: impl FnOnce(&History<'_>) -> R) -> R {
    let parent = parent();
    let limits = &parent.limits;
    let budget = CollectionBudget::new(
        version(94, 6).id(),
        parent.certificate.issuance(),
        Frozen.utc() + Duration::from_hours(1),
        2,
        limits,
    )
    .unwrap();
    let journal = JournalId::new([3; 16]).unwrap();
    let [root, alternate] =
        [42, 41].map(|id| ObservationId::new(journal, AttemptId::new([id; 16]).unwrap()));
    let left = Target::parse(LEFT, limits).unwrap();
    let right = Target::parse(RIGHT, limits).unwrap();
    let fields = [
        PathRecordFields {
            url: &left,
            source_attempt: root,
            observed_at: Frozen.utc(),
            relations: &[Relation::Up, Relation::Alternate],
            collection: budget.collection(),
        },
        PathRecordFields {
            url: &right,
            source_attempt: alternate,
            observed_at: Frozen.utc() + SECOND,
            relations: &[Relation::Alternate],
            collection: budget.collection(),
        },
    ];
    let edges = [version(101, 7), version(102, 8)];
    let paths = [0, 1].map(|i| parent.project_path(edges[i], fields[i]));
    let links = fields.map(|f| Link::from_stored(f.url, f.relations).unwrap());

    // RFC 5280 §4.1 and RFC 7468 §3. Vary only opaque signature octets. Preserve
    // both representations exactly, including the alternate's additional issuer.
    let leaf = chain::envelope(&[1], &input[..input.len().min(64)], None);
    let issuer = chain::envelope(&[2], &[], None);
    let first = chain::pem(&leaf, "\n");
    let second = chain::pem(&leaf, "\r\n") + &chain::pem(&issuer, "\n");
    let bodies = [first.as_bytes(), second.as_bytes()];
    let crypto = Inputs([
        CERTIFICATE.as_bytes(),
        LEFT.as_bytes(),
        bodies[0],
        bodies[1],
        &leaf,
    ]);
    let receipts = publications(parent, budget, fields, &links, &edges, bodies);
    let rows = journal_rows(parent, &paths[0], &receipts);
    let [primary, other] = receipts;
    let alternates = [AlternateArtifact {
        artifact: other.original,
        body: (other.original.body, bodies[1]),
        receipt: other,
    }];
    let snapshot = PathSnapshot {
        collection: CollectionSnapshot {
            budget,
            formats: Formats::PemChain,
            ledger: version(95, 12),
            journal,
            nonce: None,
            attempts: &rows.dispatches,
            debits: &rows.debits,
            artifact: Some(primary.original),
            body: Some((primary.original.body, bodies[0])),
        },
        operations: &rows.operations,
        attempts: &rows.attempts,
        primary: Some(primary),
        alternates: &alternates,
        paths: &paths,
    };
    check(&History {
        parent,
        fields,
        crypto,
        snapshot,
        leaf: &leaf,
        issuer: &issuer,
    })
}

// RFC 8555 §§7.4.2 and 9.1, design §10.1. Publication order is primary, then alternate.
fn publications<'a>(
    parent: &'a Parent,
    budget: CollectionBudget,
    fields: [PathRecordFields<'a>; 2],
    links: &'a [Link; 2],
    edges: &'a [RecordVersion; 2],
    bodies: [&[u8]; 2],
) -> [PathReceipt<'a>; 2] {
    let certificate = &parent.certificate;
    let targets = [certificate.url(), fields[0].url];
    let artifacts = [0, 1].map(|i| PrimaryArtifact {
        version: [version(111, 3), version(112, 4)][i],
        certificate: certificate.version(),
        issuance: budget.issuance(),
        collection: budget.collection(),
        target: [digest(1), digest(2)][i],
        fetch: fields[i].source_attempt,
        observed_at: fields[i].observed_at,
        media_type: "application/pem-certificate-chain",
        size: bodies[i].len(),
        digest: [digest(3), digest(4)][i],
        body: [version(121, 5), version(122, 6)][i],
        acceptance: None,
    });
    [0, 1].map(|i| PathReceipt {
        original: artifacts[i],
        budget,
        formats: Formats::PemChain,
        advertised_by: [None, Some(fields[0].source_attempt)][i],
        leaf_digest: digest(5),
        head: DownloadHead {
            scope: parent.routes.scope(),
            target: targets[i],
            framing: FramingPolicy::RawHttp1,
            status: 200,
            observed_at: fields[i].observed_at,
            media_type: MediaType::PemChain,
            coding: ContentCoding::Missing,
            nonce: NonceStatus::Valid,
            no_store: false,
            index: IndexStatus::Missing,
            link_status: LinkStatus::Valid,
            link_count: 1,
            resource_count: 1,
            links: std::slice::from_ref(&links[i]),
        },
        edges: std::slice::from_ref(&edges[i]),
    })
}

struct Rows<'a> {
    operations: [PathOperation<'a>; 2],
    dispatches: [CollectionDispatch<'a>; 2],
    debits: [CollectionDebit; 2],
    attempts: [PathAttempt<'a>; 2],
}

// Design §§8.3 and 10.1. Two separate POST-as-GET operations, one debit each.
// Sort the operation table and the dispatch tables independently.
fn journal_rows<'a>(
    parent: &'a Parent,
    path: &'a PathRecord,
    receipts: &[PathReceipt<'a>; 2],
) -> Rows<'a> {
    let certificate = &parent.certificate;
    let [primary, alternate] = receipts.map(|r| r.original);
    let budget = receipts[0].budget;
    let operations = [(30, None), (31, Some(path))].map(|(id, path)| PathOperation {
        binding: CollectionOperation {
            operation: OperationId::new([id; 16]).unwrap(),
            attempt_limit: 1,
            certificate,
            nonce: None,
        },
        budget,
        formats: Formats::PemChain,
        path,
    });
    let reverse = |row: PrimaryArtifact<'_>| PrimaryReceipt {
        artifact: row.version,
        status: 200,
        observed_at: row.observed_at,
        media_type: MediaType::PemChain,
        digest: row.digest,
    };
    let dispatches = [(alternate, 1), (primary, 0)].map(|(row, index)| CollectionDispatch {
        id: row.fetch,
        operation: operations[index].binding.operation,
        attempt_limit: 1,
        account: &parent.account,
        certificate: certificate.version(),
        collection: budget.collection(),
        method: Method::Post,
        purpose: Purpose::Download,
        target: receipts[index].head.target,
        reserved: MAX_INPUT,
        charge: CollectionCharge::Settled(row.size),
        primary: (index == 0).then(|| reverse(primary)),
    });
    let debits = [alternate, primary].map(|row| CollectionDebit {
        attempt: row.fetch.attempt(),
        collection: budget.collection(),
        target: row.target,
        reserved: MAX_INPUT,
        charge: CollectionCharge::Settled(row.size),
    });
    let attempts = [
        PathAttempt {
            id: alternate.fetch,
            selection: Some(PathSelection {
                // Keep the original selection independent of the decoded path.
                path: receipts[0].edges[0],
                primary: primary.fetch,
                source: primary.fetch,
                source_digest: primary.digest,
                url: receipts[1].head.target,
                relations: receipts[0].head.links[0].relations(),
            }),
            alternate: Some(reverse(alternate)),
        },
        PathAttempt {
            id: primary.fetch,
            selection: None,
            alternate: None,
        },
    ];
    Rows {
        operations,
        dispatches,
        debits,
        attempts,
    }
}
