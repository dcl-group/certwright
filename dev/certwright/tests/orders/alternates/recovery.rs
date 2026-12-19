//! Public v1 path storage. RFC 8555 §§7.4.2 and 9.1, RFC 8288 §3, design §§8 and 10.1.
//! The TLS peer supplies the original receipts. All journal projections below are synthetic.
//! No fixture proves storage authentication, power-loss durability or certificate trust.

use std::time::SystemTime;

use certwright::{
    AccountReference, Alternate, AlternateArtifact, AwsLcCrypto, CertificateRecord,
    CollectionBudget, CollectionCharge, CollectionDebit, CollectionDispatch, CollectionOperation,
    CollectionRecord, CollectionSnapshot, Crypto, Digest, Evidence, Formats, Limits, ObservationId,
    Observed, OrderSnapshot, PathAttempt, PathOperation, PathReceipt, PathRecord, PathRecordFields,
    PathRef, PathSelection, PathSnapshot, Primary, PrimaryReceipt, RecordVersion, ResumeError,
    Target,
};

use crate::{
    Bound, Peer, Reply, both,
    download::{fetch, issued, step},
    head,
    peer::{NONCE, masked},
    pki::{chain, leaf, pem},
    records::version,
};

use super::{LEFT, MEDIA, RIGHT, SHARED, get, grant, queue, root};

const FAILED: &str = "/issuer/failed?x=%2F";
const NEXT: &str = "/issuer/restart?x=%2f&x=%2F";

fn hash(bytes: &[u8]) -> Digest {
    AwsLcCrypto.sha256(bytes).unwrap()
}

fn fields(record: &PathRecord) -> PathRecordFields<'_> {
    PathRecordFields {
        url: record.url(),
        source_attempt: record.source_attempt(),
        observed_at: record.observed_at(),
        relations: record.relations(),
        collection: record.collection(),
    }
}

struct History<'a> {
    peer: &'a Peer,
    order: &'a OrderSnapshot,
    parent: &'a CertificateRecord,
    version: RecordVersion,
    snapshot: PathSnapshot<'a>,
    now: SystemTime,
}

impl History<'_> {
    fn limits(&self) -> &Limits {
        self.peer.client.limits()
    }

    fn project(
        &self,
        snapshot: &PathSnapshot<'_>,
        limits: &Limits,
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::new_with_paths(
            self.version,
            self.parent,
            snapshot,
            self.now,
            &self.peer.routes,
            limits,
            &AwsLcCrypto,
        )
    }

    fn decode(
        &self,
        bytes: &[u8],
        snapshot: &PathSnapshot<'_>,
        limits: &Limits,
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::decode_with_paths(
            bytes,
            self.version,
            self.parent,
            snapshot,
            &self.peer.routes,
            limits,
            &AwsLcCrypto,
        )
    }

    fn round_trip(&self, snapshot: &PathSnapshot<'_>) -> CollectionRecord {
        let record = self.project(snapshot, self.limits()).unwrap();
        let encoded = record.encode().unwrap();
        let restored = self
            .decode(encoded.as_bytes(), snapshot, self.limits())
            .unwrap();
        assert_eq!(encoded.as_bytes(), restored.encode().unwrap().as_bytes());
        restored
    }

    fn reject(&self, snapshot: &PathSnapshot<'_>) {
        let bytes = self
            .project(&self.snapshot, self.limits())
            .unwrap()
            .encode()
            .unwrap();
        assert!(self.project(snapshot, self.limits()).is_err());
        assert!(
            self.decode(bytes.as_bytes(), snapshot, self.limits())
                .is_err()
        );
    }
}

struct Results {
    order: OrderSnapshot,
    primary: Observed<Primary>,
    left: Observed<Alternate>,
    shared: Observed<Alternate>,
    right: Observed<Alternate>,
    failure: Box<Evidence>,
}

// A late diamond, a cross-branch cycle, a self-link, two paths to an unfetched
// destination, and one failed visit. The malformed 200 has no committed artifact.
fn download(p: &Peer, account: &Bound<'_>, budget: &CollectionBudget) -> Results {
    let key = leaf();
    let order = issued(p, account, &key);
    let [end, issuer] = chain(&key);
    let first = pem(&end);
    let original = format!("{first}{}", pem(&issuer));
    p.nonce("BQ");
    p.queue(step(p, "BQ", &root(&original)));
    let primary = fetch(p, account, order.certificate().unwrap(), budget).unwrap();
    let [left, right] = primary.value.paths() else {
        panic!("expected two root edges")
    };
    let other = format!("{first}{}", pem(&chain(&leaf())[1]));
    let outgoing =
        format!("<{SHARED}>; rel=alternate, <{RIGHT}>; rel=alternate, <>; rel=alternate");
    queue(
        p,
        LEFT,
        "Bg",
        &Reply::json(200, &other)
            .media(MEDIA)
            .nonce("Bw")
            .field("Link", &outgoing),
    );
    let left = get(p, account, left).unwrap();
    let outgoing =
        format!("<{FAILED}>; rel=alternate, <{NEXT}>; rel=alternate, <{LEFT}>; rel=alternate");
    queue(
        p,
        SHARED,
        "Bw",
        &Reply::json(200, &first)
            .media(MEDIA)
            .nonce("CA")
            .field("Link", &outgoing),
    );
    let shared = get(p, account, &left.value.paths()[0]).unwrap();
    let outgoing = format!(
        "<{SHARED}>; rel=alternate, <{LEFT}>; rel=alternate, <{NEXT}>; rel=\"alternate next\""
    );
    queue(
        p,
        RIGHT,
        "CA",
        &Reply::json(200, &first)
            .media(MEDIA)
            .nonce("CQ")
            .field("Link", &outgoing),
    );
    let right = get(p, account, right).unwrap();
    queue(p, FAILED, "CQ", &Reply::json(200, "bad pem").media(MEDIA));
    let failure = get(p, account, &shared.value.paths()[0]).unwrap_err();
    assert_eq!(failure.kind, certwright::FailureKind::InvalidResponse);
    Results {
        order,
        primary,
        left,
        shared,
        right,
        failure: failure.evidence,
    }
}

struct Journal<'a> {
    account: &'a AccountReference,
    operations: Vec<PathOperation<'a>>,
    attempts: Vec<(CollectionDispatch<'a>, PathAttempt<'a>)>,
}

impl<'a> Journal<'a> {
    fn record(
        &mut self,
        parent: &'a CertificateRecord,
        budget: CollectionBudget,
        nonce: &'a Target,
        evidence: &'a Evidence,
        path: Option<(&'a PathRecord, &'a PathRef)>,
        receipt: Option<PrimaryReceipt>,
    ) {
        self.operations.push(PathOperation {
            binding: CollectionOperation {
                operation: evidence.operation,
                attempt_limit: 4,
                certificate: parent,
                nonce: Some(nonce),
            },
            budget,
            formats: Formats::PemChain,
            path: path.map(|(saved, _)| saved),
        });
        let journal = evidence.journal.unwrap();
        for row in &evidence.attempts {
            assert!(row.dispatched() && row.settled);
            let id = ObservationId::new(journal, row.id);
            let dispatch = CollectionDispatch {
                id,
                operation: evidence.operation,
                attempt_limit: 4,
                account: self.account,
                certificate: parent.version(),
                collection: budget.collection(),
                method: row.method,
                purpose: row.purpose,
                target: head(row).target(),
                reserved: row.body_grant.unwrap(),
                charge: CollectionCharge::Settled(row.body_bytes.unwrap()),
                primary: row.issuance.primary().map(|_| receipt.unwrap()),
            };
            let extension = PathAttempt {
                id,
                selection: path
                    .map(|(saved, live)| PathSelection::from_reference(saved.version(), live)),
                alternate: row.issuance.alternate().map(|_| receipt.unwrap()),
            };
            self.attempts.push((dispatch, extension));
        }
    }
}

fn debits(rows: &[CollectionDispatch<'_>]) -> Vec<CollectionDebit> {
    rows.iter()
        .map(|row| CollectionDebit {
            attempt: row.id.attempt(),
            collection: row.collection,
            target: hash(row.target.as_str().as_bytes()),
            reserved: row.reserved,
            charge: row.charge,
        })
        .collect()
}

fn scenario(test: impl Fn(&History<'_>)) {
    run(0, test);
}

fn path_records(p: &Peer, results: &Results, parent: &CertificateRecord) -> Vec<PathRecord> {
    let live = [&results.left, &results.shared, &results.right];
    let main = &results.primary.value;
    let paths = main
        .paths()
        .iter()
        .chain(live.iter().flat_map(|alt| alt.value.paths()))
        .zip(100..108)
        .map(|(path, index)| {
            PathRecord::from_reference(
                version(index, 7),
                parent,
                path,
                &p.routes,
                p.client.limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(paths.len(), 8);
    paths
}

fn alternate_rows<'a>(
    log: &mut Journal<'a>,
    results: &'a Results,
    parent: &'a CertificateRecord,
    nonce: &'a Target,
    paths: &'a [PathRecord],
    edges: &'a [RecordVersion],
) -> Vec<AlternateArtifact<'a>> {
    let mut alternates = Vec::new();
    let roots = results.primary.value.paths();
    for (id, via, observed, tag, body, published) in [
        (0, &roots[0], &results.left, 122, 132, &edges[2..4]),
        (
            2,
            &results.left.value.paths()[0],
            &results.shared,
            123,
            133,
            &edges[4..6],
        ),
        (1, &roots[1], &results.right, 124, 134, &edges[6..8]),
    ] {
        let item = &observed.value;
        let (mut receipt_row, receipt) = PathReceipt::from_alternate(
            version(tag, 4),
            parent,
            version(body, 8),
            item,
            published,
            &AwsLcCrypto,
        )
        .unwrap();
        if id == 2 {
            receipt_row.original.acceptance = Some(version(142, 1));
        }
        let artifact = receipt_row.original;
        alternates.push(AlternateArtifact {
            artifact,
            body: (artifact.body, item.pem()),
            receipt: receipt_row,
        });
        log.record(
            parent,
            *item.budget(),
            nonce,
            &observed.evidence,
            Some((&paths[id], via)),
            Some(receipt),
        );
    }
    alternates
}

fn run(extra: usize, test: impl Fn(&History<'_>)) {
    both(
        13_usize.checked_add(extra).unwrap(),
        &[3, 5, 7],
        |p, account| {
            let budget = grant(p, 6, 32_768, 12);
            let results = download(p, account, &budget);
            let parent = CertificateRecord::from_reference(
                version(95, 4),
                &p.project(&results.order),
                results.order.certificate().unwrap(),
                budget.issuance(),
                &p.routes,
                p.client.limits(),
            )
            .unwrap();
            let paths = path_records(p, &results, &parent);
            let main = &results.primary.value;
            let edges = paths.iter().map(PathRecord::version).collect::<Vec<_>>();
            let (mut primary, receipt) = PathReceipt::from_primary(
                version(121, 3),
                &parent,
                version(131, 9),
                main,
                &edges[..2],
                &AwsLcCrypto,
            )
            .unwrap();
            primary.original.acceptance = Some(version(141, 2));
            let original = primary.original;
            let nonce = Target::parse(&p.url(NONCE), p.client.limits()).unwrap();
            let mut log = Journal {
                account: results.order.reference().intent().account(),
                operations: Vec::new(),
                attempts: Vec::new(),
            };
            log.record(
                &parent,
                budget,
                &nonce,
                &results.primary.evidence,
                None,
                Some(receipt),
            );
            let alternates = alternate_rows(&mut log, &results, &parent, &nonce, &paths, &edges);
            log.record(
                &parent,
                budget,
                &nonce,
                &results.failure,
                Some((&paths[4], &results.shared.value.paths()[0])),
                None,
            );
            log.attempts.sort_by_key(|(row, _)| row.id);
            log.operations.sort_by_key(|op| op.binding.operation);
            let (dispatches, attempts): (Vec<_>, Vec<_>) = log.attempts.into_iter().unzip();
            let collection = CollectionSnapshot {
                budget,
                formats: Formats::PemChain,
                ledger: version(150, 6),
                journal: main.observed_by().journal(),
                nonce: Some(&nonce),
                attempts: &dispatches,
                debits: &debits(&dispatches),
                artifact: Some(original),
                body: Some((original.body, main.pem())),
            };
            let snapshot = PathSnapshot {
                collection,
                operations: &log.operations,
                attempts: &attempts,
                primary: Some(primary),
                alternates: &alternates,
                paths: &paths,
            };
            let case = History {
                peer: p,
                order: &results.order,
                parent: &parent,
                version: RecordVersion::new(budget.collection(), 8),
                snapshot,
                now: original.observed_at,
            };
            let before = p.signatures();
            test(&case);
            if extra == 0 {
                assert_eq!(p.signatures(), before);
            }
        },
    );
}

#[test]
fn a_late_diamond_restores_one_representation_per_destination_and_all_incoming_edges() {
    scenario(|case| {
        let s = &case.snapshot;
        let saved = case.round_trip(s);
        let main = saved.primary().unwrap();
        assert_eq!(saved.paths().len(), 8);
        assert_eq!(saved.targets().len(), 5);
        assert_eq!(saved.target(), Some(main.artifact().target));
        assert_eq!(saved.attempts_used(), 6);
        assert_eq!(saved.outstanding(), 0);
        assert_eq!(
            saved.spent_bytes(),
            main.pem().len()
                + s.alternates
                    .iter()
                    .map(|row| row.body.1.len())
                    .sum::<usize>()
                + 7
        );
        assert_eq!(main.artifact().acceptance, Some(version(141, 2)));
        assert_eq!(main.pem(), s.collection.body.unwrap().1);
        assert_eq!(main.certificates().len(), 2);
        assert_eq!(main.source(), case.parent.url());
        assert_eq!(saved.alternates().len(), 3);
        assert_eq!(
            saved.alternates()[1].artifact().acceptance,
            Some(version(142, 1))
        );
        assert_eq!(saved.alternates()[2].artifact().acceptance, None);
        for (output, input) in saved.alternates().iter().zip(s.alternates) {
            assert_eq!(output.artifact(), &input.artifact);
            assert_eq!(output.source(), input.receipt.head.target);
            assert_eq!(Some(output.advertised_by()), input.receipt.advertised_by);
            assert_eq!(output.pem(), input.body.1);
            assert_eq!(output.certificates().next(), main.certificates().next());
            masked(output);
        }
        assert_ne!(
            saved.alternates()[0].certificates().last(),
            main.certificates().last()
        );
        assert_eq!(saved.paths()[2].url(), saved.paths()[6].url());
        assert_ne!(
            saved.paths()[2].source_attempt(),
            saved.paths()[6].source_attempt()
        );
        assert_eq!(saved.paths()[5].url(), saved.paths()[7].url());
        for path in saved.paths() {
            let encoded = path.encode().unwrap();
            let fresh = PathRecord::decode(
                encoded.as_bytes(),
                path.version(),
                case.parent,
                fields(path),
                &case.peer.routes,
                case.limits(),
            )
            .unwrap();
            assert_eq!(fresh.encode().unwrap().as_bytes(), encoded.as_bytes());
            masked(&fresh);
            masked(&fields(path));
        }
        masked(s);
        masked(&saved);
        masked(&s.attempts[2]);
        masked(&s.attempts[2].selection.unwrap());
        masked(&s.operations[2]);
        masked(&s.alternates[0]);
        masked(&s.primary.unwrap());
        masked(&s.primary.unwrap().head);
        case.reject(&PathSnapshot {
            paths: &s.paths[..7],
            ..*s
        });
    });
}

#[path = "recovery/continuation.rs"]
mod continuation;
#[path = "recovery/joins.rs"]
mod joins;
#[path = "recovery/ledger.rs"]
mod ledger;
#[path = "recovery/limits.rs"]
mod limits;
#[path = "recovery/syntax.rs"]
mod syntax;
