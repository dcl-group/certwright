//! Exercise all 512 ordinary edges without allocating an HTTP budget from JSON.
//! Design §§4.3, 8.2 and 10.1, RFC 8555 §7.4.2 and RFC 8288 §3.

use certwright::{
    AlternateArtifact, AttemptId, CollectionBudget, CollectionCharge, CollectionDispatch,
    CollectionOperation, CollectionSnapshot, DownloadHead, Formats, Link, LinkStatus, MediaType,
    Method, ObservationId, OperationId, PathAttempt, PathOperation, PathReceipt, PathRecord,
    PathRecordFields, PathSelection, PathSnapshot, PrimaryArtifact, PrimaryReceipt, Purpose,
    RecordId, RecordVersion, Relation, ResumeError, Target,
};
use serde_json::Value;

use super::{History, debits, fields, grant, hash, scenario};

fn revision(index: usize) -> RecordVersion {
    let bytes = u128::try_from(index).unwrap().to_be_bytes();
    RecordVersion::new(RecordId::new(bytes).unwrap(), u64::MAX)
}

struct Graph {
    grant: CollectionBudget,
    targets: Vec<Target>,
    ids: Vec<ObservationId>,
    links: Vec<Vec<Link>>,
    versions: Vec<RecordVersion>,
    paths: Vec<PathRecord>,
}

impl Graph {
    // All secondary sources are reached from the primary. Each of them contributes
    // 32 additional incoming edges to destinations outside the completed set.
    fn new(case: &History<'_>) -> Self {
        let grant = grant(case.peer, 16, 1_048_576, 16);
        let mut targets = vec![case.parent.url().clone()];
        for index in 1..48 {
            targets.push(
                Target::parse(&case.peer.url(&format!("/item/{index}?")), case.limits()).unwrap(),
            );
        }
        let mut ids = Vec::new();
        let mut links = Vec::new();
        let mut paths = Vec::new();
        for index in 201..=216_u8 {
            let fetch = ObservationId::new(
                case.snapshot.collection.journal,
                AttemptId::new([index; 16]).unwrap(),
            );
            ids.push(fetch);
            let destinations = if index == 201 {
                &targets[1..33]
            } else {
                &targets[16..48]
            };
            let mut list = Vec::new();
            for url in destinations {
                let relation = &[Relation::Alternate];
                list.push(Link::from_stored(url, relation).unwrap());
                let fields = PathRecordFields {
                    url,
                    source_attempt: fetch,
                    observed_at: case.now,
                    relations: relation,
                    collection: grant.collection(),
                };
                paths.push(
                    PathRecord::new(
                        revision(1000_usize.checked_add(paths.len()).unwrap()),
                        case.parent,
                        fields,
                        &case.peer.routes,
                        case.limits(),
                    )
                    .unwrap(),
                );
            }
            links.push(list);
        }
        let versions = paths.iter().map(PathRecord::version).collect();
        Self {
            grant,
            targets,
            ids,
            links,
            versions,
            paths,
        }
    }

    fn source<'a>(&'a self, case: &History<'a>, index: usize) -> PathReceipt<'a> {
        let template = case.snapshot.primary.unwrap();
        let head = DownloadHead {
            target: &self.targets[index],
            link_status: LinkStatus::Valid,
            link_count: 32,
            resource_count: 32,
            links: &self.links[index],
            ..template.head
        };
        let original = PrimaryArtifact {
            version: revision(2000_usize.checked_add(index).unwrap()),
            target: hash(head.target.as_str().as_bytes()),
            fetch: self.ids[index],
            body: revision(3000_usize.checked_add(index).unwrap()),
            acceptance: None,
            ..template.original
        };
        PathReceipt {
            original,
            budget: self.grant,
            advertised_by: (index > 0).then_some(self.ids[0]),
            head,
            edges: &self.versions.as_chunks::<32>().0[index],
            ..template
        }
    }

    fn exercise(&self, case: &History<'_>) {
        let primary = self.source(case, 0);
        let mut alternates = Vec::new();
        let mut operations = Vec::new();
        let mut dispatches = Vec::new();
        let mut attempts = Vec::new();
        let bytes = case.snapshot.collection.body.unwrap().1;
        for (index, tag) in (220..=235_u8).enumerate() {
            let source = self.source(case, index);
            let artifact = source.original;
            let receipt = PrimaryReceipt {
                artifact: artifact.version,
                status: 200,
                observed_at: case.now,
                media_type: MediaType::PemChain,
                digest: artifact.digest,
            };
            let operation = OperationId::new([tag; 16]).unwrap();
            let path = index.checked_sub(1).map(|from| &self.paths[from]);
            let selection = path.map(|path| PathSelection {
                path: path.version(),
                primary: self.ids[0],
                source: self.ids[0],
                source_digest: primary.original.digest,
                url: path.url(),
                relations: path.relations(),
            });
            operations.push(PathOperation {
                binding: CollectionOperation {
                    operation,
                    attempt_limit: 1,
                    certificate: case.parent,
                    nonce: None,
                },
                budget: self.grant,
                formats: Formats::PemChain,
                path,
            });
            dispatches.push(CollectionDispatch {
                id: artifact.fetch,
                operation,
                attempt_limit: 1,
                account: case.order.reference().intent().account(),
                certificate: case.parent.version(),
                collection: self.grant.collection(),
                method: Method::Post,
                purpose: Purpose::Download,
                target: source.head.target,
                reserved: bytes.len(),
                charge: CollectionCharge::Settled(bytes.len()),
                primary: (index == 0).then_some(receipt),
            });
            attempts.push(PathAttempt {
                id: artifact.fetch,
                selection,
                alternate: (index != 0).then_some(receipt),
            });
            if index != 0 {
                alternates.push(AlternateArtifact {
                    artifact,
                    body: (artifact.body, bytes),
                    receipt: source,
                });
            }
        }
        let collection = CollectionSnapshot {
            budget: self.grant,
            attempts: &dispatches,
            debits: &debits(&dispatches),
            artifact: Some(primary.original),
            body: Some((primary.original.body, bytes)),
            ..case.snapshot.collection
        };
        let snapshot = PathSnapshot {
            collection,
            operations: &operations,
            attempts: &attempts,
            primary: Some(primary),
            alternates: &alternates,
            paths: &self.paths,
        };
        verify(case, &snapshot);
    }
}

fn verify(case: &History<'_>, snapshot: &PathSnapshot<'_>) {
    let saved = case.round_trip(snapshot);
    assert_eq!(saved.paths().len(), 512);
    assert_eq!(saved.targets().len(), 16);
    assert_eq!(saved.alternates().len(), 15);
    assert_eq!(saved.attempts_used(), saved.budget().attempt_limit());
    let bytes = saved.encode().unwrap();
    let mut doc: Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
    let rows = doc["edges"].as_array_mut().unwrap();
    assert_eq!(rows.len(), 512);
    rows.push(rows[0].clone());
    assert!(
        case.decode(&serde_json::to_vec(&doc).unwrap(), snapshot, case.limits())
            .is_err()
    );
    let mut excessive = snapshot.paths.to_vec();
    excessive.push(excessive[0].clone());
    let extra = PathSnapshot {
        paths: &excessive,
        ..*snapshot
    };
    assert_eq!(
        case.project(&extra, case.limits()).unwrap_err(),
        ResumeError::LimitExceeded
    );

    // One root, 22 member values, 16 hashes and 528 child objects with two fields each.
    let values = 1 + 22 + 16 + 3 * (512 + 16);
    let keys = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::len)
        .sum::<usize>()
        .checked_add(528_usize.checked_mul("idrevision".len()).unwrap())
        .unwrap();
    let exact = case
        .limits()
        .clone()
        .with_json_depth(3)
        .unwrap()
        .with_json_members(22)
        .unwrap()
        .with_json_total_key_bytes(keys)
        .unwrap()
        .with_json_values(values)
        .unwrap()
        .with_resume_bytes(bytes.as_bytes().len())
        .unwrap();
    case.project(snapshot, &exact).unwrap();
    case.decode(bytes.as_bytes(), snapshot, &exact).unwrap();
    for lower in [
        exact.clone().with_collection_paths(15).unwrap(),
        exact.clone().with_links(31).unwrap(),
        exact.clone().with_certificates(1).unwrap(),
        exact.clone().with_json_depth(2).unwrap(),
        exact.clone().with_json_values(values - 1).unwrap(),
        exact
            .clone()
            .with_json_total_key_bytes(keys.checked_sub(1).unwrap())
            .unwrap(),
        exact
            .clone()
            .with_resume_bytes(bytes.as_bytes().len().checked_sub(1).unwrap())
            .unwrap(),
    ] {
        assert!(case.project(snapshot, &lower).is_err());
        assert!(case.decode(bytes.as_bytes(), snapshot, &lower).is_err());
    }
}

#[test]
fn the_complete_512_edge_collection_fits_exact_json_limits_and_rejects_edge_513() {
    scenario(|case| Graph::new(case).exercise(case));
}

#[test]
fn one_mib_includes_whitespace_for_both_path_and_collection_documents() {
    scenario(|case| {
        let limit = case.limits().resume_bytes();
        assert_eq!(limit, 1_048_576);
        let s = &case.snapshot;
        let edge = &s.paths[0];
        let path = edge.encode().unwrap();
        let mut bytes = path.as_bytes().to_vec();
        let read = |bytes: &[u8]| {
            PathRecord::decode(
                bytes,
                edge.version(),
                case.parent,
                fields(edge),
                &case.peer.routes,
                case.limits(),
            )
        };
        bytes.resize(limit, b' ');
        read(&bytes).unwrap();
        bytes.push(b' ');
        assert_eq!(read(&bytes).unwrap_err(), ResumeError::LimitExceeded);
        let mut bytes = case.round_trip(s).encode().unwrap().as_bytes().to_vec();
        bytes.resize(limit, b'\n');
        case.decode(&bytes, s, case.limits()).unwrap();
        bytes.push(b' ');
        assert_eq!(
            case.decode(&bytes, s, case.limits()).unwrap_err(),
            ResumeError::LimitExceeded
        );
    });
}
