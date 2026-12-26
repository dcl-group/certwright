//! RFC 8555 §7.4.2, MTC-09 §§9.1–9.2, TAI-08 §§7–7.4 and design §10.1.
//! A diamond with an optional fetch, two 202s and a later ordinary constraint.

use std::{fmt::Write as _, time::SystemTime};

use base64ct::{Base64, Encoding};
use certwright::{
    AlternateArtifact, AwsLcCrypto, CollectionBudget, CollectionCharge, CollectionDebit,
    CollectionDispatch, CollectionOperation, CollectionRecord, CollectionSnapshot, ContentCoding,
    Crypto, Digest, DownloadHead, Formats, FramingPolicy, IndexStatus, Link, LinkStatus, MediaType,
    Method, MtcSnapshot, MtcVisit, MtcVisitOutcome, NonceStatus, OperationId, PathAttempt,
    PathOperation, PathReceipt, PathRecord, PathRecordFields, PathSelection, PathSnapshot,
    PendingSnapshot, PrimaryArtifact, PrimaryReceipt, Purpose, RecordDialect, RecordVersion,
    Relation, ResumeError, Target,
};
use serde_json::{Value, json};

use super::{Context, at, encoded, envelope, observation, version};

// TAI-08 §§7 and 7.3. Type 2 is opaque in this dialect.
const EMPTY: &[u8] = &[0, 0];
const OPAQUE: &[u8] = &[0, 6, 0, 2, 0, 2, 0, 255];
const OPTIONAL: &[Relation] = &[Relation::OptionalAlternate];
const MIXED: &[Relation] = &[Relation::OptionalAlternate, Relation::Alternate];

fn hash(bytes: &[u8]) -> Digest {
    AwsLcCrypto.sha256(bytes).unwrap()
}

// RFC 7468 §3. Distinct layouts for byte-level comparison with the protected blob.
fn pem(label: &str, data: &[u8], newline: &str) -> String {
    let mut result = format!("-----BEGIN {label}-----{newline}");
    for block in data.chunks(48) {
        result.push_str(Base64::encode(block, &mut [0; 64]).unwrap());
        result.push_str(newline);
    }
    write!(result, "-----END {label}-----{newline}").unwrap();
    result
}

struct Source {
    id: u8,
    url: Target,
    time: SystemTime,
    media: MediaType,
    body: Vec<u8>,
    leaf: Vec<u8>,
    links: Vec<Link>,
    edges: Vec<RecordVersion>,
}

impl Source {
    fn new(id: u8, url: &Target, time: SystemTime, serial: u8, properties: Option<&[u8]>) -> Self {
        let leaf = envelope::leaf(&[7], &[serial]);
        let mut body = String::new();
        let media = if let Some(data) = properties {
            body.push_str(&pem("CERTIFICATE PROPERTIES", data, "\n"));
            MediaType::PemChainWithProperties
        } else {
            MediaType::PemChain
        };
        body.push_str(&pem("CERTIFICATE", &leaf, "\r\n"));
        body.push_str(&pem("CERTIFICATE", envelope::example(), "\n"));
        Self {
            id,
            url: url.clone(),
            time,
            media,
            body: body.into_bytes(),
            leaf,
            links: Vec::new(),
            edges: Vec::new(),
        }
    }

    fn link(&mut self, cx: &Context, edge: u8, url: &Target, relations: &[Relation]) -> PathRecord {
        self.links.push(Link::from_stored(url, relations).unwrap());
        self.edges.push(version(edge));
        cx.path(
            edge,
            PathRecordFields {
                url,
                source_attempt: observation(self.id),
                observed_at: self.time,
                relations,
                collection: version(9).id(),
            },
        )
    }

    fn receipt<'a>(&'a self, cx: &'a Context, budget: CollectionBudget) -> PathReceipt<'a> {
        let media_type = if self.media == MediaType::PemChain {
            "application/pem-certificate-chain"
        } else {
            "application/pem-certificate-chain-with-properties"
        };
        PathReceipt {
            original: PrimaryArtifact {
                version: version(self.id),
                certificate: cx.parent.version(),
                issuance: budget.issuance(),
                collection: budget.collection(),
                target: hash(self.url.as_str().as_bytes()),
                fetch: observation(self.id),
                observed_at: self.time,
                media_type,
                size: self.body.len(),
                digest: hash(&self.body),
                body: version(self.id.checked_add(50).unwrap()),
                acceptance: None,
            },
            budget,
            formats: cx.parent.policy(),
            advertised_by: (self.id != 10).then_some(observation(10)),
            leaf_digest: hash(&self.leaf),
            head: DownloadHead {
                scope: cx.routing.scope(),
                target: &self.url,
                framing: FramingPolicy::RawHttp1,
                status: 200,
                observed_at: self.time,
                media_type: self.media,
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

struct Tables<'a> {
    cx: &'a Context,
    budget: CollectionBudget,
    primary: PathReceipt<'a>,
    operations: Vec<PathOperation<'a>>,
    dispatches: Vec<CollectionDispatch<'a>>,
    attempts: Vec<PathAttempt<'a>>,
    debits: Vec<CollectionDebit>,
}

impl<'a> Tables<'a> {
    fn post(
        &mut self,
        tag: u8,
        path: Option<&'a PathRecord>,
        charge: CollectionCharge,
        publication: Option<&PathReceipt<'_>>,
    ) {
        let id = observation(tag);
        let operation = OperationId::new([tag; 16]).unwrap();
        let target = path.map_or(self.cx.parent.url(), PathRecord::url);
        let receipt = publication.map(|row| PrimaryReceipt {
            artifact: row.original.version,
            status: 200,
            observed_at: row.head.observed_at,
            media_type: row.head.media_type,
            digest: row.original.digest,
        });
        self.operations.push(PathOperation {
            binding: CollectionOperation {
                operation,
                attempt_limit: 1,
                certificate: &self.cx.parent,
                nonce: None,
            },
            budget: self.budget,
            formats: self.cx.parent.policy(),
            path,
        });
        self.dispatches.push(CollectionDispatch {
            id,
            operation,
            attempt_limit: 1,
            account: self.cx.account.reference(),
            certificate: self.cx.parent.version(),
            collection: self.budget.collection(),
            method: Method::Post,
            purpose: Purpose::Download,
            target,
            reserved: 2048,
            charge,
            primary: receipt.filter(|_| path.is_none()),
        });
        self.attempts.push(PathAttempt {
            id,
            selection: path.map(|path| PathSelection {
                path: path.version(),
                primary: self.primary.original.fetch,
                source: path.source_attempt(),
                source_digest: self.primary.original.digest,
                url: target,
                relations: path.relations(),
            }),
            alternate: receipt.filter(|_| path.is_some()),
        });
        self.debits.push(CollectionDebit {
            attempt: id.attempt(),
            collection: self.budget.collection(),
            target: hash(target.as_str().as_bytes()),
            reserved: 2048,
            charge,
        });
    }
}

#[derive(Default)]
struct Case {
    late: bool,
    wrong_leaf: bool,
    missing_advice: bool,
    primary_properties: Option<&'static [u8]>,
    left_properties: Option<&'static [u8]>,
    last: Option<(MtcVisitOutcome, CollectionCharge)>,
}

impl Case {
    fn journal<'a>(&self, timer: &'a Target) -> (Vec<MtcVisit>, Vec<PendingSnapshot<'a>>) {
        let next_poll = (!self.missing_advice).then_some(at(30));
        let mut visits = vec![
            MtcVisit {
                attempt: observation(32),
                sources: 1,
                outcome: MtcVisitOutcome::Pending {
                    observed_at: at(9),
                    next_poll: Some(at(11)),
                    size: 7,
                },
            },
            MtcVisit {
                attempt: observation(30),
                sources: 1,
                outcome: MtcVisitOutcome::Pending {
                    observed_at: at(12),
                    next_poll,
                    size: 5,
                },
            },
            MtcVisit {
                attempt: observation(11),
                sources: 1,
                outcome: MtcVisitOutcome::Completed,
            },
            MtcVisit {
                attempt: observation(12),
                sources: 2,
                outcome: MtcVisitOutcome::Completed,
            },
        ];
        let mut pending = vec![PendingSnapshot {
            target: timer,
            attempt: observation(30),
            observed_at: at(12),
            next_poll,
        }];
        if let Some((outcome, _)) = self.last {
            visits.push(MtcVisit {
                attempt: observation(33),
                sources: 3,
                outcome,
            });
            if matches!(outcome, MtcVisitOutcome::Failed) {
                pending.clear();
            }
        }
        if self.late {
            visits[2].attempt = observation(12);
            visits[3].attempt = observation(11);
        }
        (visits, pending)
    }
}

impl Context {
    fn project(&self, snapshot: &MtcSnapshot<'_>) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::new_mtc(
            version(9),
            &self.parent,
            snapshot,
            at(61),
            &self.routing,
            &self.limits,
            &AwsLcCrypto,
        )
    }

    fn decode(
        &self,
        bytes: &[u8],
        snapshot: &MtcSnapshot<'_>,
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::decode_mtc(
            bytes,
            version(9),
            &self.parent,
            snapshot,
            &self.routing,
            &self.limits,
            &AwsLcCrypto,
        )
    }

    fn round_trip(&self, snapshot: &MtcSnapshot<'_>) -> CollectionRecord {
        let encoded = self.project(snapshot).unwrap().encode().unwrap();
        let restored = self.decode(encoded.as_bytes(), snapshot).unwrap();
        assert!(restored.encode().unwrap().as_bytes() == encoded.as_bytes());
        restored
    }

    fn budget(&self) -> CollectionBudget {
        CollectionBudget::new(
            version(9).id(),
            self.parent.issuance(),
            at(60),
            6,
            &self.limits,
        )
        .unwrap()
    }

    fn exercise(&self, case: &Case, test: impl FnOnce(&MtcSnapshot<'_>)) {
        let budget = self.budget();
        let url = |suffix: &str| {
            Target::parse(&format!("https://ca.example/{suffix}"), &self.limits).unwrap()
        };
        let timer = url("pending?x=%2f");
        let mut root = Source::new(10, self.parent.url(), at(1), 1, case.primary_properties);
        let props = case.left_properties.or(Some(OPAQUE));
        let mut left = Source::new(11, &url("left"), at(13), 2, props);
        let mut right = Source::new(
            12,
            &url("right"),
            at(13),
            if case.wrong_leaf { 1 } else { 2 },
            Some(EMPTY),
        );
        let paths = [
            root.link(self, 20, &left.url, OPTIONAL),
            root.link(self, 21, &right.url, OPTIONAL),
            root.link(self, 22, &timer, OPTIONAL),
            left.link(self, 23, &right.url, MIXED),
            right.link(self, 24, &timer, &[Relation::Alternate]),
        ];
        let primary = root.receipt(self, budget);
        let mut alternates = [&left, &right].map(|source| {
            let receipt = source.receipt(self, budget);
            AlternateArtifact {
                artifact: receipt.original,
                body: (receipt.original.body, &source.body),
                receipt,
            }
        });
        let mut tables = Tables {
            cx: self,
            budget,
            primary,
            operations: vec![],
            dispatches: vec![],
            attempts: vec![],
            debits: vec![],
        };
        tables.post(
            10,
            None,
            CollectionCharge::Settled(root.body.len()),
            Some(&primary),
        );
        for (index, tag) in [11, 12].into_iter().enumerate() {
            let row = alternates[index];
            tables.post(
                tag,
                Some(&paths[index]),
                CollectionCharge::Settled(row.artifact.size),
                Some(&row.receipt),
            );
        }
        // Attempt IDs decrease across these polls. Their order comes only from the journal.
        tables.post(30, Some(&paths[2]), CollectionCharge::Settled(5), None);
        tables.post(32, Some(&paths[2]), CollectionCharge::Settled(7), None);
        let (visits, pending) = case.journal(&timer);
        if let Some((_, charge)) = case.last {
            tables.post(33, Some(&paths[2]), charge, None);
        }
        let mut edges = paths.clone();
        if case.late {
            alternates.swap(0, 1);
            edges.swap(3, 4);
        }
        let accepted = PrimaryArtifact {
            version: RecordVersion::new(primary.original.version.id(), 2),
            acceptance: Some(version(70)),
            ..primary.original
        };
        tables.dispatches[0].primary.as_mut().unwrap().artifact = accepted.version;
        let collection = CollectionSnapshot {
            budget,
            formats: self.parent.policy(),
            ledger: version(80),
            journal: observation(5).journal(),
            nonce: None,
            attempts: &tables.dispatches,
            debits: &tables.debits,
            artifact: Some(accepted),
            body: Some((accepted.body, &root.body)),
        };
        test(&MtcSnapshot {
            paths: PathSnapshot {
                collection,
                operations: &tables.operations,
                attempts: &tables.attempts,
                primary: Some(primary),
                alternates: &alternates,
                paths: &edges,
            },
            visits: &visits,
            pending: &pending,
        });
    }
}

#[test]
fn round_trip_keeps_every_body_property_and_charge_with_one_shared_timer() {
    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        let restored = cx.round_trip(snapshot);
        assert_eq!(restored.dialect(), RecordDialect::Mtc09Tai08);
        let primary = restored.primary().unwrap();
        assert!(primary.properties().is_none());
        assert_eq!(primary.artifact().acceptance, Some(version(70)));
        assert!(primary.pem() == snapshot.paths.collection.body.unwrap().1);
        let [left, right] = restored.alternates() else {
            panic!("missing completed paths")
        };
        assert!(left.properties().unwrap().as_bytes() == OPAQUE);
        let property = left
            .properties()
            .unwrap()
            .opaque_properties()
            .next()
            .unwrap();
        assert_eq!(property.property_type(), 2);
        assert!(property.data() == [0, 255]);
        assert!(right.properties().unwrap().is_empty());
        assert!(right.properties().unwrap().as_bytes() == EMPTY);
        assert_ne!(left.certificates().next(), primary.certificates().next());
        assert!(left.certificates().eq(right.certificates()));
        assert_eq!(left.certificates().last(), Some(envelope::example()));
        assert!(left.pem() == snapshot.paths.alternates[0].body.1);
        assert!(right.pem() == snapshot.paths.alternates[1].body.1);
        assert_eq!(restored.paths().len(), 5);
        assert_eq!(restored.targets().len(), 4);
        assert_eq!(restored.attempts_used(), 5);
        let total: usize = [
            primary.pem().len(),
            left.pem().len(),
            right.pem().len(),
            7,
            5,
        ]
        .into_iter()
        .sum();
        assert_eq!(restored.spent_bytes(), total);
        assert_eq!(restored.budget().expires(), at(60));
        let [timer] = restored.pending() else {
            panic!("missing active poll")
        };
        assert_eq!(timer.target(), snapshot.pending[0].target);
        assert_eq!(timer.observed_at(), at(12));
        assert_eq!(timer.next_poll(), Some(at(30)));
        assert_eq!(timer.observed_by(), observation(30));
        assert_eq!(format!("{timer:?}"), "PendingPoll { .. }");
        let bytes = restored.encode().unwrap();
        let doc: Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
        assert_eq!(
            doc["pending"],
            json!([{
                "target": encoded(hash(timer.target().as_str().as_bytes()).as_bytes()),
                "attempt": encoded(&[30; 16]), "next_poll": "1970-01-01T00:00:30Z",
            }])
        );
        assert!(
            CollectionRecord::new_with_paths(
                version(9),
                &cx.parent,
                &snapshot.paths,
                at(61),
                &cx.routing,
                &cx.limits,
                &AwsLcCrypto
            )
            .is_err()
        );
        assert!(
            CollectionRecord::decode_with_paths(
                bytes.as_bytes(),
                version(9),
                &cx.parent,
                &snapshot.paths,
                &cx.routing,
                &cx.limits,
                &AwsLcCrypto
            )
            .is_err()
        );
    });
}

#[test]
fn strict_requires_an_extended_body_and_never_treats_an_empty_list_as_absent() {
    let cx = Context::new(Formats::MtcStrict);
    cx.exercise(&Case::default(), |snapshot| {
        assert!(cx.project(snapshot).is_err());
    });
    for properties in [Some(EMPTY), Some(OPAQUE), Some(&[0, 6, 0, 2][..])] {
        cx.exercise(
            &Case {
                primary_properties: properties,
                ..Case::default()
            },
            |snapshot| {
                if properties == Some(EMPTY) || properties == Some(OPAQUE) {
                    let restored = cx.round_trip(snapshot);
                    assert!(
                        restored.primary().unwrap().properties().unwrap().as_bytes()
                            == properties.unwrap()
                    );
                } else {
                    assert!(cx.project(snapshot).is_err());
                }
            },
        );
    }
}

#[test]
fn every_mixed_edge_checks_its_own_source_even_after_the_destination_was_published() {
    let cx = Context::new(Formats::MtcFlexible);
    for late in [true, false] {
        for wrong_leaf in [true, false] {
            cx.exercise(
                &Case {
                    late,
                    wrong_leaf,
                    ..Case::default()
                },
                |snapshot| {
                    assert_eq!(cx.project(snapshot).is_err(), wrong_leaf);
                },
            );
        }
    }
}

#[test]
fn no_advice_stays_absent_and_unknown_consumption_retains_the_original_allowance() {
    let cx = Context::new(Formats::MtcFlexible);
    for charge in [CollectionCharge::Reserved, CollectionCharge::Forfeited] {
        let case = Case {
            missing_advice: true,
            last: Some((MtcVisitOutcome::Unchanged, charge)),
            ..Case::default()
        };
        cx.exercise(&case, |snapshot| {
            let restored = cx.round_trip(snapshot);
            assert_eq!(restored.targets().len(), 4);
            assert_eq!(restored.attempts_used(), 6);
            assert_eq!(restored.pending()[0].next_poll(), None);
            let doc: Value = serde_json::from_slice(restored.encode().unwrap().as_bytes()).unwrap();
            assert!(doc["pending"][0].get("next_poll").is_none());
            let reserved = charge == CollectionCharge::Reserved;
            assert_eq!(restored.outstanding(), u32::from(reserved));
            assert_eq!(restored.reserved_bytes(), if reserved { 2048 } else { 0 });
            let expected: usize = snapshot
                .paths
                .collection
                .debits
                .iter()
                .map(|debit| match debit.charge {
                    CollectionCharge::Settled(n) => n,
                    _ => debit.reserved,
                })
                .sum();
            assert_eq!(
                restored
                    .spent_bytes()
                    .checked_add(restored.reserved_bytes()),
                Some(expected)
            );
        });
    }
}

#[test]
fn later_ordinary_source_keeps_the_timer_but_a_new_202_must_fail_and_retire_it() {
    let cx = Context::new(Formats::MtcFlexible);
    let case = Case {
        last: Some((MtcVisitOutcome::Failed, CollectionCharge::Settled(3))),
        ..Case::default()
    };
    cx.exercise(&case, |snapshot| {
        let record = cx.round_trip(snapshot);
        assert!(record.pending().is_empty());
        assert_eq!(record.attempts_used(), 6);
        assert_eq!(record.targets().len(), 4);
        assert!(record.primary().is_some());
        let mut visits = snapshot.visits.to_vec();
        visits[4].outcome = MtcVisitOutcome::Pending {
            observed_at: at(30),
            next_poll: Some(at(31)),
            size: 3,
        };
        let row = PendingSnapshot {
            target: snapshot.paths.paths[2].url(),
            attempt: observation(33),
            observed_at: at(30),
            next_poll: Some(at(31)),
        };
        assert!(
            cx.project(&MtcSnapshot {
                visits: &visits,
                pending: &[row],
                ..*snapshot
            })
            .is_err()
        );
    });
}

#[path = "reject.rs"]
mod reject;
#[path = "stores.rs"]
mod stores;

#[test]
fn completed_repoll_replaces_the_pending_row_and_reuses_the_existing_slot() {
    let cx = Context::new(Formats::MtcFlexible);
    let case = Case {
        last: Some((MtcVisitOutcome::Unchanged, CollectionCharge::Reserved)),
        ..Case::default()
    };
    cx.exercise(&case, |snapshot| {
        let collection = snapshot.paths.collection;
        let before = cx.round_trip(snapshot);
        for (time, serial, valid) in [(at(29), 2, false), (at(30), 1, false), (at(30), 2, true)] {
            let source = Source::new(33, snapshot.pending[0].target, time, serial, Some(EMPTY));
            let receipt = source.receipt(&cx, collection.budget);
            let mut rows = snapshot.paths.alternates.to_vec();
            rows.push(AlternateArtifact {
                artifact: receipt.original,
                body: (receipt.original.body, &source.body),
                receipt,
            });
            let mut visits = snapshot.visits.to_vec();
            visits[4].outcome = MtcVisitOutcome::Completed;
            let mut attempts = snapshot.paths.attempts.to_vec();
            attempts[5].alternate = Some(PrimaryReceipt {
                artifact: receipt.original.version,
                status: 200,
                observed_at: time,
                media_type: source.media,
                digest: receipt.original.digest,
            });
            let mut dispatches = collection.attempts.to_vec();
            let mut debits = collection.debits.to_vec();
            let charge = CollectionCharge::Settled(source.body.len());
            dispatches[5].charge = charge;
            debits[5].charge = charge;
            let mut after = *snapshot;
            after.paths.attempts = &attempts;
            after.paths.collection.attempts = &dispatches;
            after.paths.collection.debits = &debits;
            after.paths.alternates = &rows;
            after.visits = &visits;
            assert!(cx.project(&after).is_err());
            after.pending = &[];
            if valid {
                let restored = cx.round_trip(&after);
                assert!(restored.pending().is_empty());
                assert_eq!(restored.targets(), before.targets());
                assert_eq!(restored.attempts_used(), 6);
                assert_eq!(restored.outstanding(), 0);
                assert_eq!(restored.alternates().len(), 3);
                assert_eq!(
                    restored.spent_bytes().checked_sub(before.spent_bytes()),
                    Some(source.body.len())
                );
            } else {
                assert!(cx.project(&after).is_err());
            }
        }
    });
}

#[test]
fn an_open_nonce_holds_the_pending_destination_without_spending_another_path_slot() {
    let cx = Context::new(Formats::MtcFlexible);
    let case = Case {
        last: Some((MtcVisitOutcome::Unchanged, CollectionCharge::Reserved)),
        ..Case::default()
    };
    cx.exercise(&case, |snapshot| {
        let nonce = Target::parse("https://ca.example/nonce", &cx.limits).unwrap();
        let original = cx.round_trip(snapshot);
        for (nonce_rows, valid) in [(&[5][..], true), (&[4], false), (&[4, 5], false)] {
            let mut visits = snapshot.visits.to_vec();
            let mut paths = snapshot.paths;
            let mut operations = paths.operations.to_vec();
            let mut attempts = paths.collection.attempts.to_vec();
            let mut debits = paths.collection.debits.to_vec();
            for &index in nonce_rows {
                operations[index].binding.nonce = Some(&nonce);
                let dispatch = &mut attempts[index];
                dispatch.method = Method::Head;
                dispatch.purpose = Purpose::NewNonce;
                dispatch.target = &nonce;
                dispatch.reserved = 0;
                dispatch.charge = CollectionCharge::Reserved;
                debits[index].target = hash(nonce.as_str().as_bytes());
                debits[index].reserved = 0;
                debits[index].charge = CollectionCharge::Reserved;
                visits.retain(|row| row.attempt != dispatch.id);
            }
            paths.operations = &operations;
            paths.collection.attempts = &attempts;
            paths.collection.debits = &debits;
            let changed = MtcSnapshot {
                paths,
                visits: &visits,
                ..*snapshot
            };
            if valid {
                let restored = cx.round_trip(&changed);
                assert_eq!(restored.targets(), original.targets());
                assert_eq!(restored.reserved_bytes(), 0);
                assert_eq!(restored.outstanding(), 1);
                assert_eq!(restored.pending()[0].observed_by(), observation(30));
            } else {
                assert!(cx.project(&changed).is_err());
            }
        }
    });
}

#[test]
fn nonce_settlements_are_checked_per_operation_even_for_a_pending_path() {
    use certwright::CollectionCharge::{Forfeited, Reserved, Settled};

    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        let nonce = Target::parse("https://ca.example/nonce", &cx.limits).unwrap();
        let base = cx.round_trip(snapshot);
        let bytes = base.encode().unwrap();
        // Replace the superseded 202 with HEAD and GET. They either belong to the
        // remaining 202 POST or to a separate operation that stopped before its POST.
        // The sorted attempt table puts POST before GET before HEAD.
        for (same_operation, head, get, valid) in [
            (true, Settled(0), Settled(0), true),
            (true, Settled(0), Settled(1), false),
            (true, Settled(0), Forfeited, false),
            (true, Settled(0), Reserved, false),
            (false, Forfeited, Settled(0), false),
            (false, Reserved, Settled(0), false),
            (false, Settled(0), Settled(1), true),
            (false, Settled(0), Forfeited, true),
            (false, Settled(0), Reserved, true),
        ] {
            let mut paths = snapshot.paths;
            let mut operations = if same_operation {
                paths.operations[..4].to_vec()
            } else {
                paths.operations.to_vec()
            };
            let mut attempts = paths.collection.attempts[..4].to_vec();
            let mut proofs = paths.attempts[..4].to_vec();
            let mut debits = paths.collection.debits[..4].to_vec();
            let post = attempts[3];
            assert_eq!(post.id, snapshot.pending[0].attempt);
            if same_operation {
                attempts[3].attempt_limit = 3;
            }
            let binding = &mut operations.last_mut().unwrap().binding;
            binding.attempt_limit = 3;
            binding.nonce = Some(&nonce);
            for (id, method, reserved, charge) in [
                (observation(31), Method::Get, 32, get),
                (observation(32), Method::Head, 0, head),
            ] {
                attempts.push(CollectionDispatch {
                    id,
                    operation: binding.operation,
                    attempt_limit: binding.attempt_limit,
                    method,
                    purpose: Purpose::NewNonce,
                    target: &nonce,
                    reserved,
                    charge,
                    ..post
                });
                proofs.push(PathAttempt {
                    id,
                    ..paths.attempts[3]
                });
                debits.push(CollectionDebit {
                    attempt: id.attempt(),
                    collection: post.collection,
                    target: hash(nonce.as_str().as_bytes()),
                    reserved,
                    charge,
                });
            }
            paths.operations = &operations;
            paths.attempts = &proofs;
            paths.collection.attempts = &attempts;
            paths.collection.debits = &debits;
            let changed = MtcSnapshot {
                paths,
                visits: &snapshot.visits[1..],
                ..*snapshot
            };
            if valid {
                let restored = cx.round_trip(&changed);
                assert_eq!(restored.targets(), base.targets());
                assert_eq!(restored.attempts_used(), 6);
                assert_eq!(restored.pending()[0].observed_by(), post.id);
                let fallback_bytes = match get {
                    Settled(n) => n,
                    Forfeited => 32,
                    _ => 0,
                };
                assert_eq!(
                    restored.spent_bytes(),
                    base.spent_bytes()
                        .checked_sub(7)
                        .unwrap()
                        .checked_add(fallback_bytes)
                        .unwrap()
                );
                assert_eq!(
                    restored.reserved_bytes(),
                    if get == Reserved { 32 } else { 0 }
                );
            } else {
                assert!(cx.project(&changed).is_err());
                assert!(cx.decode(bytes.as_bytes(), &changed).is_err());
            }
        }
    });
}

#[test]
fn separate_active_timers_round_trip_in_store_order_and_cannot_alias_one_another() {
    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        // Stop at the primary publication. Both other responses are now optional
        // 202s, with no committed artifacts and no links of their own.
        let mut paths = snapshot.paths;
        paths.collection.attempts = &paths.collection.attempts[..3];
        paths.collection.debits = &paths.collection.debits[..3];
        paths.operations = &paths.operations[..3];
        paths.paths = &paths.paths[..3];
        paths.alternates = &[];
        let mut attempts = paths.attempts[..3].to_vec();
        for row in &mut attempts {
            row.alternate = None;
        }
        paths.attempts = &attempts;
        let pending = [2, 1].map(|index| {
            let row = paths.collection.attempts[index];
            PendingSnapshot {
                target: row.target,
                attempt: row.id,
                observed_at: at(3),
                next_poll: (index == 1).then_some(at(75)),
            }
        });
        let visits = [1, 0].map(|index| {
            let poll = pending[index];
            let size = snapshot.paths.alternates[1_usize.checked_sub(index).unwrap()]
                .artifact
                .size;
            MtcVisit {
                attempt: poll.attempt,
                sources: 1,
                outcome: MtcVisitOutcome::Pending {
                    observed_at: poll.observed_at,
                    next_poll: poll.next_poll,
                    size,
                },
            }
        });
        let active = MtcSnapshot {
            paths,
            visits: &visits,
            pending: &pending,
        };
        let restored = cx.round_trip(&active);
        assert_eq!(restored.pending()[0].observed_by(), observation(12));
        assert_eq!(restored.pending()[1].next_poll(), Some(at(75)));
        assert_eq!(restored.budget().expires(), at(60));
        let duplicate = [pending[0], pending[0]];
        assert!(
            cx.project(&MtcSnapshot {
                pending: &duplicate,
                ..active
            })
            .is_err()
        );
        let reordered = [pending[1], pending[0]];
        let bytes = restored.encode().unwrap();
        assert!(
            cx.decode(
                bytes.as_bytes(),
                &MtcSnapshot {
                    pending: &reordered,
                    ..active
                }
            )
            .is_err()
        );
    });
}
