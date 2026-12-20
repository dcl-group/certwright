//! Rebuild the public path projection from the authenticated caller snapshot.
//! The leaf, issuer and both links are fixed by the independent peer. Check this
//! narrow head profile on the real primary before using it to restore any edge.

use certwright::{
    AccountRecord, AccountSnapshot, AwsLcCrypto, CertificateRecord, CollectionBudget,
    CollectionCharge, CollectionDebit, CollectionDispatch, CollectionOperation, CollectionRecord,
    CollectionSnapshot, ContentCoding, Crypto, Digest, DownloadHead, Formats, FramingPolicy,
    IndexStatus, Limits, Link, LinkStatus, MediaType, Method, NonceStatus, ObservationId,
    OrderRecord, OrderReference, OrderSnapshot, PathAttempt, PathOperation, PathReceipt,
    PathRecord, PathRecordFields, PathSelection, PathSnapshot, Primary, PrimaryArtifact,
    PrimaryReceipt, Purpose, RecordId, RecordVersion, Relation, RoutingPolicy, Target,
};
use serde_json::{Value, json};

use super::{
    CAP, EXPIRY, HTTP, LEFT, MEDIA, MIB, NOW, PRIMARY, RIGHT,
    client::{at, attempt, journal, operation, seq},
    number,
    store::downloads,
    text,
};

fn version(tag: u8, revision: u64) -> RecordVersion {
    RecordVersion::new(RecordId::new([tag; 16]).unwrap(), revision)
}

fn hash(bytes: &[u8]) -> Digest {
    AwsLcCrypto.sha256(bytes).unwrap()
}

pub(super) fn budget(state: &Value, limits: &Limits) -> CollectionBudget {
    let grant = CollectionBudget::new(
        RecordId::new([serde_json::from_value(state["collection"].clone()).unwrap(); 16]).unwrap(),
        RecordId::new([serde_json::from_value(state["issuance"].clone()).unwrap(); 16]).unwrap(),
        at(state["expires"].as_u64().unwrap()),
        serde_json::from_value(state["http"].clone()).unwrap(),
        limits,
    )
    .unwrap();
    assert_eq!(grant.expires(), at(EXPIRY));
    assert_eq!(grant.collection(), version(8, 1).id());
    assert_eq!(grant.issuance(), version(9, 1).id());
    assert_eq!(grant.path_limit(), 3);
    assert_eq!(grant.byte_limit(), CAP);
    assert_eq!(grant.byte_limit(), number(state, "bytes"));
    assert_eq!(grant.attempt_limit(), u32::try_from(HTTP).unwrap());
    grant
}

pub(super) struct Parent {
    account: AccountRecord,
    pub(super) order: OrderRecord,
    certificate: CertificateRecord,
}

pub(super) struct Context<'a> {
    routes: &'a RoutingPolicy,
    limits: &'a Limits,
    original: &'a CertificateRecord,
    current: &'a Parent,
}

fn artifact(
    root: &Value,
    original: &CertificateRecord,
    grant: CollectionBudget,
) -> PrimaryArtifact<'static> {
    let decision = &root["decision"];
    let fetch = ObservationId::new(journal(), attempt(decision["fetch"].as_u64().unwrap()));
    let body = text(root, "body").as_bytes();
    let digest = hash(body);
    assert!(decision["representation"].eq(&json!(digest.as_bytes())));
    PrimaryArtifact {
        version: version(11, 1),
        certificate: original.version(),
        issuance: grant.issuance(),
        collection: grant.collection(),
        target: hash(original.url().as_str().as_bytes()),
        fetch,
        observed_at: at(NOW),
        media_type: MEDIA,
        size: body.len(),
        digest,
        body: version(12, 1),
        acceptance: None,
    }
}

impl Parent {
    pub(super) fn observe(
        account: &AccountSnapshot,
        order: &OrderSnapshot,
        revision: u64,
        grant: CollectionBudget,
        routes: &RoutingPolicy,
        limits: &Limits,
    ) -> Self {
        let user = account
            .record(version(5, revision), routes, limits)
            .unwrap();
        let bound = OrderRecord::from_observation(
            version(6, revision),
            &user,
            order.observation(),
            routes,
            limits,
        )
        .unwrap();
        let certificate = CertificateRecord::from_reference(
            version(7, revision),
            &bound,
            order.certificate().unwrap(),
            grant.issuance(),
            routes,
            limits,
        )
        .unwrap();
        Self {
            account: user,
            order: bound,
            certificate,
        }
    }

    pub(super) fn publish(&self, primary: &Primary) -> Value {
        let Self {
            account,
            order,
            certificate: cert,
        } = self;
        let edges = [version(13, 1), version(14, 1)];
        let (source, _) = PathReceipt::from_primary(
            version(11, 1),
            cert,
            version(12, 1),
            primary,
            &edges,
            &AwsLcCrypto,
        )
        .unwrap();
        let head = source.head;
        assert_eq!(head.status, 200);
        assert!(head.no_store && head.target.origin_form() == PRIMARY);
        assert_eq!(head.observed_at, at(NOW));
        assert_eq!(head.framing, FramingPolicy::NormalizedHttp1);
        assert_eq!(head.coding, ContentCoding::Missing);
        assert_eq!(head.nonce, NonceStatus::Valid);
        assert_eq!(head.index, IndexStatus::Missing);
        assert_eq!(head.media_type, MediaType::PemChain);
        assert_eq!(head.link_status, LinkStatus::Valid);
        assert_eq!((head.link_count, head.resource_count), (2, 2));
        for (path, expected) in primary.paths().iter().zip([LEFT, RIGHT]) {
            assert!(path.url().origin_form().eq(expected));
            assert_eq!(path.relations(), [Relation::Alternate]);
        }
        let id = seq(source.original.fetch.attempt().as_bytes());
        json!({"event":"primary","id":id,"body":str::from_utf8(primary.pem()).unwrap(),
            "digest":source.original.digest.as_bytes(),
            "account":str::from_utf8(account.encode().unwrap().as_bytes()).unwrap(),
            "order":str::from_utf8(order.encode().unwrap().as_bytes()).unwrap(),
            "certificate":str::from_utf8(cert.encode().unwrap().as_bytes()).unwrap(),
            "links":head.links.iter().map(Link::target).collect::<Vec<_>>()})
    }

    // Before sending even discovery, check the original binding, account,
    // order, certificate, complete graph and remaining credit locally.
    pub(super) fn open(
        state: &Value,
        known: &OrderReference,
        routes: &RoutingPolicy,
        limits: &Limits,
    ) -> Self {
        let publication = &state["primary"];
        let account = AccountRecord::decode(
            text(publication, "account").as_bytes(),
            version(5, 1),
            known.intent().account(),
            routes,
            limits,
        )
        .unwrap();
        let order = OrderRecord::decode(
            text(publication, "order").as_bytes(),
            version(6, 1),
            &account,
            known,
            routes,
            limits,
        )
        .unwrap();
        let target = order.reference().details().unwrap().certificate().unwrap();
        let certificate = CertificateRecord::decode(
            text(publication, "certificate").as_bytes(),
            version(7, 1),
            &order,
            target,
            budget(state, limits).issuance(),
            routes,
            limits,
        )
        .unwrap();
        let parent = Self {
            account,
            order,
            certificate,
        };
        let saved = parent.context(routes, limits, None).restore(state);
        assert_eq!(
            (
                saved.spent_bytes(),
                saved.reserved_bytes(),
                saved.attempts_used()
            ),
            (7 * MIB, 0, 8)
        );
        parent
    }

    pub(super) fn context<'a>(
        &'a self,
        routes: &'a RoutingPolicy,
        limits: &'a Limits,
        original: Option<&'a Self>,
    ) -> Context<'a> {
        Context {
            routes,
            limits,
            original: &original.unwrap_or(self).certificate,
            current: self,
        }
    }
}

impl Context<'_> {
    fn edges(
        &self,
        cert: &CertificateRecord,
        targets: &[Target; 2],
        first: &PrimaryArtifact<'_>,
    ) -> [PathRecord; 2] {
        [(13, &targets[0]), (14, &targets[1])].map(|(tag, url)| {
            PathRecord::new(
                version(tag, cert.version().revision()),
                cert,
                PathRecordFields {
                    url,
                    source_attempt: first.fetch,
                    observed_at: at(NOW),
                    relations: &[Relation::Alternate],
                    collection: first.collection,
                },
                self.routes,
                self.limits,
            )
            .unwrap()
        })
    }

    fn receipt<'a>(
        &'a self,
        root: &Value,
        first: &PrimaryArtifact<'static>,
        grant: CollectionBudget,
        links: &'a [Link],
        edges: &'a [RecordVersion],
    ) -> PathReceipt<'a> {
        PathReceipt {
            original: *first,
            budget: grant,
            formats: Formats::PemChain,
            advertised_by: None,
            leaf_digest: Digest::new(
                serde_json::from_value(root["decision"]["leaf"].clone()).unwrap(),
            ),
            head: DownloadHead {
                scope: self.routes.scope(),
                target: self.original.url(),
                framing: FramingPolicy::NormalizedHttp1,
                status: 200,
                observed_at: at(NOW),
                media_type: MediaType::PemChain,
                coding: ContentCoding::Missing,
                nonce: NonceStatus::Valid,
                no_store: true,
                index: IndexStatus::Missing,
                link_status: LinkStatus::Valid,
                link_count: 2,
                resource_count: 2,
                links,
            },
            edges,
        }
    }

    pub(super) fn restore(&self, state: &Value) -> CollectionRecord {
        let grant = budget(state, self.limits);
        let root = &state["primary"];
        let parent = &self.current.certificate;
        let revision = parent.version().revision();
        let first = artifact(root, self.original, grant);
        let body = text(root, "body").as_bytes();
        let accepted = PrimaryArtifact {
            version: version(11, revision.checked_add(1).unwrap()),
            certificate: parent.version(),
            acceptance: Some(version(16, root["decision"]["revision"].as_u64().unwrap())),
            ..first
        };
        let reverse = PrimaryReceipt {
            artifact: accepted.version,
            status: 200,
            observed_at: at(NOW),
            media_type: MediaType::PemChain,
            digest: first.digest,
        };
        let targets =
            [0, 1].map(|i| Target::parse(root["links"][i].as_str().unwrap(), self.limits).unwrap());
        let links = targets
            .each_ref()
            .map(|t| Link::from_stored(t, &[Relation::Alternate]).unwrap());
        let old = self.edges(self.original, &targets, &first);
        let current = self.edges(parent, &targets, &first);
        let edges = [old[0].version(), old[1].version()];
        let source = self.receipt(root, &first, grant, &links, &edges);
        let mut rows = Rows::default();
        for row in downloads(state) {
            let (cert, edge) = match text(row, "path") {
                PRIMARY => (self.original, None),
                LEFT => (self.original, Some(&old[0])),
                RIGHT => (parent, Some(&current[1])),
                _ => panic!("unexpected path"),
            };
            rows.push(row, cert, edge, &self.current.order, &source, reverse);
        }
        let rev = state["revision"].as_u64().unwrap();
        let collection = CollectionSnapshot {
            budget: grant,
            formats: Formats::PemChain,
            ledger: version(10, rev),
            journal: journal(),
            nonce: None,
            attempts: &rows.dispatches,
            debits: &rows.debits,
            artifact: Some(accepted),
            body: Some((accepted.body, body)),
        };
        let snapshot = PathSnapshot {
            collection,
            operations: &rows.operations,
            attempts: &rows.attempts,
            primary: Some(source),
            alternates: &[],
            paths: &current,
        };
        let version = RecordVersion::new(grant.collection(), rev);
        let record = CollectionRecord::new_with_paths(
            version,
            parent,
            &snapshot,
            parent.observed_at(),
            self.routes,
            self.limits,
            &AwsLcCrypto,
        )
        .unwrap();
        let encoded = record.encode().unwrap();
        let recovered = CollectionRecord::decode_with_paths(
            encoded.as_bytes(),
            version,
            parent,
            &snapshot,
            self.routes,
            self.limits,
            &AwsLcCrypto,
        )
        .unwrap();
        assert_eq!(recovered.primary().unwrap().artifact(), &accepted);
        recovered
    }
}

#[derive(Default)]
struct Rows<'a> {
    operations: Vec<PathOperation<'a>>,
    dispatches: Vec<CollectionDispatch<'a>>,
    debits: Vec<CollectionDebit>,
    attempts: Vec<PathAttempt<'a>>,
}

impl<'a> Rows<'a> {
    // All eight earlier operations used the original certificate. The left
    // worker selected that same edge before the right worker revalidated it.
    fn push(
        &mut self,
        row: &Value,
        cert: &'a CertificateRecord,
        path: Option<&'a PathRecord>,
        order: &'a OrderRecord,
        source: &PathReceipt<'_>,
        reverse: PrimaryReceipt,
    ) {
        let id = ObservationId::new(journal(), attempt(row["id"].as_u64().unwrap()));
        let operation = operation(row["op"].as_u64().unwrap());
        let reserved = number(row, "grant");
        let charge = if row["forfeited"] == true {
            CollectionCharge::Forfeited
        } else if row["spent"].is_number() {
            CollectionCharge::Settled(number(row, "spent"))
        } else {
            CollectionCharge::Reserved
        };
        let target = path.map_or_else(|| cert.url(), PathRecord::url);
        let collection = source.budget.collection();
        let fetch = source.original.fetch;
        self.operations.push(PathOperation {
            binding: CollectionOperation {
                operation,
                attempt_limit: 4,
                certificate: cert,
                nonce: None,
            },
            budget: source.budget,
            formats: Formats::PemChain,
            path,
        });
        self.dispatches.push(CollectionDispatch {
            id,
            operation,
            attempt_limit: 4,
            account: order.reference().intent().account(),
            certificate: cert.version(),
            collection,
            method: Method::Post,
            purpose: Purpose::Download,
            target,
            reserved,
            charge,
            primary: (id == fetch).then_some(reverse),
        });
        self.debits.push(CollectionDebit {
            attempt: id.attempt(),
            collection,
            target: hash(target.as_str().as_bytes()),
            reserved,
            charge,
        });
        self.attempts.push(PathAttempt {
            id,
            selection: path.map(|p| PathSelection {
                path: p.version(),
                primary: fetch,
                source: fetch,
                source_digest: source.original.digest,
                url: p.url(),
                relations: p.relations(),
            }),
            alternate: None,
        });
    }
}
