//! An in-memory authority retains the protected tables separately from the portable bytes.
//! Authenticate the latter before decoding. No store or process durability is implied.

use aws_lc_rs::{
    hmac::{self, HMAC_SHA256},
    rand::SystemRandom,
};
use certwright::{
    AccountRecord, Alternate, AlternateArtifact, AttemptSummary, AwsLcCrypto, CertificateRecord,
    CollectionBudget, CollectionCharge, CollectionDebit, CollectionDispatch, CollectionOperation,
    CollectionRecord, CollectionSnapshot, Crypto, Digest, DownloadHead, EncodedRecord, Evidence,
    Formats, Method, MtcPath, MtcSnapshot, MtcVisit, MtcVisitOutcome, ObservationId, Observed,
    OperationId, OrderRecord, OrderReference, OrderSnapshot, PathAttempt, PathOperation,
    PathReceipt, PathRecord, PathRecordFields, PathSelection, PathSnapshot, PendingSnapshot,
    Primary, PrimaryArtifact, PrimaryReceipt, Purpose, ReceiptMetadata, RecordVersion, Settlement,
    Target,
};

use crate::{Peer, head, peer::NONCE, records::version};

use super::at;

#[path = "state/completed.rs"]
mod completed;

// Each sealed item has a separate ephemeral verification key held by the test supervisor.
// Use an independently changed packet to exercise rejection before parsing (RFC 2104 §2).
struct Sealed {
    key: hmac::Key,
    tag: Vec<u8>,
    bytes: EncodedRecord,
}

impl Sealed {
    fn new(bytes: EncodedRecord) -> Self {
        let key = hmac::Key::generate(HMAC_SHA256, &SystemRandom::new()).unwrap();
        let tag = hmac::sign(&key, bytes.as_bytes()).as_ref().to_vec();
        Self { key, tag, bytes }
    }

    fn open(&self) -> &[u8] {
        let bytes = self.bytes.as_bytes();
        assert!(hmac::verify(&self.key, &bytes[1..], &self.tag).is_err());
        hmac::verify(&self.key, bytes, &self.tag).unwrap();
        bytes
    }
}

// These are independent, immutable caller rows. Retain neither PathRef nor a live candidate.
pub(super) struct Exchange {
    operation: OperationId,
    id: ObservationId,
    target: Target,
    method: Method,
    purpose: Purpose,
    reserved: usize,
    charge: CollectionCharge,
    pub(super) replacement: Option<(std::time::SystemTime, std::time::SystemTime)>,
}

impl Exchange {
    fn visit<'a>(&'a self, completed: bool, timers: &mut Vec<PendingSnapshot<'a>>) -> MtcVisit {
        let outcome = if let Some((observed_at, next)) = self.replacement {
            assert!(!completed && self.charge == CollectionCharge::Settled(0));
            let next_poll = Some(next);
            timers.clear();
            timers.push(PendingSnapshot {
                target: &self.target,
                attempt: self.id,
                observed_at,
                next_poll,
            });
            MtcVisitOutcome::Pending {
                observed_at,
                next_poll,
                size: 0,
            }
        } else if completed {
            MtcVisitOutcome::Completed
        } else {
            MtcVisitOutcome::Unchanged
        };
        MtcVisit {
            attempt: self.id,
            sources: 1,
            outcome,
        }
    }

    // A committed store row also survives a lost acknowledgment. It does not publish a body.
    pub(super) fn settled(settlement: &Settlement<'_>) -> Self {
        let plan = settlement.plan();
        let row = settlement.attempt();
        assert_eq!(row.id, plan.attempt());
        assert_eq!(plan.attempt_limit(), 4);
        assert!(row.dispatched() && row.headers_recorded);
        assert_eq!(row.body_bytes, Some(settlement.body_charge()));
        Self {
            operation: plan.operation(),
            id: ObservationId::new(plan.journal(), row.id),
            target: plan.target().clone(),
            method: plan.method(),
            purpose: plan.purpose(),
            reserved: settlement.body_limit(),
            charge: CollectionCharge::Settled(settlement.body_charge()),
            replacement: None,
        }
    }

    fn capture(evidence: &Evidence, row: &AttemptSummary) -> Self {
        assert!(row.dispatched() && row.headers_recorded && row.settled);
        Self {
            operation: evidence.operation,
            id: ObservationId::new(evidence.journal.unwrap(), row.id),
            target: head(row).target().clone(),
            method: row.method,
            purpose: row.purpose,
            reserved: row.body_grant.unwrap(),
            charge: CollectionCharge::Settled(row.body_bytes.unwrap()),
            replacement: None,
        }
    }
}

// The peer script independently specifies both exact POST targets and body sizes.
// Neither the portable collection nor the Attempt table supplies our expected charges.
fn original_debits(
    p: &Peer,
    budget: &CollectionBudget,
    primary: ObservationId,
    pending: ObservationId,
    size: usize,
) -> [CollectionDebit; 2] {
    let debit = |id: ObservationId, path, reserved, charged| CollectionDebit {
        attempt: id.attempt(),
        collection: budget.collection(),
        target: AwsLcCrypto.sha256(p.url(path).as_bytes()).unwrap(),
        reserved,
        charge: CollectionCharge::Settled(charged),
    };
    let grant = budget.byte_limit();
    [
        debit(primary, super::CERTIFICATE, grant, size),
        debit(
            pending,
            super::LATER,
            grant.checked_sub(size).unwrap(),
            super::DISCARDED.len(),
        ),
    ]
}

pub(super) struct Saved {
    pub(super) order: OrderRecord,
    pub(super) acceptance: Option<RecordVersion>,
    parent: CertificateRecord,
    path: PathRecord,
    budget: CollectionBudget,
    nonce: Target,
    primary: Exchange,
    pending: Exchange,
    head: ReceiptMetadata,
    artifact: PrimaryArtifact<'static>,
    receipt: PrimaryReceipt,
    leaf_digest: Digest,
    body: Vec<u8>,
    timer: MtcVisit,
    debits: [CollectionDebit; 2],
    advice: (std::time::SystemTime, Option<std::time::SystemTime>),
}

fn fields(path: &PathRecord) -> PathRecordFields<'_> {
    PathRecordFields {
        url: path.url(),
        source_attempt: path.source_attempt(),
        observed_at: path.observed_at(),
        relations: path.relations(),
        collection: path.collection(),
    }
}

fn reopen(
    p: &Peer,
    user: &AccountRecord,
    original: &OrderRecord,
    certificate: &CertificateRecord,
    path: &PathRecord,
) -> (OrderRecord, CertificateRecord, PathRecord) {
    let (routes, limits) = (&p.routes, p.client.limits());
    let reference = original.reference();
    let user = AccountRecord::decode_mtc(
        Sealed::new(user.encode().unwrap()).open(),
        user.version(),
        reference.intent().account(),
        routes,
        limits,
    )
    .unwrap();
    // Rebuild the protected intent without carrying a live directory or order guard.
    let creation = reference.intent();
    let intent = certwright::OrderIntent::from_trusted(
        user.reference(),
        creation.operation(),
        creation.creation(),
        creation.names().clone(),
        creation.requested_profile(),
        limits,
    )
    .unwrap()
    .with_mtc(creation.mtc().unwrap())
    .unwrap();
    let trusted = OrderReference::from_trusted(intent, reference.url(), routes, limits).unwrap();
    let order = OrderRecord::decode(
        Sealed::new(original.encode().unwrap()).open(),
        original.version(),
        &user,
        &trusted,
        routes,
        limits,
    )
    .unwrap();
    let parent = CertificateRecord::decode(
        Sealed::new(certificate.encode().unwrap()).open(),
        certificate.version(),
        &order,
        certificate.url(),
        certificate.issuance(),
        routes,
        limits,
    )
    .unwrap();
    let path = PathRecord::decode(
        Sealed::new(path.encode().unwrap()).open(),
        path.version(),
        &parent,
        fields(path),
        routes,
        limits,
    )
    .unwrap();
    (order, parent, path)
}

impl Saved {
    pub(super) fn capture(
        p: &Peer,
        order: &OrderSnapshot,
        main: &Observed<Primary>,
        later: &Observed<MtcPath>,
    ) -> Self {
        let (routes, limits) = (&p.routes, p.client.limits());
        let reference = order.reference();
        let user = AccountRecord::new_mtc(
            version(90, 1),
            reference.intent().account(),
            at(0),
            "valid",
            None,
            routes,
            limits,
        )
        .unwrap();
        let original = OrderRecord::from_observation(
            version(91, 1),
            &user,
            order.observation(),
            routes,
            limits,
        )
        .unwrap();
        let budget = *main.value.budget();
        let certificate = CertificateRecord::from_reference(
            version(95, 1),
            &original,
            order.certificate().unwrap(),
            budget.issuance(),
            routes,
            limits,
        )
        .unwrap();
        let via = &main.value.paths()[0];
        let path =
            PathRecord::from_reference(version(96, 1), &certificate, via, routes, limits).unwrap();
        let (artifact, receipt) = PrimaryArtifact::from_primary(
            version(97, 1),
            &certificate,
            version(98, 1),
            &main.value,
            &AwsLcCrypto,
        )
        .unwrap();
        let [first] = main.evidence.attempts.as_slice() else {
            panic!("one initial POST")
        };
        let [second] = later.evidence.attempts.as_slice() else {
            panic!("one optional POST")
        };
        assert_eq!(first.issuance.primary().unwrap().digest(), artifact.digest);
        let pending = second.issuance.pending_download().unwrap();
        assert_eq!(pending.advertised_by(), artifact.fetch);
        assert_eq!(pending.metadata().status(), 202);
        let timer = MtcVisit {
            attempt: pending.schedule().observed_by(),
            sources: 1,
            outcome: MtcVisitOutcome::Pending {
                observed_at: head(second).observed_at(),
                next_poll: head(second).advice().earliest(),
                size: pending.body_bytes(),
            },
        };
        let (order, parent, path) = reopen(p, &user, &original, &certificate, &path);
        let debits = original_debits(
            p,
            &budget,
            artifact.fetch,
            timer.attempt,
            main.value.pem().len(),
        );
        let advice = (
            pending.schedule().observed_at(),
            pending.schedule().next_poll(),
        );
        Self {
            order,
            acceptance: None,
            parent,
            path,
            budget,
            nonce: Target::parse(&p.url(NONCE), limits).unwrap(),
            primary: Exchange::capture(&main.evidence, first),
            pending: Exchange::capture(&later.evidence, second),
            head: head(first).clone(),
            artifact,
            receipt,
            leaf_digest: AwsLcCrypto.sha256(main.value.leaf_der()).unwrap(),
            body: main.value.pem().to_vec(),
            timer,
            debits,
            advice,
        }
    }

    pub(super) fn recover(&self, p: &Peer) -> CollectionRecord {
        self.project(p, &self.parent, &self.path, None)
    }

    pub(super) fn refresh(
        &self,
        p: &Peer,
        user: &certwright::AccountSnapshot,
        order: &OrderSnapshot,
    ) -> (CertificateRecord, PathRecord) {
        self.refresh_at(p, user, order, 2)
    }

    fn refresh_at(
        &self,
        p: &Peer,
        user: &certwright::AccountSnapshot,
        order: &OrderSnapshot,
        revision: u64,
    ) -> (CertificateRecord, PathRecord) {
        let (routes, limits) = (&p.routes, p.client.limits());
        let account = user
            .mtc_record(version(90, revision), routes, limits)
            .unwrap();
        let fresh = OrderRecord::from_observation(
            version(91, revision),
            &account,
            order.observation(),
            routes,
            limits,
        )
        .unwrap();
        let parent = CertificateRecord::from_reference(
            version(95, revision),
            &fresh,
            order.certificate().unwrap(),
            self.budget.issuance(),
            routes,
            limits,
        )
        .unwrap();
        let edge = PathRecord::new(
            version(96, revision),
            &parent,
            fields(&self.path),
            routes,
            limits,
        )
        .unwrap();
        (parent, edge)
    }
}

pub(super) struct Completion<'a> {
    pub(super) result: &'a Observed<MtcPath>,
    pub(super) debits: &'a [CollectionDebit],
    pub(super) restart: bool,
}

#[derive(Default)]
struct Tables<'a> {
    operations: Vec<PathOperation<'a>>,
    attempts: Vec<(CollectionDispatch<'a>, PathAttempt<'a>)>,
    debits: Vec<CollectionDebit>,
}

impl<'a> Tables<'a> {
    fn record(
        &mut self,
        saved: &'a Saved,
        parent: &'a CertificateRecord,
        via: Option<&'a PathRecord>,
        exchange: &'a Exchange,
        receipt: Option<PrimaryReceipt>,
    ) {
        // The nonce child and every signed successor share one operation binding.
        if !self
            .operations
            .iter()
            .any(|op| op.binding.operation == exchange.operation)
        {
            self.operations.push(PathOperation {
                binding: CollectionOperation {
                    operation: exchange.operation,
                    attempt_limit: 4,
                    certificate: parent,
                    nonce: Some(&saved.nonce),
                },
                budget: saved.budget,
                formats: Formats::MtcFlexible,
                path: via,
            });
        }
        let dispatch = CollectionDispatch {
            id: exchange.id,
            operation: exchange.operation,
            attempt_limit: 4,
            account: saved.order.reference().intent().account(),
            certificate: parent.version(),
            collection: saved.budget.collection(),
            method: exchange.method,
            purpose: exchange.purpose,
            target: &exchange.target,
            reserved: exchange.reserved,
            charge: exchange.charge,
            primary: receipt.filter(|_| via.is_none()),
        };
        let row = PathAttempt {
            id: exchange.id,
            selection: via.map(|edge| PathSelection {
                path: edge.version(),
                primary: saved.artifact.fetch,
                source: edge.source_attempt(),
                source_digest: saved.artifact.digest,
                url: edge.url(),
                relations: edge.relations(),
            }),
            alternate: receipt.filter(|_| via.is_some()),
        };
        self.attempts.push((dispatch, row));
    }
}

impl Saved {
    fn publication<'a>(&'a self, edges: &'a [RecordVersion]) -> PathReceipt<'a> {
        PathReceipt {
            original: self.artifact,
            budget: self.budget,
            formats: Formats::MtcFlexible,
            advertised_by: None,
            leaf_digest: self.leaf_digest,
            head: DownloadHead::from_metadata(&self.head),
            edges,
        }
    }

    pub(super) fn project(
        &self,
        p: &Peer,
        parent: &CertificateRecord,
        path: &PathRecord,
        completion: Option<Completion<'_>>,
    ) -> CollectionRecord {
        let Some(done) = completion else {
            return self.project_poll(p, parent, path, &[], &[], None);
        };
        let MtcPath::Complete(candidate) = &done.result.value else {
            panic!("expected completion")
        };
        let exchanges = done
            .result
            .evidence
            .attempts
            .iter()
            .map(|row| Exchange::capture(&done.result.evidence, row))
            .collect::<Vec<_>>();
        self.with_snapshot(
            parent,
            path,
            &exchanges,
            done.debits,
            Some(candidate),
            |revision, snapshot| {
                let record = self.round_trip(p, parent, revision, snapshot);
                if done.restart {
                    self.reopen_pair(p, &record, snapshot)
                } else {
                    record
                }
            },
        )
    }

    // Another writer reserved the remaining bytes for the same pending destination.
    // The dispatch and matching debit are protected independently of the portable row.
    pub(super) fn reservation(
        &self,
        p: &Peer,
        parent: &CertificateRecord,
        path: &PathRecord,
        remaining: usize,
        reconciled: bool,
    ) -> CollectionRecord {
        let attempt = certwright::AttemptId::new([221; 16]).unwrap();
        let charge = if reconciled {
            CollectionCharge::Settled(0)
        } else {
            CollectionCharge::Reserved
        };
        let dispatch = Exchange {
            operation: OperationId::new([220; 16]).unwrap(),
            id: ObservationId::new(self.pending.id.journal(), attempt),
            target: self.pending.target.clone(),
            method: Method::Post,
            purpose: Purpose::Download,
            reserved: remaining,
            charge,
            replacement: reconciled.then(|| (at(90), at(180))),
        };
        let debit = CollectionDebit {
            attempt,
            collection: self.budget.collection(),
            target: AwsLcCrypto.sha256(p.url(super::LATER).as_bytes()).unwrap(),
            reserved: remaining,
            charge,
        };
        self.project_poll(p, parent, path, &[dispatch], &[debit], None)
    }

    pub(super) fn project_poll(
        &self,
        p: &Peer,
        parent: &CertificateRecord,
        path: &PathRecord,
        exchanges: &[Exchange],
        debits: &[CollectionDebit],
        candidate: Option<&Alternate>,
    ) -> CollectionRecord {
        self.with_snapshot(
            parent,
            path,
            exchanges,
            debits,
            candidate,
            |revision, snapshot| self.round_trip(p, parent, revision, snapshot),
        )
    }

    fn with_snapshot(
        &self,
        parent: &CertificateRecord,
        path: &PathRecord,
        exchanges: &[Exchange],
        debits: &[CollectionDebit],
        candidate: Option<&Alternate>,
        consume: impl FnOnce(u64, &MtcSnapshot<'_>) -> CollectionRecord,
    ) -> CollectionRecord {
        let edges = [self.path.version()];
        let primary = self.publication(&edges);
        // Design §10.1. Approval advances the current artifact, reverse reference
        // and collection together. Keep the unverified publication unchanged.
        let mut revision = parent
            .version()
            .revision()
            .checked_add(u64::from(self.acceptance.is_some()))
            .unwrap();
        let artifact = PrimaryArtifact {
            version: version(97, revision),
            certificate: parent.version(),
            acceptance: self.acceptance,
            ..self.artifact
        };
        let receipt = PrimaryReceipt {
            artifact: artifact.version,
            ..self.receipt
        };
        let mut tables = Tables::default();
        tables.record(self, &self.parent, None, &self.primary, Some(receipt));
        tables.record(self, &self.parent, Some(&self.path), &self.pending, None);
        tables.debits.extend(self.debits);
        let mut pending = vec![PendingSnapshot {
            target: &self.pending.target,
            attempt: self.pending.id,
            observed_at: self.advice.0,
            next_poll: self.advice.1,
        }];
        let mut visits = vec![self.timer];
        let mut alternates = Vec::new();
        let mut ledger = version(99, 1);
        let receipt = candidate.map(|candidate| {
            let (publication, back) = PathReceipt::from_alternate(
                version(100, 1),
                parent,
                version(101, 1),
                candidate,
                &[],
                &AwsLcCrypto,
            )
            .unwrap();
            let proof = publication.original;
            alternates.push(AlternateArtifact {
                artifact: proof,
                body: (proof.body, candidate.pem()),
                receipt: publication,
            });
            pending.clear();
            (proof.fetch, back)
        });
        // Keep every dispatched POST in publication order, including a rejected predecessor.
        // A later 202 replaces the current timer without deleting its original visit.
        for exchange in exchanges {
            let back = receipt
                .filter(|(fetch, _)| *fetch == exchange.id)
                .map(|(_, back)| back);
            if exchange.method == Method::Post {
                visits.push(exchange.visit(back.is_some(), &mut pending));
            }
            tables.record(self, parent, Some(path), exchange, back);
        }
        if !exchanges.is_empty() {
            tables.debits.extend_from_slice(debits);
            let changes = if exchanges.iter().any(|row| row.replacement.is_some()) {
                2
            } else {
                1
            };
            revision = revision.checked_add(changes).unwrap();
            ledger = version(99, 1_u64.checked_add(changes).unwrap());
        }
        tables.attempts.sort_by_key(|(row, _)| row.id);
        tables.operations.sort_by_key(|op| op.binding.operation);
        tables.debits.sort_by_key(|row| row.attempt);
        let (dispatches, attempts): (Vec<_>, Vec<_>) = tables.attempts.into_iter().unzip();
        let snapshot = MtcSnapshot {
            paths: PathSnapshot {
                collection: CollectionSnapshot {
                    budget: self.budget,
                    formats: Formats::MtcFlexible,
                    ledger,
                    journal: self.primary.id.journal(),
                    nonce: Some(&self.nonce),
                    attempts: &dispatches,
                    debits: &tables.debits,
                    artifact: Some(artifact),
                    body: Some((artifact.body, &self.body)),
                },
                operations: &tables.operations,
                attempts: &attempts,
                primary: Some(primary),
                alternates: &alternates,
                paths: std::slice::from_ref(path),
            },
            visits: &visits,
            pending: &pending,
        };
        consume(revision, &snapshot)
    }

    fn round_trip(
        &self,
        p: &Peer,
        parent: &CertificateRecord,
        revision: u64,
        snapshot: &MtcSnapshot<'_>,
    ) -> CollectionRecord {
        let version = RecordVersion::new(self.budget.collection(), revision);
        let (routes, limits) = (&p.routes, p.client.limits());
        let record = CollectionRecord::new_mtc(
            version,
            parent,
            snapshot,
            at(p.utc.load(super::Relaxed).checked_sub(super::NOW).unwrap()),
            routes,
            limits,
            &AwsLcCrypto,
        )
        .unwrap();
        let sealed = Sealed::new(record.encode().unwrap());
        CollectionRecord::decode_mtc(
            sealed.open(),
            version,
            parent,
            snapshot,
            routes,
            limits,
            &AwsLcCrypto,
        )
        .unwrap()
    }
}
