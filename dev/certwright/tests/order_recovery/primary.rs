//! A primary is recoverable only after its artifact and receipt commit (design §§8.3 and 10.1–2).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use base64ct::{Base64, Encoding};
use certwright::{
    AccountRecord, AwsLcCrypto, Certainty, CertificateRecord, CollectionBudget, CollectionCharge,
    CollectionDebit, CollectionDispatch, CollectionRecord, CollectionSnapshot, Crypto, Download,
    FailureKind, Formats, Method, OrderRecord, OrderSnapshot, Purpose, RecordId, RecordVersion,
};
use certwright_mock::MockServer;

use super::{
    BUDGET, Call, Exchange, Expected, FETCH, Fact, GRANT, Run, Supervisor, VERSIONS,
    adapters::{Host, Inventory},
    fixture::{Bindings, expiry},
    journal_id,
    ledger::Ledger,
    pipe::{self, Channel},
    worker::{self, Active},
};

// RFC 8555 §§6.3, 6.4 and 7.4.2. The independent peer checks the exact POST-as-GET.
pub(super) const PATH: &str = "/certificates/%31?q=%2f&q=%2F";
pub(super) const MEDIA: &str = "application/pem-certificate-chain";

// RFC 7468 §§3 and 5.1. Use the fixture's public root as one syntactically valid,
// unverified certificate. This test makes no assertion about the leaf or trust path.
pub(super) fn pem(peer: &MockServer) -> String {
    let mut body = String::from("-----BEGIN CERTIFICATE-----\r\n");
    for block in peer.root_der().chunks(48) {
        body.push_str(Base64::encode(block, &mut [0; 64]).unwrap());
        body.push_str("\r\n");
    }
    body.push_str("-----END CERTIFICATE-----\r\n");
    body
}

pub(super) fn check_digest(channel: &mut Channel, peer: &MockServer) {
    channel.check(digest(&SHA256, pem(peer).as_bytes()).as_ref());
}

fn version(id: u8, revision: u64) -> RecordVersion {
    RecordVersion::new(RecordId::new([id; 16]).unwrap(), revision)
}

pub(super) fn budget(b: &Bindings) -> CollectionBudget {
    let limits = b
        .limits
        .clone()
        .with_collection_bytes(GRANT)
        .unwrap()
        .with_collection_paths(1)
        .unwrap();
    // Two HTTP credits isolate byte exhaustion after a single POST.
    CollectionBudget::new(
        RecordId::new([51; 16]).unwrap(),
        RecordId::new([52; 16]).unwrap(),
        expiry(),
        2,
        &limits,
    )
    .unwrap()
}

fn account(b: &Bindings, at: SystemTime) -> AccountRecord {
    AccountRecord::new(
        version(53, 1),
        &b.account,
        at,
        "valid",
        None,
        &b.routing,
        &b.limits,
    )
    .unwrap()
}

// The authenticated read supplied the nonce. No acquisition or child debit is due.
pub(super) async fn fetch(
    store: &Inventory,
    client: &Host<'_>,
    active: &Active<'_>,
    order: &OrderSnapshot,
) {
    let b = &store.bindings;
    let certificate = order.certificate().unwrap();
    if store.run == Run::PrimaryResume {
        // The original operation is already allocated. A separate caller decision
        // controls the new-ID probe, even if a measured settlement left credit.
        let original = client
            .download(
                &store.op(client, FETCH),
                active,
                certificate,
                &Formats::PemChain,
                &budget(b),
            )
            .await
            .unwrap_err();
        worker::local(
            &original,
            FailureKind::PolicyDenied,
            Certainty::NotApplicable,
        );
        if !pipe::ask(Fact::ProbeDownload, &[]) {
            return;
        }
    } else {
        let read = Exchange(store.worker, Call::Read);
        let parent = OrderRecord::from_observation(
            version(54, 2),
            &account(b, store.at),
            order.observation(),
            &b.routing,
            &b.limits,
        )
        .unwrap();
        assert!(pipe::ask(
            Fact::Certificate(read),
            &[parent.encode().unwrap().as_bytes()]
        ));
    }
    let x = Exchange(store.worker, Call::Download);
    let result = client
        .download(
            &store.op(client, x),
            active,
            certificate,
            &Formats::PemChain,
            &budget(b),
        )
        .await;
    if store.run == Run::PrimarySettled {
        let received = result.unwrap();
        let row = worker::completed(&received.evidence, x, Certainty::NotApplicable);
        assert_eq!(received.value.observed_by(), x.observation());
        assert_eq!(row.body_bytes, Some(received.value.pem().len()));
        // The application receives the bytes, but its artifact transaction never commits.
        pipe::ask(Fact::Artifact(x), &[received.value.pem()]);
        panic!("unexpected artifact acknowledgment");
    }
    let error = result.unwrap_err();
    assert_eq!(store.run, Run::PrimaryResume);
    worker::refused(&error, x, Certainty::NotApplicable);
    let row = error.evidence.decisive_attempt().unwrap();
    assert!(row.body_grant.is_none() && row.issuance.primary().is_none());
}

pub(super) fn offer(fact: Fact, request: &Download) -> bool {
    let source = request.certificate().order().observed_by();
    pipe::ask(
        fact,
        &[
            source.journal().as_bytes(),
            source.attempt().as_bytes(),
            request.certificate().url().as_str().as_bytes(),
            request.budget().collection().as_bytes(),
            request.budget().issuance().as_bytes(),
        ],
    )
}

// The supervisor owns this grant, the original parent revision and its one committed debit.
pub(super) struct Collection {
    parent: CertificateRecord,
    grant: CollectionBudget,
    debit: Option<CollectionDebit>,
}

impl Collection {
    pub fn open(channel: &mut Channel, ledger: &Ledger, read: Exchange) -> Self {
        channel.expect(Fact::Certificate(read));
        assert_eq!(ledger.current().unwrap().source, read.observation());
        let b = &ledger.bindings;
        let at = UNIX_EPOCH
            .checked_add(Duration::from_secs(ledger.utc))
            .unwrap();
        let order = OrderRecord::decode(
            &channel.record(),
            version(54, 2),
            &account(b, at),
            ledger.approved_location().unwrap(),
            &b.routing,
            &b.limits,
        )
        .unwrap();
        assert_eq!(order.observed_at(), at);
        let grant = budget(b);
        let parent = CertificateRecord::new(
            version(55, 1),
            &order,
            &b.target(PATH),
            grant.issuance(),
            at,
            &b.routing,
            &b.limits,
        )
        .unwrap();
        Self {
            parent,
            grant,
            debit: None,
        }
    }

    pub fn available(&self, channel: &mut Channel, now: SystemTime) -> bool {
        assert!(now < self.grant.expires());
        channel.check(self.parent.url().as_str().as_bytes());
        channel.check(self.grant.collection().as_bytes());
        channel.check(self.grant.issuance().as_bytes());
        match self.debit {
            None => true,
            Some(debit) => {
                assert_eq!(debit.charge, CollectionCharge::Forfeited);
                debit.reserved < self.grant.byte_limit()
            }
        }
    }

    pub fn reserve(&mut self, x: Exchange) {
        assert_eq!(x, FETCH);
        let debit = CollectionDebit {
            attempt: x.id(),
            collection: self.grant.collection(),
            target: AwsLcCrypto
                .sha256(self.parent.url().as_str().as_bytes())
                .unwrap(),
            reserved: x.grant(),
            charge: CollectionCharge::Reserved,
        };
        assert!(self.debit.replace(debit).is_none());
    }

    pub fn settle(&mut self, bytes: usize) {
        let debit = self.debit.as_mut().unwrap();
        assert_eq!(debit.charge, CollectionCharge::Reserved);
        assert!(bytes > 0 && bytes < debit.reserved);
        debit.charge = CollectionCharge::Settled(bytes);
    }

    // A completed callback proves the byte count alone. Without it, preserve
    // the original reservation until the supervisor forfeits the entire allowance.
    pub fn reconcile(&mut self, b: &Bindings, measured: Option<usize>) {
        if let Some(bytes) = measured {
            self.check(b, 2, CollectionCharge::Settled(bytes), (0, bytes, 0));
        } else {
            self.check(b, 1, CollectionCharge::Reserved, (GRANT, 0, 1));
            self.debit.as_mut().unwrap().charge = CollectionCharge::Forfeited;
            self.check(b, 2, CollectionCharge::Forfeited, (0, GRANT, 0));
        }
    }

    fn check(
        &self,
        b: &Bindings,
        revision: u64,
        charge: CollectionCharge,
        totals: (usize, usize, u32),
    ) {
        let debit = self.debit.unwrap();
        assert_eq!(debit.charge, charge);
        let row = CollectionDispatch {
            id: FETCH.observation(),
            operation: FETCH.operation(),
            attempt_limit: BUDGET,
            account: &b.account,
            certificate: self.parent.version(),
            collection: self.grant.collection(),
            method: Method::Post,
            purpose: Purpose::Download,
            target: &b.target(PATH),
            reserved: GRANT,
            charge,
            primary: None,
        };
        let snapshot = CollectionSnapshot {
            budget: self.grant,
            formats: Formats::PemChain,
            ledger: version(56, revision),
            journal: journal_id(),
            nonce: None,
            attempts: &[row],
            debits: &[debit],
            artifact: None,
            body: None,
        };
        let id = RecordVersion::new(self.grant.collection(), revision);
        let record = CollectionRecord::new(
            id,
            &self.parent,
            &snapshot,
            self.parent.observed_at(),
            &b.routing,
            &b.limits,
            &AwsLcCrypto,
        )
        .unwrap();
        let saved = CollectionRecord::decode(
            record.encode().unwrap().as_bytes(),
            id,
            &self.parent,
            &snapshot,
            &b.routing,
            &b.limits,
            &AwsLcCrypto,
        )
        .unwrap();
        assert_eq!(saved.budget(), &self.grant);
        assert_eq!(saved.target(), Some(debit.target));
        assert_eq!(saved.attempts_used(), 1);
        assert_eq!(
            (
                saved.reserved_bytes(),
                saved.spent_bytes(),
                saved.outstanding()
            ),
            totals
        );
        assert!(saved.primary().is_none());
    }
}

#[test]
fn worker_loss_before_primary_commit_keeps_the_download_charge_without_a_candidate() {
    for version in VERSIONS {
        for cut in [Run::PrimaryHead, Run::PrimaryDecoded, Run::PrimarySettled] {
            let mut host = Supervisor::new(version);
            host.recover_primary(cut);
            host.finish_at(
                Expected {
                    workers: 3,
                    hard_stops: 2,
                    order_calls: &[
                        Call::Create,
                        Call::Submit,
                        Call::Read,
                        Call::Download,
                        Call::Read,
                    ],
                    requests: 14,
                    effects: 2,
                    refused: if cut == Run::PrimarySettled { 2 } else { 3 },
                    unsettled: if cut == Run::PrimarySettled {
                        &[Call::Submit]
                    } else {
                        &[Call::Submit, Call::Download]
                    },
                },
                Some(cut),
            );
        }
    }
}
