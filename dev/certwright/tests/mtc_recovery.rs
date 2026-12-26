//! Offline MTC recovery. Synthetic protected tables exercise design §§8.2, 10.1 and 11.2.
//! No fixture proves storage authenticity, certificate trust or MTC proof validity.
#![cfg(test)]
#![cfg(feature = "mtc")]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, AttemptId, CertificateRecord,
    DirectoryUrl, DnsNames, Formats, JournalId, KeyAlgorithm, KeyFingerprint, Limits,
    MtcCapability, ObservationId, OperationId, OrderIntent, OrderRecord, OrderReference,
    PathRecord, PathRecordFields, ProviderId, RecordDialect, RecordId, RecordVersion, RegistryId,
    Relation, RoutingPolicy, Scope, Target,
};
use serde_json::{json, to_vec};

#[cfg(feature = "aws-lc-rs")]
#[path = "support/ari.rs"]
mod envelope;
#[cfg(feature = "aws-lc-rs")]
#[path = "mtc_recovery/graph.rs"]
mod graph;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap()
}

fn version(byte: u8) -> RecordVersion {
    RecordVersion::new(RecordId::new([byte; 16]).unwrap(), 1)
}

fn observation(byte: u8) -> ObservationId {
    ObservationId::new(
        JournalId::new([6; 16]).unwrap(),
        AttemptId::new([byte; 16]).unwrap(),
    )
}

fn encoded(data: &[u8]) -> String {
    Base64UrlUnpadded::encode(data, &mut [0; 64])
        .unwrap()
        .to_owned()
}

struct Context {
    limits: Limits,
    routing: RoutingPolicy,
    account: AccountRecord,
    order: OrderRecord,
    parent: CertificateRecord,
}

impl Context {
    fn new(formats: Formats) -> Self {
        let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(5))
            .unwrap()
            .with_collection_paths(4)
            .unwrap();
        let directory = DirectoryUrl::new("https://ca.example/d", &limits).unwrap();
        let scope = Scope::new(ProviderId::new([2; 16]).unwrap(), 1, directory);
        let routing = RoutingPolicy::new(scope);
        let claim = AccountClaim::new(
            RegistryId::new([11; 16]).unwrap(),
            routing.scope(),
            AccountId::new([12; 16]).unwrap(),
            KeyFingerprint::from_v1([13; 32]),
        );
        let url = Target::parse("https://ca.example/account", &limits).unwrap();
        let reference = AccountReference::from_trusted(&routing, &claim, &url, &limits).unwrap();
        let account = AccountRecord::new_mtc(
            version(3),
            &reference,
            at(0),
            "valid",
            None,
            &routing,
            &limits,
        )
        .unwrap();
        let capability = MtcCapability::new(
            routing.scope(),
            "test",
            KeyAlgorithm::MlDsa44,
            formats,
            &limits,
        )
        .unwrap();
        let intent = OrderIntent::from_trusted(
            account.reference(),
            OperationId::new([4; 16]).unwrap(),
            observation(5),
            DnsNames::parse(["leaf.test"], &limits).unwrap(),
            Some("test"),
            &limits,
        )
        .unwrap()
        .with_mtc(&capability)
        .unwrap();
        let location = Target::parse("https://ca.example/order", &limits).unwrap();
        let order = OrderReference::from_trusted(intent, &location, &routing, &limits).unwrap();
        let certificate = Target::parse("https://ca.example/primary", &limits).unwrap();
        // RFC 8555 §7.1.3, MTC-09 §9.2, TAI-08 §7.4 and design §10.1.
        let saved = json!({
            "schema": 1, "kind": "order", "id": encoded(&[1; 16]), "revision": 1,
            "scope": encoded(&[2; 16]), "generation": 1, "directory": "https://ca.example/d",
            "dialect": "mtc-09+tai-08", "observed_at": "1970-01-01T00:00:00Z",
            "parent_id": encoded(&[3; 16]), "parent_revision": 1, "intent": encoded(&[4; 16]),
            "creation_journal": encoded(&[6; 16]), "creation_attempt": encoded(&[5; 16]),
            "url": location.as_str(), "expected_names": ["leaf.test"],
            "requested_profile": "test", "selected_profile": "test", "mtc_algorithm": "ML-DSA-44",
            "mtc_formats": formats.accept().split(", ").collect::<Vec<_>>(),
            "status": "valid", "finalize": "https://ca.example/f", "authorizations": ["https://ca.example/a"],
            "expires": "2030-01-01T00:00:00Z", "certificate": certificate.as_str()
        });
        let order = OrderRecord::decode(
            &to_vec(&saved).unwrap(),
            version(1),
            &account,
            &order,
            &routing,
            &limits,
        )
        .unwrap();
        let parent = CertificateRecord::new(
            version(7),
            &order,
            &certificate,
            version(8).id(),
            at(0),
            &routing,
            &limits,
        )
        .unwrap();
        Self {
            limits,
            routing,
            account,
            order,
            parent,
        }
    }

    fn path(&self, id: u8, fields: PathRecordFields<'_>) -> PathRecord {
        PathRecord::new(
            version(id),
            &self.parent,
            fields,
            &self.routing,
            &self.limits,
        )
        .unwrap()
    }
}

#[path = "mtc_recovery/dialect.rs"]
mod dialect;

#[test]
fn optional_path_round_trip_pins_the_original_dialect_and_complete_relation_sequence() {
    let cx = Context::new(Formats::MtcStrict);
    assert_eq!(cx.account.dialect(), RecordDialect::Mtc09Tai08);
    let target = Target::parse("https://ca.example/optional?x=%2f", &cx.limits).unwrap();
    let fields = PathRecordFields {
        url: &target,
        source_attempt: observation(15),
        observed_at: at(1),
        relations: &[Relation::OptionalAlternate, Relation::Next],
        collection: version(9).id(),
    };
    let record = cx.path(17, fields);
    let bytes = record.encode().unwrap();
    let decode = |bytes, fields| {
        PathRecord::decode(
            bytes,
            version(17),
            &cx.parent,
            fields,
            &cx.routing,
            &cx.limits,
        )
    };
    let restored = decode(bytes.as_bytes(), fields).unwrap();
    assert_eq!(restored.dialect(), RecordDialect::Mtc09Tai08);
    assert_eq!(restored.url(), &target);
    assert_eq!(restored.relations(), fields.relations);
    let changed = PathRecordFields {
        relations: &[Relation::OptionalAlternate, Relation::Alternate],
        ..fields
    };
    assert!(decode(bytes.as_bytes(), changed).is_err());
    let mut doc: serde_json::Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
    doc["dialect"] = json!("classic");
    assert!(decode(&to_vec(&doc).unwrap(), fields).is_err());
}
