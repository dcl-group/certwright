//! Independent v1 shape and hostile JSON checks (design §§10.1 and 14.2,
//! RFC 8259 §§4–7, RFC 4648 §5, RFC 8555 §7.4.2 and RFC 8288 §3).

use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AwsLcCrypto, CollectionRecord, Link, ObservationId, PathRecord, PathRecordFields,
    RecordVersion, Relation, ResumeError,
};
use serde_json::{Value, json};

use crate::records::version;

use super::{History, fields, scenario};

fn id(bytes: &[u8]) -> String {
    let mut buffer = [0; 22];
    Base64UrlUnpadded::encode(bytes, &mut buffer)
        .unwrap()
        .to_owned()
}

fn reference(version: RecordVersion) -> Value {
    json!({"id": id(version.id().as_bytes()), "revision": version.revision()})
}

#[test]
fn path_documents_preserve_exact_spellings_all_relations_and_the_advertising_attempt() {
    scenario(|case| {
        let path = &case.snapshot.paths[0];
        let scope = case.peer.client.scope();
        let actual = path.encode().unwrap();
        let expected = format!(
            concat!(
                r#"{{"schema":1,"kind":"path","id":"{}","revision":7,"#,
                r#""scope":"{}","generation":1,"directory":"{}","dialect":"classic","#,
                r#""observed_at":"2030-01-01T00:00:00Z","parent_id":"{}","parent_revision":4,"#,
                r#""url":"{}","source_attempt":"{}","relations":["alternate","up","acme-optional-alternate"],"#,
                r#""issuance":"{}","collection":"{}"}}"#
            ),
            id(version(100, 7).id().as_bytes()),
            id(scope.provider().as_bytes()),
            scope.directory().as_str(),
            id(case.parent.version().id().as_bytes()),
            case.peer.url(super::LEFT),
            id(case
                .snapshot
                .collection
                .artifact
                .unwrap()
                .fetch
                .attempt()
                .as_bytes()),
            id(case.parent.issuance().as_bytes()),
            id(case.version.id().as_bytes()),
        );
        assert!(actual.as_bytes() == expected.as_bytes());
        let decode = |bytes: &[u8], facts: PathRecordFields<'_>| {
            PathRecord::decode(
                bytes,
                path.version(),
                case.parent,
                facts,
                &case.peer.routes,
                case.limits(),
            )
        };
        let facts = fields(path);
        assert!(
            decode(format!(" {expected}\n").as_bytes(), facts)
                .unwrap()
                .encode()
                .unwrap()
                .as_bytes()
                == actual.as_bytes()
        );
        assert_eq!(
            path.source_attempt(),
            case.snapshot.collection.artifact.unwrap().fetch
        );
        assert_ne!(
            path.source_attempt(),
            case.snapshot.alternates[0].artifact.fetch
        );
        assert_eq!(path.parent(), case.parent.version());
        assert_eq!(
            path.relations(),
            &[
                Relation::Alternate,
                Relation::Up,
                Relation::OptionalAlternate
            ]
        );
        reject_path_members(case, actual.as_bytes());
        for invalid in [
            expected.replace(r#""schema":1"#, r#""schema":1,"sch\u0065ma":1"#),
            expected.replace(r#""revision":7"#, r#""revision":7.0"#),
            expected.replace(r#""revision":7"#, r#""revision":7e0"#),
            expected.replace(r#""revision":7"#, r#""revision":18446744073709551616"#),
        ] {
            assert!(decode(invalid.as_bytes(), facts).is_err());
        }
    });
}

fn reject_path_members(case: &History<'_>, bytes: &[u8]) {
    let path = &case.snapshot.paths[0];
    let reject = |altered: &Value| {
        assert!(
            PathRecord::decode(
                &serde_json::to_vec(altered).unwrap(),
                path.version(),
                case.parent,
                fields(path),
                &case.peer.routes,
                case.limits(),
            )
            .is_err()
        );
    };
    let doc: Value = serde_json::from_slice(bytes).unwrap();
    for key in doc.as_object().unwrap().keys() {
        let mut altered = doc.clone();
        altered.as_object_mut().unwrap().remove(key);
        reject(&altered);
        altered[key] = Value::Null;
        reject(&altered);
    }
    for (field, value) in [
        ("schema", json!(2)),
        ("kind", json!("certificate")),
        ("dialect", json!("mtc-09+tai-08")),
        ("generation", json!(2)),
        ("id", doc["parent_id"].clone()),
        ("revision", json!(8)),
        ("parent_revision", json!(3)),
        ("issuance", doc["collection"].clone()),
        ("url", json!(case.peer.url(super::RIGHT))),
        (
            "source_attempt",
            json!(id(case.snapshot.alternates[0]
                .artifact
                .fetch
                .attempt()
                .as_bytes())),
        ),
        ("relations", json!(["alternate"])),
        ("relations", json!(["alternate", "up", "up"])),
        (
            "relations",
            json!(["up", "alternate", "acme-optional-alternate"]),
        ),
        (
            "relations",
            json!(["ALTERNATE", "up", "acme-optional-alternate"]),
        ),
        (
            "relations",
            json!([
                "alternate",
                "next",
                "up",
                "acme-optional-alternate",
                "other"
            ]),
        ),
        ("observed_at", json!("2030-01-01T01:00:00+01:00")),
        ("observed_at", json!("2030-01-01T00:00:01Z")),
        ("formats", json!([super::MEDIA])),
    ] {
        let mut altered = doc.clone();
        altered[field] = value;
        reject(&altered);
    }
}

#[test]
fn inert_or_unbound_edges_cannot_be_projected_as_ordinary_references() {
    scenario(|case| {
        let path = &case.snapshot.paths[0];
        let facts = fields(path);
        let project = |version, fields| {
            PathRecord::new(
                version,
                case.parent,
                fields,
                &case.peer.routes,
                case.limits(),
            )
        };
        let id = path.version();
        for invalid in [
            PathRecordFields {
                url: case.parent.url(),
                ..facts
            },
            PathRecordFields {
                collection: case.parent.issuance(),
                ..facts
            },
            PathRecordFields {
                source_attempt: case.order.reference().intent().creation(),
                ..facts
            },
            PathRecordFields {
                source_attempt: case.order.observation().observed_by(),
                ..facts
            },
            PathRecordFields {
                source_attempt: ObservationId::new(
                    certwright::JournalId::new([238; 16]).unwrap(),
                    facts.source_attempt.attempt(),
                ),
                ..facts
            },
            PathRecordFields {
                relations: &[Relation::OptionalAlternate],
                ..facts
            },
            PathRecordFields {
                relations: &[],
                ..facts
            },
            PathRecordFields {
                relations: &[Relation::Alternate, Relation::Alternate],
                ..facts
            },
        ] {
            assert!(project(id, invalid).is_err());
        }
        for collision in [
            case.version,
            case.parent.version(),
            case.parent.parent(),
            version(90, 6),
        ] {
            assert_eq!(
                project(collision, facts).unwrap_err(),
                ResumeError::VersionMismatch
            );
        }
        let bytes = path.encode().unwrap();
        let later = facts
            .observed_at
            .checked_add(Duration::from_secs(1))
            .unwrap();
        assert!(
            PathRecord::decode(
                bytes.as_bytes(),
                id,
                case.parent,
                PathRecordFields {
                    observed_at: later,
                    ..facts
                },
                &case.peer.routes,
                case.limits()
            )
            .is_err()
        );
        for relations in [
            &[][..],
            &[Relation::Next, Relation::Next],
            &[Relation::Up; 5],
        ] {
            assert!(Link::from_stored(facts.url, relations).is_err());
        }
    });
}

fn reject_documents(case: &History<'_>, bytes: &[u8]) {
    let snapshot = &case.snapshot;
    let original: Value = serde_json::from_slice(bytes).unwrap();
    let reject = |doc: &Value| {
        assert!(
            case.decode(&serde_json::to_vec(doc).unwrap(), snapshot, case.limits())
                .is_err()
        );
    };
    for key in ["edges", "artifacts", "targets"] {
        let mut doc = original.clone();
        let first = doc[key][0].clone();
        let rows = doc[key].as_array_mut().unwrap();
        rows.swap(0, 1);
        reject(&doc);
        doc[key][0] = first.clone();
        reject(&doc);
        doc[key].as_array_mut().unwrap().pop();
        reject(&doc);
        if key != "targets" {
            for altered in [
                json!({"id":first["id"], "revision":0}),
                json!({"id":first["id"]}),
                json!({"id":first["id"], "revision":first["revision"], "unexpected":false}),
                json!({"id":first["id"], "revision":null}),
            ] {
                let mut doc = original.clone();
                doc[key][0] = altered;
                reject(&doc);
            }
        }
    }
    let mut doc = original;
    doc["pending"] = json!([{"target":doc["targets"][2], "attempt":"AQEBAQEBAQEBAQEBAQEBAQ"}]);
    reject(&doc);
    let primary_only = CollectionRecord::decode(
        bytes,
        case.version,
        case.parent,
        &snapshot.collection,
        &case.peer.routes,
        case.limits(),
        &AwsLcCrypto,
    );
    assert!(primary_only.is_err());
}

#[test]
fn collection_bytes_pin_ordered_complete_references_and_reject_pending_work() {
    scenario(|case| {
        let snapshot = &case.snapshot;
        let record = case.round_trip(snapshot);
        let bytes = record.encode().unwrap();
        let doc: Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
        let edges = snapshot
            .paths
            .iter()
            .map(|path| reference(path.version()))
            .collect::<Vec<_>>();
        let artifacts = std::iter::once(reference(snapshot.collection.artifact.unwrap().version))
            .chain(
                snapshot
                    .alternates
                    .iter()
                    .map(|entry| reference(entry.artifact.version)),
            )
            .collect::<Vec<_>>();
        assert_eq!(doc["edges"], Value::Array(edges));
        assert_eq!(doc["artifacts"], Value::Array(artifacts));
        assert_eq!(doc["pending"], json!([]));
        assert_eq!(doc["targets"].as_array().unwrap().len(), 5);
        let text = std::str::from_utf8(bytes.as_bytes()).unwrap();
        for absent in [
            "BEGIN CERTIFICATE",
            "acme-optional-alternate",
            super::MEDIA,
            super::LEFT,
            super::SHARED,
            super::RIGHT,
            super::FAILED,
            super::NEXT,
        ] {
            assert!(!text.contains(absent));
        }
        reject_documents(case, bytes.as_bytes());
    });
}
