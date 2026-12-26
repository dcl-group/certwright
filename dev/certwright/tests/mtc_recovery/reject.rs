//! Change one authenticated input at a time (design §§8.2, 10.1 and 11.2).

use certwright::{
    CollectionCharge, Formats, MediaType, MtcSnapshot, MtcVisitOutcome, PendingSnapshot, Target,
};
use serde_json::{Value, json, to_vec};

use super::{Case, Context, at, encoded, observation, version};

#[test]
fn stale_missing_duplicated_or_substituted_rows_cannot_replace_the_latest_timer() {
    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        let bytes = cx.project(snapshot).unwrap().encode().unwrap();
        let reject = |bad: &MtcSnapshot<'_>| {
            assert!(cx.project(bad).is_err());
            assert!(cx.decode(bytes.as_bytes(), bad).is_err());
        };
        let row = snapshot.pending[0];
        let other = Target::parse("https://ca.example/pending?x=%2F", &cx.limits).unwrap();
        for changed in [
            PendingSnapshot {
                target: &other,
                ..row
            },
            PendingSnapshot {
                target: cx.parent.url(),
                ..row
            },
            PendingSnapshot {
                attempt: observation(11),
                ..row
            },
            PendingSnapshot {
                observed_at: at(11),
                ..row
            },
            PendingSnapshot {
                next_poll: None,
                ..row
            },
            PendingSnapshot {
                next_poll: Some(at(29)),
                ..row
            },
            PendingSnapshot {
                attempt: observation(32),
                observed_at: at(9),
                next_poll: Some(at(11)),
                ..row
            },
        ] {
            reject(&MtcSnapshot {
                pending: &[changed],
                ..*snapshot
            });
        }
        reject(&MtcSnapshot {
            pending: &[],
            ..*snapshot
        });
        reject(&MtcSnapshot {
            pending: &[row, row],
            ..*snapshot
        });
    });
}

#[test]
fn every_visit_requires_the_original_source_set_time_and_charge() {
    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        let bytes = cx.project(snapshot).unwrap().encode().unwrap();
        let reject = |bad: &MtcSnapshot<'_>| {
            assert!(cx.project(bad).is_err());
            assert!(cx.decode(bytes.as_bytes(), bad).is_err());
        };
        let row = snapshot.pending[0];
        reject(&MtcSnapshot {
            visits: &[],
            ..*snapshot
        });
        for index in 0..snapshot.visits.len() {
            let mut visits = snapshot.visits.to_vec();
            visits.remove(index);
            reject(&MtcSnapshot {
                visits: &visits,
                ..*snapshot
            });
        }
        for id in [10, 11, 32, 99] {
            let mut visits = snapshot.visits.to_vec();
            visits[1].attempt = observation(id);
            reject(&MtcSnapshot {
                visits: &visits,
                ..*snapshot
            });
        }
        for count in [0, 2, usize::MAX] {
            let mut visits = snapshot.visits.to_vec();
            visits[1].sources = count;
            reject(&MtcSnapshot {
                visits: &visits,
                ..*snapshot
            });
        }
        for (observed_at, next_poll, size) in [
            (at(9), Some(at(12)), 5),
            (at(12), Some(at(11)), 5),
            (at(60), None, 5),
            (at(12), Some(at(30)), 7),
        ] {
            let mut visits = snapshot.visits.to_vec();
            visits[1].outcome = MtcVisitOutcome::Pending {
                observed_at,
                next_poll,
                size,
            };
            let current = PendingSnapshot {
                observed_at,
                next_poll,
                ..row
            };
            reject(&MtcSnapshot {
                visits: &visits,
                pending: &[current],
                ..*snapshot
            });
        }
    });
}

#[test]
fn portable_poll_fields_cannot_drop_or_invent_advice() {
    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        let bytes = cx.project(snapshot).unwrap().encode().unwrap();
        let saved: Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
        let original = &saved["pending"][0];
        let reject = |bad: &Value| assert!(cx.decode(&to_vec(bad).unwrap(), snapshot).is_err());
        let mut bad = saved.clone();
        bad.as_object_mut().unwrap().remove("pending");
        reject(&bad);
        for pending in [
            json!([]),
            json!([original, original]),
            json!([null]),
            json!([{}]),
        ] {
            bad["pending"] = pending;
            reject(&bad);
        }
        for (key, value) in [
            ("target", json!(encoded(&[99; 32]))),
            ("attempt", json!(encoded(&[32; 16]))),
            ("next_poll", json!("1970-01-01T00:00:29Z")),
            ("next_poll", json!("1970-01-01T00:00:30+00:00")),
            ("next_poll", Value::Null),
            ("extra", json!(true)),
        ] {
            let mut changed = saved.clone();
            changed["pending"][0][key] = value;
            reject(&changed);
        }
        for key in ["target", "attempt", "next_poll"] {
            let mut changed = saved.clone();
            changed["pending"][0].as_object_mut().unwrap().remove(key);
            reject(&changed);
        }
    });
}

#[test]
fn exact_media_body_edges_operation_and_attempt_joins_survive_revalidation() {
    let cx = Context::new(Formats::MtcFlexible);
    cx.exercise(&Case::default(), |snapshot| {
        let bytes = cx.project(snapshot).unwrap().encode().unwrap();
        let reject = |bad: &MtcSnapshot<'_>| {
            assert!(cx.project(bad).is_err());
            assert!(cx.decode(bytes.as_bytes(), bad).is_err());
        };
        let mut bad = *snapshot;
        bad.paths.collection.formats = Formats::MtcStrict;
        reject(&bad);
        let mut bad = *snapshot;
        bad.paths.collection.body = None;
        reject(&bad);
        let strict = Context::new(Formats::MtcStrict);
        let mut operations = snapshot.paths.operations.to_vec();
        operations[1].binding.certificate = &strict.parent;
        let mut bad = *snapshot;
        bad.paths.operations = &operations;
        reject(&bad);
        let mut attempts = snapshot.paths.attempts.to_vec();
        attempts[3].selection.as_mut().unwrap().source = observation(30);
        let mut bad = *snapshot;
        bad.paths.attempts = &attempts;
        reject(&bad);
        let mut debits = snapshot.paths.collection.debits.to_vec();
        debits[3].charge = CollectionCharge::Settled(4);
        let mut bad = *snapshot;
        bad.paths.collection.debits = &debits;
        reject(&bad);
        let mut edited = snapshot.paths.alternates[0].body.1.to_vec();
        edited[40] ^= 1;
        for change in 0..9 {
            let mut rows = snapshot.paths.alternates.to_vec();
            match change {
                0 => rows[0].body.1 = &edited,
                1 => rows[0].body = rows[1].body,
                2 => rows[0].body.0 = version(99),
                3 => rows[0].receipt.advertised_by = Some(rows[0].artifact.fetch),
                4 => rows[0].receipt.head.media_type = MediaType::PemChain,
                5 => rows[0].receipt.original.digest = rows[1].artifact.digest,
                6 => rows[0].artifact.media_type = Formats::MtcFlexible.accept(),
                7 => rows[0].receipt.edges = &[],
                _ => rows.swap(0, 1),
            }
            let mut bad = *snapshot;
            bad.paths.alternates = &rows;
            reject(&bad);
        }
        assert!(cx.decode(bytes.as_bytes(), snapshot).is_ok());
    });
}
