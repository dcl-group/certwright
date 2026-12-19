//! An authenticated primary-only snapshot, including the complete nonce fallback (design §10.1).
//! Compare protected rows and the original PEM outside the portable JSON document.

use std::{time::Duration, time::SystemTime};

use certwright::{
    AccountReference, AwsLcCrypto, CertificateRecord, CollectionCharge, CollectionDebit,
    CollectionDispatch, CollectionRecord, CollectionSnapshot, Crypto, Digest, Evidence, Formats,
    Limits, MediaType, Method, ObservationId, PrimaryArtifact, PrimaryReceipt, Purpose, RecordId,
    RecordVersion, ResumeError,
};
use certwright_mock::Step;
use serde_json::{Value, json};

use super::{
    Peer, Reply, both,
    download::{fetch, grant, issued, step},
    head,
    peer::{NONCE, masked},
    pki::{chain, leaf, pem},
    records::version,
};

#[path = "collection/history.rs"]
mod history;

struct Checkpoint<'a> {
    peer: &'a Peer,
    parent: CertificateRecord,
    version: RecordVersion,
    snapshot: CollectionSnapshot<'a>,
    now: SystemTime,
}

impl Checkpoint<'_> {
    fn project(
        &self,
        snapshot: &CollectionSnapshot<'_>,
        limits: &Limits,
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::new(
            self.version,
            &self.parent,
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
        snapshot: &CollectionSnapshot<'_>,
        limits: &Limits,
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::decode(
            bytes,
            self.version,
            &self.parent,
            snapshot,
            &self.peer.routes,
            limits,
            &AwsLcCrypto,
        )
    }
}

// RFC 8555 §7.2 and RFC 9110 §8.6. A fallback GET 204 has no Content-Length, even zero.
fn fallback(p: &Peer) {
    p.queue(
        p.step("HEAD", NONCE, &Reply::json(405, ""))
            .expect_body(&[])
            .unwrap(),
    );
    let fields = b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nReplay-Nonce: BQ\r\n\r\n";
    p.queue(
        Step::new("GET", &p.server.authority(), NONCE, fields, &[])
            .unwrap()
            .timeout(Duration::from_secs(30))
            .unwrap()
            .expect_sni("localhost")
            .unwrap()
            .expect_body(&[])
            .unwrap()
            .issue_nonce("BQ")
            .unwrap(),
    );
}

fn dispatches<'a>(
    evidence: &'a Evidence,
    account: &'a AccountReference,
    certificate: RecordVersion,
    collection: RecordId,
    receipt: Option<PrimaryReceipt>,
) -> impl Iterator<Item = CollectionDispatch<'a>> + 'a {
    let journal = evidence.journal.unwrap();
    evidence.attempts.iter().map(move |attempt| {
        assert!(attempt.dispatched() && attempt.settled);
        CollectionDispatch {
            id: ObservationId::new(journal, attempt.id),
            operation: evidence.operation,
            attempt_limit: 4,
            account,
            certificate,
            collection,
            method: attempt.method,
            purpose: attempt.purpose,
            target: head(attempt).target(),
            reserved: attempt.body_grant.unwrap(),
            charge: CollectionCharge::Settled(attempt.body_bytes.unwrap()),
            primary: attempt.issuance.primary().map(|_| receipt.unwrap()),
        }
    })
}

fn scenario(test: impl Fn(&Checkpoint<'_>)) {
    both(10, &[3, 5, 7], |p, account| {
        let key = leaf();
        let order = issued(p, account, &key);
        let source = order.certificate().unwrap();
        let certs = chain(&key);
        let original = [pem(&certs[0]), pem(&certs[1])].concat();
        let budget = grant(p, original.len(), 3);
        let parent = CertificateRecord::from_reference(
            version(95, 4),
            &p.project(&order),
            source,
            budget.issuance(),
            &p.routes,
            p.client.limits(),
        )
        .unwrap();
        fallback(p);
        p.queue(step(
            p,
            "BQ",
            &Reply::json(200, &original).media("application/pem-certificate-chain"),
        ));
        let result = fetch(p, account, source, &budget).unwrap();
        let [post, head_row, get] = &result.evidence.attempts[..] else {
            panic!("expected three HTTP dispatches")
        };
        assert_eq!(
            (post.status, head_row.status, get.status),
            (Some(200), Some(405), Some(204))
        );
        assert_eq!(
            (head_row.body_grant, get.body_grant, post.body_grant),
            (Some(0), Some(original.len()), Some(original.len()))
        );
        let nonce = head(get).target();
        let primary = &result.value;
        let (row, receipt) = PrimaryArtifact::from_primary(
            version(96, 7),
            &parent,
            version(97, 3),
            primary,
            &AwsLcCrypto,
        )
        .unwrap();
        let journal = result.evidence.journal.unwrap();
        let mut attempts = dispatches(
            &result.evidence,
            order.reference().intent().account(),
            parent.version(),
            budget.collection(),
            Some(receipt),
        )
        .collect::<Vec<_>>();
        attempts.sort_by_key(|r| r.id.attempt());
        let debits = debits(&attempts);
        let snapshot = CollectionSnapshot {
            budget,
            formats: Formats::PemChain,
            ledger: version(98, 14),
            journal,
            nonce: Some(nonce),
            attempts: &attempts,
            debits: &debits,
            artifact: Some(row),
            body: Some((row.body, original.as_bytes())),
        };
        let checkpoint = Checkpoint {
            peer: p,
            parent,
            version: RecordVersion::new(budget.collection(), 3),
            snapshot,
            now: row.observed_at,
        };
        check_snapshot(&checkpoint, primary);
        test(&checkpoint);
        check_snapshot(&checkpoint, primary);
    });
}
fn check_snapshot(checkpoint: &Checkpoint<'_>, primary: &certwright::Primary) {
    let p = checkpoint.peer;
    let snapshot = checkpoint.snapshot;
    let budget = snapshot.budget;
    let row = snapshot.artifact.unwrap();
    let record = checkpoint.project(&snapshot, p.client.limits()).unwrap();
    let encoded = record.encode().unwrap();
    let saved = checkpoint
        .decode(encoded.as_bytes(), &snapshot, p.client.limits())
        .unwrap();
    assert_eq!(saved.attempts_used(), budget.attempt_limit());
    assert_eq!(saved.target(), Some(row.target));
    assert_eq!(saved.spent_bytes(), primary.pem().len());
    assert_eq!(saved.reserved_bytes(), 0);
    assert!(
        saved
            .primary()
            .unwrap()
            .certificates()
            .eq(primary.certificates())
    );
    assert!(saved.primary().unwrap().artifact().acceptance.is_none());
    assert_eq!(saved.encode().unwrap().as_bytes(), encoded.as_bytes());
    masked(&snapshot);
    masked(&saved);
}
fn debits(rows: &[CollectionDispatch<'_>]) -> Vec<CollectionDebit> {
    rows.iter()
        .map(|row| CollectionDebit {
            attempt: row.id.attempt(),
            collection: row.collection,
            target: AwsLcCrypto.sha256(row.target.as_str().as_bytes()).unwrap(),
            reserved: row.reserved,
            charge: row.charge,
        })
        .collect()
}

// The root has 22 members. Include the root, one target and the artifact object with two fields.
#[test]
fn the_portable_collection_pins_its_grant_targets_and_reference_revisions() {
    scenario(|c| {
        let snapshot = &c.snapshot;
        let limits = c.peer.client.limits();
        let bytes = c.project(snapshot, limits).unwrap().encode().unwrap();
        let original: Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
        let root = original.as_object().unwrap();
        assert_eq!(root.len(), 22);
        let key_bytes = root.keys().map(String::len).sum::<usize>() + "idrevision".len();
        let exact = limits
            .clone()
            .with_json_members(22)
            .unwrap()
            .with_json_depth(3)
            .unwrap()
            .with_json_values(27)
            .unwrap()
            .with_json_total_key_bytes(key_bytes)
            .unwrap()
            .with_resume_bytes(bytes.as_bytes().len())
            .unwrap();
        c.project(snapshot, &exact).unwrap();
        c.decode(bytes.as_bytes(), snapshot, &exact).unwrap();
        for lower in [
            exact.clone().with_json_depth(2).unwrap(),
            exact.clone().with_json_members(21).unwrap(),
            exact.clone().with_json_values(26).unwrap(),
            exact
                .clone()
                .with_json_total_key_bytes(key_bytes - 1)
                .unwrap(),
            exact
                .clone()
                .with_resume_bytes(bytes.as_bytes().len() - 1)
                .unwrap(),
            exact
                .clone()
                .with_collection_bytes(snapshot.budget.byte_limit() - 1)
                .unwrap(),
        ] {
            assert!(c.project(snapshot, &lower).is_err());
            assert!(c.decode(bytes.as_bytes(), snapshot, &lower).is_err());
        }
        let body = std::str::from_utf8(bytes.as_bytes()).unwrap();
        // The confidential directory URL is a required scope field. Individual resource URLs stay outside.
        for absent in [
            "CERTIFICATE",
            super::CERTIFICATE,
            super::ORDER,
            super::ACCOUNT,
            "application/",
            "Replay-Nonce",
        ] {
            assert!(!body.contains(absent));
        }
        for (field, changed) in [
            ("issuance", original["id"].clone()),
            ("expires", json!("2030-01-02T00:00:00Z")),
            ("byte_limit", json!(snapshot.budget.byte_limit() + 1)),
            ("path_limit", json!(2)),
            ("attempt_limit", json!(4)),
            ("targets", json!([])),
            (
                "targets",
                json!([original["targets"][0], original["targets"][0]]),
            ),
            ("artifacts", json!([])),
            (
                "artifacts",
                json!([{"id":original["artifacts"][0]["id"],"revision":8}]),
            ),
            (
                "artifacts",
                json!([{"id":original["artifacts"][0]["id"],"revision":7,"extra":false}]),
            ),
            ("edges", json!([{"id":original["id"],"revision":1}])),
            ("pending", json!([{}])),
            ("ledger", original["parent_id"].clone()),
            ("ledger_revision", json!(13)),
        ] {
            let mut altered = original.clone();
            altered[field] = changed;
            assert!(
                c.decode(&serde_json::to_vec(&altered).unwrap(), snapshot, limits)
                    .is_err(),
                "{field}"
            );
        }
        for field in root.keys() {
            let mut altered = original.clone();
            altered.as_object_mut().unwrap().remove(field);
            assert!(
                c.decode(&serde_json::to_vec(&altered).unwrap(), snapshot, limits)
                    .is_err(),
                "{field}"
            );
        }
    });
}

// Design §10.1. A measured settlement is one piece of evidence. A row is required in
// both tables. Joining by the target alone would collapse the HEAD/GET pair.
#[test]
fn the_two_dispatch_sets_must_agree_in_both_directions_and_fit_every_grant() {
    scenario(|c| {
        let limits = c.peer.client.limits();
        let base = c.snapshot;
        let denied = |input: CollectionSnapshot<'_>| assert!(c.project(&input, limits).is_err());
        for i in 0..base.attempts.len() {
            let mut rows = base.attempts.to_vec();
            rows.remove(i);
            denied(CollectionSnapshot {
                attempts: &rows,
                ..base
            });
            let mut ledger = base.debits.to_vec();
            ledger.remove(i);
            denied(CollectionSnapshot {
                debits: &ledger,
                ..base
            });
        }
        let mut debit = base.debits.to_vec();
        debit.swap(0, 1);
        denied(CollectionSnapshot {
            debits: &debit,
            ..base
        });
        let mut debit = base.debits.to_vec();
        debit[0].target = Digest::new([1; 32]);
        denied(CollectionSnapshot {
            debits: &debit,
            ..base
        });
        let mut debit = base.debits.to_vec();
        debit[0].charge = CollectionCharge::Reserved;
        denied(CollectionSnapshot {
            debits: &debit,
            ..base
        });
        let mut rows = base.attempts.to_vec();
        rows[0] = rows[1];
        denied(CollectionSnapshot {
            attempts: &rows,
            debits: &debits(&rows),
            ..base
        });
        denied(CollectionSnapshot {
            nonce: None,
            ..base
        });
        denied(CollectionSnapshot {
            formats: Formats::LocalPebble,
            ..base
        });
        denied(CollectionSnapshot {
            journal: certwright::JournalId::new([81; 16]).unwrap(),
            ..base
        });
    });
}

#[test]
fn the_ledger_cannot_reclassify_a_method_or_increase_the_approved_credit() {
    scenario(|c| {
        let limits = c.peer.client.limits();
        let base = c.snapshot;
        let denied = |input: CollectionSnapshot<'_>| assert!(c.project(&input, limits).is_err());
        for i in 0..base.attempts.len() {
            let row = base.attempts[i];
            let mut rows = base.attempts.to_vec();
            for wrong in [
                CollectionDispatch {
                    attempt_limit: 2,
                    ..row
                },
                CollectionDispatch {
                    certificate: version(95, 3),
                    ..row
                },
                CollectionDispatch {
                    collection: version(41, 1).id(),
                    ..row
                },
                CollectionDispatch {
                    purpose: Purpose::Directory,
                    ..row
                },
                CollectionDispatch {
                    method: if row.method == Method::Post {
                        Method::Get
                    } else {
                        Method::Post
                    },
                    ..row
                },
                CollectionDispatch {
                    target: if row.method == Method::Post {
                        base.nonce.unwrap()
                    } else {
                        c.parent.url()
                    },
                    ..row
                },
                CollectionDispatch {
                    charge: CollectionCharge::Settled(row.reserved + 1),
                    ..row
                },
                CollectionDispatch {
                    reserved: row.reserved + 1,
                    ..row
                },
            ] {
                rows[i] = wrong;
                denied(CollectionSnapshot {
                    attempts: &rows,
                    debits: &debits(&rows),
                    ..base
                });
            }
        }
        let mut rows = base.attempts.to_vec();
        for row in &mut rows {
            row.attempt_limit = 2;
        }
        denied(CollectionSnapshot {
            attempts: &rows,
            ..base
        });
        let nonce = rows
            .iter_mut()
            .find(|row| row.method == Method::Get)
            .unwrap();
        nonce.charge = CollectionCharge::Settled(1);
        for row in &mut rows {
            row.attempt_limit = 3;
        }
        denied(CollectionSnapshot {
            attempts: &rows,
            debits: &debits(&rows),
            ..base
        });
    });
}

#[test]
fn holds_and_forfeitures_preserve_the_http_debit_without_inventing_a_certificate() {
    scenario(|c| {
        let base = c.snapshot;
        let limits = c.peer.client.limits();
        let grant = base.budget.byte_limit();
        let project = |rows: &[CollectionDispatch<'_>]| {
            let input = CollectionSnapshot {
                attempts: rows,
                debits: &debits(rows),
                artifact: None,
                body: None,
                ..base
            };
            let record = c.project(&input, limits).unwrap();
            let bytes = record.encode().unwrap();
            let roundtrip = c.decode(bytes.as_bytes(), &input, limits).unwrap();
            assert!(roundtrip.primary().is_none());
            roundtrip
        };
        let empty = project(&[]);
        assert!(empty.target().is_none());
        assert_eq!(empty.attempts_used(), 0);
        let mut rows = base.attempts.to_vec();
        rows.retain(|row| row.method != Method::Post);
        let nonce_only = project(&rows);
        assert!(nonce_only.target().is_none());
        assert_eq!(nonce_only.attempts_used(), 2);
        let mut pending = *base
            .attempts
            .iter()
            .find(|row| row.method == Method::Post)
            .unwrap();
        pending.primary = None;
        for (charge, held, spent, open) in [
            (CollectionCharge::Reserved, grant, 0, 1),
            (CollectionCharge::Forfeited, 0, grant, 0),
            (CollectionCharge::Settled(1), 0, 1, 0),
        ] {
            pending.charge = charge;
            let record = project(&[pending]);
            assert_eq!(record.attempts_used(), 1);
            assert_eq!(record.target(), Some(base.artifact.unwrap().target));
            assert_eq!(
                (
                    record.reserved_bytes(),
                    record.spent_bytes(),
                    record.outstanding()
                ),
                (held, spent, open)
            );
        }
    });
}

#[test]
fn only_the_committed_representation_may_supply_a_historical_primary() {
    scenario(|c| {
        let base = c.snapshot;
        let limits = c.peer.client.limits();
        let row = base.artifact.unwrap();
        let bytes = c.project(&base, limits).unwrap().encode().unwrap();
        let denied = |snapshot: CollectionSnapshot<'_>| {
            assert!(c.decode(bytes.as_bytes(), &snapshot, limits).is_err());
        };
        let (blob, pem) = base.body.unwrap();
        let changed = version(99, 2);
        let zero = Digest::new([0; 32]);
        for wrong in [
            PrimaryArtifact {
                version: changed,
                ..row
            },
            PrimaryArtifact {
                certificate: changed,
                ..row
            },
            PrimaryArtifact {
                issuance: changed.id(),
                ..row
            },
            PrimaryArtifact {
                collection: changed.id(),
                ..row
            },
            PrimaryArtifact {
                fetch: ObservationId::new(
                    row.fetch.journal(),
                    certwright::AttemptId::new([99; 16]).unwrap(),
                ),
                ..row
            },
            PrimaryArtifact {
                target: zero,
                ..row
            },
            PrimaryArtifact {
                observed_at: SystemTime::UNIX_EPOCH,
                ..row
            },
            PrimaryArtifact {
                media_type: "application/pem-certificate-chain; charset=utf-8",
                ..row
            },
            PrimaryArtifact {
                size: pem.len() - 1,
                ..row
            },
            PrimaryArtifact {
                digest: zero,
                ..row
            },
            PrimaryArtifact {
                body: changed,
                ..row
            },
            PrimaryArtifact {
                acceptance: Some(blob),
                ..row
            },
        ] {
            denied(CollectionSnapshot {
                artifact: Some(wrong),
                ..base
            });
        }
        denied(CollectionSnapshot {
            artifact: None,
            ..base
        });
        denied(CollectionSnapshot { body: None, ..base });
        denied(CollectionSnapshot {
            body: Some((changed, pem)),
            ..base
        });
    });
}

#[test]
fn media_receipt_body_and_decision_are_independent_inputs() {
    scenario(|c| {
        let base = c.snapshot;
        let limits = c.peer.client.limits();
        let row = base.artifact.unwrap();
        let bytes = c.project(&base, limits).unwrap().encode().unwrap();
        let denied = |snapshot: CollectionSnapshot<'_>| {
            assert!(c.decode(bytes.as_bytes(), &snapshot, limits).is_err());
        };
        let (blob, pem) = base.body.unwrap();
        let changed = version(99, 2);
        let mut changed_body = pem.to_vec();
        changed_body[0] = b'?';
        denied(CollectionSnapshot {
            body: Some((blob, &changed_body)),
            ..base
        });
        let index = base
            .attempts
            .iter()
            .position(|row| row.primary.is_some())
            .unwrap();
        let receipt = base.attempts[index].primary.unwrap();
        let mut rows = base.attempts.to_vec();
        for replacement in [
            None,
            Some(certwright::PrimaryReceipt {
                status: 202,
                ..receipt
            }),
            Some(certwright::PrimaryReceipt {
                artifact: changed,
                ..receipt
            }),
            Some(certwright::PrimaryReceipt {
                media_type: MediaType::PebblePemChain,
                ..receipt
            }),
        ] {
            rows[index].primary = replacement;
            denied(CollectionSnapshot {
                attempts: &rows,
                ..base
            });
        }
        // Even a consistent local digest does not replace the strict PEM and DER parsers.
        let digest = AwsLcCrypto.sha256(&changed_body).unwrap();
        rows[index].primary = Some(certwright::PrimaryReceipt { digest, ..receipt });
        denied(CollectionSnapshot {
            attempts: &rows,
            artifact: Some(PrimaryArtifact { digest, ..row }),
            body: Some((blob, &changed_body)),
            ..base
        });
        let accepted = CollectionSnapshot {
            artifact: Some(PrimaryArtifact {
                acceptance: Some(changed),
                ..row
            }),
            ..base
        };
        let past = c.decode(bytes.as_bytes(), &accepted, limits).unwrap();
        assert_eq!(past.primary().unwrap().artifact().acceptance, Some(changed));
        assert_eq!(past.spent_bytes(), pem.len());
    });
}

// Design §§5.2 and 10.1. A larger collection grant never expands the per-operation POST
// ceiling. The host independently verifies the authenticated rejection and successor links.
#[test]
fn the_operation_post_cap_and_collection_attempt_grant_survive_independently() {
    scenario(|c| {
        let base = c.snapshot;
        let limits = c.peer.client.limits();
        let post = base
            .attempts
            .iter()
            .find(|row| row.method == Method::Post)
            .unwrap();
        let rows = (1_u8..=7)
            .map(|id| CollectionDispatch {
                id: ObservationId::new(base.journal, certwright::AttemptId::new([id; 16]).unwrap()),
                attempt_limit: 7,
                charge: CollectionCharge::Settled(0),
                primary: None,
                ..*post
            })
            .collect::<Vec<_>>();
        let check = |attempts, rows: &[CollectionDispatch<'_>]| {
            let input = CollectionSnapshot {
                budget: grant(c.peer, base.budget.byte_limit(), attempts),
                attempts: rows,
                debits: &debits(rows),
                artifact: None,
                body: None,
                ..base
            };
            c.project(&input, limits)
        };
        let within = check(6, &rows[..6]).unwrap();
        assert_eq!(within.attempts_used(), 6);
        assert!(within.target().is_some() && within.primary().is_none());
        assert_eq!(check(7, &rows).unwrap_err(), ResumeError::InvalidRecord);
        assert_eq!(
            check(5, &rows[..6]).unwrap_err(),
            ResumeError::LimitExceeded
        );
        let mut separate = rows;
        separate[6].operation = certwright::OperationId::new([99; 16]).unwrap();
        let extended = check(7, &separate).unwrap();
        assert_eq!(extended.target(), within.target());
        assert_eq!(extended.attempts_used(), 7);
    });
}

// Design §10.1. Agreement between the debit and the dispatch cannot move a
// collection to another journal while retaining the original order creation.
#[test]
fn the_ledger_namespace_must_match_the_creation_even_with_matching_dispatches() {
    scenario(|c| {
        let limits = c.peer.client.limits();
        let base = c.snapshot;
        let mut row = *base
            .attempts
            .iter()
            .find(|r| r.method == Method::Post)
            .unwrap();
        row.primary = None;
        row.charge = CollectionCharge::Settled(1);
        let check = |dispatch: CollectionDispatch<'_>| {
            let input = CollectionSnapshot {
                journal: dispatch.id.journal(),
                attempts: &[dispatch],
                debits: &debits(&[dispatch]),
                body: None,
                artifact: None,
                ..base
            };
            c.project(&input, limits)
        };
        assert_eq!(check(row).unwrap().attempts_used(), 1);
        row.id = ObservationId::new(
            certwright::JournalId::new([81; 16]).unwrap(),
            row.id.attempt(),
        );
        assert_ne!(row.id.journal(), base.journal);
        assert_eq!(check(row).unwrap_err(), ResumeError::BindingMismatch);
    });
}
