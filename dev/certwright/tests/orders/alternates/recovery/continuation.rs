//! Reproject under a new certificate after a fresh account and order read, then
//! continue on a different client. RFC 8555 §§6.3 and 7.4.2, design §§8 and 10.1.
//! Only the synthetic journal in this test claims durable acknowledgments.

use std::{future::ready, sync::atomic::Ordering::Relaxed, time::Duration};

use certwright::{
    Account, AccountKey, AccountSnapshot, AdapterError, AdapterResult, Alternate,
    AlternateArtifact, AwsLcCrypto, CertificateRecord, CollectionCharge, CollectionRecord,
    CollectionSnapshot, DirectorySnapshot, FailureKind, Formats, Link, LocationStatus, Observed,
    OperationContext, OrderRecord, OrderSnapshot, PathReceipt, PathRecord, PathRef, PathSnapshot,
    RecordVersion, RetryStatus, Signature, Signer, Target,
};

use crate::{
    ACCOUNT, ORDER, Peer, Reply,
    peer::{NONCE, NOW},
    records::version,
};

use super::super::{LEFT, MEDIA, SHARED, queue};
use super::{History, Journal, NEXT, debits, fields, run};

#[path = "continuation/journal.rs"]
mod journal;

use journal::{Host, restart};

struct Preflight<'a>(&'a AccountKey);

impl Signer for Preflight<'_> {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(self.0)
    }

    fn sign(&self, _: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

fn op<'a>(p: &'a Peer, client: &Host<'_>) -> OperationContext<'a> {
    let mut op = p.op();
    op.deadline = client.deadline_after(Duration::from_secs(30)).unwrap();
    op
}

fn read(
    case: &History<'_>,
    client: &Host<'_>,
) -> (DirectorySnapshot, AccountSnapshot, OrderSnapshot) {
    let p = case.peer;
    let reference = case.order.reference();
    let local = client
        .resume_account(
            &op(p, client),
            &Preflight(p.account_key()),
            reference.intent().account(),
        )
        .unwrap();
    let known = p.client.cached_directory().unwrap().unwrap();
    let data = known.data();
    let json = format!(
        r#"{{"newNonce":"{}","newAccount":"{}","newOrder":"{}"}}"#,
        data.new_nonce().as_str(),
        data.new_account().as_str(),
        data.new_order().as_str(),
    );
    let url = client.scope().directory();
    p.queue(p.step("GET", url.target().origin_form(), &Reply::json(200, &json)));
    let directory = p
        .runtime
        .block_on(client.directory(&op(p, client), url))
        .unwrap()
        .value;
    let identity = p.identity(&directory);
    p.nonce("Cg");
    p.queue(p.kid(
        ACCOUNT,
        "Cg",
        "",
        &Reply::json(200, r#"{"status":"valid"}"#).nonce("Cw"),
    ));
    let account = p
        .runtime
        .block_on(client.read_account(&op(p, client), &Account::new(&identity, &local.value)))
        .unwrap()
        .value;
    let active = Account::new(&identity, account.usable().unwrap());
    p.queue(p.kid(
        ORDER,
        "Cw",
        "",
        &Reply::json(200, &p.order("valid", "")).nonce("DA"),
    ));
    let order = p
        .runtime
        .block_on(client.read_order(&op(p, client), &active, reference))
        .unwrap()
        .value;
    (directory, account, order)
}

fn next(old: RecordVersion) -> RecordVersion {
    RecordVersion::new(old.id(), old.revision().checked_add(1).unwrap())
}

// Explicitly revalidate every current child and reverse join, leaving the original
// operation parents, selected revisions, source receipts, blobs and debits untouched.
fn revalidate(
    case: &History<'_>,
    account: &AccountSnapshot,
    fresh: &OrderSnapshot,
    test: impl FnOnce(&History<'_>),
) {
    let routes = &case.peer.routes;
    let limits = case.limits();
    let user = account.record(version(90, 6), routes, limits).unwrap();
    let order = OrderRecord::from_observation(
        next(case.parent.parent()),
        &user,
        fresh.observation(),
        routes,
        limits,
    )
    .unwrap();
    let parent = CertificateRecord::from_reference(
        next(case.parent.version()),
        &order,
        fresh.certificate().unwrap(),
        case.parent.issuance(),
        routes,
        limits,
    )
    .unwrap();
    let s = &case.snapshot;
    let paths = s
        .paths
        .iter()
        .map(|old| {
            let path =
                PathRecord::new(next(old.version()), &parent, fields(old), routes, limits).unwrap();
            let body = path.encode().unwrap();
            PathRecord::decode(
                body.as_bytes(),
                path.version(),
                &parent,
                fields(old),
                routes,
                limits,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut dispatches = s.collection.attempts.to_vec();
    for row in &mut dispatches {
        if let Some(ref mut receipt) = row.primary {
            receipt.artifact = next(receipt.artifact);
        }
    }
    let mut attempts = s.attempts.to_vec();
    for row in &mut attempts {
        if let Some(ref mut receipt) = row.alternate {
            receipt.artifact = next(receipt.artifact);
        }
    }
    let mut primary = s.collection.artifact.unwrap();
    primary.version = next(primary.version);
    primary.certificate = parent.version();
    let mut alternates = s.alternates.to_vec();
    for row in &mut alternates {
        row.artifact.version = next(row.artifact.version);
        row.artifact.certificate = parent.version();
    }
    let changed = PathSnapshot {
        collection: CollectionSnapshot {
            attempts: &dispatches,
            artifact: Some(primary),
            ..s.collection
        },
        attempts: &attempts,
        paths: &paths,
        alternates: &alternates,
        ..*s
    };
    let renewed = History {
        peer: case.peer,
        order: fresh,
        parent: &parent,
        version: next(case.version),
        snapshot: changed,
        now: fresh.observation().observed_at(),
    };
    renewed.reject(&PathSnapshot {
        paths: s.paths,
        ..changed
    });
    renewed.reject(&PathSnapshot {
        attempts: s.attempts,
        ..changed
    });
    renewed.reject(&PathSnapshot {
        alternates: s.alternates,
        ..changed
    });
    let mut stale = s.operations.to_vec();
    stale[0].binding.certificate = &parent;
    renewed.reject(&PathSnapshot {
        operations: &stale,
        ..changed
    });
    test(&renewed);
}

fn commit(case: &History<'_>, result: &Observed<Alternate>, via: &PathRef) -> CollectionRecord {
    let s = &case.snapshot;
    let item = &result.value;
    let (publication, receipt) = PathReceipt::from_alternate(
        version(180, 1),
        case.parent,
        version(181, 1),
        item,
        &[],
        &AwsLcCrypto,
    )
    .unwrap();
    let mut alternates = s.alternates.to_vec();
    let artifact = publication.original;
    alternates.push(AlternateArtifact {
        artifact,
        body: (artifact.body, item.pem()),
        receipt: publication,
    });
    let mut log = Journal {
        account: case.order.reference().intent().account(),
        operations: s.operations.to_vec(),
        attempts: s
            .collection
            .attempts
            .iter()
            .copied()
            .zip(s.attempts.iter().copied())
            .collect(),
    };
    let nonce = Target::parse(&case.peer.url(NONCE), case.limits()).unwrap();
    log.record(
        case.parent,
        s.collection.budget,
        &nonce,
        &result.evidence,
        Some((&s.paths[7], via)),
        Some(receipt),
    );
    log.attempts.sort_by_key(|(row, _)| row.id);
    log.operations.sort_by_key(|op| op.binding.operation);
    let (dispatches, attempts): (Vec<_>, Vec<_>) = log.attempts.into_iter().unzip();
    let updated = PathSnapshot {
        collection: CollectionSnapshot {
            ledger: next(s.collection.ledger),
            attempts: &dispatches,
            debits: &debits(&dispatches),
            ..s.collection
        },
        operations: &log.operations,
        attempts: &attempts,
        alternates: &alternates,
        ..*s
    };
    let snapshot = History {
        version: next(case.version),
        snapshot: updated,
        ..*case
    };
    snapshot.round_trip(&snapshot.snapshot)
}

fn continue_once(
    case: &History<'_>,
    client: &Host<'_>,
    directory: &DirectorySnapshot,
    account: &AccountSnapshot,
    current: &CollectionRecord,
    paths: &[PathRef],
) {
    let p = case.peer;
    let shared = match paths {
        [failed, rest @ ..] if current.outstanding() == 0 => {
            assert_eq!(failed.url(), current.paths()[4].url());
            rest
        }
        rest => rest,
    };
    let [other, selected] = shared else {
        panic!("two shared permissions")
    };
    assert_eq!(selected.url(), other.url());
    assert_eq!(selected.url(), current.paths()[7].url());
    assert_eq!(selected.incoming_sources().unwrap().len(), 2);
    assert_eq!(
        selected.source_metadata().info().location_status(),
        LocationStatus::Unavailable
    );
    assert_eq!(
        selected.source_metadata().advice().status(),
        RetryStatus::Unavailable
    );
    assert_eq!(selected.source_metadata().info().link_count(), 3);
    assert_eq!(selected.source_metadata().info().links().len(), 3);
    let identity = p.identity(directory);
    let active = Account::new(&identity, account.usable().unwrap());
    let fetch = |path| {
        p.runtime.block_on(client.download_alternate(
            &op(p, client),
            &active,
            path,
            &Formats::PemChain,
            current.budget(),
        ))
    };
    let bytes = std::str::from_utf8(current.alternates()[1].pem()).unwrap();
    // Both destinations are ancestors in the restored graph. Neither can be granted.
    let links = format!("<{LEFT}>; rel=alternate, <{SHARED}>; rel=alternate");
    queue(
        p,
        NEXT,
        "DA",
        &Reply::json(200, bytes)
            .media(MEDIA)
            .nonce("DQ")
            .field("Link", &links),
    );
    let observed = fetch(selected).unwrap();
    assert_eq!(observed.evidence.attempts.len(), 1);
    let grant = observed.evidence.attempts[0].body_grant.unwrap();
    let peak = current
        .spent_bytes()
        .checked_add(current.reserved_bytes())
        .and_then(|total| total.checked_add(grant))
        .unwrap();
    assert_eq!(peak, current.budget().byte_limit());
    assert!(observed.value.paths().is_empty());
    assert_eq!(
        other.fetched_by().unwrap(),
        Some(observed.value.observed_by())
    );
    let before = p.signatures();
    assert_eq!(fetch(other).unwrap_err().kind, FailureKind::PolicyDenied);
    let next = commit(case, &observed, selected);
    assert_eq!(
        next.spent_bytes(),
        current.spent_bytes().checked_add(bytes.len()).unwrap()
    );
    assert_eq!(next.targets().len(), 6);
    assert_eq!(next.attempts_used(), 7);
    assert_eq!(next.alternates().len(), 4);
    assert_eq!(next.reserved_bytes(), current.reserved_bytes());
    assert_eq!(next.outstanding(), current.outstanding());
    let remaining = client
        .resume_paths(account, case.order.certificate().unwrap(), &next)
        .unwrap();
    if current.outstanding() == 0 {
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].url(), current.paths()[4].url());
    } else {
        assert!(remaining.is_empty());
    }
    assert_eq!(p.signatures(), before);
}

// Discard all live source handles. Rebuild the protected resource links using only
// the stored exact URLs and relation values. The client must still require live reads.
fn reconstruct(case: &History<'_>, test: impl FnOnce(&History<'_>)) {
    let s = &case.snapshot;
    let all = s
        .primary
        .iter()
        .chain(s.alternates.iter().map(|row| &row.receipt));
    let lists = all
        .map(|receipt| {
            receipt
                .head
                .links
                .iter()
                .map(|link| {
                    let target = Target::parse(link.target(), case.limits()).unwrap();
                    Link::from_stored(&target, link.relations()).unwrap()
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let mut primary = s.primary.unwrap();
    primary.head.links = &lists[0];
    let mut alternates = s.alternates.to_vec();
    for (row, links) in alternates.iter_mut().zip(lists.iter().skip(1)) {
        row.receipt.head.links = links;
    }
    let paths = s
        .paths
        .iter()
        .map(|path| {
            PathRecord::decode(
                path.encode().unwrap().as_bytes(),
                path.version(),
                case.parent,
                fields(path),
                &case.peer.routes,
                case.limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut operations = s.operations.to_vec();
    for op in &mut operations {
        if let Some(old) = op.path {
            op.path = Some(
                paths
                    .iter()
                    .find(|row| row.version() == old.version())
                    .unwrap(),
            );
        }
    }
    test(&History {
        snapshot: PathSnapshot {
            primary: Some(primary),
            alternates: &alternates,
            paths: &paths,
            operations: &operations,
            ..*s
        },
        ..*case
    });
}

#[test]
fn a_new_client_rebinds_only_unfinished_destinations_and_never_renews_any_grant() {
    run(6, |case| {
        reconstruct(case, |case| {
            let p = case.peer;
            let prior = case.round_trip(&case.snapshot);
            let (client, log) = restart(p, &prior);
            let (directory, account, order) = read(case, &client);
            let cert = order.certificate().unwrap();
            assert_eq!(
                client.resume_paths(&account, cert, &prior).unwrap_err(),
                FailureKind::BindingMismatch
            );
            revalidate(case, &account, &order, |fresh| {
                let before = p.signatures();
                let current = fresh.round_trip(&fresh.snapshot);
                assert_eq!(current.budget(), prior.budget());
                assert_eq!(current.targets(), prior.targets());
                assert_eq!(current.spent_bytes(), prior.spent_bytes());
                assert_eq!(current.attempts_used(), prior.attempts_used());
                assert_eq!(
                    current.primary().unwrap().artifact().acceptance,
                    prior.primary().unwrap().artifact().acceptance
                );
                assert_eq!(
                    p.client.resume_paths(&account, cert, &current).unwrap_err(),
                    FailureKind::Unsupported
                );
                let paths = client.resume_paths(&account, cert, &current).unwrap();
                assert_eq!(p.signatures(), before);
                continue_once(fresh, &client, &directory, &account, &current, &paths);

                let identity = p.identity(&directory);
                let active = Account::new(&identity, account.usable().unwrap());
                p.queue(p.kid(ORDER, "DQ", "", &Reply::json(200, &p.order("valid", ""))));
                let latest = p
                    .runtime
                    .block_on(client.read_order(&op(p, &client), &active, order.reference()))
                    .unwrap();
                for stale in [cert, latest.value.certificate().unwrap()] {
                    assert_eq!(
                        client.resume_paths(&account, stale, &current).unwrap_err(),
                        FailureKind::BindingMismatch
                    );
                }
                assert_eq!(
                    p.runtime
                        .block_on(client.download_alternate(
                            &op(p, &client),
                            &active,
                            &paths[0],
                            &Formats::PemChain,
                            current.budget(),
                        ))
                        .unwrap_err()
                        .kind,
                    FailureKind::BindingMismatch
                );
            });
            let log = log.lock().unwrap();
            assert_eq!((log.completed, log.downloads), (6, 1));
            assert_eq!(log.spent, prior.alternates()[1].pem().len());
            p.debits
                .set(p.debits.get().checked_add(log.completed).unwrap());
        });
    });
}

// Design §§8.3 and 10.1. A separate destination can use the free balance only.
// Measure the peak at dispatch even when the final response uses fewer bytes.
#[test]
fn a_resumed_download_preserves_the_outstanding_sibling_reservation() {
    run(5, |base| {
        let p = base.peer;
        let s = base.snapshot;
        let mut rows = s.collection.attempts.to_vec();
        let sibling = rows
            .iter_mut()
            .find(|r| r.target == s.paths[4].url())
            .unwrap();
        sibling.reserved = 1;
        sibling.charge = CollectionCharge::Reserved;
        let pending = History {
            snapshot: PathSnapshot {
                collection: CollectionSnapshot {
                    attempts: &rows,
                    debits: &debits(&rows),
                    ..s.collection
                },
                ..s
            },
            ..*base
        };
        let prior = pending.round_trip(&pending.snapshot);
        assert_eq!((prior.reserved_bytes(), prior.outstanding()), (1, 1));
        let (client, log) = restart(p, &prior);
        let (directory, account, order) = read(&pending, &client);
        revalidate(&pending, &account, &order, |fresh| {
            let current = fresh.round_trip(&fresh.snapshot);
            assert_eq!(current.reserved_bytes(), 1);
            let paths = client
                .resume_paths(&account, order.certificate().unwrap(), &current)
                .unwrap();
            assert_eq!(paths.len(), 2);
            continue_once(fresh, &client, &directory, &account, &current, &paths);
        });
        let log = log.lock().unwrap();
        assert_eq!((log.completed, log.downloads), (5, 1));
        p.debits
            .set(p.debits.get().checked_add(log.completed).unwrap());
    });
}

#[test]
fn recovered_credit_and_fresh_observations_gate_rebinding_before_admission() {
    run(4, |case| {
        let p = case.peer;
        let prior = case.round_trip(&case.snapshot);
        let (client, log) = restart(p, &prior);
        let (directory, account, order) = read(case, &client);
        let certificate = order.certificate().unwrap();
        let before = p.signatures();
        revalidate(case, &account, &order, |fresh| {
            let s = fresh.snapshot;
            let load = |charge, partial| {
                let mut dispatches = s.collection.attempts.to_vec();
                let failed = dispatches
                    .iter_mut()
                    .find(|row| row.target == s.paths[4].url())
                    .unwrap();
                failed.charge = charge;
                if partial {
                    failed.reserved = 1;
                }
                fresh.round_trip(&PathSnapshot {
                    collection: CollectionSnapshot {
                        attempts: &dispatches,
                        debits: &debits(&dispatches),
                        ..s.collection
                    },
                    ..s
                })
            };
            let full_hold = load(CollectionCharge::Reserved, false);
            let held = load(CollectionCharge::Reserved, true);
            let spent = load(CollectionCharge::Forfeited, false);
            let resume = |record| client.resume_paths(&account, certificate, record);
            assert!(resume(&full_hold).unwrap().is_empty());
            let available = resume(&held).unwrap();
            assert_eq!(available.len(), 2);
            assert!(available.iter().all(|path| path.url() == s.paths[5].url()));
            assert_eq!(resume(&spent).unwrap_err(), FailureKind::BudgetExhausted);
            let mut rows = s
                .collection
                .attempts
                .iter()
                .copied()
                .zip(s.attempts.iter().copied())
                .collect::<Vec<_>>();
            let (nonce, extension) = rows
                .iter_mut()
                .find(|(row, _)| row.target == s.collection.nonce.unwrap())
                .unwrap();
            nonce.id = order.observation().observed_by();
            extension.id = nonce.id;
            rows.sort_by_key(|(row, _)| row.id);
            let (dispatches, attempts): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
            fresh.reject(&PathSnapshot {
                collection: CollectionSnapshot {
                    attempts: &dispatches,
                    debits: &debits(&dispatches),
                    ..s.collection
                },
                attempts: &attempts,
                ..s
            });
            assert_eq!(s.collection.nonce, Some(directory.data().new_nonce()));
            let expired = fresh.round_trip(&s);
            p.utc.store(NOW + 3600, Relaxed);
            assert_eq!(resume(&expired).unwrap_err(), FailureKind::Deadline);
            assert_eq!(expired.spent_bytes(), prior.spent_bytes());
            assert!(expired.primary().unwrap().artifact().acceptance.is_some());
        });
        let log = log.lock().unwrap();
        assert_eq!((log.completed, log.downloads), (4, 0));
        assert_eq!(p.signatures(), before);
        p.debits
            .set(p.debits.get().checked_add(log.completed).unwrap());
    });
}

#[test]
fn an_imported_order_or_stale_current_nonce_cannot_replace_the_live_verification() {
    run(4, |case| {
        let p = case.peer;
        let prior = case.round_trip(&case.snapshot);
        let (client, log) = restart(p, &prior);
        let (_, account, order) = read(case, &client);
        let certificate = order.certificate().unwrap();
        let before = p.signatures();
        revalidate(case, &account, &order, |fresh| {
            let s = fresh.snapshot;
            let old = Target::parse(&p.url("/nonce?old"), case.limits()).unwrap();
            let incompatible = fresh.round_trip(&PathSnapshot {
                collection: CollectionSnapshot {
                    nonce: Some(&old),
                    ..s.collection
                },
                ..s
            });
            assert_eq!(
                client
                    .resume_paths(&account, certificate, &incompatible)
                    .unwrap_err(),
                FailureKind::BindingMismatch
            );

            // Exact authenticated fields can match even when a decoded order has no
            // live observing attempt. Such a record is suitable only for local checks.
            let user = account
                .record(version(90, 6), &p.routes, case.limits())
                .unwrap();
            let bound = OrderRecord::from_observation(
                fresh.parent.parent(),
                &user,
                order.observation(),
                &p.routes,
                case.limits(),
            )
            .unwrap();
            let stored = OrderRecord::decode(
                bound.encode().unwrap().as_bytes(),
                bound.version(),
                &user,
                order.reference(),
                &p.routes,
                case.limits(),
            )
            .unwrap();
            let imported = CertificateRecord::decode(
                fresh.parent.encode().unwrap().as_bytes(),
                fresh.parent.version(),
                &stored,
                certificate.url(),
                fresh.parent.issuance(),
                &p.routes,
                case.limits(),
            )
            .unwrap();
            let inert = History {
                parent: &imported,
                ..*fresh
            };
            let decoded = inert.round_trip(&inert.snapshot);
            assert_eq!(
                client
                    .resume_paths(&account, certificate, &decoded)
                    .unwrap_err(),
                FailureKind::BindingMismatch
            );
            let live = fresh.round_trip(&s);
            assert!(live.encode().unwrap().as_bytes() == decoded.encode().unwrap().as_bytes());
            assert_eq!(
                client
                    .resume_paths(&account, certificate, &live)
                    .unwrap()
                    .len(),
                3
            );
        });
        let log = log.lock().unwrap();
        assert_eq!((log.completed, log.downloads), (4, 0));
        assert_eq!(p.signatures(), before);
        p.debits
            .set(p.debits.get().checked_add(log.completed).unwrap());
    });
}

// A shared client can finish a new discovery while a clock or digest provider is busy.
// Do not publish a local selection against a superseded endpoint map.
#[test]
fn a_new_nonce_endpoint_during_reconstruction_withdraws_the_local_selection() {
    run(5, |case| {
        let p = case.peer;
        let prior = case.round_trip(&case.snapshot);
        let (client, log) = restart(p, &prior);
        let (directory, account, order) = read(case, &client);
        let certificate = order.certificate().unwrap();
        let before = p.signatures();
        revalidate(case, &account, &order, |fresh| {
            let record = fresh.round_trip(&fresh.snapshot);
            let (started, waiting) = std::sync::mpsc::channel();
            let (resume, finished) = std::sync::mpsc::channel();
            *log.lock().unwrap().during_recovery.lock().unwrap() = Some((started, finished));
            std::thread::scope(|scope| {
                let pending = scope.spawn(|| client.resume_paths(&account, certificate, &record));
                waiting.recv_timeout(Duration::from_secs(20)).unwrap();
                let url = client.scope().directory();
                let body = format!(
                    r#"{{"newNonce":"{}","newAccount":"{}","newOrder":"{}"}}"#,
                    p.url("/nonce?new"),
                    directory.data().new_account().as_str(),
                    directory.data().new_order().as_str()
                );
                p.queue(p.step("GET", url.target().origin_form(), &Reply::json(200, &body)));
                let changed = p
                    .runtime
                    .block_on(client.directory(&op(p, &client), url))
                    .unwrap()
                    .value;
                assert_ne!(changed.endpoint_revision(), directory.endpoint_revision());
                resume.send(()).unwrap();
                assert_eq!(
                    pending.join().unwrap().unwrap_err(),
                    FailureKind::BindingMismatch
                );
            });
        });
        let log = log.lock().unwrap();
        assert_eq!((log.completed, log.downloads), (5, 0));
        assert_eq!(p.signatures(), before);
        p.debits
            .set(p.debits.get().checked_add(log.completed).unwrap());
    });
}
