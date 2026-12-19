//! Design §§6.1, 8.3 and 10.1. A refresh cannot rewrite a recorded dispatch.

use std::future::ready;

use certwright::{
    Account, AccountKey, AdapterError, AdapterResult, AttemptId, AwsLcCrypto, CertificateRecord,
    CollectionBudget, CollectionCharge, CollectionDispatch, CollectionOperation, CollectionRecord,
    CollectionSnapshot, FailureKind, Formats, Method, ObservationId, Observed, OperationId,
    OrderOrigin, OrderRecord, OrderSnapshot, Primary, PrimaryArtifact, RecordVersion, ResumeError,
    Signature, Signer, Stage, Target,
};

use crate::{
    ACCOUNT, ORDER, Peer, Reply, both,
    download::{fetch, grant, issued, step},
    head,
    peer::{PROFILES, masked},
    pki::{chain, leaf, pem},
    records::version,
};

use super::{Checkpoint, debits, dispatches, fallback, scenario};

#[path = "lineage.rs"]
mod lineage;

impl Checkpoint<'_> {
    fn project_history(
        &self,
        snapshot: &CollectionSnapshot<'_>,
        history: &[CollectionOperation<'_>],
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::new_with_history(
            self.version,
            &self.parent,
            snapshot,
            history,
            self.now,
            &self.peer.routes,
            self.peer.client.limits(),
            &AwsLcCrypto,
        )
    }

    fn decode_history(
        &self,
        bytes: &[u8],
        snapshot: &CollectionSnapshot<'_>,
        history: &[CollectionOperation<'_>],
    ) -> Result<CollectionRecord, ResumeError> {
        CollectionRecord::decode_with_history(
            bytes,
            self.version,
            &self.parent,
            snapshot,
            history,
            &self.peer.routes,
            self.peer.client.limits(),
            &AwsLcCrypto,
        )
    }

    fn round_trip(
        &self,
        snapshot: &CollectionSnapshot<'_>,
        history: &[CollectionOperation<'_>],
    ) -> CollectionRecord {
        let limits = self.peer.client.limits();
        let before = self.peer.identities();
        let record = self.project_history(snapshot, history).unwrap();
        let bytes = record.encode().unwrap();
        let saved = self
            .decode_history(bytes.as_bytes(), snapshot, history)
            .unwrap();
        assert!(saved.encode().unwrap().as_bytes() == bytes.as_bytes());
        assert_eq!(saved.budget(), &snapshot.budget);
        assert_eq!(saved.ledger(), snapshot.ledger);
        assert_eq!(saved.parent(), self.parent.version());
        assert_eq!(saved.attempts_used(), snapshot.budget.attempt_limit());
        assert_eq!(
            self.project(snapshot, limits).unwrap_err(),
            ResumeError::BindingMismatch
        );
        assert_eq!(
            self.decode(bytes.as_bytes(), snapshot, limits).unwrap_err(),
            ResumeError::BindingMismatch
        );
        assert_eq!(self.peer.identities(), before);
        masked(&history);
        saved
    }

    fn reject(
        &self,
        bytes: &[u8],
        snapshot: &CollectionSnapshot<'_>,
        history: &[CollectionOperation<'_>],
    ) {
        assert!(self.project_history(snapshot, history).is_err());
        assert!(self.decode_history(bytes, snapshot, history).is_err());
    }
}

// The local preflight only needs the public identity. The peer's normal signer must
// authorize the subsequent account, order and certificate reads.
struct Preflight<'a>(&'a AccountKey);

impl Signer for Preflight<'_> {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(self.0)
    }

    fn sign(&self, _: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

fn refreshed(
    p: &Peer,
    order: &OrderSnapshot,
    budget: &CollectionBudget,
    original: &str,
) -> (OrderRecord, CertificateRecord, Observed<Primary>) {
    let restored = p
        .client
        .resume_account(
            &p.op(),
            &Preflight(p.account_key()),
            order.reference().intent().account(),
        )
        .unwrap();
    let directory = p.discover(PROFILES);
    let identity = p.identity(&directory);
    p.nonce("Bg");
    let account_body = Reply::json(200, r#"{"status":"valid"}"#).nonce("Bw");
    p.queue(p.kid(ACCOUNT, "Bg", "", &account_body));
    let account = p
        .run(
            p.client
                .read_account(&p.op(), &Account::new(&identity, &restored.value)),
        )
        .unwrap()
        .value;
    let (routes, limits) = (&p.routes, p.client.limits());
    let account_record = account.record(version(90, 6), routes, limits).unwrap();
    let active = Account::new(&identity, account.usable().unwrap());
    p.queue(p.kid(ORDER, "Bw", "", &Reply::json(200, &p.order("valid", ""))));
    let read = p
        .run(p.client.read_order(&p.op(), &active, order.reference()))
        .unwrap();
    p.check_order(&read, OrderOrigin::Read);
    let observed = read.value.observation();
    assert_ne!(observed.observed_by(), order.observation().observed_by());
    let parent = OrderRecord::from_observation(
        version(91, observed.revision()),
        &account_record,
        observed,
        routes,
        limits,
    )
    .unwrap();
    let source = read.value.certificate().unwrap();
    let certificate = CertificateRecord::from_reference(
        version(95, 5),
        &parent,
        source,
        budget.issuance(),
        routes,
        limits,
    )
    .unwrap();
    p.nonce("CA");
    p.queue(step(
        p,
        "CA",
        &Reply::json(200, original).media("application/pem-certificate-chain"),
    ));
    let result = fetch(p, &active, source, budget).unwrap();
    (parent, certificate, result)
}

// RFC 8555 §§7.2, 7.4.2 and 9.1. A complete invalid body spends only its measured
// bytes. Preserve all three nonce debits even though just one path slot was used.
fn across_refresh(
    test: impl Fn(&Checkpoint<'_>, [CollectionOperation<'_>; 2], &OrderRecord, &OrderRecord),
) {
    both(16, &[3, 5, 7], |p, account| {
        let limits = p.client.limits();
        let key = leaf();
        let order = issued(p, account, &key);
        let first = p.project(&order);
        let source = order.certificate().unwrap();
        let blocks = chain(&key);
        let original = [pem(&blocks[0]), pem(&blocks[1])].concat();
        let malformed = "invalid chain\n";
        let budget = grant(p, original.len().checked_add(malformed.len()).unwrap(), 5);
        let old = CertificateRecord::from_reference(
            version(95, 4),
            &first,
            source,
            budget.issuance(),
            &p.routes,
            limits,
        )
        .unwrap();
        fallback(p);
        p.queue(step(
            p,
            "BQ",
            &Reply::json(200, malformed).media("application/pem-certificate-chain"),
        ));
        let failure = fetch(p, account, source, &budget).unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage),
            (FailureKind::InvalidResponse, Stage::BodyComplete)
        );
        assert_eq!(
            failure.evidence.attempts[0].body_bytes,
            Some(malformed.len())
        );
        let (second, parent, result) = refreshed(p, &order, &budget, &original);
        assert_ne!(failure.evidence.operation, result.evidence.operation);
        assert_eq!(result.evidence.attempts[0].body_grant, Some(original.len()));
        let (row, receipt) = PrimaryArtifact::from_primary(
            version(96, 7),
            &parent,
            version(97, 3),
            &result.value,
            &AwsLcCrypto,
        )
        .unwrap();
        assert_eq!(
            PrimaryArtifact::from_primary(row.version, &old, row.body, &result.value, &AwsLcCrypto)
                .unwrap_err(),
            ResumeError::BindingMismatch
        );
        let mut attempts = dispatches(
            &failure.evidence,
            first.reference().intent().account(),
            old.version(),
            budget.collection(),
            None,
        )
        .chain(dispatches(
            &result.evidence,
            second.reference().intent().account(),
            parent.version(),
            budget.collection(),
            Some(receipt),
        ))
        .collect::<Vec<_>>();
        attempts.sort_by_key(|row| row.id.attempt());
        let snapshot = CollectionSnapshot {
            budget,
            formats: Formats::PemChain,
            ledger: version(98, 21),
            journal: result.evidence.journal.unwrap(),
            nonce: Some(head(&result.evidence.attempts[1]).target()),
            attempts: &attempts,
            debits: &debits(&attempts),
            artifact: Some(row),
            body: Some((row.body, original.as_bytes())),
        };
        let checkpoint = Checkpoint {
            peer: p,
            parent,
            version: RecordVersion::new(budget.collection(), 4),
            snapshot,
            now: row.observed_at,
        };
        let history = [
            CollectionOperation {
                operation: failure.evidence.operation,
                attempt_limit: 4,
                certificate: &old,
                nonce: Some(head(&failure.evidence.attempts[1]).target()),
            },
            CollectionOperation {
                operation: result.evidence.operation,
                attempt_limit: 4,
                certificate: &checkpoint.parent,
                nonce: snapshot.nonce,
            },
        ];
        test(&checkpoint, history, &first, &second);
    });
}

#[test]
fn history_preserves_single_parent_v1_bytes_and_never_fills_in_missing_bindings() {
    scenario(|c| {
        let snapshot = c.snapshot;
        let row = snapshot.attempts.first().unwrap();
        let operation = CollectionOperation {
            operation: row.operation,
            attempt_limit: row.attempt_limit,
            certificate: &c.parent,
            nonce: snapshot.nonce,
        };
        let limits = c.peer.client.limits();
        let bytes = c.project(&snapshot, limits).unwrap().encode().unwrap();
        c.reject(bytes.as_bytes(), &snapshot, &[]);
        let record = c.project_history(&snapshot, &[operation]).unwrap();
        assert!(bytes.as_bytes() == record.encode().unwrap().as_bytes());
        c.decode_history(bytes.as_bytes(), &snapshot, &[operation])
            .unwrap();
        let empty = CollectionSnapshot {
            attempts: &[],
            debits: &[],
            artifact: None,
            body: None,
            nonce: None,
            ..snapshot
        };
        let initial = c.project_history(&empty, &[]).unwrap();
        assert_eq!(initial.attempts_used(), 0);
        c.reject(initial.encode().unwrap().as_bytes(), &empty, &[operation]);
    });
}

#[test]
fn a_fresh_order_read_preserves_the_original_download_and_nonce_charges() {
    across_refresh(|c, history, first, second| {
        assert_ne!(first.version(), second.version());
        assert_ne!(first.parent(), second.parent());
        assert_eq!(first.observed_at(), second.observed_at());
        assert_eq!(history[0].nonce, history[1].nonce);
        // A newly revalidated parent need not have dispatched yet.
        let earlier_rows: Vec<_> = c
            .snapshot
            .attempts
            .iter()
            .copied()
            .filter(|row| row.operation == history[0].operation)
            .collect();
        let partial = CollectionSnapshot {
            ledger: version(98, 16),
            attempts: &earlier_rows,
            debits: &debits(&earlier_rows),
            artifact: None,
            body: None,
            ..c.snapshot
        };
        let prior = c.project_history(&partial, &history[..1]).unwrap();
        assert_eq!(prior.attempts_used(), 3);
        assert!(prior.primary().is_none());
        let saved = c.round_trip(&c.snapshot, &history);
        let artifact = c.snapshot.artifact.unwrap();
        assert_eq!(prior.target(), saved.target());
        assert_eq!(
            prior.spent_bytes().checked_add(artifact.size),
            Some(saved.spent_bytes())
        );
        assert_eq!(saved.spent_bytes(), c.snapshot.budget.byte_limit());
        assert_eq!((saved.reserved_bytes(), saved.outstanding()), (0, 0));
        assert_eq!(saved.target(), Some(artifact.target));
        let recovered = saved.primary().unwrap();
        assert_eq!(recovered.artifact().fetch, artifact.fetch);
        assert_eq!(recovered.artifact().certificate, c.parent.version());
        assert_eq!(recovered.artifact().digest, artifact.digest);
        assert_eq!(recovered.certificates().len(), 2);

        // The store may use opaque IDs whose sort order differs from dispatch order.
        let earlier = CollectionOperation {
            operation: OperationId::new([201; 16]).unwrap(),
            ..history[0]
        };
        let mut rows = c.snapshot.attempts.to_vec();
        for row in &mut rows {
            if row.operation == history[0].operation {
                row.operation = earlier.operation;
            }
        }
        let input = CollectionSnapshot {
            attempts: &rows,
            ..c.snapshot
        };
        let reordered = c.round_trip(&input, &[history[1], earlier]);
        assert!(saved.encode().unwrap().as_bytes() == reordered.encode().unwrap().as_bytes());
    });
}

// Design §§4.1 and 6.1. Model two cold operations, the second stopped during HEAD.
// Neither signed parent dispatched. Neither operation consumed a path slot.
#[test]
fn a_changed_nonce_endpoint_keeps_both_cold_operations_on_the_same_certificate() {
    scenario(|c| {
        let limits = c.peer.client.limits();
        let base = c.snapshot;
        let mut rows: Vec<_> = base
            .attempts
            .iter()
            .copied()
            .filter(|row| row.method != Method::Post)
            .collect();
        let next = Target::parse(&c.peer.url("/nonce?new=%2f"), limits).unwrap();
        let old_head = rows
            .iter()
            .find(|r| r.method == Method::Head)
            .copied()
            .unwrap();
        rows.push(CollectionDispatch {
            id: ObservationId::new(base.journal, AttemptId::new([72; 16]).unwrap()),
            operation: OperationId::new([73; 16]).unwrap(),
            target: &next,
            charge: CollectionCharge::Reserved,
            ..old_head
        });
        rows.sort_by_key(|row| row.id.attempt());
        let snapshot = CollectionSnapshot {
            nonce: Some(&next),
            attempts: &rows,
            debits: &debits(&rows),
            artifact: None,
            body: None,
            ..base
        };
        let history = [
            CollectionOperation {
                operation: old_head.operation,
                attempt_limit: old_head.attempt_limit,
                certificate: &c.parent,
                nonce: base.nonce,
            },
            CollectionOperation {
                operation: OperationId::new([73; 16]).unwrap(),
                attempt_limit: 4,
                certificate: &c.parent,
                nonce: Some(&next),
            },
        ];
        let saved = c.round_trip(&snapshot, &history);
        assert_eq!(
            (
                saved.spent_bytes(),
                saved.reserved_bytes(),
                saved.outstanding()
            ),
            (0, 0, 1)
        );
        assert!(saved.primary().is_none() && saved.target().is_none());
        let bytes = saved.encode().unwrap();
        let changed = Target::parse(&c.peer.url("/nonce?new=%2F"), limits).unwrap();
        for (index, nonce) in [(0, None), (0, Some(&next)), (1, Some(&changed))] {
            let mut wrong = history;
            wrong[index].nonce = nonce;
            c.reject(bytes.as_bytes(), &snapshot, &wrong);
        }
        // Even a matching debit digest cannot move the GET to the other operation's endpoint.
        let mut crossed = rows.clone();
        let get = crossed
            .iter_mut()
            .find(|row| row.method == Method::Get)
            .unwrap();
        get.target = &next;
        let wrong = CollectionSnapshot {
            attempts: &crossed,
            debits: &debits(&crossed),
            ..snapshot
        };
        c.reject(bytes.as_bytes(), &wrong, &history);

        let denied = Target::parse("https://denied.invalid/nonce", limits).unwrap();
        let current = CollectionSnapshot {
            nonce: Some(&denied),
            ..snapshot
        };
        c.reject(bytes.as_bytes(), &current, &history);
        for row in &mut crossed {
            if row.operation == old_head.operation {
                row.target = &denied;
            }
        }
        let past = CollectionSnapshot {
            attempts: &crossed,
            debits: &debits(&crossed),
            ..snapshot
        };
        let mut bindings = history;
        bindings[0].nonce = Some(&denied);
        c.reject(bytes.as_bytes(), &past, &bindings);
    });
}

#[test]
fn each_dispatch_group_requires_its_original_grant_and_exact_parent() {
    across_refresh(|c, history, _, _| {
        let base = c.snapshot;
        let bytes = c
            .project_history(&base, &history)
            .unwrap()
            .encode()
            .unwrap();
        let reject =
            |snapshot: CollectionSnapshot<'_>| c.reject(bytes.as_bytes(), &snapshot, &history);
        let [first, last] = history;
        let extra = CollectionOperation {
            operation: OperationId::new([250; 16]).unwrap(),
            ..last
        };
        let expanded = CollectionOperation {
            attempt_limit: 5,
            ..first
        };
        let rebound = CollectionOperation {
            certificate: &c.parent,
            ..first
        };
        for bindings in [
            &[][..],
            &[first],
            &[last],
            &[first, first],
            &[last, first],
            &[first, extra],
            &[first, last, extra],
            &[expanded, last],
            &[rebound, last],
        ] {
            c.reject(bytes.as_bytes(), &base, bindings);
        }
        for i in 0..base.attempts.len() {
            let mut rows = base.attempts.to_vec();
            rows[i].certificate = if rows[i].operation == first.operation {
                last.certificate.version()
            } else {
                first.certificate.version()
            };
            reject(CollectionSnapshot {
                attempts: &rows,
                ..base
            });
        }
        let mut rows = base.attempts.to_vec();
        for row in &mut rows {
            if row.operation == first.operation {
                row.attempt_limit = 5;
            }
        }
        reject(CollectionSnapshot {
            attempts: &rows,
            ..base
        });
        let mut charges = base.debits.to_vec();
        charges[0].charge = CollectionCharge::Reserved;
        reject(CollectionSnapshot {
            debits: &charges,
            ..base
        });
        for budget in [
            grant(c.peer, base.budget.byte_limit(), 4),
            grant(c.peer, base.budget.byte_limit().checked_sub(1).unwrap(), 5),
        ] {
            reject(CollectionSnapshot { budget, ..base });
        }
        // Even internally consistent dispatches cannot reassign the actual receipt
        // to an older certificate revision.
        let mut rows = base.attempts.to_vec();
        for row in &mut rows {
            row.certificate = first.certificate.version();
        }
        let crossed = CollectionOperation {
            certificate: first.certificate,
            ..last
        };
        let input = CollectionSnapshot {
            attempts: &rows,
            ..base
        };
        c.reject(bytes.as_bytes(), &input, &[first, crossed]);
        let artifact = PrimaryArtifact {
            certificate: first.certificate.version(),
            ..base.artifact.unwrap()
        };
        reject(CollectionSnapshot {
            artifact: Some(artifact),
            ..base
        });
    });
}
