//! Shared accounting for ordinary path dispatches. RFC 8555 §§6.5, 7.2 and 7.4.2,
//! design §§5.2, 8.3, 10.1 and 15.2. The caller authenticates chronology and retry proof.

use certwright::{
    AttemptId, CollectionCharge, CollectionDispatch, CollectionSnapshot, Method, ObservationId,
    OperationId, PathAttempt, PathOperation, PathSelection, PathSnapshot, Purpose, ResumeError,
};

use super::{History, debits, grant, scenario};

type Row<'a> = (CollectionDispatch<'a>, PathAttempt<'a>);

fn rows<'a>(s: &PathSnapshot<'a>) -> Vec<Row<'a>> {
    s.collection
        .attempts
        .iter()
        .copied()
        .zip(s.attempts.iter().copied())
        .collect()
}

fn failed<'a>(s: &PathSnapshot<'a>) -> Row<'a> {
    rows(s)
        .into_iter()
        .find(|(_, via)| via.selection.is_some() && via.alternate.is_none())
        .unwrap()
}

fn identify(row: &mut Row<'_>, number: u8) {
    let id = ObservationId::new(row.0.id.journal(), AttemptId::new([number; 16]).unwrap());
    row.0.id = id;
    row.1.id = id;
}

fn with_rows(
    s: &PathSnapshot<'_>,
    mut rows: Vec<Row<'_>>,
    operations: &[PathOperation<'_>],
    test: impl FnOnce(&PathSnapshot<'_>),
) {
    rows.sort_by_key(|(row, _)| row.id);
    let (dispatches, attempts): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    let snapshot = PathSnapshot {
        collection: CollectionSnapshot {
            attempts: &dispatches,
            debits: &debits(&dispatches),
            ..s.collection
        },
        attempts: &attempts,
        operations,
        ..*s
    };
    test(&snapshot);
}

#[test]
fn interrupted_failed_and_repeated_reads_keep_all_debits_and_one_path_slot() {
    scenario(|case| {
        let s = &case.snapshot;
        let recorded = case.round_trip(s);
        let last = failed(s);
        let mut interrupted = rows(s);
        let entry = interrupted
            .iter_mut()
            .find(|(row, _)| row.id == last.0.id)
            .unwrap();
        entry.0.charge = CollectionCharge::Reserved;
        let used = recorded.spent_bytes() - 7;
        with_rows(s, interrupted.clone(), s.operations, |cut| {
            let open = case.round_trip(cut);
            assert_eq!(open.outstanding(), 1);
            assert_eq!(open.reserved_bytes(), last.0.reserved);
            assert_eq!(open.spent_bytes(), used);
            assert_eq!(open.targets(), recorded.targets());
            assert_eq!(
                open.primary().unwrap().artifact(),
                recorded.primary().unwrap().artifact()
            );
        });
        let mut duplicate = last;
        identify(&mut duplicate, 229);
        duplicate.0.reserved = 1;
        duplicate.0.charge = CollectionCharge::Reserved;
        let entry = interrupted
            .iter_mut()
            .find(|(row, _)| row.id == last.0.id)
            .unwrap();
        entry.0.reserved = 1;
        interrupted.push(duplicate);
        with_rows(s, interrupted, s.operations, |bad| case.reject(bad));

        let mut exhausted = rows(s);
        let entry = exhausted
            .iter_mut()
            .find(|(row, _)| row.id == last.0.id)
            .unwrap();
        entry.0.charge = CollectionCharge::Forfeited;
        with_rows(s, exhausted, s.operations, |cut| {
            let closed = case.round_trip(cut);
            assert_eq!(closed.spent_bytes(), closed.budget().byte_limit());
            assert_eq!((closed.reserved_bytes(), closed.outstanding()), (0, 0));
            assert_eq!(closed.targets(), recorded.targets());
        });

        let mut recovered = rows(s);
        duplicate.0.charge = CollectionCharge::Settled(1);
        duplicate.0.operation = OperationId::new([233; 16]).unwrap();
        let mut operations = s.operations.to_vec();
        let mut next = *operations
            .iter()
            .find(|op| op.binding.operation == last.0.operation)
            .unwrap();
        next.binding.operation = duplicate.0.operation;
        operations.push(next);
        recovered.push(duplicate);
        with_rows(s, recovered, &operations, |repeat| {
            let repeated = case.round_trip(repeat);
            assert_eq!(repeated.targets(), recorded.targets());
            assert_eq!(repeated.spent_bytes(), recorded.spent_bytes() + 1);
            assert_eq!(repeated.attempts_used(), recorded.attempts_used() + 1);
        });
    });
}

#[test]
fn nonce_only_alternate_work_still_requires_the_approved_source_and_never_charges_a_slot() {
    scenario(|case| {
        let s = &case.snapshot;
        let stored = case.round_trip(s);
        let mut head = failed(s);
        identify(&mut head, 211);
        let mut operation = *s
            .operations
            .iter()
            .find(|op| op.binding.operation == head.0.operation)
            .unwrap();
        let path = &s.paths[5];
        let selection = head.1.selection.unwrap();
        head.1.selection = Some(PathSelection {
            path: path.version(),
            url: path.url(),
            ..selection
        });
        operation.path = Some(path);
        operation.binding.operation = OperationId::new([235; 16]).unwrap();
        let mut operations = s.operations.to_vec();
        operations.push(operation);
        head.0.operation = operation.binding.operation;
        head.0.purpose = Purpose::NewNonce;
        head.0.method = Method::Head;
        head.0.target = s.collection.nonce.unwrap();
        head.0.reserved = 0;
        head.0.charge = CollectionCharge::Settled(0);
        let mut fallback = head;
        identify(&mut fallback, 212);
        fallback.0.method = Method::Get;
        fallback.0.reserved = 32;
        fallback.0.charge = CollectionCharge::Settled(3);
        let mut table = rows(s);
        table.extend([head, fallback]);
        with_rows(s, table.clone(), &operations, |valid| {
            let recovered = case.round_trip(valid);
            assert_eq!(recovered.attempts_used(), stored.attempts_used() + 2);
            assert_eq!(recovered.spent_bytes(), stored.spent_bytes() + 3);
            assert_eq!(recovered.targets(), stored.targets());
        });
        // An interrupted HEAD is readable by itself, even with no byte allowance.
        // It cannot have enabled the fallback in this same operation.
        for charge in [CollectionCharge::Reserved, CollectionCharge::Forfeited] {
            let mut interrupted = rows(s);
            let mut child = head;
            child.0.charge = charge;
            interrupted.push(child);
            with_rows(s, interrupted.clone(), &operations, |valid| {
                let recovered = case.round_trip(valid);
                assert_eq!(recovered.targets(), stored.targets());
                assert_eq!(
                    recovered.outstanding(),
                    u32::from(charge == CollectionCharge::Reserved)
                );
            });
            interrupted.push(fallback);
            with_rows(s, interrupted, &operations, |bad| case.reject(bad));
        }
        for index in [table.len() - 2, table.len() - 1] {
            let mut altered = table.clone();
            altered[index].1.selection = None;
            with_rows(s, altered, &operations, |bad| case.reject(bad));
            let mut altered = table.clone();
            altered[index].0.target = path.url();
            with_rows(s, altered, &operations, |bad| case.reject(bad));
        }
        let mut altered = table.clone();
        let last = altered.len() - 2;
        altered[last].0.reserved = 1;
        with_rows(s, altered, &operations, |bad| case.reject(bad));
        table.remove(last);
        with_rows(s, table, &operations, |bad| case.reject(bad));
    });
}

#[test]
fn a_dispatched_alternate_requires_zero_settlement_on_its_own_nonce_children() {
    use certwright::CollectionCharge::{Forfeited, Reserved, Settled};

    scenario(|case| {
        let s = &case.snapshot;
        let stored = case.round_trip(s);
        // The parent POST failed without an artifact. Its dispatch still implies
        // that any acquisition finished. Sort GET before HEAD to exercise opaque IDs.
        let mut head = failed(s);
        identify(&mut head, 212);
        head.0.method = Method::Head;
        head.0.purpose = Purpose::NewNonce;
        head.0.target = s.collection.nonce.unwrap();
        head.0.reserved = 0;
        let mut get = head;
        identify(&mut get, 211);
        get.0.method = Method::Get;
        get.0.reserved = 32;
        for (head_charge, fallback, valid) in [
            (Settled(0), None, true),
            (Reserved, None, false),
            (Forfeited, None, false),
            (Settled(0), Some(Settled(0)), true),
            (Settled(0), Some(Settled(3)), false),
            (Settled(0), Some(Reserved), false),
            (Settled(0), Some(Forfeited), false),
        ] {
            let mut table = rows(s);
            head.0.charge = head_charge;
            table.push(head);
            if let Some(charge) = fallback {
                get.0.charge = charge;
                table.push(get);
            }
            with_rows(s, table, s.operations, |changed| {
                if valid {
                    let recovered = case.round_trip(changed);
                    assert_eq!(recovered.spent_bytes(), stored.spent_bytes());
                    assert_eq!(recovered.targets(), stored.targets());
                } else {
                    case.reject(changed);
                }
            });
        }
    });
}

// Model independent, explicitly approved failures with maximal reservations. The
// terminal partial grant takes the previously committed representations into account.
fn exhaust(case: &History<'_>) {
    const MIB: usize = 1_048_576;
    let s = &case.snapshot;
    let mut budget = grant(case.peer, 6, 8 * MIB, 14);
    let mut operations = s.operations.to_vec();
    for op in &mut operations {
        op.budget = budget;
    }
    let mut table = rows(s);
    let original = case.round_trip(s);
    let mut available = budget
        .byte_limit()
        .checked_sub(original.spent_bytes())
        .unwrap();
    let mut failure = failed(s);
    let mut operation = *operations
        .iter()
        .find(|op| op.binding.operation == failure.0.operation)
        .unwrap();
    for tag in 201..=208 {
        identify(&mut failure, tag);
        failure.0.operation = OperationId::new([tag; 16]).unwrap();
        failure.0.reserved = MIB.min(available);
        failure.0.charge = CollectionCharge::Forfeited;
        available = available.checked_sub(failure.0.reserved).unwrap();
        operation.binding.operation = failure.0.operation;
        operations.push(operation);
        table.push(failure);
    }
    assert_eq!(available, 0);
    let mut primary = s.primary.unwrap();
    primary.budget = budget;
    let mut alternates = s.alternates.to_vec();
    for row in &mut alternates {
        row.receipt.budget = budget;
    }
    let full = PathSnapshot {
        primary: Some(primary),
        alternates: &alternates,
        collection: CollectionSnapshot {
            budget,
            ..s.collection
        },
        ..*s
    };
    with_rows(&full, table.clone(), &operations, |valid| {
        let saved = case.round_trip(valid);
        assert_eq!(saved.spent_bytes(), 8 * MIB);
        assert_eq!(saved.attempts_used(), 14);
        assert_eq!(saved.targets(), original.targets());
        assert_eq!(saved.alternates().len(), 3);
        let smaller = case.limits().clone().with_body_bytes(MIB - 1).unwrap();
        assert!(case.project(valid, &smaller).is_err());
    });
    let mut extra = table.clone();
    let row = &mut extra.last_mut().unwrap().0;
    row.reserved = row.reserved.checked_add(1).unwrap();
    with_rows(&full, extra, &operations, |bad| {
        assert_eq!(
            case.project(bad, case.limits()).unwrap_err(),
            ResumeError::LimitExceeded
        );
    });
    for (paths, bytes, attempts) in [(6, 8 * MIB, 13), (4, 8 * MIB, 14), (6, 8 * MIB - 1, 14)] {
        budget = grant(case.peer, paths, bytes, attempts);
        primary.budget = budget;
        for row in &mut alternates {
            row.receipt.budget = budget;
        }
        let altered = PathSnapshot {
            primary: Some(primary),
            alternates: &alternates,
            collection: CollectionSnapshot {
                budget,
                ..s.collection
            },
            ..*s
        };
        for op in &mut operations {
            op.budget = budget;
        }
        with_rows(&altered, table.clone(), &operations, |bad| {
            assert_eq!(
                case.project(bad, case.limits()).unwrap_err(),
                ResumeError::LimitExceeded
            );
        });
    }
}

#[test]
fn collection_attempt_byte_and_path_limits_are_independent_across_all_original_charges() {
    scenario(exhaust);
}

#[test]
fn a_rejected_alternate_sequence_cannot_exceed_six_signed_dispatches_per_operation() {
    scenario(|case| {
        let s = &case.snapshot;
        let mut table = rows(s);
        let mut row = failed(s);
        let mut operations = s.operations.to_vec();
        let op = operations
            .iter_mut()
            .find(|op| op.binding.operation == row.0.operation)
            .unwrap();
        op.binding.attempt_limit = 7;
        table
            .iter_mut()
            .find(|(dispatch, _)| dispatch.id == row.0.id)
            .unwrap()
            .0
            .attempt_limit = 7;
        row.0.attempt_limit = 7;
        row.0.reserved = 1;
        row.0.charge = CollectionCharge::Settled(1);
        for id in 220..225 {
            identify(&mut row, id);
            table.push(row);
        }
        with_rows(s, table.clone(), &operations, |six| {
            let saved = case.round_trip(six);
            assert_eq!(saved.attempts_used(), 11);
            assert_eq!(saved.targets().len(), 5);
        });
        identify(&mut row, 225);
        table.push(row);
        with_rows(s, table, &operations, |seven| {
            assert_eq!(
                case.project(seven, case.limits()).unwrap_err(),
                ResumeError::InvalidRecord
            );
        });
    });
}

#[test]
fn loss_before_an_alternate_commit_preserves_the_charge_and_supplies_no_new_source() {
    scenario(|case| {
        let s = case.snapshot;
        let saved = case.round_trip(&s);
        let mut attempts = s.attempts.to_vec();
        let lost = s.alternates[2].artifact.fetch;
        attempts
            .iter_mut()
            .find(|row| row.id == lost)
            .unwrap()
            .alternate = None;
        let cut = PathSnapshot {
            attempts: &attempts,
            alternates: &s.alternates[..2],
            paths: &s.paths[..6],
            ..s
        };
        let restored = case.round_trip(&cut);
        assert_eq!(restored.targets(), saved.targets());
        assert_eq!(restored.spent_bytes(), saved.spent_bytes());
        assert_eq!(restored.attempts_used(), saved.attempts_used());
        assert_eq!(restored.alternates().len(), 2);
        assert_eq!(restored.paths().len(), 6);
        assert!(
            restored
                .paths()
                .iter()
                .all(|path| path.source_attempt() != lost)
        );
        assert!(
            case.decode(saved.encode().unwrap().as_bytes(), &cut, case.limits())
                .is_err()
        );
        case.reject(&PathSnapshot {
            paths: s.paths,
            ..cut
        });
    });
}

#[test]
fn primary_only_bytes_survive_the_full_history_api_on_both_sides_of_commit() {
    scenario(|case| {
        let s = case.snapshot;
        let mut primary = s.primary.unwrap();
        primary.edges = &[];
        primary.head.links = &[];
        primary.head.link_count = 0;
        primary.head.resource_count = 0;
        primary.head.link_status = certwright::LinkStatus::Missing;
        let mut table = rows(&s);
        table.retain(|(_, row)| row.selection.is_none());
        let operations = &s.operations[..1];
        for committed in [true, false] {
            let mut input = PathSnapshot {
                primary: Some(primary),
                paths: &[],
                alternates: &[],
                ..s
            };
            if !committed {
                input.primary = None;
                input.collection.artifact = None;
                input.collection.body = None;
                for (row, _) in &mut table {
                    row.primary = None;
                }
            }
            with_rows(&input, table.clone(), operations, |snapshot| {
                let old = certwright::CollectionRecord::new(
                    case.version,
                    case.parent,
                    &snapshot.collection,
                    case.now,
                    &case.peer.routes,
                    case.limits(),
                    &certwright::AwsLcCrypto,
                )
                .unwrap();
                let new = case.round_trip(snapshot);
                assert!(old.encode().unwrap().as_bytes() == new.encode().unwrap().as_bytes());
                assert_eq!(new.primary().is_some(), committed);
                assert_eq!(new.spent_bytes(), primary.original.size);
                assert_eq!(new.targets().len(), 1);
                assert_eq!(new.attempts_used(), 2);
                assert!(new.paths().is_empty() && new.alternates().is_empty());
            });
        }
    });
}
