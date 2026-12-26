//! A UTC correction cannot release an approved wait within one client (design §§4.4 and 8.2).

use super::*;

#[test]
fn a_rebind_cannot_shorten_a_later_caller_decision() {
    crate::peer::mtc_script(
        Formats::MtcFlexible,
        12,
        &[3, 5, 6],
        NOW,
        |p, account, capability| {
            let pair = synthetic(mtc_fixture::LEAF);
            let (saved, prior) = checkpoint(p, account, &capability, pair);
            let (client, log) = restart(p, &prior);
            p.utc.store(NOW + 30, Relaxed);
            let (directory, user, order) = read(p, &client, &saved);
            let cert = order.certificate().unwrap();
            let (parent, edge) = saved.refresh(p, &user, &order);
            let current = saved.project(p, &parent, &edge, None);
            let paths = client.resume_paths(&user, cert, &current).unwrap();
            let first = paths[0].pending().unwrap().unwrap();
            let early = first.approve(at(90)).unwrap();
            let later = first.approve(at(120)).unwrap();
            let identity = p.identity(&directory);
            let active = Account::new(&identity, user.usable().unwrap());
            p.utc.store(NOW + 120, Relaxed);
            p.ticks.store(60, Relaxed);
            log.lock().unwrap().admission_closed = true;
            reject_cross_rebind(p, &client, &active, &paths[0], &early);
            let again = client.resume_paths(&user, cert, &current).unwrap();
            let timer = again[0].pending().unwrap().unwrap();
            assert_eq!(timer.next_poll(), Some(at(90)));
            assert_eq!(
                timer.approve(at(90)).unwrap_err(),
                FailureKind::PolicyDenied
            );
            assert_eq!(
                first.approve(at(150)).unwrap_err(),
                FailureKind::BindingMismatch
            );
            for old in [&early, &later] {
                reject_cross_rebind(p, &client, &active, &again[0], old);
            }
            still_waiting(p, &client, &active, &again[0], at(120), 30);
            p.ticks.store(90, Relaxed);
            log.lock().unwrap().admission_closed = false;
            let due = timer.approve(at(120)).unwrap();
            rebind::capture_certificate(p, &client, &log, &active, &again[0], &due);
            let journal = log.lock().unwrap();
            assert_eq!(journal.completed, 4);
            assert!(journal.debits.is_empty());
            p.debits
                .set(p.debits.get().checked_add(journal.completed).unwrap());
        },
    );
}

fn still_waiting(
    p: &Peer,
    client: &Host<'_>,
    active: &Bound<'_>,
    path: &PathRef,
    date: SystemTime,
    remaining: u64,
) {
    let before = p.signatures();
    let decision = path.pending().unwrap().unwrap().approve(date).unwrap();
    let failure = p
        .runtime
        .block_on(client.download_mtc_path(&op(p, client), active, path, Some(&decision)))
        .unwrap_err();
    let FailureKind::Deferred(delay) = failure.kind else {
        panic!("same client lost its monotonic wait")
    };
    assert_eq!(delay.delay(), Duration::from_secs(remaining));
    assert!(failure.evidence.attempts.is_empty());
    assert_eq!(p.signatures(), before);
}

#[test]
fn a_lost_replacement_receipt_preserves_the_last_committed_poll_origin() {
    replacement(false);
}

#[test]
fn a_reconciled_replacement_keeps_its_observed_time_across_a_utc_jump() {
    replacement(true);
}

fn replacement(committed: bool) {
    crate::peer::mtc_script(
        Formats::MtcFlexible,
        14,
        &[3, 5, 6],
        NOW,
        |p, account, capability| {
            let pair = synthetic(mtc_fixture::LEAF);
            let (saved, prior) = grant_for_replay(p, account, &capability, pair, true);
            let (client, log) = restart(p, &prior);
            p.utc.store(NOW + 30, Relaxed);
            let (directory, user, order) = read(p, &client, &saved);
            let cert = order.certificate().unwrap();
            let (parent, edge) = saved.refresh(p, &user, &order);
            let current = saved.project(p, &parent, &edge, None);
            let paths = client.resume_paths(&user, cert, &current).unwrap();
            let identity = p.identity(&directory);
            let active = Account::new(&identity, user.usable().unwrap());
            let approval = check_wait(p, &client, &active, &paths[0], &prior);
            // The original 90-second advice is due. Only 60 monotonic seconds
            // have elapsed since the first rebind, despite a 90-second UTC step.
            p.utc.store(NOW + 120, Relaxed);
            p.ticks.store(60, Relaxed);
            p.nonce("DQ");
            queue(
                p,
                LATER,
                "DQ",
                FLEXIBLE,
                &Reply::json(202, "").field("Retry-After", if committed { "60" } else { "0" }),
            );
            log.lock().unwrap().lose_settlement = Some(202);
            let loss = p
                .runtime
                .block_on(client.download_mtc_path(
                    &op(p, &client),
                    &active,
                    &paths[0],
                    Some(&approval),
                ))
                .unwrap_err();
            assert_eq!(loss.kind, FailureKind::Observer);
            let replacement = loss.evidence.decisive_attempt().unwrap();
            assert_eq!(replacement.status, Some(202));
            assert!(!replacement.settled);
            let mut journal = log.lock().unwrap();
            journal.admission_closed = true;
            assert_eq!(journal.completed, 6);
            if committed {
                let timer = replacement.issuance.pending_download().unwrap().schedule();
                assert_eq!(timer.observed_at(), at(120));
                assert_eq!(timer.next_poll(), Some(at(180)));
                journal.committed.last_mut().unwrap().replacement = Some((at(120), at(180)));
            }
            let after =
                saved.project_poll(p, &parent, &edge, &journal.committed, &journal.debits, None);
            assert_eq!(
                after.pending()[0].observed_by(),
                if committed {
                    replacement
                        .issuance
                        .pending_download()
                        .unwrap()
                        .schedule()
                        .observed_by()
                } else {
                    approval.schedule().observed_by()
                }
            );
            assert_eq!(after.attempts_used(), 4);
            assert_eq!(after.spent_bytes(), prior.spent_bytes());
            p.debits
                .set(p.debits.get().checked_add(journal.completed).unwrap());
            drop(journal);
            let (due, wait) = if committed { (180, 60) } else { (120, 30) };
            p.utc.store(NOW.checked_add(due).unwrap(), Relaxed);
            let rebound = client.resume_paths(&user, cert, &after).unwrap();
            still_waiting(p, &client, &active, &rebound[0], at(due), wait);
        },
    );
}
