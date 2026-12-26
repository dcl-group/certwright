//! A failed rebind cannot publish a timer or retire the previous graph (design §§8.2, 10.1).

use super::*;

#[derive(Clone, Copy)]
enum Case {
    Digests,
    Clock,
    Certificate,
    Overlap,
}

#[test]
fn a_fully_reserved_graph_must_pass_all_digest_checks_before_retirement() {
    exercise(Case::Digests);
}

#[test]
fn a_late_rebind_failure_preserves_the_original_monotonic_floor() {
    exercise(Case::Clock);
}

#[test]
fn a_current_certificate_from_an_observer_plan_can_rebind_exactly_once() {
    exercise(Case::Certificate);
}

#[test]
fn a_delayed_rebind_cannot_overwrite_a_newer_committed_generation() {
    exercise(Case::Overlap);
}

fn overlap(
    client: &Host<'_>,
    user: &AccountSnapshot,
    cert: &certwright::CertificateRef,
    current: &CollectionRecord,
) -> Vec<PathRef> {
    let (pause, paused) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let timeout = Duration::from_secs(10);
    *client.crypto().on_hash.lock().unwrap() = Some(Box::new(move || {
        pause.send(()).unwrap();
        released.recv_timeout(timeout).unwrap();
    }));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| client.resume_paths(user, cert, current));
        paused.recv_timeout(timeout).unwrap();
        let winner = client.resume_paths(user, cert, current).unwrap();
        release.send(()).unwrap();
        assert_eq!(
            first.join().unwrap().unwrap_err(),
            FailureKind::BindingMismatch
        );
        winner
    })
}

pub(super) fn capture_certificate(
    p: &Peer,
    client: &Host<'_>,
    log: &std::sync::Mutex<journal::Log>,
    active: &Bound<'_>,
    path: &PathRef,
    approval: &PollApproval,
) -> certwright::CertificateRef {
    log.lock().unwrap().capture_certificate = true;
    let denied = p
        .runtime
        .block_on(client.download_mtc_path(&op(p, client), active, path, Some(approval)))
        .unwrap_err();
    assert_eq!(
        (denied.kind, denied.stage),
        (FailureKind::PolicyDenied, Stage::Allocated)
    );
    assert!(denied.evidence.attempts.iter().all(|row| !row.dispatched()));
    log.lock().unwrap().certificate.take().unwrap()
}

fn exercise(case: Case) {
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
            let [path] = paths.as_slice() else {
                panic!("one restored path")
            };
            let identity = p.identity(&directory);
            let active = Account::new(&identity, user.usable().unwrap());
            let poll = check_wait(p, &client, &active, path, &prior);
            p.utc.store(NOW + 90, Relaxed);
            let before = p.signatures();
            let capture =
                |path, approval| capture_certificate(p, &client, &log, &active, path, approval);
            match case {
                Case::Overlap => {
                    let winner = overlap(&client, &user, cert, &current);
                    check_rebound_floor(p, &client, &active, &winner[0]);
                    reject_cross_rebind(p, &client, &active, path, &poll);
                }
                Case::Digests => {
                    let held = saved.reservation(p, &parent, &edge, pair.extra.len(), false);
                    client.crypto().fail_hash.store(true, Relaxed);
                    assert_eq!(
                        client.resume_paths(&user, cert, &held).unwrap_err(),
                        FailureKind::Crypto
                    );
                    client.crypto().disagree_on_poll.store(true, Relaxed);
                    assert_eq!(
                        client.resume_paths(&user, cert, &held).unwrap_err(),
                        FailureKind::BindingMismatch
                    );
                    p.ticks.store(60, Relaxed);
                    capture(path, &poll);
                }
                Case::Clock => {
                    log.lock().unwrap().admission_closed = true;
                    let later = saved.reservation(p, &parent, &edge, pair.extra.len(), true);
                    assert_ne!(
                        later.pending()[0].observed_by(),
                        poll.schedule().observed_by()
                    );
                    client.crypto().expire_after_sample.store(true, Relaxed);
                    assert_eq!(
                        client.resume_paths(&user, cert, &later).unwrap_err(),
                        FailureKind::Deadline
                    );
                    // Correct UTC without advancing ticks. The failed projection cannot
                    // have changed the 60-second floor on the last good revision.
                    p.utc.store(NOW + 90, Relaxed);
                    check_rebound_floor(p, &client, &active, path);
                    let same = client.resume_paths(&user, cert, &current).unwrap();
                    check_rebound_floor(p, &client, &active, &same[0]);
                }
                Case::Certificate => {
                    p.ticks.store(60, Relaxed);
                    let planned = capture(path, &poll);
                    let fresh = client.resume_paths(&user, &planned, &current).unwrap();
                    assert_eq!(
                        client.resume_paths(&user, &planned, &current).unwrap_err(),
                        FailureKind::BindingMismatch
                    );
                    reject_cross_rebind(p, &client, &active, path, &poll);
                    drop(paths);
                    let next = fresh[0]
                        .pending()
                        .unwrap()
                        .unwrap()
                        .approve(at(90))
                        .unwrap();
                    capture_certificate(p, &client, &log, &active, &fresh[0], &next);
                }
            }
            assert_eq!(before, p.signatures());
            let journal = log.lock().unwrap();
            assert!(journal.debits.is_empty());
            assert_eq!(journal.completed, 4);
            p.debits
                .set(p.debits.get().checked_add(journal.completed).unwrap());
        },
    );
}
