//! Success and problem limits are independent of request size (design §4.3).

use std::{sync::atomic::Ordering::SeqCst, time::Duration};

use crate::{Certainty, FailureKind, Stage, nonce::Partition};

use super::{Log, Mark, Reply, setup};

#[test]
fn the_smaller_signed_response_grant_controls_reads_delivery_and_cache_insertion() {
    for status in [200, 201] {
        for fixed in [false, true] {
            for (cap, allowance) in [(1, 2), (2, 1), (2, 2), (2, 3), (3, 2), (2048, 4096)] {
                let reply = Reply {
                    status,
                    extra: if fixed {
                        &[("Content-Length", b"2")]
                    } else {
                        &[]
                    },
                    ..Reply::success("AA", Some("AQ"))
                };
                let h = setup(
                    Log {
                        response_budget: Some((cap, allowance)),
                        ..Log::default()
                    },
                    vec![Reply::head(200, Some("AA")), reply],
                );
                let fits = cap.min(allowance) >= 2;
                let result = h.register(1, 2);
                if fits {
                    let result = result.unwrap();
                    let a = result.evidence.decisive_attempt().unwrap();
                    assert_eq!((a.stage, a.body_bytes), (Stage::Validated, Some(2)));
                } else {
                    let failure = result.unwrap_err();
                    assert_eq!(failure.kind, FailureKind::InvalidResponse);
                    assert_eq!(failure.effect, Certainty::Unknown);
                    let a = failure.evidence.decisive_attempt().unwrap();
                    assert!(a.headers_recorded && a.settled);
                    assert_eq!((a.stage, a.body_bytes), (Stage::Headers, None));
                }
                assert_eq!(h.log.count(Mark::Body), usize::from(!fixed || fits));
                assert_eq!(h.log.decoded.load(SeqCst), usize::from(fits));
                let partition = Partition::Pending(h.claim.fingerprint());
                let revision = h.directory.endpoint_revision();
                let mut next = h.client.nonces.begin(revision, partition).unwrap();
                assert_eq!(next.checkout(Duration::ZERO).unwrap(), fits);
            }
        }
    }
}

#[test]
fn nonce_age_still_bounds_the_debit_decision_and_transport_handoff() {
    // Design §5.2. The credential lifetime can be much shorter than the operation,
    // permit or commit. Neither a pending observer nor a retry resets the age.
    use super::{Access, OPERATION, SECOND, StopAt, drive, registration};
    use crate::{Purpose, ReleaseKind};
    use std::pin::pin;

    for retry in [false, true] {
        for cut in [StopAt::BeforeRecord, StopAt::AfterRecord] {
            for seconds in 1..=3 {
                let mut replies = vec![Reply::head(200, Some("AA"))];
                if retry {
                    replies.push(Reply::rejection("AA", Some("AQ")));
                }
                replies.push(Reply::success(if retry { "AQ" } else { "AA" }, None));
                let h = setup(
                    Log {
                        pause_dispatch: Some((Purpose::NewAccount, cut)),
                        pause_in_retry: retry,
                        nonce_lifetime: Some(SECOND * 2),
                        permit_lifetime: Some(OPERATION),
                        commit_timeout: Some(SECOND * 5),
                        ..Log::default()
                    },
                    replies,
                );
                let mut work = pin!(h.submit(
                    1,
                    4,
                    Access::Register {
                        external: None,
                        encode: &registration,
                    }
                ));
                assert!(super::super::poll(work.as_mut()).is_pending());
                let prior = usize::from(retry);
                assert_eq!(h.log.count(Mark::Write), prior);
                h.log.control.advance_to(Duration::from_secs(seconds));
                h.log.control.release();
                let result = drive(work);
                if seconds < 2 {
                    result.unwrap();
                    assert_eq!(h.log.count(Mark::Write), prior + 1);
                    continue;
                }
                let failure = result.unwrap_err();
                assert_eq!(failure.kind, FailureKind::InvalidResponse);
                assert_eq!(
                    failure.effect,
                    if retry {
                        Certainty::Rejected
                    } else {
                        Certainty::Unsent
                    }
                );
                let debited = cut == StopAt::AfterRecord;
                let last = failure.evidence.decisive_attempt().unwrap();
                assert_eq!(last.effect, Certainty::Unsent);
                assert_eq!(last.settled, debited);
                assert!(!last.handed_off());
                let release = if debited {
                    ReleaseKind::Settled
                } else {
                    ReleaseKind::Fenced
                };
                assert_eq!(last.pin.as_ref().unwrap().released, Some(release));
                let charges = prior + 1 + usize::from(debited);
                assert_eq!(h.log.count(Mark::Debit), charges);
                assert_eq!(h.log.count(Mark::Settle), charges);
                assert_eq!(h.log.count(Mark::Write), prior);
                assert_eq!(h.log.count(Mark::Sign), prior + 1);
            }
        }
    }
}

#[test]
fn the_handoff_checks_one_tick_and_then_the_directory_guard() {
    // Design sections 4.1 and 5.2. A fresh nonce has a longer lifetime than the operation.
    // The final sample must also precede the last directory check.
    use super::{OPERATION, SECOND};
    use crate::ReleaseKind;
    use std::sync::Arc;

    for (writes, expected) in [
        (0, Some(FailureKind::Deadline)),
        (0, Some(FailureKind::BindingMismatch)),
        (1, None),
    ] {
        let h = Arc::new(setup(
            Log {
                permit_lifetime: Some(OPERATION),
                nonce_lifetime: Some(OPERATION + SECOND),
                ..Log::default()
            },
            vec![Reply::head(200, Some("AA")), Reply::success("AA", None)],
        ));
        let weak = Arc::downgrade(&h);
        *h.log.at_handoff.lock().unwrap() = Some(Box::new(move || {
            let h = weak.upgrade().unwrap();
            assert_eq!(h.log.signed_starts.load(SeqCst), 0);
            match expected {
                Some(FailureKind::Deadline) => h.log.control.advance_to(OPERATION),
                Some(FailureKind::BindingMismatch) => {
                    h.client.install_fixture(super::super::ENDPOINTS).unwrap();
                }
                _ => {
                    // The next clock call must belong to the transport. If the wrapper
                    // reads again for nonce age, that tick already signals expiry.
                    let weak = Arc::downgrade(&h);
                    *h.log.control.next_sample.lock().unwrap() = Some(Box::new(move || {
                        let h = weak.upgrade().unwrap();
                        if h.log.signed_starts.load(SeqCst) == 0 {
                            h.log.control.advance_to(OPERATION);
                        }
                    }));
                }
            }
        }));
        let result = h.register(1, 2);
        assert!(h.log.at_handoff.lock().unwrap().is_none());
        assert_eq!(h.log.count(Mark::Debit), 2);
        assert_eq!(h.log.count(Mark::Settle), 2);
        assert_eq!(h.log.count(Mark::Release), 1);
        if let Some(kind) = expected {
            let failure = result.unwrap_err();
            assert_eq!((failure.kind, failure.effect), (kind, Certainty::Unsent));
            let parent = failure.evidence.decisive_attempt().unwrap();
            assert!(parent.dispatched() && parent.settled && !parent.handed_off());
            assert_eq!(
                parent.pin.as_ref().unwrap().released,
                Some(ReleaseKind::Settled)
            );
            assert_eq!(h.log.signed_starts.load(SeqCst), 0);
        } else {
            result.unwrap();
            assert_eq!(h.log.signed_starts.load(SeqCst), 1);
        }
        assert_eq!(h.log.count(Mark::Write), writes);
    }
}

#[test]
fn a_refresh_during_the_adapters_clock_check_stops_work_after_transfer() {
    // Design §4.1. Once transferred, local refusal cannot prove to the wrapper
    // that the adapter performed no write. Keep the unresolved pin and charge.
    use std::sync::Arc;

    let h = Arc::new(setup(
        Log::default(),
        vec![Reply::head(200, Some("AA")), Reply::success("AA", None)],
    ));
    let weak = Arc::downgrade(&h);
    *h.log.start_check.lock().unwrap() = Some(Box::new(move || {
        let h = weak.upgrade().unwrap();
        assert_eq!(h.log.signed_starts.load(SeqCst), 1);
        h.client.install_fixture(super::super::ENDPOINTS).unwrap();
    }));
    let failure = h.register(1, 2).unwrap_err();
    assert_eq!(
        (failure.kind, failure.effect, failure.stage),
        (
            FailureKind::PolicyDenied,
            Certainty::Unknown,
            Stage::PossibleWrite
        )
    );
    let parent = failure.evidence.decisive_attempt().unwrap();
    assert!(parent.handed_off() && parent.settled);
    assert!(parent.pin.as_ref().unwrap().released.is_none());
    assert_eq!(h.log.count(Mark::Debit), 2);
    assert_eq!(h.log.count(Mark::Settle), 2);
    assert_eq!(h.log.count(Mark::Write), 0);
    assert_eq!(h.log.count(Mark::Release), 0);
}
