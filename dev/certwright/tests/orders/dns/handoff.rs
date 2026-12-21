//! RFC 8555 §§7.1.4 and 7.2, design §§4.1 and 7.2. The member's UTC
//! lifetime and the monotonic operation deadline can advance independently.

use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, UNIX_EPOCH},
};

use certwright::{Certainty, Evidence, Failure, FailureKind, Method, Purpose, ReleaseKind, Stage};

use super::{APEX, ECHO, FINALIZE, ORDINARY, OWNER, Peer, Reply, post};
use crate::{
    peer::{NOW, cold, timed},
    pki::{NAMES, leaf, payload, signed},
};

const END: u64 = NOW + 10;
const ACTIONS: [Purpose; 3] = [
    Purpose::ReadChallenge,
    Purpose::Acknowledge,
    Purpose::Finalize,
];

#[derive(Clone, Copy)]
enum Adjustment {
    OneSecondLeft,
    ExpireBeforeDebit,
    ExpireAfterDebit,
    ExpireDuringResolution,
}

#[test]
fn expiry_before_the_fallback_get_charges_only_the_completed_head() {
    for action in ACTIONS {
        run(action, Method::Get, Adjustment::ExpireBeforeDebit);
    }
}

#[test]
fn a_utc_step_after_debit_limits_member_work_and_its_nonce() {
    for action in ACTIONS {
        for method in [Method::Post, Method::Head, Method::Get] {
            run(action, method, Adjustment::OneSecondLeft);
            run(action, method, Adjustment::ExpireAfterDebit);
        }
    }
}

#[test]
fn a_utc_step_during_resolution_keeps_the_handoff_evidence() {
    for action in ACTIONS {
        for method in [Method::Post, Method::Head, Method::Get] {
            run(action, method, Adjustment::ExpireDuringResolution);
        }
    }
}

fn run(action: Purpose, method: Method, adjustment: Adjustment) {
    let cached = method == Method::Post;
    let allowed = matches!(adjustment, Adjustment::OneSecondLeft);
    let before_debit = matches!(adjustment, Adjustment::ExpireBeforeDebit);
    let requests = match (allowed, method) {
        (false, Method::Get) | (true, Method::Post) => 7,
        (false, _) => 6,
        (true, Method::Head) => 8,
        (true, Method::Get) => 9,
        _ => panic!("unexpected handoff method"),
    };
    let mut effects = vec![3, 5];
    if allowed && action != Purpose::ReadChallenge {
        effects.push(requests);
    }
    timed(requests, &effects, |p, account, ticks| {
        let finalize = action == Purpose::Finalize;
        let order = p.profiled_order(account, if finalize { "ready" } else { "pending" });
        let status = if finalize { "valid" } else { "pending" };
        let body = ORDINARY
            .authorization_body(p, status, &ORDINARY.challenge_body(p, status))
            .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:10Z");
        let reply = Reply::json(200, &body);
        let reply = if cached { reply.nonce("BQ") } else { reply };
        p.queue(p.kid(APEX, "BA", "", &reply));
        let member = ORDINARY.member(p, &order);
        let active = p
            .run(p.client.read_authorization(&p.op(), account, member))
            .unwrap()
            .value;
        let approval = (action == Purpose::Acknowledge).then(|| {
            let held = ORDINARY.material(p, &order, &active);
            let value = held.value().to_owned();
            held.approve(OWNER, &value).unwrap()
        });

        let purpose = if cached { action } else { Purpose::NewNonce };
        let at = if allowed { END - 1 } else { END };
        p.expect_retained_expiry(UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap());
        adjust_clock(p, method, purpose, adjustment, at);
        if method == Method::Get {
            p.nonce_fallback(allowed.then_some("BQ"));
        }
        let der = finalize.then(|| signed(&leaf(), NAMES));
        if allowed {
            if method == Method::Head {
                p.nonce("BQ");
            }
            queue_success(p, action, der.as_deref());
        } else if !before_debit {
            p.expect_no_request();
        }
        let result = if let Some(der) = der {
            p.run(
                p.client
                    .finalize_csr(&p.op(), account, &order.ready().unwrap(), &der),
            )
            .map(|done| done.evidence)
        } else if let Some(approval) = approval {
            p.run(p.client.acknowledge(&p.op(), account, approval))
                .map(|done| done.evidence)
        } else {
            p.run(
                p.client
                    .read_challenge(&p.op(), account, active.challenge().unwrap()),
            )
            .map(|done| done.evidence)
        };
        assert_eq!((p.utc.load(Relaxed), ticks.load(Relaxed)), (at, 0));
        if allowed {
            check_success(&result.unwrap(), action, method);
        } else {
            let stopped = result.unwrap_err();
            assert_eq!(stopped.evidence.decisive_attempt().unwrap().method, method);
            if method == Method::Get {
                check_fallback(&stopped.evidence, None);
            }
            let withheld = usize::from(!before_debit);
            assert_eq!(p.debits.get(), requests.checked_add(withheld).unwrap());
            check_stop(&stopped, action, purpose, adjustment);
        }
    });
}

// Arm the GET only after the HEAD has completed its own header transaction.
fn adjust_clock(p: &Peer, method: Method, purpose: Purpose, adjustment: Adjustment, at: u64) {
    let events = Arc::downgrade(&p.log);
    let utc = Arc::clone(&p.utc);
    let arm = move || {
        let adjust = move || utc.store(at, Relaxed);
        let events = events.upgrade().unwrap();
        let mut log = events.lock().unwrap();
        match adjustment {
            Adjustment::ExpireDuringResolution => {
                assert!(log.during_resolution.replace(Box::new(adjust)).is_none());
            }
            Adjustment::ExpireBeforeDebit => {
                assert!(
                    log.before_dispatch
                        .replace((purpose, Box::new(adjust)))
                        .is_none()
                );
            }
            Adjustment::OneSecondLeft | Adjustment::ExpireAfterDebit => {
                assert!(
                    log.after_dispatch
                        .replace((purpose, Box::new(adjust)))
                        .is_none()
                );
            }
        }
        Ok(())
    };
    if method == Method::Get {
        p.after_head(Method::Head, arm);
    } else {
        arm().unwrap();
    }
}

fn check_fallback(evidence: &Evidence, status: Option<u16>) {
    let [parent, head, get] = evidence.attempts.as_slice() else {
        panic!("expected both nonce methods")
    };
    assert_eq!((head.method, head.status), (Method::Head, Some(405)));
    assert_eq!((get.method, get.status), (Method::Get, status));
    assert!(head.handed_off() && head.headers_recorded && head.settled);
    assert_eq!(get.settled, get.dispatched());
    assert_eq!(
        (head.parent, get.parent),
        (Some(parent.id), Some(parent.id))
    );
}

fn queue_success(p: &Peer, action: Purpose, der: Option<&[u8]>) {
    if let Some(der) = der {
        let body = p.order("processing", ECHO);
        p.queue(
            p.kid(FINALIZE, "BQ", &payload(der), &Reply::json(200, &body))
                .effect(),
        );
    } else {
        let body = ORDINARY.challenge_body(p, "valid");
        let reply = ORDINARY.response(&body, "Bg");
        if action == Purpose::Acknowledge {
            p.queue(p.kid(ORDINARY.challenge, "BQ", "{}", &reply).effect());
        } else {
            p.queue(p.kid(ORDINARY.challenge, "BQ", "", &reply));
        }
    }
}

fn check_success(evidence: &Evidence, action: Purpose, method: Method) {
    if method == Method::Get {
        check_fallback(evidence, Some(204));
    } else if method == Method::Head {
        cold(evidence);
    }
    let effect = if action == Purpose::ReadChallenge {
        Certainty::NotApplicable
    } else {
        Certainty::Confirmed
    };
    post(evidence, action, 200, effect);
}

fn check_stop(stopped: &Failure, action: Purpose, purpose: Purpose, adjustment: Adjustment) {
    let transferred = matches!(adjustment, Adjustment::ExpireDuringResolution);
    let parent_debit = purpose == action;
    let effect = if action == Purpose::ReadChallenge {
        Certainty::NotApplicable
    } else if transferred && parent_debit {
        Certainty::Unknown
    } else {
        Certainty::Unsent
    };
    assert_eq!(
        (stopped.kind, stopped.effect),
        (FailureKind::Deadline, effect)
    );
    let row = stopped.evidence.decisive_attempt().unwrap();
    let stage = match adjustment {
        Adjustment::ExpireBeforeDebit => Stage::Admitted,
        Adjustment::ExpireAfterDebit => Stage::Dispatched,
        Adjustment::ExpireDuringResolution => Stage::PossibleWrite,
        Adjustment::OneSecondLeft => panic!("expected a stop"),
    };
    assert_eq!((row.purpose, row.stage), (purpose, stage));
    let charged = stage != Stage::Admitted;
    assert_eq!((row.dispatched(), row.settled), (charged, charged));
    assert!(row.status.is_none());
    assert_eq!(row.handed_off(), transferred);
    let parent = &stopped.evidence.attempts[0];
    assert_eq!(parent.dispatched(), parent_debit);
    if action == Purpose::Finalize {
        let release = match (parent_debit, transferred) {
            (false, _) => Some(ReleaseKind::Fenced),
            (true, false) => Some(ReleaseKind::Settled),
            (true, true) => None,
        };
        assert_eq!(parent.pin.as_ref().unwrap().released, release);
    }
}

// RFC 8555 §§7.1.3–4. A later authorization can outlive the order. The
// order's retained expiry still bounds both calls and their nonce children.
#[test]
fn ready_omission_inherits_the_previous_order_window() {
    use crate::{peer::EXPIRY, preflight::ready_omitting_expiry};
    for at in [EXPIRY - 1, EXPIRY] {
        let (requests, effects): (usize, &[usize]) = if at == EXPIRY {
            (10, &[3, 5])
        } else {
            (11, &[3, 5, 11])
        };
        timed(requests, effects, |p, account, ticks| {
            let end = UNIX_EPOCH.checked_add(Duration::from_secs(EXPIRY)).unwrap();
            let current = ready_omitting_expiry(p, account);
            let ready = current.ready().unwrap();
            let member = ORDINARY.member(p, &current);
            let valid =
                ORDINARY.authorization_body(p, "valid", &ORDINARY.challenge_body(p, "valid"));
            p.expect_retained_expiry(end);
            p.nonce("BQ");
            p.queue(p.kid(APEX, "BQ", "", &Reply::json(200, &valid)));
            let active = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap();
            cold(&active.evidence);
            assert!(active.value.observation().expires().unwrap() > end);
            let der = signed(&leaf(), NAMES);
            p.expect_retained_expiry(end);
            p.nonce("Bg");
            // Start the full submission with a valid CSR in the last eligible second.
            p.utc.store(EXPIRY - 1, Relaxed);
            let utc = Arc::clone(&p.utc);
            p.after_dispatch(Purpose::Finalize, move || utc.store(at, Relaxed));
            if at == EXPIRY {
                p.expect_no_request();
            } else {
                let updated = p.order("processing", "");
                p.queue(
                    p.kid(FINALIZE, "Bg", &payload(&der), &Reply::json(200, &updated))
                        .effect(),
                );
            }
            let result = p.run(p.client.finalize_csr(&p.op(), account, &ready, &der));
            assert_eq!((p.utc.load(Relaxed), ticks.load(Relaxed)), (at, 0));
            assert_eq!(p.debits.get(), 11);
            if at == EXPIRY {
                let err = result.unwrap_err();
                cold(&err.evidence);
                check_stop(
                    &err,
                    Purpose::Finalize,
                    Purpose::Finalize,
                    Adjustment::ExpireAfterDebit,
                );
            } else {
                let sent = result.unwrap();
                cold(&sent.evidence);
                post(&sent.evidence, Purpose::Finalize, 200, Certainty::Confirmed);
            }
        });
    }
}
