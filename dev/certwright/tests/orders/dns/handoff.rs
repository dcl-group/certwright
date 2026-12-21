//! RFC 8555 §§7.1.4 and 7.2, design §§4.1 and 7.2. The member's UTC
//! lifetime and the monotonic operation deadline can advance independently.

use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, UNIX_EPOCH},
};

use certwright::{Certainty, Evidence, Failure, FailureKind, Purpose, ReleaseKind, Stage};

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
    ExpireAfterDebit,
    ExpireDuringResolution,
}

#[test]
fn a_utc_step_after_debit_limits_member_work_and_its_nonce() {
    for action in ACTIONS {
        for cached in [true, false] {
            run(action, cached, Adjustment::OneSecondLeft);
            run(action, cached, Adjustment::ExpireAfterDebit);
        }
    }
}

#[test]
fn a_utc_step_during_resolution_keeps_the_handoff_evidence() {
    for action in ACTIONS {
        for cached in [true, false] {
            run(action, cached, Adjustment::ExpireDuringResolution);
        }
    }
}

fn run(action: Purpose, cached: bool, adjustment: Adjustment) {
    let allowed = matches!(adjustment, Adjustment::OneSecondLeft);
    let requests = match (allowed, cached) {
        (false, _) => 6,
        (true, true) => 7,
        (true, false) => 8,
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
        let utc = Arc::clone(&p.utc);
        let adjust = move || utc.store(at, Relaxed);
        p.expect_sibling_expiry(UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap());
        if matches!(adjustment, Adjustment::ExpireDuringResolution) {
            p.log.lock().unwrap().during_resolution = Some(Box::new(adjust));
        } else {
            p.after_dispatch(purpose, adjust);
        }
        let der = finalize.then(|| signed(&leaf(), NAMES));
        if allowed {
            if !cached {
                p.nonce("BQ");
            }
            queue_success(p, action, der.as_deref());
        } else {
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
            check_success(&result.unwrap(), action, cached);
        } else {
            assert_eq!(p.debits.get(), 7);
            check_stop(&result.unwrap_err(), action, purpose, adjustment);
        }
    });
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

fn check_success(evidence: &Evidence, action: Purpose, cached: bool) {
    if !cached {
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
    let stage = if transferred {
        Stage::PossibleWrite
    } else {
        Stage::Dispatched
    };
    assert_eq!((row.purpose, row.stage), (purpose, stage));
    assert!(row.dispatched() && row.settled && row.status.is_none());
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
