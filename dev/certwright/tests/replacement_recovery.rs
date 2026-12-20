//! Classical replacement recovery (design §§9.2, 10.2–3 and 15.3). The supervisor and
//! independent issuer outlive the worker. Only the supervisor can authorize another operation.
#![cfg(test)]
#![cfg(feature = "https")]

#[path = "replacement_recovery/journal.rs"]
mod journal;
#[path = "replacement_recovery/peer.rs"]
mod peer;
#[expect(dead_code, reason = "only the synthetic issuer is needed here")]
#[path = "orders/pki.rs"]
mod pki;
#[path = "../examples/restart/service.rs"]
mod service;
#[path = "replacement_recovery/worker.rs"]
mod worker;

use std::time::Duration;

use certwright_mock::TlsVersion::{Tls12, Tls13};
use peer::{
    Cut::{After, Before, Continue},
    Script::{
        AccountLimited, AccountUnavailable, AlreadyReplaced, ChangedEcho, Located,
        LostOrdinaryReply, LostReply, Malformed, MatchingEcho, NoIo, Ordinary, OrdinaryRead,
        Refresh, Truncated,
    },
    Trial,
};
use service::Exit::{Lost, Reported};

const WAIT: Duration = Duration::from_secs(20);
const NOW: u64 = 1_893_456_000; // 2030-01-01 UTC
const HOLD: u64 = 60; // Positive synthetic recovery floor, measured from restart (design §10.2).
const HELD: u8 = 1;
const DENIED: u8 = 2;
const CREATED: u8 = 3;
const PROVISIONAL: u8 = 4;
const RECONCILED: u8 = 5;
const REJECTED: u8 = 6;

// RFC 8555 §§6.4 and 7.4 and RFC 9773 §§4.1 and 5. Retain the serial's DER sign byte.
const ACCOUNT: &str = "/accounts/1";
const NEW_ORDER: &str = "/new-order";
const ORDER: &str = "/orders/%41?tag=%2f&tag=%2F";
const CERT_ID: &str = "AQID.AIA";

#[test]
fn replacement_worker() {
    if std::env::var_os("CERTWRIGHT_RESTART_WORKER").is_some() {
        let start = service::start().unwrap();
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(worker::run(start));
        service::report(code).unwrap();
    }
}

#[test]
fn only_a_saved_refusal_and_a_fresh_grant_allow_an_ordinary_order() {
    for tls in [Tls12, Tls13] {
        // The last cut loses the refusal acknowledgment. The same 409 before the
        // commit in the next test cannot support a new order.
        for (refusal, cut) in [
            (AlreadyReplaced, After("returned")),
            (Malformed, After("returned")),
            (AlreadyReplaced, After("rejected")),
        ] {
            let mut s = Trial::new(tls);
            assert_eq!(s.run("replace", refusal, cut), Lost);
            assert_eq!(s.count("rejected"), 1);
            assert_eq!(
                s.count("settle"),
                if cut == After("rejected") { 3 } else { 4 }
            );
            assert_eq!(s.run("review", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("ordinary", Ordinary, Continue), Reported(CREATED));
            s.finish(3, 11, 3, &[11]);
        }
    }
}

#[test]
fn lost_acceptance_or_incomplete_refusal_blocks_orders_even_after_the_hold() {
    for tls in [Tls12, Tls13] {
        for (script, cut, effects) in [
            (LostReply, After("settle"), &[4][..]),
            (Truncated, After("settle"), &[]),
            (AlreadyReplaced, Before("rejected"), &[]),
        ] {
            let mut s = Trial::new(tls);
            assert_eq!(s.run("replace", script, cut), Lost);
            assert_eq!(s.count("rejected"), 0);
            assert_eq!(
                s.count("settle"),
                if script == AlreadyReplaced { 3 } else { 4 }
            );
            s.at = NOW + 100;
            assert_eq!(s.run("ordinary", NoIo, Continue), Reported(HELD));
            s.at += HOLD;
            // A new ID and a funded request still cannot erase a possible earlier effect.
            assert_eq!(s.run("replace", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("ordinary", Refresh, Continue), Reported(DENIED));
            s.finish(4, 10, 4, effects);
        }
    }
}

#[test]
fn an_unanswered_ordinary_order_after_refusal_defers_reads_and_blocks_both_creations() {
    for tls in [Tls12, Tls13] {
        for cut in [After("settle"), Before("settle")] {
            let mut s = Trial::new(tls);
            assert_eq!(
                s.run("replace", AlreadyReplaced, Continue),
                Reported(REJECTED)
            );
            assert_eq!(s.count("rejected"), 1);
            assert_eq!(s.run("ordinary", LostOrdinaryReply, cut), Lost);

            // Start the floor from recovery, well after both original dispatches.
            let recovery = NOW + 100;
            for at in [recovery, recovery + 59] {
                s.at = at;
                assert_eq!(s.run("review", NoIo, Continue), Reported(HELD));
                assert_eq!(s.count("floor"), 1);
                assert_eq!(s.count("allocate"), 9);
            }
            s.check_ordinary_hold(cut == After("settle"), recovery + 60);
            // The supervisor authorizes discovery and account refresh only. Even
            // fresh creation grants cannot erase the ordinary order's possible effect.
            s.at = recovery + 60;
            assert_eq!(s.run("review", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("replace", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("ordinary", Refresh, Continue), Reported(DENIED));
            assert_eq!(
                s.count("settle"),
                if cut == After("settle") { 17 } else { 16 }
            );
            s.finish(7, 17, 7, &[8]);
        }
    }
}

#[test]
fn an_expired_recovery_floor_does_not_clear_a_later_account_hold() {
    for tls in [Tls12, Tls13] {
        for (script, cut) in [
            (AccountUnavailable, Before("settle")),
            (AccountLimited, After("settle")),
        ] {
            let mut s = Trial::new(tls);
            assert_eq!(s.run("replace", LostReply, After("settle")), Lost);
            s.at = NOW + 100;
            assert_eq!(s.run("review", NoIo, Continue), Reported(HELD));
            s.at += HOLD;
            assert_eq!(s.run("review", script, cut), Lost);
            assert_eq!(s.count("body_limit"), usize::from(script == AccountLimited));
            // The receipt fixes the deadline. Restart neither shortens nor renews it.
            s.at += 89;
            assert_eq!(s.run("review", NoIo, Continue), Reported(HELD));
            assert_eq!(s.count("floor"), 1);
            s.at += 1;
            assert_eq!(s.run("review", Refresh, Continue), Reported(DENIED));
            assert_eq!(
                s.count("settle"),
                if cut == After("settle") { 10 } else { 9 }
            );
            s.finish(5, 10, 2, &[4]);
        }
    }
}

#[test]
fn a_saved_location_allows_only_a_bound_read_with_the_original_echo() {
    for tls in [Tls12, Tls13] {
        let mut s = Trial::new(tls);
        assert_eq!(s.run("replace", Located, After("headers")), Lost);
        assert_eq!(s.count("settle"), 3);
        assert_eq!(s.run("ordinary", Refresh, Continue), Reported(DENIED));
        assert_eq!(s.run("read", ChangedEcho, Continue), Reported(PROVISIONAL));
        assert_eq!(s.count("snapshot"), 0);
        assert_eq!(s.run("read", MatchingEcho, Continue), Reported(RECONCILED));
        s.finish(4, 15, 3, &[4]);
    }
}

// RFC 8555 §7.4 and design §10.3. After a definitive refusal, the separately
// authorized ordinary order has its own intent, 201 Location and attempt.
#[test]
fn a_saved_ordinary_location_reconciles_only_the_second_creation() {
    for tls in [Tls12, Tls13] {
        for cut in [After("headers"), Before("settle"), After("settle")] {
            let mut s = Trial::new(tls);
            assert_eq!(
                s.run("replace", AlreadyReplaced, Continue),
                Reported(REJECTED)
            );
            assert_eq!(s.run("ordinary", Ordinary, cut), Lost);
            assert_eq!(
                s.count("settle"),
                if cut == After("settle") { 8 } else { 7 }
            );
            assert_eq!(s.count("snapshot"), 0);
            s.check_ordinary_location();

            // Neither creation grant authorizes a read or a second submission.
            assert_eq!(s.run("replace", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("ordinary", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.count("floor"), 0);
            // The echo that would match the original replacement is unsolicited here.
            assert_eq!(s.run("read", MatchingEcho, Continue), Reported(PROVISIONAL));
            assert_eq!(s.count("snapshot"), 0);
            assert_eq!(s.run("read", OrdinaryRead, Continue), Reported(RECONCILED));
            s.finish(6, 22, 7, &[8]);
        }
    }
}
