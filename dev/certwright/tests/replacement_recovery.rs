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
        AccountLimited, AccountUnavailable, AlreadyReplaced, ChangedAuthorization, ChangedEcho,
        ChangedFinalize, ChangedReplacementAuthorization, ChangedReplacementFinalize,
        CompleteReplacement, Located, LostOrdinaryReply, LostReply, Malformed, MatchingEcho,
        MissingReplacementEcho, NoIo, Ordinary, OrdinaryRead, Refresh, Truncated,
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
const QUARANTINED: u8 = 7;
const UNLOCATED: u8 = 8;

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
            assert_eq!(s.run("read", NoIo, Continue), Reported(DENIED));
            assert_eq!(s.run("review", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("replace", Refresh, Continue), Reported(DENIED));
            assert_eq!(s.run("ordinary", Refresh, Continue), Reported(DENIED));
            assert_eq!(
                s.count("settle"),
                if cut == After("settle") { 17 } else { 16 }
            );
            s.finish(8, 17, 7, &[8]);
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
        assert_eq!(s.run("replace", Refresh, Continue), Reported(DENIED));
        assert_eq!(s.run("read", ChangedEcho, Continue), Reported(PROVISIONAL));
        assert_eq!(s.count("snapshot"), 0);
        assert_eq!(s.run("read", MatchingEcho, Continue), Reported(RECONCILED));
        s.finish(5, 18, 4, &[4]);
    }
}

// RFC 8555 §7.4 and RFC 9773 §5. A 201 alone leaves a provisional Location.
// Only a checked representation can bind the finalize URL and authorization set.
#[test]
fn replacement_settlement_preserves_only_checked_order_fields() {
    for tls in [Tls12, Tls13] {
        for (creation, cut, read, expected) in [
            (
                CompleteReplacement,
                Before("settle"),
                ChangedReplacementFinalize,
                RECONCILED,
            ),
            (
                CompleteReplacement,
                After("settle"),
                MatchingEcho,
                RECONCILED,
            ),
            (
                CompleteReplacement,
                After("settle"),
                ChangedReplacementFinalize,
                QUARANTINED,
            ),
            (
                CompleteReplacement,
                After("settle"),
                ChangedReplacementAuthorization,
                QUARANTINED,
            ),
            (
                Located,
                After("settle"),
                ChangedReplacementFinalize,
                RECONCILED,
            ),
            (
                MissingReplacementEcho,
                After("settle"),
                ChangedReplacementAuthorization,
                RECONCILED,
            ),
        ] {
            let mut s = Trial::new(tls);
            assert_eq!(s.run("replace", creation, cut), Lost);
            s.check_replacement_location(creation, cut);
            assert_eq!(s.count("snapshot"), 0);
            assert_eq!(s.run("read", read, Continue), Reported(expected));
            assert_eq!(s.count("floor"), 0);
            if expected == QUARANTINED {
                assert_eq!(s.run("read", NoIo, Continue), Reported(QUARANTINED));
                s.finish(3, 8, 0, &[4]);
            } else {
                s.finish(2, 8, 0, &[4]);
            }
        }
    }
}

#[test]
fn replacement_results_distinguish_checked_orders_from_unresolved_creations() {
    for tls in [Tls12, Tls13] {
        let mut s = Trial::new(tls);
        assert_eq!(
            s.run("replace", CompleteReplacement, Continue),
            Reported(CREATED)
        );
        s.check_replacement_location(CompleteReplacement, Continue);
        s.finish(1, 4, 0, &[4]);

        for creation in [Located, MissingReplacementEcho] {
            let mut s = Trial::new(tls);
            assert_eq!(s.run("replace", creation, Continue), Reported(PROVISIONAL));
            s.check_replacement_location(creation, Continue);
            assert_eq!(s.count("snapshot"), 0);
            assert_eq!(s.run("read", MatchingEcho, Continue), Reported(RECONCILED));
            s.finish(2, 8, 0, &[4]);
        }

        for (creation, effects) in [(LostReply, &[4][..]), (Truncated, &[])] {
            let mut s = Trial::new(tls);
            assert_eq!(s.run("replace", creation, Continue), Reported(UNLOCATED));
            assert_eq!(s.run("review", NoIo, Continue), Reported(HELD));
            assert_eq!(s.count("floor"), 1);
            s.finish(2, 4, 0, effects);
        }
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

// A 201 Location alone has no order fields. A committed settlement does, even
// if the worker has yet to publish its snapshot (design §§7.1 and 10.3).
#[test]
fn ordinary_settlement_binds_the_first_known_order_fields() {
    for tls in [Tls12, Tls13] {
        for reply in [ChangedFinalize, ChangedAuthorization] {
            for cut in [Before("settle"), After("settle")] {
                let mut s = Trial::new(tls);
                assert_eq!(
                    s.run("replace", AlreadyReplaced, Continue),
                    Reported(REJECTED)
                );
                assert_eq!(s.run("ordinary", Ordinary, cut), Lost);
                s.check_ordinary_location();
                assert_eq!(s.count("snapshot"), 0);
                let result = s.run("read", reply, Continue);
                if cut == Before("settle") {
                    assert_eq!(result, Reported(RECONCILED));
                    assert_eq!(s.count("quarantine"), 0);
                    s.finish(3, 12, 1, &[8]);
                } else {
                    assert_eq!(result, Reported(QUARANTINED));
                    assert_eq!(s.count("quarantine"), 1);
                    assert_eq!(s.run("read", NoIo, Continue), Reported(QUARANTINED));
                    s.finish(4, 12, 1, &[8]);
                }
            }
        }
    }
}

#[test]
fn an_interrupted_read_retains_its_comparison_and_quarantine() {
    for tls in [Tls12, Tls13] {
        for (grant, creation, first, changed) in [
            ("replace", Located, MatchingEcho, ChangedReplacementFinalize),
            ("ordinary", Ordinary, OrdinaryRead, ChangedAuthorization),
        ] {
            let mut s = Trial::new(tls);
            let ordinary = creation == Ordinary;
            if ordinary {
                assert_eq!(
                    s.run("replace", AlreadyReplaced, Continue),
                    Reported(REJECTED)
                );
            }
            assert_eq!(s.run(grant, creation, After("headers")), Lost);
            assert_eq!(s.run("read", first, After("settle")), Lost);
            assert_eq!(s.count("snapshot"), 0);
            assert_eq!(s.run("read", changed, After("quarantine")), Lost);
            assert_eq!(s.count("quarantine"), 1);
            for action in ["read", "replace", "ordinary"] {
                assert_eq!(s.run(action, NoIo, Continue), Reported(QUARANTINED));
            }
            if ordinary {
                s.finish(7, 16, 1, &[8]);
            } else {
                s.finish(6, 12, 0, &[4]);
            }
        }
    }
}
