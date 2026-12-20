//! RFC 8555 §§7.1.2–3, 7.1.6 and 7.3.6. A later worker may receive a
//! contradictory response. The journal must retain prior comparison evidence.

use super::{
    Active, After, Before, COLLECTED, Collect, Lost, REFUSED, REVOKED, Reported, Retired, STOP,
    Trial, VERSIONS, peer::Response,
};

#[test]
fn a_conflicting_account_header_stops_both_revocation_roles_after_restart() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            let role = if work == Active { "account" } else { "retired" };
            for cut in [
                Some(("headers", role, After)),
                Some(("settle", role, After)),
                None,
            ] {
                let mut s = Trial::new(version);
                assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
                s.approve();
                s.response = Response::DifferentAccount;
                let expected = if cut.is_some() {
                    Lost
                } else {
                    Reported(REFUSED)
                };
                assert_eq!(s.run(work, 3, cut), expected);
                let heads = s.matching("headers", role);
                assert_eq!(heads.last().unwrap()["blocked"], true);
                s.response = Response::Normal;
                assert_eq!(s.run(work, 0, None), Reported(STOP));
                assert_eq!(s.matching("dispatch", "revoke").len(), 0);
                s.finish(&[], 0, 4);
            }
        }
    }
}

#[test]
fn terminal_account_status_survives_loss_of_the_settlement_reply() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            let role = if work == Active { "account" } else { "retired" };
            for (status, cut) in [
                ("deactivated", Some(("settle", role, After))),
                ("revoked", None),
            ] {
                let mut s = Trial::new(version);
                assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
                s.approve();
                s.response = Response::AccountStatus(status);
                let expected = if cut.is_some() {
                    Lost
                } else {
                    Reported(REFUSED)
                };
                assert_eq!(s.run(work, 3, cut), expected);
                let rows = s.matching("settle", role);
                let saved = rows.last().unwrap();
                assert_eq!(saved["account_status"], status);
                assert_eq!(saved["blocked"], true);
                s.response = Response::Normal;
                assert_eq!(s.run(work, 0, None), Reported(STOP));
                assert_eq!(s.matching("dispatch", "revoke").len(), 0);
                s.finish(&[], 0, 4);
            }
        }
    }
}

#[test]
fn an_unknown_account_status_requires_a_fresh_confirmation() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            let mut s = Trial::new(version);
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            s.approve();
            s.response = Response::AccountStatus("future-restriction");
            assert_eq!(s.run(work, 3, None), Reported(REFUSED));
            let rows = s.matching("settle", "");
            assert_eq!(rows.last().unwrap()["account_status"], "unknown");
            assert_eq!(s.matching("dispatch", "revoke").len(), 0);
            s.response = Response::Normal;
            assert_eq!(s.run(work, 4, None), Reported(REVOKED));
            s.finish(&[], 1, 6);
        }
    }
}

#[test]
fn invalid_order_settlement_blocks_a_contradictory_later_download() {
    for version in VERSIONS {
        for cut in [Some(("settle", "order", After)), None] {
            let mut s = Trial::new(version);
            s.response = Response::InvalidOrder;
            let expected = if cut.is_some() { Lost } else { Reported(STOP) };
            assert_eq!(s.run(Collect, 4, cut), expected);
            let rows = s.matching("settle", "order");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["blocked"], true);
            assert!(rows[0]["order_v1"].is_string());
            assert_eq!(s.matching("order", "").len(), 0);
            s.response = Response::Normal;
            assert_eq!(s.run(Collect, 0, None), Reported(STOP));
            assert_eq!(s.matching("dispatch", "primary").len(), 0);
            s.finish(&[], 0, 2);
        }
    }
}

#[test]
fn settled_order_fields_remain_binding_before_certificate_publication() {
    for version in VERSIONS {
        for cut in [
            ("settle", "order", After),
            ("order", "", Before),
            ("order", "", After),
        ] {
            let mut s = Trial::new(version);
            s.response = Response::DifferentFinalize;
            assert_eq!(s.run(Collect, 4, Some(cut)), Lost);
            let rows = s.matching("settle", "order");
            assert_eq!(rows.len(), 1);
            assert!(rows[0]["order_v1"].is_string());
            assert_eq!(rows[0]["blocked"], false);
            s.response = Response::Normal;
            assert_eq!(s.run(Collect, 4, None), Reported(REFUSED));
            assert_eq!(s.matching("quarantine", "order").len(), 1);
            assert_eq!(s.run(Collect, 0, None), Reported(STOP));
            assert_eq!(s.matching("dispatch", "primary").len(), 0);
            s.finish(&[], 0, 4);
        }
    }
}

#[test]
fn matching_settled_order_history_allows_a_separate_read_after_interruption() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        assert_eq!(s.run(Collect, 4, Some(("order", "", Before))), Lost);
        assert_eq!(s.matching("order", "").len(), 0);
        let first = s.matching("settle", "order");
        assert_eq!(first.len(), 1);
        assert!(first[0]["order_v1"].is_string());
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        let second = s.matching("settle", "order");
        assert_eq!(second.len(), 2);
        assert_ne!(first[0]["id"], second[1]["id"]);
        let certificate = s.matching("order", "");
        assert_eq!(certificate.len(), 1);
        assert_eq!(certificate[0]["id"], second[1]["id"]);
        assert_eq!(s.matching("dispatch", "primary").len(), 1);
        s.approve();
        s.finish(&[], 0, 5);
    }
}
