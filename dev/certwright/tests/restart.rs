//! Reuse the packaged restart application and storage service against an independent TLS peer.
//! Keep the account, authenticated current revision and private issuer outside every worker.
#![cfg(test)]
#![cfg(feature = "https")]

#[path = "restart/alternates.rs"]
mod alternates;
#[path = "restart/bounds.rs"]
mod bounds;
#[path = "restart/holds.rs"]
mod holds;
#[path = "restart/issuer.rs"]
mod issuer;
#[path = "restart/peer.rs"]
mod peer;
#[path = "orders/pki.rs"]
mod pki;
#[path = "restart/restrictions.rs"]
mod restrictions;
#[path = "restart/revocation.rs"]
mod revocation;
#[path = "../examples/restart/service.rs"]
mod service;
#[path = "../examples/restart/session.rs"]
mod session;
#[path = "restart/worker.rs"]
mod worker;

use certwright_mock::TlsVersion;
use peer::{
    Boundary::{After, Before, Cancel},
    Trial,
    Work::{Active, Collect, Retired},
};
use service::Exit::{Lost, Reported};
use session::{CANCELLED, COLLECTED, RECOVERED, REVOKED, STOP, UNCERTAIN};

const VERSIONS: [TlsVersion; 2] = [TlsVersion::Tls12, TlsVersion::Tls13];
const NOW: u64 = 1_893_456_000;
const EXPIRY: u64 = NOW + 7200;
const REFUSED: u8 = 8;

#[test]
fn restart_worker() {
    if std::env::var_os("CERTWRIGHT_RESTART_WORKER").is_some() {
        worker::run();
    }
}

// A local resume has an operation ID and no HTTP attempt. Losing the acknowledgment
// of that intent still excludes its ID from discovery and every later call.
#[test]
fn local_restoration_and_discovery_keep_separate_intents_across_worker_loss() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        assert_eq!(s.run(Collect, 0, Some(("intent", "", After))), Lost);
        assert_eq!(s.matching("intent", "").len(), 1);
        assert_eq!(s.matching("allocate", "").len(), 0);
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        let ids = s.matching("intent", "");
        assert_eq!(ids.len(), 6);
        let exchanges = s.matching("dispatch", "");
        assert_eq!(exchanges.len(), 5);
        assert_eq!(exchanges[0]["op"], ids[2]["op"]);
        assert_eq!(exchanges[1]["op"], ids[3]["op"]);
        assert_eq!(exchanges[2]["op"], ids[3]["op"]);
        assert_eq!(exchanges[3]["op"], ids[4]["op"]);
        assert_eq!(exchanges[4]["op"], ids[5]["op"]);
        s.approve();
        s.finish(&[], 0, 3);
    }
}

#[test]
fn only_a_committed_primary_satisfies_a_new_worker() {
    for version in VERSIONS {
        for (stage, cut, committed) in [
            ("headers", After, false),
            ("settle", After, false),
            ("primary", Before, false),
            ("primary", After, true),
        ] {
            let mut s = Trial::new(version);
            let call = if stage == "primary" { "" } else { "primary" };
            assert_eq!(s.run(Collect, 5, Some((stage, call, cut))), Lost);
            assert_eq!(s.matching("primary", "").len(), usize::from(committed));
            assert_eq!(
                s.run(Collect, if committed { 0 } else { 5 }, None),
                Reported(if committed { RECOVERED } else { COLLECTED })
            );
            assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
            s.approve();
            let rows = s.matching("dispatch", "primary");
            assert_eq!(rows.len(), if committed { 1 } else { 2 });
            let last = s.matching("primary", "").pop().unwrap();
            let projection: serde_json::Value =
                serde_json::from_str(last["collection_v1"].as_str().unwrap()).unwrap();
            assert!(
                projection["targets"]
                    .as_array()
                    .is_some_and(|t| t.len() == 1)
            );
            assert!(
                projection["artifacts"]
                    .as_array()
                    .is_some_and(|a| a.len() == 1)
            );
            s.finish(&[], 0, if committed { 3 } else { 6 });
        }
    }
}

#[test]
fn cancelled_before_handoff_keeps_the_http_debit_and_returns_only_unused_bytes() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        assert_eq!(
            s.run(Collect, 4, Some(("dispatch", "primary", Cancel))),
            Reported(CANCELLED)
        );
        let stopped = s.matching("settle", "primary");
        assert_eq!(stopped.len(), 1);
        assert!(
            stopped[0]["result"] == "unsent"
                && stopped[0]["spent"] == 0
                && stopped[0]["handed_off"] == false
        );
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        s.approve();
        s.finish(&[4], 0, 6);
    }
}

#[test]
fn lost_dispatch_reply_requires_a_positive_recovery_floor_and_forfeits_the_grant() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        assert_eq!(
            s.run(Collect, 4, Some(("dispatch", "primary", After))),
            Lost
        );
        s.at = NOW + 500;
        assert_eq!(s.run(Collect, 0, None), Reported(STOP));
        s.at = NOW + 799;
        assert_eq!(s.run(Collect, 0, None), Reported(STOP));
        s.at = NOW + 800;
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        let spent = s.matching("dispatch", "primary");
        assert_eq!(spent.len(), 2);
        assert_eq!(spent[0]["grant"], 16384);
        assert_eq!(s.matching("settle", "primary").len(), 1);
        s.approve();
        s.finish(&[4], 0, 6);
    }
}

#[test]
fn acknowledged_revocation_or_an_uncertain_write_never_submits_twice() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            for (stage, cut, observed) in [
                ("headers", After, false),
                ("settle", Before, false),
                ("settle", After, true),
            ] {
                let mut s = Trial::new(version);
                assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
                s.approve();
                assert_eq!(s.run(work, 4, Some((stage, "revoke", cut))), Lost);
                assert_eq!(
                    s.run(work, 0, None),
                    Reported(if observed { REVOKED } else { UNCERTAIN })
                );
                assert_eq!(s.matching("dispatch", "revoke").len(), 1);
                assert_eq!(s.matching("primary", "").len(), 1);
                s.finish(&[], 1, 5);
            }
        }
    }
}

#[test]
fn independent_decisions_check_original_leaf_and_trust_configuration_before_io() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        s.approve();
        let known = s.approval;
        s.approval = Some(certwright::Digest::new([1; 32]));
        assert_eq!(s.run(Active, 0, None), Reported(REFUSED));
        s.approval = known;
        let original = std::mem::take(&mut s.root);
        let other = certwright_mock::MockServer::start_with(version).unwrap();
        s.root = other.root_der().to_vec();
        assert_eq!(s.run(Active, 0, None), Reported(STOP));
        assert_eq!(other.shutdown().unwrap().connections, 0);
        s.root = original;
        assert_eq!(s.run(Active, 4, None), Reported(REVOKED));
        assert_eq!(s.run(Retired, 0, None), Reported(REVOKED));
        s.finish(&[], 1, 5);
    }
}

#[test]
fn spending_the_last_download_attempt_or_reaching_expiry_stops_before_discovery() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        for _ in 0..8 {
            assert_eq!(s.run(Collect, 5, Some(("headers", "primary", After))), Lost);
        }
        assert_eq!(s.run(Collect, 0, None), Reported(STOP));
        assert_eq!(s.matching("dispatch", "primary").len(), 8);
        assert_eq!(s.matching("settle", "primary").len(), 0);
        assert_eq!(s.matching("primary", "").len(), 0);
        s.finish(&[], 0, 24);

        let mut s = Trial::new(version);
        s.at = NOW + 1;
        assert_eq!(s.run(Collect, 5, Some(("headers", "primary", After))), Lost);
        for at in [NOW, EXPIRY] {
            s.at = at;
            assert_eq!(s.run(Collect, 0, None), Reported(STOP));
        }
        s.finish(&[], 0, 3);
    }
}
