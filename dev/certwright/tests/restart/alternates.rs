//! RFC 8555 §7.4.2 and design §10.1. Two representations of one issuance.

use serde_json::Value;

use super::{
    Active, After, Before, CANCELLED, COLLECTED, Cancel, Collect, Lost, NOW, RECOVERED, REFUSED,
    REVOKED, Reported, STOP, Trial, VERSIONS, peer::Work::Visit, session::VISITED,
};

fn projection(row: &Value) -> Value {
    serde_json::from_str(row["collection_v1"].as_str().unwrap()).unwrap()
}

fn candidates(s: &mut Trial, attempts: usize) {
    let primary = s.matching("primary", "").pop().unwrap();
    let extra = s.matching("alternate", "");
    assert_eq!(extra.len(), 1);
    let alternative = &extra[0];
    assert!(primary["issuance"].eq(&alternative["issuance"]));
    assert!(primary["leaf"].eq(&alternative["leaf"]));
    assert!(primary["digest"].ne(&alternative["digest"]));
    assert!(primary["id"].eq(&alternative["source"]));
    assert!(
        alternative["body"]
            .as_str()
            .unwrap()
            .eq(&s.issued.alternate())
    );
    assert_eq!(s.matching("dispatch", "primary").len(), 1);
    assert_eq!(s.matching("dispatch", "alternate").len(), attempts);
    for (record, targets) in [(&primary, 1), (alternative, 2)] {
        let collection = projection(record);
        assert_eq!(collection["targets"].as_array().unwrap().len(), targets);
        assert_eq!(collection["artifacts"].as_array().unwrap().len(), targets);
        assert_eq!(collection["edges"].as_array().unwrap().len(), 1);
        assert_eq!(collection["attempt_limit"], 8);
    }
    s.approve();
}

#[test]
fn an_explicit_second_path_survives_restart_without_a_second_issuance() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        s.offer = true;
        assert_eq!(s.run(Visit, 0, None), Reported(STOP));
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
        s.at = NOW + 45;
        assert_eq!(s.run(Visit, 5, None), Reported(VISITED));
        assert_eq!(s.run(Visit, 0, None), Reported(RECOVERED));
        assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
        candidates(&mut s, 1);
        assert_eq!(s.run(Active, 4, None), Reported(REVOKED));
        s.finish(&[], 1, 8);
    }
}

#[test]
fn an_unacknowledged_alternate_can_only_return_as_a_committed_artifact() {
    for version in VERSIONS {
        for (stage, call, boundary, count, committed) in [
            ("order", "", Before, 4, false),
            ("order", "", After, 4, false),
            ("headers", "alternate", After, 5, false),
            ("settle", "alternate", After, 5, false),
            ("alternate", "", Before, 5, false),
            ("alternate", "", After, 5, true),
        ] {
            let mut s = Trial::new(version);
            s.offer = true;
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            s.at = NOW + 1;
            assert_eq!(s.run(Visit, count, Some((stage, call, boundary))), Lost);
            assert_eq!(s.matching("alternate", "").len(), usize::from(committed));
            assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
            s.at = NOW + 2;
            if committed {
                assert_eq!(s.run(Visit, 0, None), Reported(RECOVERED));
            } else {
                assert_eq!(s.run(Visit, 5, None), Reported(VISITED));
            }
            assert_eq!(s.run(Visit, 0, None), Reported(RECOVERED));
            let (attempts, signatures) = match (count, committed) {
                (4, _) => (1, 8),
                (_, true) => (1, 6),
                (_, false) => (2, 9),
            };
            candidates(&mut s, attempts);
            s.finish(&[], 0, signatures);
        }
    }
}

#[test]
fn cancellation_and_a_different_leaf_preserve_the_first_artifact_and_all_debits() {
    for version in VERSIONS {
        let mut s = Trial::new(version);
        s.offer = true;
        assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
        assert_eq!(
            s.run(Visit, 4, Some(("dispatch", "alternate", Cancel))),
            Reported(CANCELLED)
        );
        s.alternate = super::issuer::Issued::new().alternate();
        assert_eq!(s.run(Visit, 5, None), Reported(REFUSED));
        assert_eq!(s.matching("alternate", "").len(), 0);
        let visits = s.matching("settle", "alternate");
        assert_eq!(visits.len(), 2);
        assert!(visits[0]["spent"] == 0 && visits[1]["spent"] == s.alternate.len());
        assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
        s.alternate = s.issued.alternate();
        assert_eq!(s.run(Visit, 5, None), Reported(VISITED));
        candidates(&mut s, 3);
        s.finish(&[9], 0, 12);
    }
}

// The caller verifies the exact primary independently. This decision is historical.
// It updates the primary and reverse fetch reference together and never authorizes a POST.
#[test]
fn caller_acceptance_and_the_artifact_revision_commit_together() {
    use super::{peer::Work::Record, session::RECORDED};

    for version in VERSIONS {
        for cut in [Before, After] {
            let mut s = Trial::new(version);
            s.offer = true;
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            s.approve();
            let original = projection(&s.matching("primary", "")[0]);
            let approved = s.approval;
            s.approval = Some(certwright::Digest::new([1; 32]));
            assert_eq!(s.run(Record, 0, None), Reported(REFUSED));
            s.approval = approved;
            assert_eq!(s.run(Record, 0, Some(("acceptance", "", cut))), Lost);
            assert_eq!(
                s.matching("acceptance", "").len(),
                usize::from(matches!(cut, After))
            );
            assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
            assert_eq!(s.run(Record, 0, None), Reported(RECORDED));
            let saved = s.matching("acceptance", "");
            assert_eq!(saved.len(), 1);
            let accepted = projection(&saved[0]);
            assert!(accepted["artifacts"][0]["id"].eq(&original["artifacts"][0]["id"]));
            assert!(
                accepted["artifacts"][0]["revision"].as_u64().unwrap()
                    > original["artifacts"][0]["revision"].as_u64().unwrap()
            );
            s.approval = None;
            assert_eq!(s.run(Visit, 5, None), Reported(VISITED));
            assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
            assert_eq!(s.matching("acceptance", "").len(), 1);
            candidates(&mut s, 1);
            assert_eq!(s.run(Record, 0, None), Reported(RECORDED));
            assert_eq!(s.matching("dispatch", "revoke").len(), 0);
            s.finish(&[], 0, 6);
        }
    }
}
