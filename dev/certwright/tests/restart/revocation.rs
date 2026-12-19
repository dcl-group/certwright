//! RFC 8555 §§6.7 and 7.6. A terminal refusal needs both a complete body and a settled receipt.

use super::{
    Active, After, Before, CANCELLED, COLLECTED, Cancel, Collect, Lost, RECOVERED, REVOKED,
    Reported, Retired, Trial, UNCERTAIN, VERSIONS, session::REJECTED,
};

#[test]
fn a_new_approval_can_follow_only_a_proven_unsent_revocation() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            for cut in [Before, After, Cancel] {
                let mut s = Trial::new(version);
                assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
                s.approve();
                let result = s.run(work, 3, Some(("dispatch", "revoke", cut)));
                if matches!(cut, Cancel) {
                    assert_eq!(result, Reported(CANCELLED));
                    let rows = s.matching("settle", "revoke");
                    assert_eq!(rows.len(), 1);
                    assert!(rows[0]["result"] == "unsent" && rows[0]["spent"] == 0);
                } else {
                    assert_eq!(result, Lost);
                }
                if matches!(cut, After) {
                    assert_eq!(s.run(work, 0, None), Reported(UNCERTAIN));
                    s.finish(&[8], 0, 5);
                } else {
                    s.approve();
                    assert_eq!(s.run(work, 4, None), Reported(REVOKED));
                    assert_eq!(s.run(work, 0, None), Reported(REVOKED));
                    let withheld: &[usize] = if matches!(cut, Cancel) { &[8] } else { &[] };
                    s.finish(withheld, 1, 7);
                }
            }
        }
    }
}

#[test]
fn only_a_settled_terminal_refusal_closes_the_recovered_job() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            for cut in [Before, After] {
                let mut s = Trial::new(version);
                assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
                s.approve();
                s.rejection = Some(r#"{"type":"urn:ietf:params:acme:error:alreadyRevoked"}"#);
                assert_eq!(s.run(work, 4, Some(("settle", "revoke", cut))), Lost);
                assert_eq!(s.matching("already_revoked", "revoke").len(), 1);
                let final_status = if matches!(cut, After) {
                    REVOKED
                } else {
                    UNCERTAIN
                };
                assert_eq!(s.run(work, 0, None), Reported(final_status));
                s.finish(&[], 0, 5);
            }
            let mut s = Trial::new(version);
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            s.approve();
            s.rejection = Some(r#"{"type":"urn:ietf:params:acme:error:badRevocationReason"}"#);
            assert_eq!(s.run(work, 4, None), Reported(REJECTED));
            assert_eq!(s.run(Collect, 0, None), Reported(RECOVERED));
            assert_eq!(s.matching("dispatch", "revoke").len(), 1);
            s.finish(&[], 0, 5);
        }
    }
}
