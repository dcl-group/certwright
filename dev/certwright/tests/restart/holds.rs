//! Design §10.2. Distinguish an observed hold from a possible lost decision.

use certwright_mock::Barrier;

use super::{
    Active, After, Before, COLLECTED, Collect, Lost, NOW, REFUSED, Reported, Retired, STOP, Trial,
    UNCERTAIN, VERSIONS,
};

// RFC 8555 §6.6. A 429 or 503 already supplied the hold in the first transaction.
// A complete top-level rateLimited problem on HTTP 400 has its own acknowledgment.
#[test]
fn a_saved_hold_survives_worker_loss_and_expires_at_its_original_deadline() {
    for version in VERSIONS {
        for (status, event) in [(429, "headers"), (503, "headers"), (400, "body_limit")] {
            let mut s = Trial::new(version);
            s.limited = Some((status, Some(720)));
            assert_eq!(s.run(Collect, 5, Some((event, "primary", After))), Lost);
            assert_eq!(s.matching(event, "primary")[0]["until_hold"], NOW + 720);
            s.limited = None;
            s.at = NOW + 719;
            assert_eq!(s.run(Collect, 0, None), Reported(STOP));
            s.at = NOW + 720;
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            assert_eq!(s.matching("recovery", "").len(), 0);
            s.approve();
            s.finish(&[], 0, 6);
        }
    }
}

#[test]
fn a_missing_body_decision_needs_a_floor_and_missing_advice_blocks_the_job() {
    for version in VERSIONS {
        for incomplete in [true, false] {
            let mut s = Trial::new(version);
            s.limited = Some((400, Some(720)));
            if incomplete {
                s.disconnect = Some(Barrier::AfterBody(12));
                assert_eq!(s.run(Collect, 5, None), Reported(REFUSED));
                assert_eq!(s.matching("settle", "primary")[0]["lost_hold"], true);
            } else {
                assert_eq!(
                    s.run(Collect, 5, Some(("body_limit", "primary", Before))),
                    Lost
                );
            }
            assert_eq!(s.matching("body_limit", "primary").len(), 0);
            s.limited = None;
            for at in [NOW + 500, NOW + 799] {
                s.at = at;
                assert_eq!(s.run(Collect, 0, None), Reported(STOP));
            }
            assert_eq!(s.matching("recovery", "").len(), 1);
            s.at = NOW + 800;
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            s.approve();
            s.finish(&[], 0, 6);
        }

        let mut s = Trial::new(version);
        s.limited = Some((503, None));
        assert_eq!(s.run(Collect, 5, Some(("headers", "primary", After))), Lost);
        s.limited = None;
        s.at = NOW + 3600;
        assert_eq!(s.run(Collect, 0, None), Reported(STOP));
        s.finish(&[], 0, 3);
    }
}

#[test]
fn a_revocation_without_a_response_stays_uncertain_after_a_new_lease() {
    for version in VERSIONS {
        for work in [Active, Retired] {
            let mut s = Trial::new(version);
            assert_eq!(s.run(Collect, 5, None), Reported(COLLECTED));
            s.approve();
            s.disconnect = Some(Barrier::AfterEffect);
            assert_eq!(s.run(work, 4, None), Reported(UNCERTAIN));
            assert_eq!(s.matching("headers", "revoke").len(), 0);
            s.at = NOW + 3600;
            assert_eq!(s.run(work, 0, None), Reported(UNCERTAIN));
            s.finish(&[], 1, 5);
        }
    }
}
