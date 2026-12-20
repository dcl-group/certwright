//! RFC 8555 §§7.1.2, 7.1.6 and 7.3.6. Local retirement cannot override the CA.

use certwright::{Account, Certainty, FailureKind, Purpose, Stage};

use super::{
    journal::{Point, Route},
    peer::{JSON, VALID, both, local},
};

#[test]
fn active_account_deactivation_also_blocks_narrowing_and_any_later_retired_refresh() {
    both(5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let active = Account::new(&identity, issuer.active.as_revocation_only());
        let ordinary = Account::new(&identity, issuer.active.as_unconfirmed());
        p.nonce("Ag");
        p.queue(p.read("Ag", JSON, r#"{"status":"deactivated"}"#));
        let inactive = p.run(p.client.read_account(&p.op(), &ordinary)).unwrap();
        assert!(inactive.value.usable().is_none());
        let before = p.counts();
        let op = p.approve(&issuer.record, Route::Active, None);
        let error = p
            .run(
                p.client
                    .revoke(&op, &active, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
        p.registry.retire(p.client.scope(), &p.claim).unwrap();
        let op = p.approve(&issuer.record, Route::Refresh, None);
        let error = p
            .run(
                p.client
                    .read_account_for_revocation(&op, &ordinary, &issuer.record),
            )
            .unwrap_err();
        local(
            &error,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        assert_eq!(before, p.counts());
    });
}

#[test]
fn adverse_retired_observation_invalidates_prior_views_even_if_settlement_is_lost() {
    for (status, lose) in [
        ("deactivated", false),
        ("revoked", true),
        ("unknown", false),
    ] {
        both(6, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            p.registry.retire(p.client.scope(), &p.claim).unwrap();
            let read = Account::new(&identity, issuer.active.as_unconfirmed());
            let op = p.approve(&issuer.record, Route::Refresh, None);
            p.nonce("Ag");
            let fields = format!("{JSON}Replay-Nonce: Aw\r\n");
            p.queue(p.read("Ag", &fields, VALID).issue_nonce("Aw").unwrap());
            let prior = p
                .run(
                    p.client
                        .read_account_for_revocation(&op, &read, &issuer.record),
                )
                .unwrap();
            let current = Account::new(&identity, prior.value.as_unconfirmed());
            if lose {
                p.at(
                    Point::Settlement(Purpose::ReadAccountForRevocation),
                    |log| log.fail = true,
                );
            }
            p.queue(p.read("Aw", JSON, &format!(r#"{{"status":"{status}"}}"#)));
            let op = p.approve(&issuer.record, Route::Refresh, None);
            let error = p
                .run(
                    p.client
                        .read_account_for_revocation(&op, &current, &issuer.record),
                )
                .unwrap_err();
            assert_eq!(
                error.kind,
                if lose {
                    FailureKind::Observer
                } else {
                    FailureKind::PolicyDenied
                }
            );
            assert_eq!(
                (error.effect, error.stage),
                (Certainty::NotApplicable, Stage::BodyComplete)
            );
            let attempt = error.evidence.decisive_attempt().unwrap();
            assert!(attempt.account_status.as_ref().unwrap().as_str().eq(status));
            let before = p.counts();
            for state in [&prior.value, issuer.active.as_revocation_only()] {
                let op = p.approve(&issuer.record, Route::Retired, None);
                let error = p
                    .run(p.client.revoke(
                        &op,
                        &Account::new(&identity, state),
                        &issuer.record,
                        &issuer.der,
                        None,
                    ))
                    .unwrap_err();
                local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
            }
            if status != "unknown" {
                let op = p.approve(&issuer.record, Route::Refresh, None);
                let denied = p
                    .run(
                        p.client
                            .read_account_for_revocation(&op, &current, &issuer.record),
                    )
                    .unwrap_err();
                local(
                    &denied,
                    FailureKind::BindingMismatch,
                    Certainty::NotApplicable,
                );
            }
            assert_eq!(before, p.counts());
        });
    }
}

#[test]
fn a_conflicting_retired_location_quarantines_the_claim_before_the_body() {
    both(5, &[3], |p, issuer| {
        p.registry.retire(p.client.scope(), &p.claim).unwrap();
        let identity = p.identity(&issuer.directory);
        let read = Account::new(&identity, issuer.active.as_unconfirmed());
        p.nonce("Ag");
        p.queue(p.read("Ag", &format!("{JSON}Location: /account/other\r\n"), VALID));
        let op = p.approve(&issuer.record, Route::Refresh, None);
        let error = p
            .run(
                p.client
                    .read_account_for_revocation(&op, &read, &issuer.record),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.stage),
            (FailureKind::BindingMismatch, Stage::Headers)
        );
        let row = error.evidence.decisive_attempt().unwrap();
        assert!(row.headers_recorded && row.settled && row.body_bytes.is_none());
        let before = p.counts();
        let op = p.approve(&issuer.record, Route::Refresh, None);
        let denied = p
            .run(
                p.client
                    .read_account_for_revocation(&op, &read, &issuer.record),
            )
            .unwrap_err();
        local(
            &denied,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        assert_eq!(before, p.counts());
    });
}

#[test]
fn missing_or_ambiguous_status_and_invalid_contacts_never_yield_retired_authority() {
    for body in [
        "{}",
        r#"{"status":"valid","st\u0061tus":"valid"}"#,
        r#"{"status":"valid","contact":null}"#,
    ] {
        both(5, &[3], |p, issuer| {
            p.registry.retire(p.client.scope(), &p.claim).unwrap();
            let identity = p.identity(&issuer.directory);
            let read = Account::new(&identity, issuer.active.as_unconfirmed());
            let op = p.approve(&issuer.record, Route::Refresh, None);
            p.nonce("Ag");
            p.queue(p.read("Ag", JSON, body));
            let error = p
                .run(
                    p.client
                        .read_account_for_revocation(&op, &read, &issuer.record),
                )
                .unwrap_err();
            assert_eq!(
                (error.kind, error.stage),
                (FailureKind::InvalidResponse, Stage::BodyComplete)
            );
            assert_eq!(error.effect, Certainty::NotApplicable);
        });
    }
}
