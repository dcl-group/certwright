//! Issuing-account revocation on both loopback TLS versions (design §§9.3, 10.3 and 15.1).
#![cfg(test)]
#![cfg(feature = "https")]

use certwright::{
    Account, Certainty, FailureKind, IssuanceRecord, Method, Purpose, RecordId, RevocationOutcome,
    RevocationReason, Stage,
};

#[path = "revocation/cuts.rs"]
mod cuts;
#[path = "revocation/eligibility.rs"]
mod eligibility;
#[path = "revocation/journal.rs"]
mod journal;
#[path = "revocation/outcomes.rs"]
mod outcomes;
#[path = "revocation/peer.rs"]
mod peer;
#[path = "orders/pki.rs"]
mod pki;
#[path = "revocation/status.rs"]
mod status;

use journal::Route;
use peer::{JSON, VALID, both, local, masked};

// RFC 5280 §5.3.1 and design §9.3. Never select removeFromCRL, an unused or an unknown value.
#[test]
fn only_defined_revocation_codes_can_be_selected() {
    for number in 0..=u8::MAX {
        match RevocationReason::try_from(number) {
            Ok(value) => {
                assert!(matches!(number, 0..=6 | 9 | 10));
                assert_eq!(value.code(), number);
            }
            Err(kind) => {
                assert!(!matches!(number, 0..=6 | 9 | 10));
                assert_eq!(kind, FailureKind::InvalidInput);
            }
        }
    }
}

// RFC 8555 §§6.2–6.5 and 7.6. A KID POST selects only the approved primary leaf.
// An empty HTTP 200 without Content-Type must still finish framing and settle the debit.
#[test]
fn active_issuer_signs_the_exact_der_and_only_the_explicit_reason() {
    for (reason, code) in [
        (None, None),
        (Some(RevocationReason::Unspecified), Some(0)),
        (Some(RevocationReason::KeyCompromise), Some(1)),
        (Some(RevocationReason::Superseded), Some(4)),
        (Some(RevocationReason::AaCompromise), Some(10)),
    ] {
        both(5, &[3, 5], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let narrow = issuer.active.as_revocation_only();
            let account = Account::new(&identity, narrow);
            let record = &issuer.record;
            assert_eq!(record.account().claim(), &p.claim);
            assert_eq!(record.issuance(), RecordId::new([7; 16]).unwrap());
            assert_eq!(
                narrow.as_unconfirmed().reference().url(),
                record.account().url()
            );
            masked(record);
            masked(narrow);
            let op = p.approve(record, Route::Active, reason);
            p.nonce("Ag");
            p.queue(p.revoke("Ag", &issuer.der, code, 200, "", "").effect());
            let result = p
                .run(p.client.revoke(&op, &account, record, &issuer.der, reason))
                .unwrap();
            assert_eq!(result.value, RevocationOutcome::Revoked);
            let [parent, child] = result.evidence.attempts.as_slice() else {
                panic!("expected exactly one POST and one nonce HEAD");
            };
            assert_eq!(
                (parent.purpose, child.purpose),
                (Purpose::RevokeCert, Purpose::NewNonce)
            );
            assert_eq!((parent.method, child.method), (Method::Post, Method::Head));
            assert_eq!(child.parent, Some(parent.id));
            assert_eq!(result.evidence.decisive, Some(parent.id));
            assert_eq!(
                (parent.stage, parent.effect),
                (Stage::Validated, Certainty::Confirmed)
            );
            assert_eq!((parent.body_bytes, child.body_grant), (Some(0), Some(0)));
            assert!(
                parent.settled
                    && child.settled
                    && parent.headers_recorded
                    && child.headers_recorded
            );
            assert!(parent.problem.is_none() && parent.rejection.is_none());
            assert_eq!(p.counts().1, 2);
            let log = p.log.lock().unwrap();
            assert_eq!(log.debits.len(), 5);
            assert!(log.debits.ends_with(&[child.id, parent.id]));
            assert!(log.checks.len() >= 3 && log.checks.iter().all(|&id| id == parent.id));
        });
    }
}

// Design §§5.3 and 9.3. Active narrowing cannot survive retirement and an ordinary
// account read cannot stand in for the issuer's separately authorized retired refresh.
#[test]
fn retirement_requires_a_distinct_refresh_and_binds_the_exact_issuance() {
    both(6, &[3, 6], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let active = Account::new(&identity, issuer.active.as_revocation_only());
        let ordinary = Account::new(&identity, issuer.active.as_unconfirmed());
        let record = &issuer.record;
        let before = p.counts();
        let refresh = p.approve(record, Route::Refresh, None);
        let error = p
            .run(
                p.client
                    .read_account_for_revocation(&refresh, &ordinary, record),
            )
            .unwrap_err();
        local(&error, FailureKind::KeyConflict, Certainty::NotApplicable);
        p.registry.retire(p.client.scope(), &p.claim).unwrap();
        let error = p
            .run(p.client.read_account(&p.op(), &ordinary))
            .unwrap_err();
        local(&error, FailureKind::KeyConflict, Certainty::NotApplicable);
        let op = p.approve(record, Route::Active, None);
        let error = p
            .run(p.client.revoke(&op, &active, record, &issuer.der, None))
            .unwrap_err();
        local(&error, FailureKind::KeyConflict, Certainty::Unsent);
        assert_eq!(p.counts(), before);

        let saved = p
            .client
            .resume_account(&p.op(), &p.key, record.account())
            .unwrap();
        let restored = Account::new(&identity, &saved.value);
        p.nonce("Ag");
        let fields = format!("{JSON}Replay-Nonce: Aw\r\n");
        p.queue(p.read("Ag", &fields, VALID).issue_nonce("Aw").unwrap());
        let op = p.approve(record, Route::Refresh, None);
        let refreshed = p
            .run(p.client.read_account_for_revocation(&op, &restored, record))
            .unwrap();
        masked(&refreshed.value);
        let row = refreshed.evidence.decisive_attempt().unwrap();
        assert_eq!(
            (row.purpose, row.effect),
            (Purpose::ReadAccountForRevocation, Certainty::NotApplicable)
        );
        assert!(row.settled && row.headers_recorded && row.pin.is_none());
        let account = Account::new(&identity, &refreshed.value);
        let foreign = IssuanceRecord::from_trusted_classic(
            record.account(),
            RecordId::new([9; 16]).unwrap(),
            record.digest(),
        );
        let before = p.counts();
        let error = p
            .run(
                p.client
                    .revoke(&p.op(), &account, &foreign, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(p.counts(), before);

        let reason = Some(RevocationReason::CessationOfOperation);
        p.queue(p.revoke("Aw", &issuer.der, Some(5), 200, JSON, "").effect());
        let op = p.approve(record, Route::Retired, reason);
        let revoked = p
            .run(p.client.revoke(&op, &account, record, &issuer.der, reason))
            .unwrap();
        assert_eq!(revoked.value, RevocationOutcome::Revoked);
        assert_eq!(revoked.evidence.attempts.len(), 1);
        assert_eq!(p.counts().1, 3);
    });
}
