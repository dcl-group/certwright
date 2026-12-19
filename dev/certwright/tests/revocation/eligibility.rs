//! Design §§3.1, 4.3, 5.3 and 9.3. Rejected local inputs never reach the signing service.

use std::{net::Ipv4Addr, sync::Arc};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountReference, AwsLcCrypto, AwsLcSigner,
    Certainty, Crypto, Digest, DirectoryUrl, FailureKind, IssuanceRecord, KeyFingerprint,
    ProviderId, Purpose, RecordId, RoutingPolicy, Scope, Stage, Target,
};

use super::{
    journal::{Point, Route},
    peer::{ACCOUNT, JSON, NONCE, REVOKE, VALID, both, configured, limits, local},
    pki,
};

#[test]
fn malformed_der_and_a_different_certificate_for_the_same_names_stop_locally() {
    both(3, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let before = p.counts();
        let [different, ca] = pki::chain(&pki::leaf());
        for der in [&different, &ca] {
            let error = p
                .run(
                    p.client
                        .revoke(&p.op(), &account, &issuer.record, der, None),
                )
                .unwrap_err();
            local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
        }

        // Even trusted digest input cannot turn a CSR, concatenation or PEM into one certificate.
        let csr = pki::signed(&pki::leaf(), pki::NAMES);
        for bytes in [
            Vec::new(),
            pki::payload(&csr).into_bytes(),
            csr,
            pki::pem(&issuer.der).into_bytes(),
            [&issuer.der[..], &ca].concat(),
            [&issuer.der[..], &[0]].concat(),
            issuer.der[..issuer.der.len().saturating_sub(1)].to_vec(),
            vec![0; 524_289],
        ] {
            let record = IssuanceRecord::from_trusted_classic(
                issuer.record.account(),
                issuer.record.issuance(),
                AwsLcCrypto.sha256(&bytes).unwrap(),
            );
            let error = p
                .run(p.client.revoke(&p.op(), &account, &record, &bytes, None))
                .unwrap_err();
            local(&error, FailureKind::InvalidInput, Certainty::Unsent);
        }
        assert_eq!(before, p.counts());
    });
}

#[test]
fn raw_der_and_worst_case_jws_limits_are_independent() {
    let caps = limits();
    assert_eq!(caps.revocation_der_bytes(), 524_288);
    assert!(caps.clone().with_revocation_der_bytes(524_289).is_err());
    for narrow in [
        caps.clone().with_revocation_der_bytes(1).unwrap(),
        caps.with_request_body_bytes(1_300).unwrap(),
    ] {
        configured(&narrow, false, 3, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let op = p.approve(&issuer.record, Route::Active, None);
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            local(&error, FailureKind::InvalidInput, Certainty::Unsent);
            assert_eq!(p.counts().1, 1);
        });
    }
}

#[test]
fn identity_generation_fingerprint_and_exact_url_must_match_the_record() {
    both(3, &[3], |p, issuer| {
        let scope = p.client.scope();
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let read = Account::new(&identity, issuer.active.as_unconfirmed());
        let record = &issuer.record;
        let before = p.counts();
        let target = record.account().url();
        let limits = p.client.limits();
        let different_url = Target::parse(&p.url(&ACCOUNT.replace("%61", "a")), limits).unwrap();
        let foreign = |scope: &Scope| {
            let policy = RoutingPolicy::new(scope.clone())
                .with_address(Purpose::ReadAccount, target, Ipv4Addr::LOCALHOST.into())
                .unwrap();
            let claim = AccountClaim::new(
                p.claim.registry(),
                scope,
                p.claim.account(),
                p.claim.fingerprint(),
            );
            AccountReference::from_trusted(&policy, &claim, target, limits).unwrap()
        };
        let other_id = AccountClaim::new(
            p.claim.registry(),
            scope,
            AccountId::new([9; 16]).unwrap(),
            p.claim.fingerprint(),
        );
        let other_key = AccountClaim::new(
            p.claim.registry(),
            scope,
            p.claim.account(),
            KeyFingerprint::from_v1([9; 32]),
        );
        for reference in [
            foreign(&Scope::new(
                scope.provider(),
                1,
                DirectoryUrl::new(&p.url("/directory?scope=a"), limits).unwrap(),
            )),
            foreign(&Scope::new(scope.provider(), 2, scope.directory().clone())),
            foreign(&Scope::new(
                ProviderId::new([9; 16]).unwrap(),
                1,
                scope.directory().clone(),
            )),
            AccountReference::from_trusted(&p.routes, &p.claim, &different_url, limits).unwrap(),
            AccountReference::from_trusted(&p.routes, &other_id, target, limits).unwrap(),
            AccountReference::from_trusted(&p.routes, &other_key, target, limits).unwrap(),
        ] {
            let wrong = IssuanceRecord::from_trusted_classic(
                &reference,
                record.issuance(),
                record.digest(),
            );
            let error = p
                .run(
                    p.client
                        .revoke(&p.op(), &account, &wrong, &issuer.der, None),
                )
                .unwrap_err();
            local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
            let error = p
                .run(p.client.read_account_for_revocation(&p.op(), &read, &wrong))
                .unwrap_err();
            local(
                &error,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        }
        let strict = p.identity(&issuer.directory).require_external_association();
        let strict_account = Account::new(&strict, issuer.active.as_revocation_only());
        let error = p
            .run(
                p.client
                    .revoke(&p.op(), &strict_account, record, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::PolicyDenied, Certainty::Unsent);
        assert_eq!(before, p.counts());
    });
}

#[test]
fn a_different_signer_cannot_use_an_approved_issuance() {
    both(3, &[3], |p, issuer| {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let signer = AwsLcSigner::new(pair).unwrap();
        let identity =
            AccountIdentity::new(&issuer.directory, &signer, p.registry.as_ref(), &p.claim);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let op = p.approve(&issuer.record, Route::Active, None);
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::KeyConflict, Certainty::Unsent);
    });
}

#[test]
fn missing_approval_or_a_different_issuance_fails_before_nonce_acquisition() {
    both(3, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let record = &issuer.record;
        let changed_id = IssuanceRecord::from_trusted_classic(
            record.account(),
            RecordId::new([9; 16]).unwrap(),
            record.digest(),
        );
        let changed_digest = IssuanceRecord::from_trusted_classic(
            record.account(),
            record.issuance(),
            Digest::new([9; 32]),
        );
        for decision in [None, Some(&changed_id), Some(&changed_digest)] {
            let op = decision.map_or_else(
                || p.op(),
                |approved| p.approve(approved, Route::Active, None),
            );
            let error = p
                .run(p.client.revoke(&op, &account, record, &issuer.der, None))
                .unwrap_err();
            assert_eq!(
                (error.kind, error.effect, error.stage),
                (
                    FailureKind::PolicyDenied,
                    Certainty::Unsent,
                    Stage::Allocated
                )
            );
            assert_eq!(error.evidence.attempts.len(), 1);
        }
        p.registry.retire(p.client.scope(), &p.claim).unwrap();
        let read = Account::new(&identity, issuer.active.as_unconfirmed());
        let op = p.approve(&changed_id, Route::Refresh, None);
        let error = p
            .run(p.client.read_account_for_revocation(&op, &read, record))
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::PolicyDenied, Certainty::NotApplicable)
        );
        assert_eq!(p.counts().1, 1);
    });
}

#[test]
fn disabled_support_missing_endpoint_and_a_republished_map_use_no_key() {
    both(5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let account = Account::new(&identity, issuer.active.as_revocation_only());
        let before = p.counts().0;
        p.log.lock().unwrap().disabled = true;
        let error = p
            .run(
                p.client
                    .revoke(&p.op(), &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::Unsupported, Certainty::Unsent);
        p.log.lock().unwrap().disabled = false;
        let absent = p.discover(None);
        let omitted = p.identity(&absent);
        let missing = Account::new(&omitted, issuer.active.as_revocation_only());
        let error = p
            .run(
                p.client
                    .revoke(&p.op(), &missing, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::Unsupported, Certainty::Unsent);
        let current = p.discover(Some(REVOKE));
        assert_ne!(
            issuer.directory.endpoint_revision(),
            current.endpoint_revision()
        );
        let error = p
            .run(
                p.client
                    .revoke(&p.op(), &account, &issuer.record, &issuer.der, None),
            )
            .unwrap_err();
        local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(p.counts().0, before);
    });
}

// Design §5.5. Exercise the real isolated registry at the journal's atomic debit boundary.
#[test]
fn retirement_between_the_last_role_read_and_debit_stops_a_child_or_signed_parent() {
    for purpose in [Purpose::NewNonce, Purpose::RevokeCert] {
        let child = purpose == Purpose::NewNonce;
        both(if child { 3 } else { 4 }, &[3], |p, issuer| {
            let identity = p.identity(&issuer.directory);
            let account = Account::new(&identity, issuer.active.as_revocation_only());
            let scope = p.client.scope().clone();
            let inventory = Arc::clone(&p.registry);
            let claim = p.claim.clone();
            p.at(Point::BeforeDebit(purpose), move |_| {
                inventory.retire(&scope, &claim).unwrap();
            });
            let op = p.approve(&issuer.record, Route::Active, None);
            if !child {
                p.nonce("Ag");
            }
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            assert_eq!(
                (error.kind, error.effect),
                (FailureKind::KeyConflict, Certainty::Unsent)
            );
            let decisive = error.evidence.decisive_attempt().unwrap();
            assert_eq!(decisive.purpose, purpose);
            assert!(!decisive.dispatched());
            assert_eq!(p.counts().1, if child { 1 } else { 2 });
        });
    }
}

#[test]
fn purge_before_fallback_stops_the_retired_read_without_a_signature() {
    both(4, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let read = Account::new(&identity, issuer.active.as_unconfirmed());
        let scope = p.client.scope().clone();
        let inventory = Arc::clone(&p.registry);
        let claim = p.claim.clone();
        inventory.retire(&scope, &claim).unwrap();
        p.at(Point::Header(Purpose::NewNonce), move |_| {
            inventory.purge(&scope, &claim).unwrap();
        });
        p.queue(p.step("HEAD", NONCE, 405, "", "").expect_body(&[]).unwrap());
        let op = p.approve(&issuer.record, Route::Refresh, None);
        let error = p
            .run(
                p.client
                    .read_account_for_revocation(&op, &read, &issuer.record),
            )
            .unwrap_err();
        assert_eq!(
            (error.kind, error.effect),
            (FailureKind::KeyConflict, Certainty::NotApplicable)
        );
        assert_eq!(p.counts().1, 1);
    });
}

#[test]
fn a_purged_role_cannot_use_a_freshly_refreshed_retired_view() {
    for at_debit in [false, true] {
        both(5, &[3], |p, issuer| {
            p.registry.retire(p.client.scope(), &p.claim).unwrap();
            let identity = p.identity(&issuer.directory);
            let read = Account::new(&identity, issuer.active.as_unconfirmed());
            p.nonce("Ag");
            let fields = format!("{JSON}Replay-Nonce: Aw\r\n");
            p.queue(p.read("Ag", &fields, VALID).issue_nonce("Aw").unwrap());
            let op = p.approve(&issuer.record, Route::Refresh, None);
            let refreshed = p
                .run(
                    p.client
                        .read_account_for_revocation(&op, &read, &issuer.record),
                )
                .unwrap();
            let account = Account::new(&identity, &refreshed.value);
            let scope = p.client.scope().clone();
            let inventory = Arc::clone(&p.registry);
            let claim = p.claim.clone();
            let purge = move || inventory.purge(&scope, &claim).unwrap();
            if at_debit {
                p.at(Point::BeforeDebit(Purpose::RevokeCert), move |_| purge());
            } else {
                purge();
            }
            let before = p.counts();
            let op = p.approve(&issuer.record, Route::Retired, None);
            let error = p
                .run(
                    p.client
                        .revoke(&op, &account, &issuer.record, &issuer.der, None),
                )
                .unwrap_err();
            if at_debit {
                assert_eq!(
                    (error.kind, error.effect, error.stage),
                    (FailureKind::KeyConflict, Certainty::Unsent, Stage::Signed)
                );
                assert_eq!(p.counts().2, before.2);
            } else {
                local(&error, FailureKind::KeyConflict, Certainty::Unsent);
                assert_eq!(before, p.counts());
            }
        });
    }
}

// Design §9.3. Test the retired restriction even when both the alternate leaf digest and
// the request for it would otherwise be approved. A second refresh cannot rewrite history.
#[test]
fn the_retired_grant_and_volatile_history_bind_both_digest_and_issuance_identity() {
    both(5, &[3], |p, issuer| {
        let identity = p.identity(&issuer.directory);
        let read = Account::new(&identity, issuer.active.as_unconfirmed());
        let record = &issuer.record;
        p.registry.retire(p.client.scope(), &p.claim).unwrap();
        p.nonce("Ag");
        p.queue(p.read("Ag", JSON, VALID));
        let op = p.approve(record, Route::Refresh, None);
        let refreshed = p
            .run(p.client.read_account_for_revocation(&op, &read, record))
            .unwrap();
        let account = Account::new(&identity, &refreshed.value);
        let [different, _] = pki::chain(&pki::leaf());
        let replacement = IssuanceRecord::from_trusted_classic(
            record.account(),
            record.issuance(),
            AwsLcCrypto.sha256(&different).unwrap(),
        );
        let before = p.counts();
        let op = p.approve(&replacement, Route::Retired, None);
        let error = p
            .run(
                p.client
                    .revoke(&op, &account, &replacement, &different, None),
            )
            .unwrap_err();
        local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(before, p.counts());

        let renamed = IssuanceRecord::from_trusted_classic(
            record.account(),
            RecordId::new([9; 16]).unwrap(),
            record.digest(),
        );
        for changed in [replacement, renamed] {
            let op = p.approve(&changed, Route::Refresh, None);
            let error = p
                .run(p.client.read_account_for_revocation(&op, &read, &changed))
                .unwrap_err();
            assert_eq!(
                (error.kind, error.stage),
                (FailureKind::PolicyDenied, Stage::Allocated)
            );
            assert_eq!(error.effect, Certainty::NotApplicable);
        }
        assert_eq!(before.1, p.counts().1);
    });
}
