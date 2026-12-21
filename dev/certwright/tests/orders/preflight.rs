//! Local CSR checks, account eligibility and dispatch-time revalidation (design §§5.3 and 7.4).

use std::sync::{Arc, atomic::Ordering::Relaxed};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use certwright::{Certainty, FailureKind, Purpose, ReleaseKind, Stage};

use super::{
    EXPIRY, both, cold,
    peer::{local, with_key},
    pki::{NAMES, leaf, signed},
};

// RFC 8555 §7.4 and design §5.3. None of these inputs may acquire a nonce or a key pin.
#[test]
fn trailing_der_wrong_dns_sets_and_private_input_stop_locally() {
    both(5, &[3, 5], |p, account| {
        let ready = p.created(account, "ready").ready().unwrap();
        let key = leaf();
        let mut trailing = signed(&key, NAMES);
        trailing.push(0);
        let before = p.identities();
        for input in [
            trailing,
            signed(&key, &["leaf.test"]),
            signed(&key, &["leaf.test", "*.leaf.test", "other.test"]),
            signed(&key, &["leaf.test", "*.other.test"]),
            b"-----BEGIN PRIVATE KEY-----\nprivate-marker\n-----END PRIVATE KEY-----".to_vec(),
        ] {
            let refused = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &input))
                .unwrap_err();
            local(&refused, FailureKind::InvalidInput, Certainty::Unsent);
        }
        assert_eq!(p.identities(), before);
    });
}

// RFC 8555 §11.1. Create a correctly signed request with the very same synthetic key
// before provisioning the account. The rejected DER never reaches either TLS peer.
#[test]
fn account_public_key_is_excluded_even_in_a_genuine_matching_request() {
    with_key(
        5,
        &[3, 5],
        || {
            let material = EcdsaKeyPair::generate_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &SystemRandom::new(),
            )
            .unwrap();
            let request_key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, material.as_ref())
                    .unwrap();
            let account_key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, material.as_ref())
                    .unwrap();
            (account_key, signed(&request_key, NAMES))
        },
        |p, account, der| {
            let ready = p.created(account, "ready").ready().unwrap();
            let before = p.identities();
            let refused = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            local(&refused, FailureKind::KeyConflict, Certainty::Unsent);
            assert_eq!(p.identities(), before);
        },
    );
}

// Design §5.3. A saved confirmation cannot resurrect a retired or purged inventory role.
#[test]
fn account_retirement_closes_creation_read_and_finalization_before_signer_access() {
    both(5, &[3, 5], |p, account| {
        let current = p.created(account, "ready");
        let ready = current.ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        let scope = p.client.scope();
        let before = p.identities();
        p.inventory.retire(scope, &p.claim).unwrap();
        for purged in [false, true] {
            if purged {
                p.inventory.purge(scope, &p.claim).unwrap();
            }
            let create = p
                .run(p.client.new_order(&p.op(), account, p.input()))
                .unwrap_err();
            local(&create, FailureKind::KeyConflict, Certainty::Unsent);
            let read = p
                .run(p.client.read_order(&p.op(), account, current.reference()))
                .unwrap_err();
            local(&read, FailureKind::KeyConflict, Certainty::NotApplicable);
            let finalize = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            local(&finalize, FailureKind::KeyConflict, Certainty::Unsent);
        }
        assert_eq!(p.identities(), before);
    });
}

// RFC 8555 §§7.1.3 and 7.1.6. Expiry is separate from the CA's observed ready status.
#[test]
fn expiry_at_or_before_preflight_stops_without_a_nonce_or_signature() {
    both(5, &[3, 5], |p, account| {
        let order = p.created(account, "ready");
        let ready = order.ready().unwrap();
        let key = leaf();
        let der = signed(&key, NAMES);
        let before = p.identities();
        for now in [EXPIRY, EXPIRY.checked_add(1).unwrap()] {
            p.utc.store(now, Relaxed);
            let refused = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            local(&refused, FailureKind::Deadline, Certainty::Unsent);
            assert_eq!(order.status(), &certwright::OrderStatus::Ready);
        }
        assert_eq!(p.identities(), before);
    });
}

// Design §§4.1, 5.5 and 7.4. The parent has signed with the acquired nonce. A change at
// the actual debit decision fences just that pin. The only new peer request is the HEAD.
#[test]
fn expiry_or_retirement_at_dispatch_fences_the_signed_parent_without_a_post() {
    for expire in [true, false] {
        both(6, &[3, 5], |p, account| {
            let ready = p.created(account, "ready").ready().unwrap();
            let key = leaf();
            let der = signed(&key, NAMES);
            let reason = if expire {
                let utc = Arc::clone(&p.utc);
                p.before_dispatch(Purpose::Finalize, move || utc.store(EXPIRY, Relaxed));
                FailureKind::Deadline
            } else {
                let inventory = Arc::clone(&p.inventory);
                let scope = p.client.scope().clone();
                let claim = p.claim.clone();
                p.before_dispatch(Purpose::Finalize, move || {
                    inventory.retire(&scope, &claim).unwrap();
                });
                FailureKind::KeyConflict
            };
            p.nonce("BA");
            let refused = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
                .unwrap_err();
            cold(&refused.evidence);
            assert_eq!(
                (refused.kind, refused.stage, refused.effect),
                (reason, Stage::Signed, Certainty::Unsent)
            );
            let parent = refused.evidence.decisive_attempt().unwrap();
            assert!(parent.status.is_none() && !parent.dispatched() && !parent.settled);
            let pin = parent.pin.as_ref().unwrap();
            assert!(pin.id.is_some() && pin.released == Some(ReleaseKind::Fenced));
        });
    }
}

pub(super) fn ready_omitting_expiry(
    p: &super::Peer,
    account: &super::Bound<'_>,
) -> certwright::OrderSnapshot {
    let start = p.created(account, "pending");
    assert_eq!(
        start.observation().details().expires(),
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(EXPIRY))
    );
    let body = p
        .order("ready", "")
        .replace(r#""expires":"2030-01-02T03:00:00+03:00","#, "");
    p.nonce("BA");
    p.queue(p.kid(super::ORDER, "BA", "", &super::Reply::json(200, &body)));
    let read = p
        .run(p.client.read_order(&p.op(), account, start.reference()))
        .unwrap();
    cold(&read.evidence);
    assert!(read.value.observation().details().expires().is_none());
    read.value
}

// RFC 8555 §7.1.3. A ready representation may omit expires. The omission
// does not lift a local deadline learned while this order was pending.
#[test]
fn a_ready_read_cannot_erase_the_known_order_expiry_by_omission() {
    both(10, &[3, 5, 10], |p, account| {
        let order = ready_omitting_expiry(p, account);
        let ready = order.ready().unwrap();
        let before = p.identities();
        for (now, kind) in [
            (EXPIRY - 1, FailureKind::InvalidInput),
            (EXPIRY, FailureKind::Deadline),
        ] {
            p.utc.store(now, Relaxed);
            // Expiry must stop before CSR parsing, even for an invalid input.
            let error = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &[]))
                .unwrap_err();
            local(&error, kind, Certainty::Unsent);
        }
        let rejected = p
            .run(
                p.client
                    .finalize_csr(&p.op(), account, &ready, &signed(&leaf(), NAMES)),
            )
            .unwrap_err();
        local(&rejected, FailureKind::Deadline, Certainty::Unsent);
        assert_eq!(p.identities(), before);

        // A separate authenticated read can explicitly establish a new expiry.
        let extend = |status| {
            p.order(status, "")
                .replace("2030-01-02T03:00:00+03:00", "2030-01-03T00:00:00Z")
        };
        p.nonce("BQ");
        let body = extend("ready");
        p.queue(p.kid(
            super::ORDER,
            "BQ",
            "",
            &super::Reply::json(200, &body).nonce("Bg"),
        ));
        let latest = p
            .run(p.client.read_order(&p.op(), account, order.reference()))
            .unwrap();
        cold(&latest.evidence);
        let fresh = latest.value.ready().unwrap();
        assert!(order.ready().is_none());
        let signed_csr = signed(&leaf(), NAMES);
        let processing = extend("processing");
        p.queue(
            p.kid(
                super::FINALIZE,
                "Bg",
                &super::pki::payload(&signed_csr),
                &super::Reply::json(200, &processing),
            )
            .effect(),
        );
        let submitted = p
            .run(p.client.finalize_csr(&p.op(), account, &fresh, &signed_csr))
            .unwrap();
        assert_eq!(
            submitted.value.status(),
            &certwright::OrderStatus::Processing
        );
    });
}
