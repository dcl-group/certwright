//! Ordinary, unverified primary certificate downloads (RFC 8555 §§7.4.2 and 9.1, design §8).

use std::time::{Duration, UNIX_EPOCH};

use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::EcdsaKeyPair,
};
use certwright::{
    Certainty, CertificateRef, CollectionBudget, FailureKind, Formats, LinkStatus, MediaType,
    ObservationId, Observed, OrderOrigin, OrderSnapshot, Outcome, Primary, Purpose, RecordId,
    Relation, Stage,
};
use certwright_mock::{Barrier, Step};

use super::{
    Bound, CERTIFICATE, FINALIZE, Peer, Reply, both, cold, head,
    peer::{NOW, delay, local},
    pki::{NAMES, chain, leaf, payload, pem, signed},
    post,
};

// RFC 8555 §7.4.2 and RFC 8288 §3. Only this Accept value is authorized. A quoted comma
// must not split the relative alternate Link or cause a second request.
const MEDIA: &str = "application/pem-certificate-chain";
const ALTERNATE: &str = "/issuer/%62?q=%2f&q=%2F";
const LINK: &str = r#"<../issuer/%62?q=%2f&q=%2F>; rel="alternate"; title="private-path, two""#;

pub(super) fn grant(p: &Peer, bytes: usize, attempts: u32) -> CollectionBudget {
    let limits = p
        .client
        .limits()
        .clone()
        .with_collection_paths(1)
        .unwrap()
        .with_collection_bytes(bytes)
        .unwrap();
    let expires = UNIX_EPOCH
        .checked_add(Duration::from_secs(NOW))
        .unwrap()
        .checked_add(Duration::from_hours(1))
        .unwrap();
    CollectionBudget::new(
        RecordId::new([71; 16]).unwrap(),
        RecordId::new([72; 16]).unwrap(),
        expires,
        attempts,
        &limits,
    )
    .unwrap()
}

pub(super) fn step(p: &Peer, nonce: &str, reply: &Reply<'_>) -> Step {
    p.kid(CERTIFICATE, nonce, "", reply)
        .expect_header("accept", MEDIA.as_bytes())
        .unwrap()
}

pub(super) fn fetch(
    p: &Peer,
    account: &Bound<'_>,
    certificate: &CertificateRef,
    budget: &CollectionBudget,
) -> Outcome<Primary> {
    p.expect_collection(*budget);
    p.run(
        p.client
            .download(&p.op(), account, certificate, &Formats::PemChain, budget),
    )
}

fn checked(
    p: &Peer,
    result: &Observed<Primary>,
    certificate: &CertificateRef,
    budget: &CollectionBudget,
    original: &str,
    blocks: &[Vec<u8>; 2],
) {
    let row = post(
        &result.evidence,
        Purpose::Download,
        200,
        Certainty::NotApplicable,
    );
    assert_eq!(row.stage, Stage::Validated);
    assert_eq!(row.body_grant, Some(original.len()));
    assert_eq!(row.body_bytes, Some(original.len()));
    let value = &result.value;
    let id = ObservationId::new(result.evidence.journal.unwrap(), row.id);
    assert_eq!(value.observed_by(), id);
    assert_eq!(value.source(), certificate.url());
    assert_eq!(
        value.order().intent().creation(),
        certificate.order().reference().intent().creation()
    );
    assert_eq!(value.order().url(), certificate.order().reference().url());
    assert_eq!(value.budget(), budget);
    assert_eq!(value.budget().path_limit(), 1);
    assert_eq!(value.formats(), Formats::PemChain);
    assert_eq!(value.formats().accept(), MEDIA);
    assert_eq!(value.media_type(), MediaType::PemChain);
    assert!(value.pem().eq(original.as_bytes()));
    assert!(value.leaf_der().eq(blocks[0].as_slice()));
    assert!(value.certificates().eq(blocks.iter().map(Vec::as_slice)));
    assert!(value.digest().as_bytes() == digest(&SHA256, original.as_bytes()).as_ref());

    let receipt = value.metadata();
    assert_eq!(receipt.scope(), p.client.scope());
    assert_eq!(receipt.target(), head(row).target());
    assert_eq!(receipt.status(), 200);
    assert_eq!(receipt.observed_at(), head(row).observed_at());
    assert!(receipt.info().accepts_pem_chain());
    assert_eq!(receipt.info().link_status(), LinkStatus::Valid);
    let [alternate] = receipt.info().links() else {
        panic!("expected one alternate")
    };
    assert!(alternate.target().eq(&p.url(ALTERNATE)));
    assert_eq!(alternate.relations(), &[Relation::Alternate]);

    let journal = row.issuance.primary().unwrap();
    assert_eq!(journal.observed_by(), id);
    assert_eq!(journal.budget(), budget);
    assert_eq!(journal.digest(), value.digest());
    assert!(journal.pem().eq(value.pem()));
    assert!(journal.certificates().eq(value.certificates()));
}

// The combined issuance uses the same public key as the CSR and the nonce from the valid read.
pub(super) fn primary(
    p: &Peer,
    account: &Bound<'_>,
    valid: &OrderSnapshot,
    key: &EcdsaKeyPair,
    nonce: &str,
) {
    let certificate = valid.certificate().unwrap();
    let blocks = chain(key);
    let original = [pem(&blocks[0]), pem(&blocks[1])].concat();
    let budget = grant(p, original.len(), 1);
    assert_eq!(budget.byte_limit(), original.len());
    assert_eq!(budget.attempt_limit(), 1);
    let reply = Reply::json(200, &original)
        .media("Application/PEM-Certificate-Chain")
        .field("Link", LINK);
    p.queue(step(p, nonce, &reply).fragment_size(37).unwrap());
    let result = fetch(p, account, certificate, &budget).unwrap();
    checked(p, &result, certificate, &budget, &original, &blocks);
    assert_eq!(result.evidence.attempts.len(), 1);
    let copied = budget;
    let duplicate = fetch(p, account, certificate, &copied).unwrap_err();
    assert_eq!(duplicate.kind, FailureKind::PolicyDenied);
    assert_eq!(
        (duplicate.stage, duplicate.effect),
        (Stage::Allocated, Certainty::NotApplicable)
    );
    assert_ne!(duplicate.evidence.operation, result.evidence.operation);
    assert!(
        duplicate
            .evidence
            .decisive_attempt()
            .unwrap()
            .body_grant
            .is_none()
    );
}

pub(super) fn issued(p: &Peer, account: &Bound<'_>, key: &EcdsaKeyPair) -> OrderSnapshot {
    let ready = p.created(account, "ready").ready().unwrap();
    let der = signed(key, NAMES);
    p.nonce("BA");
    let body = p.order("valid", "");
    p.queue(
        p.kid(FINALIZE, "BA", &payload(&der), &Reply::json(200, &body))
            .effect(),
    );
    let response = p
        .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
        .unwrap();
    p.check_order(&response, OrderOrigin::Finalized);
    response.value
}

// Design §8.3. Only measured bytes of a complete malformed body are spent. Use one path,
// four dispatches and the exact remaining allowance for a fresh caller-approved request.
#[test]
fn a_complete_malformed_chain_spends_its_bytes_and_the_same_path_can_be_read_again() {
    both(11, &[3, 5, 7], |p, account| {
        let key = leaf();
        let valid = issued(p, account, &key);
        let certificate = valid.certificate().unwrap();
        let blocks = chain(&key);
        let first = pem(&blocks[0]);
        let second = pem(&blocks[1]);
        // RFC 8555 §9.1 and erratum 5983. Our ordinary compatibility allowance stops at one.
        let invalid = format!("{first}\r\n\r\n{second}");
        let allowed = format!("{first}\r\n{second}");
        let bytes = invalid.len().checked_add(allowed.len()).unwrap();
        let budget = grant(p, bytes, 4);
        p.nonce("BQ");
        let bad = Reply::json(200, &invalid).media(MEDIA).nonce("Bg");
        p.queue(step(p, "BQ", &bad));
        let failure = fetch(p, account, certificate, &budget).unwrap_err();
        cold(&failure.evidence);
        let row = post(
            &failure.evidence,
            Purpose::Download,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(
            (failure.kind, failure.stage),
            (FailureKind::InvalidResponse, Stage::BodyComplete)
        );
        assert_eq!(row.body_grant, Some(bytes));
        assert_eq!(row.body_bytes, Some(invalid.len()));
        assert!(row.issuance.primary().is_none());

        // The rejected body's nonce is unusable, and a HEAD occupies no path or body bytes.
        p.nonce("Bw");
        let good = Reply::json(200, &allowed).media(MEDIA).field("Link", LINK);
        p.queue(step(p, "Bw", &good));
        let result = fetch(p, account, certificate, &budget).unwrap();
        cold(&result.evidence);
        assert_ne!(failure.evidence.operation, result.evidence.operation);
        for evidence in [&failure.evidence, &result.evidence] {
            let child = &evidence.attempts[1];
            assert_eq!((child.body_grant, child.body_bytes), (Some(0), Some(0)));
        }
        checked(p, &result, certificate, &budget, &allowed, &blocks);
    });
}

// RFC 8555 §§7.4.2 and 9.1. On ordinary issuance 202 is never a completed or pending
// candidate. A parameterized type, a lost suffix or an excess length cannot yield a prefix.
#[test]
fn an_unread_or_interrupted_primary_forfeits_the_entire_grant() {
    for (status, media, cut, short) in [
        (202, MEDIA, false, false),
        (
            200,
            "application/pem-certificate-chain; charset=utf-8",
            false,
            false,
        ),
        (200, MEDIA, true, false),
        (200, MEDIA, false, true),
    ] {
        both(9, &[3, 5, 7], |p, account| {
            let key = leaf();
            let valid = issued(p, account, &key);
            let certificate = valid.certificate().unwrap();
            let blocks = chain(&key);
            let first = pem(&blocks[0]);
            let body = format!("{first}{}", pem(&blocks[1]));
            let bytes = body.len().checked_sub(usize::from(short)).unwrap();
            let budget = grant(p, bytes, 5);
            p.nonce("BQ");
            let reply = Reply::json(status, &body)
                .media(media)
                .field("Retry-After", "90")
                .field("Link", LINK);
            let request = step(p, "BQ", &reply);
            p.queue(if cut {
                request
                    .disconnect_at(Barrier::AfterBody(first.len()))
                    .unwrap()
            } else {
                request
            });
            let failed = fetch(p, account, certificate, &budget).unwrap_err();
            cold(&failed.evidence);
            let row = post(
                &failed.evidence,
                Purpose::Download,
                status,
                Certainty::NotApplicable,
            );
            assert_eq!(
                (failed.kind, failed.stage),
                (FailureKind::InvalidResponse, Stage::Headers)
            );
            assert_eq!(row.body_grant, Some(bytes));
            assert!(row.body_bytes.is_none() && row.issuance.primary().is_none());
            delay(row, 90);
            let blocked = fetch(p, account, certificate, &budget).unwrap_err();
            assert_eq!(
                (blocked.kind, blocked.stage),
                (FailureKind::BudgetExhausted, Stage::Allocated)
            );
            assert!(
                blocked
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .body_grant
                    .is_none()
            );
        });
    }
}

// Design §§3.1 and 8.3. Revalidate expiry and current order authority before even a nonce.
#[test]
fn a_superseded_certificate_or_elapsed_collection_never_reaches_the_peer() {
    both(9, &[3, 5, 7], |p, account| {
        let key = leaf();
        let valid = issued(p, account, &key);
        let certificate = valid.certificate().unwrap();
        let budget = grant(p, 4096, 3);
        let expired = CollectionBudget::new(
            budget.collection(),
            budget.issuance(),
            UNIX_EPOCH,
            3,
            p.client.limits(),
        )
        .unwrap();
        let before = p.identities();
        let refused = fetch(p, account, certificate, &expired).unwrap_err();
        local(&refused, FailureKind::Deadline, Certainty::NotApplicable);
        assert_eq!(p.identities(), before);

        p.nonce("BQ");
        let body = p.order("valid", "");
        p.queue(p.kid(super::ORDER, "BQ", "", &Reply::json(200, &body)));
        let read = p
            .run(p.client.read_order(&p.op(), account, valid.reference()))
            .unwrap();
        p.check_order(&read, OrderOrigin::Read);
        assert!(valid.certificate().is_none() && read.value.certificate().is_some());
        let before = p.identities();
        let stale = fetch(p, account, certificate, &budget).unwrap_err();
        local(
            &stale,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        assert_eq!(p.identities(), before);
    });
}

// Design §8.3. A HEAD consumes the last HTTP credit even though its byte grant is zero.
// A new operation ID keeps the spent credit. Reusing the collection ID with more credit fails.
#[test]
fn the_nonce_can_spend_the_last_collection_attempt_without_a_path_request() {
    both(8, &[3, 5, 7], |p, account| {
        let key = leaf();
        let valid = issued(p, account, &key);
        let certificate = valid.certificate().unwrap();
        let budget = grant(p, 4096, 1);
        let before = p.disable_signing();
        p.nonce("BQ");
        let refused = fetch(p, account, certificate, &budget).unwrap_err();
        cold(&refused.evidence);
        assert_eq!(
            (refused.kind, refused.effect),
            (FailureKind::BudgetExhausted, Certainty::NotApplicable)
        );
        let parent = &refused.evidence.attempts[0];
        let child = &refused.evidence.attempts[1];
        assert_eq!(p.signatures(), before);
        assert_eq!(
            (parent.purpose, parent.stage),
            (Purpose::Download, Stage::Admitted)
        );
        assert!(!parent.dispatched() && parent.body_grant.is_none());
        assert_eq!((child.body_grant, child.body_bytes), (Some(0), Some(0)));
        for (next, kind) in [
            (budget, FailureKind::BudgetExhausted),
            (grant(p, 4096, 2), FailureKind::PolicyDenied),
        ] {
            let denied = fetch(p, account, certificate, &next).unwrap_err();
            assert_eq!((denied.kind, denied.stage), (kind, Stage::Allocated));
            assert_ne!(denied.evidence.operation, refused.evidence.operation);
            assert!(!denied.evidence.decisive_attempt().unwrap().dispatched());
        }
    });
}

#[path = "download/bodyless.rs"]
mod bodyless;
#[path = "download/nonce.rs"]
mod nonce;
