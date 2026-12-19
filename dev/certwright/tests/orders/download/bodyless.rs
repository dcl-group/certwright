//! RFC 9112 §6.3 and design §§4.5, 8.3 and 10.1. Acknowledged bodyless framing
//! proves zero consumption even when the status fails the ACME operation.

use std::time::Duration;

use certwright::{
    AdapterError, AttemptSummary, AwsLcCrypto, Certainty, CertificateRecord, CollectionBudget,
    CollectionCharge, CollectionDebit, CollectionDispatch, CollectionRecord, CollectionSnapshot,
    Crypto, Evidence, FailureKind, Formats, Method, NonceStatus, ObservationId, OrderSnapshot,
    Purpose, Receipt, RecordVersion, Stage,
};
use certwright_mock::Step;

use crate::{
    peer::{ACCOUNT, NONCE, masked},
    records::version,
};

use super::{
    CERTIFICATE, MEDIA, Peer, Reply, both, chain, cold, fetch, grant, head, issued, leaf,
    nonce::{fallback, unsent},
    pem, post, step,
};

const BYTES: usize = 4096;

// RFC 9110 §§8.6, 15.3.5 and 15.4.5. Omit even a zero length on 204.
// Neither request is conditional. The unexpected 304 describes a hypothetical
// representation longer than the grant, yet ends at the empty line (RFC 9112 §6.3).
const NO_CONTENT: &str = "HTTP/1.1 204 No Content\r\n";
const NOT_MODIFIED: &str = "HTTP/1.1 304 Not Modified\r\nContent-Length: 4097\r\n";

// RFC 8555 §§6.5 and 7.2. Give the rejected response a usable nonce to detect reuse.
fn bodyless(p: &Peer, method: &str, path: &str, fields: &str, nonce: &str) -> Step {
    let wire = format!("{fields}Cache-Control: no-store\r\nReplay-Nonce: {nonce}\r\n\r\n");
    Step::new(method, &p.server.authority(), path, wire.as_bytes(), &[])
        .unwrap()
        .timeout(Duration::from_secs(30))
        .unwrap()
        .expect_sni("localhost")
        .unwrap()
        .expect_header("connection", b"close")
        .unwrap()
        .issue_nonce(nonce)
        .unwrap()
}

// RFC 8555 §§6.2–6.4 and 7.4.2. Keep the primary media type and signed empty payload.
fn primary_reply(p: &Peer, fields: &str) -> Step {
    let fields = format!("{fields}Content-Type: {MEDIA}\r\n");
    bodyless(p, "POST", CERTIFICATE, &fields, "Bg")
        .expect_kid(&p.url(CERTIFICATE), &p.point, &p.url(ACCOUNT), "BQ", b"")
        .unwrap()
        .expect_header("accept", MEDIA.as_bytes())
        .unwrap()
}

// Design §10.1. Model the ledger from the script and the dispatch rows from observed
// evidence. The unsent parent of a failed nonce GET has no debit or visited target.
fn checkpoint(
    p: &Peer,
    order: &OrderSnapshot,
    budget: CollectionBudget,
    evidence: &Evidence,
    method: Method,
) {
    let limits = p.client.limits();
    let parent = CertificateRecord::from_reference(
        version(95, 4),
        &p.project(order),
        order.certificate().unwrap(),
        budget.issuance(),
        &p.routes,
        limits,
    )
    .unwrap();
    let journal = evidence.journal.unwrap();
    let first = &evidence.attempts[1];
    let last = evidence.decisive_attempt().unwrap();
    let mut attempts = [first, last].map(|row| CollectionDispatch {
        id: ObservationId::new(journal, row.id),
        operation: evidence.operation,
        attempt_limit: 4,
        account: order.reference().intent().account(),
        certificate: parent.version(),
        collection: budget.collection(),
        method: row.method,
        purpose: row.purpose,
        target: head(row).target(),
        reserved: row.body_grant.unwrap(),
        charge: CollectionCharge::Settled(row.body_bytes.unwrap()),
        primary: None,
    });
    let debit = |row: &AttemptSummary, path, reserved| CollectionDebit {
        attempt: row.id,
        collection: budget.collection(),
        target: AwsLcCrypto.sha256(p.url(path).as_bytes()).unwrap(),
        reserved,
        charge: CollectionCharge::Settled(0),
    };
    let path = if method == Method::Post {
        CERTIFICATE
    } else {
        NONCE
    };
    let mut debits = [debit(first, NONCE, 0), debit(last, path, BYTES)];
    let visited = (method == Method::Post).then_some(debits[1].target);
    attempts.sort_by_key(|row| row.id.attempt());
    debits.sort_by_key(|row| row.attempt);
    let snapshot = CollectionSnapshot {
        budget,
        formats: Formats::PemChain,
        ledger: version(98, 2),
        journal,
        nonce: Some(head(first).target()),
        attempts: &attempts,
        debits: &debits,
        artifact: None,
        body: None,
    };
    let revision = RecordVersion::new(budget.collection(), 1);
    let record = CollectionRecord::new(
        revision,
        &parent,
        &snapshot,
        head(last).observed_at(),
        &p.routes,
        limits,
        &AwsLcCrypto,
    )
    .unwrap();
    let encoded = record.encode().unwrap();
    let saved = CollectionRecord::decode(
        encoded.as_bytes(),
        revision,
        &parent,
        &snapshot,
        &p.routes,
        limits,
        &AwsLcCrypto,
    )
    .unwrap();
    assert_eq!(saved.budget(), &budget);
    assert_eq!(saved.attempts_used(), 2);
    assert_eq!(saved.target(), visited);
    assert_eq!(saved.spent_bytes(), 0);
    assert_eq!(saved.reserved_bytes(), 0);
    assert_eq!(saved.outstanding(), 0);
    assert!(saved.primary().is_none());
    masked(&saved);
}

fn acknowledged(method: Method, status: u16, fields: &str) {
    both(11, &[3, 5, 7], |p, account| {
        let key = leaf();
        let order = issued(p, account, &key);
        let certificate = order.certificate().unwrap();
        let budget = grant(p, BYTES, 4);
        if method == Method::Get {
            fallback(p, bodyless(p, "GET", NONCE, fields, "CA"));
        } else {
            p.nonce("BQ");
            p.queue(primary_reply(p, fields));
        }
        let failed = fetch(p, account, certificate, &budget).unwrap_err();
        assert_eq!(
            (failed.kind, failed.stage),
            (FailureKind::InvalidResponse, Stage::Headers)
        );
        assert_eq!(failed.effect, Certainty::NotApplicable);
        let row = if method == Method::Get {
            let get = unsent(&failed, status);
            assert!(head(get).no_store());
            get
        } else {
            cold(&failed.evidence);
            let download = post(
                &failed.evidence,
                Purpose::Download,
                status,
                Certainty::NotApplicable,
            );
            assert!(head(download).info().accepts_pem_chain());
            download
        };
        assert_eq!((row.method, row.stage), (method, Stage::Headers));
        assert!(row.headers_recorded && row.settled);
        assert!(row.issuance.primary().is_none() && row.rejection.is_none());
        assert_eq!(head(row).nonce_status(), NonceStatus::Valid);
        assert_eq!((row.body_grant, row.body_bytes), (Some(BYTES), Some(0)));
        checkpoint(p, &order, budget, &failed.evidence, method);

        // Only a new operation can spend the final two credits. Require a fresh HEAD
        // and the full byte grant for the sole primary path (RFC 8555 §§7.2 and 7.4.2).
        p.nonce("Bw");
        let blocks = chain(&key);
        let body = [pem(&blocks[0]), pem(&blocks[1])].concat();
        p.queue(step(p, "Bw", &Reply::json(200, &body).media(MEDIA)));
        let next = fetch(p, account, certificate, &budget).unwrap();
        assert_ne!(next.evidence.operation, failed.evidence.operation);
        cold(&next.evidence);
        let accepted = post(
            &next.evidence,
            Purpose::Download,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(accepted.stage, Stage::Validated);
        assert_eq!(
            (accepted.body_grant, accepted.body_bytes),
            (Some(BYTES), Some(body.len()))
        );
        assert!(next.value.pem().eq(body.as_bytes()));
        assert_eq!(next.value.budget(), &budget);
    });
}

#[test]
fn a_primary_204_keeps_the_path_and_returns_the_byte_grant() {
    acknowledged(Method::Post, 204, NO_CONTENT);
}

#[test]
fn a_primary_304_keeps_the_path_without_charging_the_hypothetical_length() {
    acknowledged(Method::Post, 304, NOT_MODIFIED);
}

// RFC 8555 §7.2 and design §4.1. HEAD 405 permits a fallback but GET requires 204.
#[test]
fn a_nonce_get_304_keeps_two_http_debits_without_a_path_or_body_charge() {
    acknowledged(Method::Get, 304, NOT_MODIFIED);
}

// Design §8.3. Leave the primary incomplete and every byte available, so only
// the four HTTP debits can prevent a third independently approved operation.
#[test]
fn returning_the_byte_grant_never_refunds_an_http_debit() {
    both(11, &[3, 5, 7], |p, account| {
        let order = issued(p, account, &leaf());
        let certificate = order.certificate().unwrap();
        let budget = grant(p, BYTES, 4);
        let read = || fetch(p, account, certificate, &budget).unwrap_err();

        p.nonce("BQ");
        p.queue(primary_reply(p, NO_CONTENT));
        let first = read();
        cold(&first.evidence);
        assert_eq!(first.kind, FailureKind::InvalidResponse);
        let primary = post(
            &first.evidence,
            Purpose::Download,
            204,
            Certainty::NotApplicable,
        );
        assert_eq!(primary.body_bytes, Some(0));

        let signatures = p.disable_signing();
        fallback(p, bodyless(p, "GET", NONCE, NOT_MODIFIED, "CA"));
        let second = read();
        assert_eq!(second.kind, FailureKind::InvalidResponse);
        assert_eq!(unsent(&second, 304).body_bytes, Some(0));

        let denied = read();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BudgetExhausted, Stage::Allocated)
        );
        assert!(!denied.evidence.decisive_attempt().unwrap().dispatched());
        assert_eq!(p.signatures(), signatures);
    });
}

// RFC 9110 §§8.6 and 15.3.3. The generic reply includes Content-Length even on 204.
// The 202 has a real body that ordinary download refuses to read (design §8.2).
#[test]
fn a_refused_204_or_an_unread_202_forfeits_the_primary_grant() {
    for (status, body) in [(204, ""), (202, "unread")] {
        both(9, &[3, 5, 7], |p, account| {
            let order = issued(p, account, &leaf());
            let certificate = order.certificate().unwrap();
            let budget = grant(p, BYTES, 4);
            p.nonce("BQ");
            p.queue(step(p, "BQ", &Reply::json(status, body).media(MEDIA)));
            let failed = fetch(p, account, certificate, &budget).unwrap_err();
            cold(&failed.evidence);
            assert_eq!(
                (failed.kind, failed.stage),
                (FailureKind::InvalidResponse, Stage::Headers)
            );
            let row = post(
                &failed.evidence,
                Purpose::Download,
                status,
                Certainty::NotApplicable,
            );
            assert_eq!(
                matches!(row.metadata, Some(Receipt::FramingRefused(_))),
                status == 204
            );
            assert_eq!((row.body_grant, row.body_bytes), (Some(BYTES), None));
            assert!(row.issuance.primary().is_none());
            let denied = fetch(p, account, certificate, &budget).unwrap_err();
            assert_eq!(
                (denied.kind, denied.stage),
                (FailureKind::BudgetExhausted, Stage::Allocated)
            );
            assert!(!denied.evidence.decisive_attempt().unwrap().dispatched());
        });
    }
}

// Design §10.2. A lost acknowledgment leaves the scope blocked even if settlement commits.
#[test]
fn a_lost_primary_304_acknowledgment_cannot_release_the_grant() {
    both(9, &[3, 5, 7], |p, account| {
        let order = issued(p, account, &leaf());
        let certificate = order.certificate().unwrap();
        let budget = grant(p, BYTES, 4);
        p.nonce("BQ");
        p.queue(primary_reply(p, NOT_MODIFIED));
        p.after_head(Method::Post, || Err(AdapterError::Failed));
        let failed = fetch(p, account, certificate, &budget).unwrap_err();
        cold(&failed.evidence);
        assert_eq!(
            (failed.kind, failed.stage),
            (FailureKind::Observer, Stage::Headers)
        );
        let row = failed.evidence.decisive_attempt().unwrap();
        assert_eq!(
            (row.method, row.purpose, head(row).status()),
            (Method::Post, Purpose::Download, 304)
        );
        assert!(row.handed_off() && !row.headers_recorded && row.settled);
        assert_eq!((row.body_grant, row.body_bytes), (Some(BYTES), None));
        assert!(row.issuance.primary().is_none());
        let denied = fetch(p, account, certificate, &budget).unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::PolicyDenied, Stage::Allocated)
        );
        assert!(!denied.evidence.decisive_attempt().unwrap().dispatched());
    });
}
