//! Design §§3.1, 7.1 and 10.1. A distinct, well-formed record still needs a
//! continuous relationship to the current certificate and its exact creation.

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountClaim, AccountId, AccountRecord, AccountReference, AttemptId, CertificateRecord,
    CollectionOperation, CollectionSnapshot, Method, ObservationId, OperationId, OrderIntent,
    OrderRecord, OrderReference, RecordId, RecordVersion, Target,
};
use serde_json::{Value, json};

use crate::{Peer, records::version};

use super::{Checkpoint, across_refresh};

fn project(
    p: &Peer,
    order: &OrderRecord,
    revision: RecordVersion,
    issuance: RecordId,
) -> CertificateRecord {
    let url = order.reference().details().unwrap().certificate().unwrap();
    CertificateRecord::new(
        revision,
        order,
        url,
        issuance,
        order.observed_at(),
        &p.routes,
        p.client.limits(),
    )
    .unwrap()
}

// Keep the attempts consistent with the offered replacement. A revision-only
// comparison against each dispatch would accept all of these substitutions.
fn reject_parent(
    c: &Checkpoint<'_>,
    bytes: &[u8],
    [old, latest]: [CollectionOperation<'_>; 2],
    replacement: &CertificateRecord,
) {
    let first = CollectionOperation {
        certificate: replacement,
        ..old
    };
    let mut rows = c.snapshot.attempts.to_vec();
    for row in &mut rows {
        if row.operation == old.operation {
            row.certificate = replacement.version();
        }
    }
    let snapshot = CollectionSnapshot {
        attempts: &rows,
        ..c.snapshot
    };
    c.reject(bytes, &snapshot, &[first, latest]);
}

#[test]
fn revisions_cannot_move_backward_or_bind_one_child_to_two_parents() {
    across_refresh(|c, history, first, second| {
        let p = c.peer;
        let bytes = c
            .project_history(&c.snapshot, &history)
            .unwrap()
            .encode()
            .unwrap();
        let old = history[0].certificate;
        let reject = |wrong: &CertificateRecord| reject_parent(c, bytes.as_bytes(), history, wrong);
        for revision in [version(93, 4), c.parent.version(), version(95, 6)] {
            reject(&project(p, first, revision, old.issuance()));
        }
        reject(&project(p, first, old.version(), version(94, 1).id()));
        for (order, account) in [
            (version(92, 1), first.parent()),
            (version(91, 6), first.parent()),
            (first.version(), version(89, 5)),
            (first.version(), version(90, 7)),
            (second.version(), first.parent()),
        ] {
            let account = AccountRecord::new(
                account,
                first.reference().intent().account(),
                first.observed_at(),
                "valid",
                None,
                &p.routes,
                p.client.limits(),
            )
            .unwrap();
            let changed = OrderRecord::new(
                order,
                &account,
                first.reference(),
                first.observed_at(),
                &p.routes,
                p.client.limits(),
            )
            .unwrap();
            reject(&project(p, &changed, old.version(), old.issuance()));
        }
    });
}

// Neither earlier certificate exceeds the current revision. Checking only against
// the current parent would miss the rollback from one earlier order to the other.
#[test]
fn two_historical_certificate_revisions_must_agree_on_parent_progression() {
    across_refresh(|c, [old, latest], first, second| {
        let mut rows = c.snapshot.attempts.to_vec();
        let post = rows
            .iter_mut()
            .find(|row| row.operation == old.operation && row.method == Method::Post)
            .unwrap();
        // Two separate operations spent the earlier nonce requests and the warm POST.
        let operation = OperationId::new([221; 16]).unwrap();
        post.operation = operation;
        post.certificate = version(95, 3);
        let earlier = project(c.peer, first, post.certificate, old.certificate.issuance());
        let crossed = project(c.peer, second, post.certificate, old.certificate.issuance());
        let snapshot = CollectionSnapshot {
            attempts: &rows,
            ..c.snapshot
        };
        let warm = CollectionOperation {
            operation,
            certificate: &earlier,
            nonce: None,
            attempt_limit: 4,
        };
        let saved = c.round_trip(&snapshot, &[old, latest, warm]);
        let bytes = saved.encode().unwrap();
        let wrong = CollectionOperation {
            certificate: &crossed,
            ..warm
        };
        c.reject(bytes.as_bytes(), &snapshot, &[old, latest, wrong]);
    });
}

// Import one independently well-formed order under its own trusted request and Location.
// The v1 projection deliberately omits the latest order observation ID.
fn imported(
    p: &Peer,
    order: &OrderRecord,
    account: &AccountReference,
    creation: ObservationId,
    change: impl FnOnce(&mut Value),
) -> OrderRecord {
    let (routes, limits) = (&p.routes, p.client.limits());
    let parent = AccountRecord::new(
        order.parent(),
        account,
        order.observed_at(),
        "valid",
        None,
        routes,
        limits,
    )
    .unwrap();
    let original = order.reference().intent();
    let intent = OrderIntent::from_trusted(
        account,
        original.operation(),
        creation,
        original.names().clone(),
        original.requested_profile(),
        limits,
    )
    .unwrap();
    let mut fields: Value = serde_json::from_slice(order.encode().unwrap().as_bytes()).unwrap();
    let mut encoded = [0; 22];
    fields["creation_attempt"] =
        json!(Base64UrlUnpadded::encode(creation.attempt().as_bytes(), &mut encoded).unwrap());
    change(&mut fields);
    let url = Target::parse(fields["url"].as_str().unwrap(), limits).unwrap();
    let trusted = OrderReference::from_trusted(intent, &url, routes, limits).unwrap();
    OrderRecord::decode(
        &serde_json::to_vec(&fields).unwrap(),
        order.version(),
        &parent,
        &trusted,
        routes,
        limits,
    )
    .unwrap()
}

#[test]
fn equal_names_and_an_issuance_id_cannot_identify_the_order_or_account() {
    across_refresh(|c, history, first, _| {
        let p = c.peer;
        let limits = p.client.limits();
        let [old, latest] = history;
        let bytes = c
            .project_history(&c.snapshot, &history)
            .unwrap()
            .encode()
            .unwrap();
        let intent = first.reference().intent();
        let account = intent.account();
        let creation = intent.creation();
        let certificate = |order: &OrderRecord| {
            project(
                p,
                order,
                old.certificate.version(),
                old.certificate.issuance(),
            )
        };
        let reject = |order: OrderRecord| {
            reject_parent(c, bytes.as_bytes(), history, &certificate(&order));
        };
        let different = ObservationId::new(creation.journal(), AttemptId::new([201; 16]).unwrap());
        reject(imported(p, first, account, different, |_| {}));
        for (field, value) in [
            ("url", json!(p.url("/order/other"))),
            ("finalize", json!(p.url("/issue/other"))),
            ("authorizations", json!([p.url("/authz/other")])),
            ("certificate", json!(p.url("/chain/other"))),
            ("selected_profile", json!("another")),
            ("not_after", json!("2030-02-02T00:00:00Z")),
        ] {
            reject(imported(p, first, account, creation, |fields| {
                fields[field] = value;
            }));
        }
        let other_claim = AccountClaim::new(
            p.claim.registry(),
            p.client.scope(),
            AccountId::new([99; 16]).unwrap(),
            p.claim.fingerprint(),
        );
        let other_url = Target::parse(&p.url("/account/other"), limits).unwrap();
        for (claim, url) in [(&other_claim, account.url()), (&p.claim, &other_url)] {
            let changed = AccountReference::from_trusted(&p.routes, claim, url, limits).unwrap();
            reject(imported(p, first, &changed, creation, |_| {}));
        }
        // A fresh revision may reorder the same authorization set (RFC 8555 §7.1.3).
        let reordered = imported(p, first, account, creation, |fields| {
            fields["authorizations"].as_array_mut().unwrap().reverse();
        });
        let earlier = certificate(&reordered);
        let bindings = [
            CollectionOperation {
                certificate: &earlier,
                ..old
            },
            latest,
        ];
        c.decode_history(bytes.as_bytes(), &c.snapshot, &bindings)
            .unwrap();
    });
}
