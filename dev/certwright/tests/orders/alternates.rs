//! Public ordinary chain collection on TLS 1.2 and 1.3. RFC 8555 §§6.4 and 7.4.2,
//! RFC 8288 §§3.1–3.3 and design §§8.2–8.3. The peer checks the original KID,
//! protected URL, empty payload, nonce, signature and single ordinary Accept field.

use std::time::{Duration, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use certwright::{
    Alternate, Certainty::NotApplicable, CertificateRef, CollectionBudget, FailureKind, Formats,
    LinkStatus, MediaType, ObservationId, Outcome, PathRef, Primary, Purpose, RecordId, Relation,
    Stage,
};

use super::{
    Bound, CERTIFICATE, Peer, Reply, both,
    download::{fetch, issued, step},
    peer::{NOW, local, masked},
    pki::{chain, leaf, pem},
    post,
};

// RFC 8555 §§7.4.2 and 9.1. Only the exact resolved target can be signed.
const MEDIA: &str = "application/pem-certificate-chain";
const LEFT: &str = "/issuer/%62?q=%2f&q=%2F";
const RIGHT: &str = "/issuer/%62?q=%2F&q=%2f";
const SHARED: &str = "/issuer/shared?";
const BOTH: &str =
    "<../issuer/%62?q=%2f&q=%2F>; rel=alternate, <../issuer/%62?q=%2F&q=%2f>; rel=alternate";
const ONE: &str = "<../issuer/%62?q=%2f&q=%2F>; rel=alternate";

pub(super) fn grant(p: &Peer, paths: usize, bytes: usize, attempts: u32) -> CollectionBudget {
    let limits = p
        .client
        .limits()
        .clone()
        .with_collection_paths(paths)
        .unwrap()
        .with_collection_bytes(bytes)
        .unwrap();
    CollectionBudget::new(
        RecordId::new([81; 16]).unwrap(),
        RecordId::new([82; 16]).unwrap(),
        UNIX_EPOCH
            .checked_add(Duration::from_secs(NOW + 3600))
            .unwrap(),
        attempts,
        &limits,
    )
    .unwrap()
}

fn certificate(p: &Peer, account: &Bound<'_>) -> (CertificateRef, String, String) {
    let key = leaf();
    let order = issued(p, account, &key);
    let [end, issuer] = chain(&key);
    let first = pem(&end);
    let original = format!("{first}{}", pem(&issuer));
    (order.certificate().unwrap().clone(), first, original)
}

fn primary(
    p: &Peer,
    account: &Bound<'_>,
    certificate: &CertificateRef,
    budget: &CollectionBudget,
    reply: &Reply<'_>,
) -> Primary {
    p.nonce("BQ");
    p.queue(step(p, "BQ", reply));
    let observed = fetch(p, account, certificate, budget).unwrap();
    let row = post(&observed.evidence, Purpose::Download, 200, NotApplicable);
    assert!(row.issuance.primary().unwrap().paths().is_empty());
    assert_eq!(observed.value.observed_by().attempt(), row.id);
    observed.value
}

fn queue(p: &Peer, target: &str, nonce: &str, reply: &Reply<'_>) {
    p.queue(
        p.kid(target, nonce, "", reply)
            .expect_header("accept", MEDIA.as_bytes())
            .unwrap(),
    );
}

fn get(p: &Peer, account: &Bound<'_>, path: &PathRef) -> Outcome<Alternate> {
    p.expect_collection(*path.budget());
    p.run(
        p.client
            .download_alternate(&p.op(), account, path, &Formats::PemChain, path.budget()),
    )
}

fn checked(
    p: &Peer,
    account: &Bound<'_>,
    path: &PathRef,
    body: &str,
    remaining: usize,
) -> Alternate {
    masked(path);
    assert_eq!(path.fetched_by().unwrap(), None);
    let observed = get(p, account, path).unwrap();
    let row = post(&observed.evidence, Purpose::Download, 200, NotApplicable);
    assert_eq!(row.stage, Stage::Validated);
    assert_eq!(row.body_grant, Some(remaining));
    assert_eq!(row.body_bytes, Some(body.len()));
    let value = observed.value;
    let id = ObservationId::new(observed.evidence.journal.unwrap(), row.id);
    assert_eq!(path.fetched_by().unwrap(), Some(id));
    assert_eq!(value.observed_by(), id);
    assert_eq!(value.advertised_by(), path.source_attempt());
    assert_eq!(value.source(), path.url());
    assert_eq!(value.budget(), path.budget());
    assert_eq!(value.formats(), Formats::PemChain);
    assert_eq!(value.media_type(), MediaType::PemChain);
    assert_eq!(value.metadata().target(), path.url());
    assert_eq!(value.metadata().scope(), p.client.scope());
    assert!(value.pem().eq(body.as_bytes()));
    assert!(value.digest().as_bytes() == digest(&SHA256, body.as_bytes()).as_ref());
    let saved = row.issuance.alternate().unwrap();
    assert_eq!(saved.observed_by(), value.observed_by());
    assert!(saved.certificates().eq(value.certificates()));
    assert!(saved.paths().is_empty() && row.issuance.primary().is_none());
    value
}

// RFC 8288 §3. Multiple fields, context, quoted pairs, commas and relation lists.
// A mixed index, foreign context or optional-only advertisement cannot grant a path.
fn root(body: &str) -> Reply<'_> {
    Reply::json(200, body).media(MEDIA).nonce("Bg")
        .field("Link", r#"<../issuer/%62?q=%2f&q=%2F>; title="private-path\", two"; rel="ALTERNATE  up"; anchor="?leaf=%2F""#)
        .field("Link", BOTH)
        .field("Link", "<../issuer/%62?q=%2f&q=%2F>; rel=acme-optional-alternate")
        .field("Link", r#"<ignored>; rel=alternate; anchor="?leaf=%2f", <other>; rel="index alternate""#)
        .field("Link", "<optional>; rel=acme-optional-alternate, <>; rel=alternate")
        .field("Link", r##"<foreign>; rel=alternate; anchor="urn:context", <local>; rel=alternate; anchor="#part""##)
}

// Two branches converge before or after fetching the shared target. Close a
// cross-branch cycle and several direct loops without losing either valid edge.
#[test]
fn shared_destinations_preserve_both_incoming_edges_and_one_fetch() {
    for late in [false, true] {
        both(12, &[3, 5, 7], |p, account| {
            let (cert, first, original) = certificate(p, account);
            let other = format!("{first}{}", pem(&chain(&leaf())[1]));
            let bytes = original.len() + other.len() + 2 * first.len();
            let budget = grant(p, 4, bytes, 5);
            let main = primary(p, account, &cert, &budget, &root(&original));
            let [left, right] = main.paths() else {
                panic!("two approved paths")
            };
            assert!(left.url().as_str().eq(&p.url(LEFT)));
            assert!(right.url().as_str().eq(&p.url(RIGHT)));
            assert_eq!(left.source_attempt(), main.observed_by());
            assert_eq!(left.primary_attempt(), main.observed_by());
            assert_eq!(left.source_metadata().target(), main.source());
            assert_eq!(left.source_digest(), main.digest());
            assert_eq!(
                left.relations(),
                &[
                    Relation::Alternate,
                    Relation::Up,
                    Relation::OptionalAlternate
                ]
            );
            assert_eq!(right.relations(), &[Relation::Alternate]);
            let back = format!("<{CERTIFICATE}>; rel=alternate, <>; rel=alternate");
            queue(
                p,
                LEFT,
                "Bg",
                &Reply::json(200, &other)
                    .media(MEDIA)
                    .nonce("Bw")
                    .field("Link", &back)
                    .field(
                        "Link",
                        "<shared?>; rel=alternate, <?q=%2F&q=%2f>; rel=alternate",
                    ),
            );
            let branch = checked(p, account, left, &other, bytes - original.len());
            assert!(branch.leaf_der().eq(main.leaf_der()));
            assert!(!branch.certificates().eq(main.certificates()));
            assert_eq!(branch.order().url(), main.order().url());
            let [shared, cross] = branch.paths() else {
                panic!("two noncyclic paths")
            };
            assert_eq!(shared.primary_attempt(), main.observed_by());
            assert_eq!(shared.source_attempt(), branch.observed_by());
            assert_eq!(shared.source_digest(), branch.digest());
            assert_eq!(shared.source_metadata().target(), left.url());
            assert!(shared.url().as_str().eq(&p.url(SHARED)));
            assert_eq!(cross.url(), right.url());

            let right_reply = Reply::json(200, &first).media(MEDIA).field(
                "Link",
                "<shared?>; rel=alternate, <?q=%2f&q=%2F>; rel=alternate",
            );
            let shared_reply = Reply::json(200, &first).media(MEDIA).field("Link", &back);
            let (sibling, fetched) = if late {
                queue(p, SHARED, "Bw", &shared_reply.nonce("CA"));
                let fetched = checked(p, account, shared, &first, 2 * first.len());
                queue(p, RIGHT, "CA", &right_reply);
                (checked(p, account, right, &first, first.len()), fetched)
            } else {
                queue(p, RIGHT, "Bw", &right_reply.nonce("CA"));
                let sibling = checked(p, account, right, &first, 2 * first.len());
                queue(p, SHARED, "CA", &shared_reply);
                (sibling, checked(p, account, shared, &first, first.len()))
            };
            let [second] = sibling.paths() else {
                panic!("only the shared edge survives")
            };
            assert_eq!(cross.fetched_by().unwrap(), Some(sibling.observed_by()));
            assert_eq!(second.url(), shared.url());
            assert_ne!(second.source_attempt(), shared.source_attempt());
            let sources = [branch.observed_by(), sibling.observed_by()];
            assert_eq!(shared.incoming_sources().unwrap(), sources);
            assert_eq!(second.incoming_sources().unwrap(), sources);
            assert_eq!(
                right.incoming_sources().unwrap(),
                [main.observed_by(), branch.observed_by()]
            );
            assert!(fetched.paths().is_empty() && fetched.leaf_der().eq(main.leaf_der()));
            assert_eq!(fetched.certificates().count(), 1);
            let identities = p.identities();
            for path in [second, shared, &shared.clone()] {
                assert_eq!(path.fetched_by().unwrap(), Some(fetched.observed_by()));
                local(
                    &get(p, account, path).unwrap_err(),
                    FailureKind::PolicyDenied,
                    NotApplicable,
                );
            }
            assert_eq!(p.identities(), identities);
            assert!(main.pem().eq(original.as_bytes()) && branch.pem().eq(other.as_bytes()));
        });
    }
}

// RFC 8288 §§3.2 and 3.3, with the local duplicate-control restriction in
// design §8.2. A later invalid field invalidates earlier links, not the chain.
#[test]
fn unusable_link_lists_never_leave_partial_authority() {
    for (field, status) in [
        ("<other>; rel=alternate; REL=alternate", LinkStatus::Invalid),
        ("<other>; rel=next; rel=alternate", LinkStatus::Invalid),
        (
            r#"<x>; rel=alternate; anchor=""; AnChOr="""#,
            LinkStatus::Invalid,
        ),
        (
            "<http://host.invalid/x>; rel=alternate",
            LinkStatus::Invalid,
        ),
        (
            "<https://denied.invalid/x>; rel=alternate",
            LinkStatus::Invalid,
        ),
        ("<../private/%2F>; rel=alternate", LinkStatus::Invalid),
        ("<x>; rel=\"alternate", LinkStatus::Invalid),
        (&["<x>; rel=alternate"; 32].join(", "), LinkStatus::TooMany),
    ] {
        both(9, &[3, 5, 7], |p, account| {
            let (cert, _, original) = certificate(p, account);
            let budget = grant(p, 3, 8192, 5);
            let reply = Reply::json(200, &original)
                .media(MEDIA)
                .field("Link", ONE)
                .field("Link", field);
            let main = primary(p, account, &cert, &budget, &reply);
            assert_eq!(main.metadata().info().link_status(), status);
            assert!(main.paths().is_empty() && main.metadata().info().links().is_empty());
            assert!(main.pem().eq(original.as_bytes()));
        });
    }
}

// RFC 8555 §7.4.2. A second certificate for the exact same public key and names
// still has different DER. Its response is charged and supplies no further paths.
#[test]
fn different_leaf_keeps_its_slot_and_charge_and_cannot_replace_the_primary() {
    both(12, &[3, 5, 7], |p, account| {
        let key = leaf();
        let valid = issued(p, account, &key);
        let first = pem(&chain(&key)[0]);
        let changed = pem(&chain(&key)[0]);
        assert!(!changed.eq(&first));
        let bytes = first.len() * 2 + changed.len();
        let budget = grant(p, 2, bytes, 5);
        let main = primary(
            p,
            account,
            valid.certificate().unwrap(),
            &budget,
            &root(&first),
        );
        let [left, right] = main.paths() else {
            panic!("two paths")
        };
        queue(
            p,
            LEFT,
            "Bg",
            &Reply::json(200, &changed)
                .media(MEDIA)
                .field("Link", "<extra>; rel=alternate")
                .nonce("Bw"),
        );
        let failed = get(p, account, left).unwrap_err();
        let row = post(&failed.evidence, Purpose::Download, 200, NotApplicable);
        assert_eq!(
            (failed.kind, failed.stage),
            (FailureKind::BindingMismatch, Stage::BodyComplete)
        );
        assert_eq!(row.body_bytes, Some(changed.len()));
        assert!(row.issuance.alternate().is_none() && row.issuance.primary().is_none());
        assert_eq!(left.fetched_by().unwrap(), None);

        // A different destination needs its own slot. A separately authorized
        // new operation for the failed one reuses the slot and must get a fresh nonce.
        let before = p.signatures();
        let denied = get(p, account, right).unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BudgetExhausted, Stage::Allocated)
        );
        assert_eq!(p.signatures(), before);
        p.nonce("CA");
        queue(p, LEFT, "CA", &Reply::json(200, &first).media(MEDIA));
        let retry = checked(p, account, left, &first, first.len());
        assert!(retry.leaf_der().eq(main.leaf_der()));
        assert!(main.pem().eq(first.as_bytes()));
    });
}

// RFC 8555 §§7.4.2 and 9.1. Only a completed 200 with the approved representation
// qualifies. A 202 cannot schedule another ordinary request, even with advice.
#[test]
fn alternate_failures_preserve_the_original_and_never_schedule_work() {
    for (status, media, short, malformed) in [
        (202, MEDIA, false, false),
        (201, MEDIA, false, false),
        (
            200,
            "application/pem-certificate-chain; charset=utf-8",
            false,
            false,
        ),
        (200, "application/pkix-cert", false, false),
        (200, MEDIA, true, false),
        (200, MEDIA, false, true),
    ] {
        both(10, &[3, 5, 7], |p, account| {
            let (cert, first, original) = certificate(p, account);
            let body = if malformed {
                "not a chain"
            } else {
                first.as_str()
            };
            let remaining = body.len().checked_sub(usize::from(short)).unwrap();
            let budget = grant(p, 3, original.len() + remaining, 8);
            let main = primary(p, account, &cert, &budget, &root(&original));
            let [left, right] = main.paths() else {
                panic!("two paths")
            };
            queue(
                p,
                LEFT,
                "Bg",
                &Reply::json(status, body)
                    .media(media)
                    .field("Link", "<other>; rel=alternate")
                    .field("Retry-After", "90"),
            );
            let failed = get(p, account, left).unwrap_err();
            let row = post(&failed.evidence, Purpose::Download, status, NotApplicable);
            assert_eq!(failed.kind, FailureKind::InvalidResponse);
            assert_eq!(row.body_grant, Some(remaining));
            assert_eq!(row.body_bytes, malformed.then_some(body.len()));
            assert!(row.issuance.alternate().is_none() && row.issuance.primary().is_none());
            assert_eq!(left.fetched_by().unwrap(), None);
            let denied = get(p, account, right).unwrap_err();
            assert_eq!(
                (denied.kind, denied.stage),
                (FailureKind::BudgetExhausted, Stage::Allocated)
            );
            assert!(main.pem().eq(original.as_bytes()));
        });
    }
}

// Design §§3.1, 4.1 and 8.3. Every element of the original grant is immutable.
// Use the same Accept spelling to check that the local media exception is a distinct policy.
#[test]
fn alternate_requires_the_original_grant_format_and_live_order() {
    both(10, &[3, 5, 7], |p, account| {
        let (cert, _, original) = certificate(p, account);
        let budget = grant(p, 3, 8192, 5);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let path = &main.paths()[0];
        let before = p.identities();
        let replaced = |collection, issuance, expiry| {
            let limits = p
                .client
                .limits()
                .clone()
                .with_collection_paths(3)
                .unwrap()
                .with_collection_bytes(8192)
                .unwrap();
            CollectionBudget::new(collection, issuance, expiry, 5, &limits).unwrap()
        };
        let other = RecordId::new([83; 16]).unwrap();
        let later = budget
            .expires()
            .checked_add(Duration::from_secs(1))
            .unwrap();
        for changed in [
            replaced(other, budget.issuance(), budget.expires()),
            replaced(budget.collection(), other, budget.expires()),
            replaced(budget.collection(), budget.issuance(), later),
            grant(p, 3, 8192, 6),
            grant(p, 4, 8192, 5),
            grant(p, 3, 8191, 5),
        ] {
            let failed = p
                .run(p.client.download_alternate(
                    &p.op(),
                    account,
                    path,
                    &Formats::PemChain,
                    &changed,
                ))
                .unwrap_err();
            local(&failed, FailureKind::BindingMismatch, NotApplicable);
        }
        let fixture = p
            .run(p.client.download_alternate(
                &p.op(),
                account,
                path,
                &Formats::LocalPebble,
                &budget,
            ))
            .unwrap_err();
        local(&fixture, FailureKind::Unsupported, NotApplicable);
        assert_eq!(p.identities(), before);

        let body = p.order("valid", "");
        p.queue(p.kid(super::ORDER, "Bg", "", &Reply::json(200, &body)));
        let refreshed = p
            .run(p.client.read_order(&p.op(), account, main.order()))
            .unwrap();
        assert_eq!(refreshed.value.certificate().unwrap().url(), cert.url());
        let before = p.identities();
        local(
            &get(p, account, path).unwrap_err(),
            FailureKind::BindingMismatch,
            NotApplicable,
        );
        assert_eq!(p.identities(), before);
        assert!(main.pem().eq(original.as_bytes()));
    });
}

// Same observer and account ID bytes at both peers. Neither a different signer
// nor another live client can use the original order's link (design §3.1).
#[test]
fn a_foreign_account_or_retired_role_cannot_use_an_old_edge() {
    both(9, &[3, 5, 7], |p, account| {
        let (cert, _, original) = certificate(p, account);
        let budget = grant(p, 3, 8192, 5);
        let main = primary(p, account, &cert, &budget, &root(&original));
        let path = &main.paths()[0];
        let before = p.identities();
        both(3, &[3], |foreign, other| {
            let other_before = foreign.identities();
            local(
                &get(p, other, path).unwrap_err(),
                FailureKind::BindingMismatch,
                NotApplicable,
            );
            local(
                &get(foreign, other, path).unwrap_err(),
                FailureKind::BindingMismatch,
                NotApplicable,
            );
            assert_eq!(foreign.identities(), other_before);
        });
        p.inventory.retire(p.client.scope(), &p.claim).unwrap();
        local(
            &get(p, account, path).unwrap_err(),
            FailureKind::KeyConflict,
            NotApplicable,
        );
        assert_eq!(p.identities(), before);
        assert!(main.pem().eq(original.as_bytes()));
    });
}

#[path = "alternates/ledger.rs"]
mod ledger;
#[path = "alternates/recovery.rs"]
mod recovery;
#[path = "alternates/retry.rs"]
mod retry;

// RFC 8555 §§6.4 and 7.4.2, RFC 8288 §§3.1–3.2 and RFC 3986 §5.2.
// Routing compares origins separately from the exact URL and HTTP authority.
#[test]
fn relative_links_inherit_the_actual_alternate_authority_and_scheme_spelling() {
    both(11, &[3, 5, 7], |p, account| {
        let (cert, first, original) = certificate(p, account);
        let budget = grant(p, 4, original.len() + 2 * first.len(), 4);
        let authority = p.server.authority().to_ascii_uppercase();
        let base = format!("HTTPS://{authority}");
        let links = format!("<{base}{LEFT}>; rel=alternate, {ONE}");
        let reply = Reply::json(200, &original)
            .media(MEDIA)
            .nonce("Bg")
            .field("Link", &links);
        let main = primary(p, account, &cert, &budget, &reply);
        let [upper, lower] = main.paths() else {
            panic!("distinct wire spellings")
        };
        assert!(upper.url().same_origin(lower.url()));
        assert_ne!(upper.url(), lower.url());
        assert!(upper.url().as_str().eq(&format!("{base}{LEFT}")));
        let send = |target: &str, nonce: &str, extra: &str| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {MEDIA}\r\nContent-Length: {}\r\n{extra}\r\n",
                first.len()
            );
            certwright_mock::Step::new(
                "POST",
                &authority,
                target,
                head.as_bytes(),
                first.as_bytes(),
            )
            .unwrap()
            .expect_header("accept", MEDIA.as_bytes())
            .unwrap()
            .expect_kid(
                &format!("{base}{target}"),
                &p.point,
                &p.url(super::ACCOUNT),
                nonce,
                b"",
            )
            .unwrap()
        };
        let fields = format!(
            "Link: <child?>; rel=alternate; anchor=\"{LEFT}\", <ignore>; rel=alternate; anchor=\"{}\"\r\nReplay-Nonce: Bw\r\n",
            p.url(LEFT)
        );
        p.queue(send(LEFT, "Bg", &fields).issue_nonce("Bw").unwrap());
        let next = checked(p, account, upper, &first, 2 * first.len());
        let [child] = next.paths() else {
            panic!("one exact context")
        };
        assert_eq!(child.source_metadata().target(), upper.url());
        assert!(child.url().as_str().eq(&format!("{base}/issuer/child?")));
        assert_eq!(lower.fetched_by().unwrap(), None);
        p.queue(send("/issuer/child?", "Bw", ""));
        let last = checked(p, account, child, &first, first.len());
        assert!(last.paths().is_empty() && last.leaf_der().eq(main.leaf_der()));
    });
}
