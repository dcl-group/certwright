//! MTC draft 09 §§9.1–9.2, Trust Anchor IDs draft 08 §§7–7.4 and design §§8 and 11.
//! These synthetic conventional DER envelopes exercise delivery. They carry no valid MTC proof.

#[path = "mtc/races.rs"]
mod races;
#[path = "mtc/restart.rs"]
mod restart;

use std::{
    sync::atomic::Ordering::Relaxed,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    Certainty::{NotApplicable, Unsent},
    CollectionBudget, FailureKind, Formats, KeyAlgorithm, MediaType, MtcCapability, MtcPath,
    OrderInput, OrderOrigin, OrderSnapshot, Outcome, PathRef, PendingDownload, PollApproval,
    Primary, Purpose, Relation, RetryStatus, Stage,
};

use super::{
    Bound, CERTIFICATE, ECHO, NEW_ORDER, PROFILE, PROFILED, Peer, Reply,
    alternates::grant,
    both, located,
    peer::{NOW, local, masked, mtc},
    pki::{NAMES, chain, leaf, pem, signed},
    post,
};

// RFC 8555 §9.1, MTC draft 09 §9.2 and TAI draft 08 §7.3. Independent wire literals.
const ORDINARY: &str = "application/pem-certificate-chain";
const EXTENDED: &str = "application/pem-certificate-chain-with-properties";
const FLEXIBLE: &str =
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain";
const EMPTY: &str =
    "-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n";
const OPTIONAL: &str = "</later?q=%2f>; rel=acme-optional-alternate";
const LATER: &str = "/later?q=%2f";
const SIDE: &str = "/side";

fn at(after: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(NOW.checked_add(after).unwrap()))
        .unwrap()
}

fn input(p: &Peer, capability: &MtcCapability) -> OrderInput {
    let directory = p.client.cached_directory().unwrap().unwrap();
    let profile = directory
        .select_profile(PROFILE, p.client.limits())
        .unwrap();
    p.input().with_mtc(profile, capability).unwrap()
}

fn create(
    p: &Peer,
    account: &Bound<'_>,
    capability: &MtcCapability,
    status: &str,
) -> OrderSnapshot {
    let body = p.order(status, ECHO);
    p.nonce("Aw");
    p.queue(
        p.kid(NEW_ORDER, "Aw", PROFILED, &located(&body).nonce("BA"))
            .effect(),
    );
    let created = p
        .run(p.client.new_order(&p.op(), account, input(p, capability)))
        .unwrap();
    p.check_order(&created, OrderOrigin::Created);
    assert_eq!(created.value.reference().intent().mtc(), Some(capability));
    created.value
}

fn queue(p: &Peer, path: &str, nonce: &str, accept: &str, reply: &Reply<'_>) {
    p.queue(
        p.kid(path, nonce, "", reply)
            .expect_header("accept", accept.as_bytes())
            .unwrap(),
    );
}

fn primary(
    p: &Peer,
    account: &Bound<'_>,
    capability: &MtcCapability,
    budget: &CollectionBudget,
    body: &str,
    links: &str,
) -> Primary {
    let initial = create(p, account, capability, "valid");
    // A creation-time valid status still requires a separate reconciliation read.
    assert!(initial.certificate().is_none());
    let current = p.order("valid", ECHO);
    p.queue(p.kid(
        super::ORDER,
        "BA",
        "",
        &Reply::json(200, &current).nonce("DA"),
    ));
    let order = p
        .run(p.client.read_order(&p.op(), account, initial.reference()))
        .unwrap()
        .value;
    let certificate = order.certificate().unwrap();
    let reply = Reply::json(200, body)
        .media(ORDINARY)
        .field("Link", links)
        .nonce("BQ");
    queue(p, CERTIFICATE, "DA", FLEXIBLE, &reply);
    p.expect_collection(*budget);
    let primary = p
        .run(
            p.client
                .download(&p.op(), account, certificate, &Formats::MtcFlexible, budget),
        )
        .unwrap()
        .value;
    assert!(primary.properties().is_none());
    assert!(primary.pem() == body.as_bytes());
    primary
}

fn get(
    p: &Peer,
    account: &Bound<'_>,
    path: &PathRef,
    poll: Option<&PollApproval>,
) -> Outcome<MtcPath> {
    p.expect_collection(*path.budget());
    p.run(p.client.download_mtc_path(&p.op(), account, path, poll))
}

fn pending(
    p: &Peer,
    account: &Bound<'_>,
    path: &PathRef,
    approval: Option<&PollApproval>,
) -> PendingDownload {
    let observed = get(p, account, path, approval).unwrap();
    let row = post(&observed.evidence, Purpose::Download, 202, NotApplicable);
    assert_eq!(row.stage, Stage::Validated);
    let MtcPath::Pending(pending) = observed.value else {
        panic!("expected timer")
    };
    assert_eq!(pending.schedule().observed_by().attempt(), row.id);
    assert_eq!(pending.advertised_by(), path.source_attempt());
    assert_eq!(path.pending().unwrap().as_ref(), Some(pending.schedule()));
    assert_eq!(path.fetched_by().unwrap(), None);
    assert_eq!(row.body_bytes, Some(pending.body_bytes()));
    masked(pending.schedule());
    pending
}

fn body() -> String {
    pem(&chain(&leaf())[0])
}

#[test]
fn the_operator_and_the_current_profile_must_both_select_the_order_before_key_use() {
    both(3, &[3], |p, account| {
        let limits = p.client.limits();
        let capability = MtcCapability::new(
            p.client.scope(),
            PROFILE,
            KeyAlgorithm::MlDsa44,
            Formats::MtcFlexible,
            limits,
        )
        .unwrap();
        let before = (p.identities(), p.signatures());
        let denied = p
            .run(p.client.new_order(&p.op(), account, input(p, &capability)))
            .unwrap_err();
        local(&denied, FailureKind::Unsupported, Unsent);
        assert_eq!((p.identities(), p.signatures()), before);
        for formats in [Formats::PemChain, Formats::LocalPebble] {
            assert_eq!(
                MtcCapability::new(
                    p.client.scope(),
                    PROFILE,
                    KeyAlgorithm::MlDsa44,
                    formats,
                    limits,
                )
                .unwrap_err(),
                FailureKind::InvalidInput
            );
        }
        let other = MtcCapability::new(
            p.client.scope(),
            "different",
            KeyAlgorithm::MlDsa44,
            Formats::MtcStrict,
            limits,
        )
        .unwrap();
        let directory = p.client.cached_directory().unwrap().unwrap();
        let selection = directory.select_profile(PROFILE, limits).unwrap();
        assert_eq!(
            p.input().with_mtc(selection.clone(), &other).unwrap_err(),
            FailureKind::BindingMismatch
        );
        assert_eq!(
            p.profiled().with_mtc(selection, &capability).unwrap_err(),
            FailureKind::BindingMismatch
        );
    });
}

#[test]
fn a_different_leaf_algorithm_cannot_reach_the_account_signer() {
    mtc(Formats::MtcFlexible, 5, |p, account, capability| {
        let ready = create(p, account, &capability, "ready").ready().unwrap();
        let before = (p.identities(), p.signatures());
        let wrong = signed(&leaf(), NAMES);
        let denied = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &wrong))
            .unwrap_err();
        local(&denied, FailureKind::BindingMismatch, Unsent);
        assert_eq!((p.identities(), p.signatures()), before);
    });
}

#[test]
fn one_optional_timer_spends_exact_bytes_and_no_additional_path_slot() {
    mtc(Formats::MtcFlexible, 10, |p, account, capability| {
        let original = body();
        let next = format!("{EMPTY}{}", body());
        let discarded = "uninterpreted body";
        let budget = grant(p, 2, original.len() + discarded.len() + next.len(), 4);
        let main = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let [path] = main.paths() else {
            panic!("one path")
        };
        assert_eq!(path.relations(), &[Relation::OptionalAlternate]);
        assert!(path.optional_only().unwrap());
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(202, discarded)
                .media("text/plain")
                .field("Retry-After", "90")
                .field("Link", "</ignored>; rel=alternate"),
        );
        let receipt = pending(p, account, path, None);
        assert_eq!(receipt.body_bytes(), discarded.len());
        let timer = receipt.schedule();
        assert_eq!(timer.next_poll(), Some(at(90)));
        assert_eq!(
            timer.approve(at(89)).unwrap_err(),
            FailureKind::PolicyDenied
        );
        assert_eq!(
            timer.approve(budget.expires()).unwrap_err(),
            FailureKind::Deadline
        );
        let approval = timer.approve(at(100)).unwrap();
        local(
            &get(p, account, path, None).unwrap_err(),
            FailureKind::PolicyDenied,
            NotApplicable,
        );
        let early = get(p, account, path, Some(&approval)).unwrap_err();
        let FailureKind::Deferred(delay) = early.kind else {
            panic!("required wait")
        };
        assert_eq!(delay.delay(), Duration::from_secs(100));
        assert!(early.evidence.attempts.is_empty());
        p.utc.store(NOW + 100, Relaxed);
        // A wall-clock correction cannot skip the independent monotonic delay.
        p.ticks.store(70, Relaxed);
        let jumped = get(p, account, path, Some(&approval)).unwrap_err();
        let FailureKind::Deferred(delay) = jumped.kind else {
            panic!("monotonic floor")
        };
        assert_eq!(delay.delay(), Duration::from_secs(30));
        assert!(jumped.evidence.attempts.is_empty());
        p.ticks.store(100, Relaxed);
        // Approving the same instant after dispatch must preserve the original permit.
        let same = timer.clone();
        p.after_dispatch(Purpose::Download, move || {
            assert_eq!(same.approve(at(100)).unwrap().not_before(), at(100));
        });
        p.nonce("Bg");
        queue(
            p,
            LATER,
            "Bg",
            FLEXIBLE,
            &Reply::json(200, &next).media(EXTENDED),
        );
        let result = get(p, account, path, Some(&approval)).unwrap();
        super::cold(&result.evidence);
        let row = post(&result.evidence, Purpose::Download, 200, NotApplicable);
        assert_eq!(row.body_grant, Some(next.len()));
        let MtcPath::Complete(second) = result.value else {
            panic!("completed path")
        };
        assert!(second.properties().unwrap().is_empty());
        assert_eq!(second.media_type(), MediaType::PemChainWithProperties);
        assert!(second.leaf_der() != main.leaf_der());
        assert!(path.pending().unwrap().is_none());
        assert_eq!(path.fetched_by().unwrap(), Some(second.observed_by()));
        local(
            &get(p, account, path, None).unwrap_err(),
            FailureKind::PolicyDenied,
            NotApplicable,
        );
        assert!(main.pem() == original.as_bytes());
    });
}

#[test]
fn missing_or_unusable_advice_requires_explicit_scheduling_and_an_exact_attempt() {
    mtc(Formats::MtcFlexible, 9, |p, account, capability| {
        let original = body();
        let budget = grant(p, 2, 8192, 3);
        let main = primary(p, account, &capability, &budget, &original, OPTIONAL);
        let path = &main.paths()[0];
        queue(p, LATER, "BQ", FLEXIBLE, &Reply::json(202, "").nonce("Bg"));
        let first = pending(p, account, path, None);
        assert_eq!(first.metadata().advice().status(), RetryStatus::Missing);
        assert_eq!(first.schedule().next_poll(), None);
        assert_eq!(
            first.schedule().approve(at(0)).unwrap_err(),
            FailureKind::PolicyDenied
        );
        let wait = first.schedule().approve(at(5)).unwrap();
        p.utc.store(NOW + 5, Relaxed);
        p.ticks.store(5, Relaxed);
        queue(
            p,
            LATER,
            "Bg",
            FLEXIBLE,
            &Reply::json(202, "later").field("Retry-After", "invalid"),
        );
        let later = pending(p, account, path, Some(&wait));
        assert_eq!(later.metadata().advice().status(), RetryStatus::Invalid);
        assert_eq!(later.schedule().next_poll(), None);
        local(
            &get(p, account, path, Some(&wait)).unwrap_err(),
            FailureKind::BindingMismatch,
            NotApplicable,
        );
        assert!(main.pem() == original.as_bytes());
    });
}

#[test]
fn a_new_ordinary_edge_preserves_the_original_wait_and_then_requires_status_200() {
    mtc(Formats::MtcFlexible, 10, |p, account, capability| {
        let original = body();
        let budget = grant(p, 3, 8192, 4);
        let links = format!("{OPTIONAL}, <{SIDE}>; rel=alternate");
        let main = primary(p, account, &capability, &budget, &original, &links);
        let [first, side] = main.paths() else {
            panic!("two paths")
        };
        queue(
            p,
            LATER,
            "BQ",
            FLEXIBLE,
            &Reply::json(202, "").field("Retry-After", "5").nonce("Bg"),
        );
        let timer = pending(p, account, first, None);
        let decision = timer.schedule().approve(at(5)).unwrap();
        queue(
            p,
            SIDE,
            "Bg",
            FLEXIBLE,
            &Reply::json(200, &original)
                .media(ORDINARY)
                .field("Link", "</later?q=%2f>; rel=alternate")
                .nonce("Bw"),
        );
        let MtcPath::Complete(branch) = get(p, account, side, None).unwrap().value else {
            panic!("side")
        };
        let other = &branch.paths()[0];
        assert!(!first.optional_only().unwrap());
        assert_eq!(first.incoming_sources().unwrap().len(), 2);
        assert_eq!(other.pending().unwrap().as_ref(), Some(timer.schedule()));
        local(
            &get(p, account, other, None).unwrap_err(),
            FailureKind::PolicyDenied,
            NotApplicable,
        );
        p.utc.store(NOW + 5, Relaxed);
        p.ticks.store(5, Relaxed);
        queue(
            p,
            LATER,
            "Bw",
            FLEXIBLE,
            &Reply::json(202, "later").field("Retry-After", "100"),
        );
        let rejected = get(p, account, first, Some(&decision)).unwrap_err();
        assert_eq!(rejected.kind, FailureKind::InvalidResponse);
        assert_eq!(
            rejected.evidence.decisive_attempt().unwrap().body_bytes,
            Some(5)
        );
        assert!(other.pending().unwrap().is_none());
        assert_eq!(first.fetched_by().unwrap(), None);
        assert!(main.pem() == original.as_bytes());
    });
}

#[path = "mtc/constraints.rs"]
mod constraints;

#[path = "mtc/visits.rs"]
mod visits;
