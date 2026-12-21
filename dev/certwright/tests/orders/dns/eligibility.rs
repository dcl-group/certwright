//! Retain sibling observations through routing and authorization decisions (design §7.2).

use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    AuthorizationStatus, Certainty, ChallengeStatus, FailureKind, OrderStatus, Purpose, Stage,
};

use super::{APEX, ORDINARY, OWNER, Reply, STAR, both, local, post};
use crate::{
    Bound, CREATE, FINALIZE, NEW_ORDER, Peer, WILDCARD,
    peer::{NOW, cold},
    pki::{NAMES, leaf, payload, signed},
};

// Only the first order lists this failed member. The replacement order has a different
// wildcard authorization, so it remains eligible under design §7.2.
fn failed_wildcard(p: &Peer, account: &Bound<'_>, first: &certwright::OrderSnapshot) {
    let challenge = STAR.challenge_body(p, "invalid");
    let body = STAR.authorization_body(p, "invalid", &challenge);
    p.queue(p.kid(WILDCARD, "BQ", "", &Reply::json(200, &body).nonce("Bw")));
    let failed = p
        .run(
            p.client
                .read_authorization(&p.op(), account, STAR.member(p, first)),
        )
        .unwrap();
    assert_eq!(failed.value.status(), &AuthorizationStatus::Invalid);
}

// RFC 8555 §§7.1.3–4 and 7.4, erratum 6364. The issuer reuses one valid authorization.
// The other has never been read. Only the former contributes an authorization deadline.
#[test]
fn a_ready_order_honors_a_reused_authorization_expiry_with_an_unread_sibling() {
    const END: u64 = NOW + 2;
    const NEXT: &str = "/order/next";
    const SUBMIT: &str = "/issue/next";
    for (now, requests, effects) in [(END - 1, 9, &[3, 5, 8, 9][..]), (END, 8, &[3, 5, 8][..])] {
        both(requests, effects, |p, account| {
            let first = p.profiled_order(account, "pending");
            let body = ORDINARY
                .authorization_body(p, "valid", &ORDINARY.challenge_body(p, "valid"))
                .replace(r#","wildcard":false"#, "")
                .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:02Z");
            assert!(!body.contains("wildcard"));
            p.queue(p.kid(APEX, "BA", "", &Reply::json(200, &body).nonce("BQ")));
            let observed = p
                .run(
                    p.client
                        .read_authorization(&p.op(), account, ORDINARY.member(p, &first)),
                )
                .unwrap();
            let facts = observed.value.observation();
            let cutoff = UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap();
            assert_eq!(facts.status(), &AuthorizationStatus::Valid);
            assert!(!facts.name().is_wildcard());
            assert_eq!(facts.expires(), Some(cutoff));
            failed_wildcard(p, account, &first);

            let second = |status| {
                p.order(status, "")
                    .replace(FINALIZE, SUBMIT)
                    .replace(WILDCARD, "/authz/next")
            };
            let ready = second("ready");
            let reply = Reply::json(201, &ready).field("Location", NEXT).nonce("Bg");
            p.queue(p.kid(NEW_ORDER, "Bw", CREATE, &reply).effect());
            let created = p
                .run(p.client.new_order(&p.op(), account, p.input()))
                .unwrap();
            post(
                &created.evidence,
                Purpose::NewOrder,
                201,
                Certainty::Confirmed,
            );
            let order = &created.value;
            assert_ne!(order.reference().intent().creation(), facts.creation());
            assert!(order.reference().url().as_str().eq(&p.url(NEXT)));
            assert_eq!(order.authorizations().len(), 2);
            assert_eq!(ORDINARY.member(p, order).url(), facts.url());
            let current = order.ready().unwrap();
            let der = signed(&leaf(), NAMES);
            p.utc.store(now, Relaxed);
            if now == END {
                let before = p.identities();
                let denied = p
                    .run(p.client.finalize_csr(&p.op(), account, &current, &der))
                    .unwrap_err();
                local(&denied, FailureKind::Deadline, Certainty::Unsent);
                assert_eq!(p.identities(), before);
            } else {
                p.expect_retained_expiry(cutoff);
                let body = second("processing");
                p.queue(
                    p.kid(SUBMIT, "Bg", &payload(&der), &Reply::json(200, &body))
                        .effect(),
                );
                let accepted = p
                    .run(p.client.finalize_csr(&p.op(), account, &current, &der))
                    .unwrap();
                post(
                    &accepted.evidence,
                    Purpose::Finalize,
                    200,
                    Certainty::Confirmed,
                );
                assert_eq!(accepted.value.status(), &OrderStatus::Processing);
                assert_eq!(
                    accepted.value.reference().intent().creation(),
                    order.reference().intent().creation()
                );
            }
        });
    }
}

// RFC 8555 §§6.3, 6.5 and 7.2. The preceding observation supplied no nonce.
// Reconcile with a separately admitted HEAD and a signed read.
fn refresh(p: &Peer, account: &Bound<'_>, order: &certwright::OrderSnapshot, status: &str) {
    let body = ORDINARY.authorization_body(p, status, &ORDINARY.challenge_body(p, status));
    p.nonce("Bg");
    p.queue(p.kid(APEX, "Bg", "", &Reply::json(200, &body).nonce("Bw")));
    let response = p
        .run(
            p.client
                .read_authorization(&p.op(), account, ORDINARY.member(p, order)),
        )
        .unwrap();
    cold(&response.evidence);
    assert!(response.value.status().as_str().eq(status));
}

// RFC 8555 §§7.1.4–6 and 7.5.1. A failure at the selected DNS-01 challenge
// stops progression even if the caller is forbidden to follow its direct URL.
#[test]
fn a_denied_challenge_route_still_preserves_a_terminal_sibling() {
    both(9, &[3, 5], |p, account| {
        let order = p.profiled_order(account, "pending");
        let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
        let material = STAR.material(p, &order, &wildcard);
        let value = material.value().to_owned();
        let held = material.approve(OWNER, &value).unwrap();
        let denied = ORDINARY
            .challenge_body(p, "invalid")
            .replace(&p.url(ORDINARY.challenge), "https://other.invalid/dns");
        let body = ORDINARY.authorization_body(p, "pending", &denied);
        p.queue(p.kid(APEX, "BQ", "", &Reply::json(200, &body)));
        let failure = p
            .run(
                p.client
                    .read_authorization(&p.op(), account, ORDINARY.member(p, &order)),
            )
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.stage),
            (FailureKind::PolicyDenied, Stage::BodyComplete)
        );
        let attempt = post(
            &failure.evidence,
            Purpose::ReadAuthorization,
            200,
            Certainty::NotApplicable,
        );
        let facts = attempt.issuance.authorization().unwrap();
        let dns = facts
            .challenges()
            .iter()
            .find(|c| c.challenge_type() == "dns-01")
            .unwrap();
        assert_eq!(dns.status(), &ChallengeStatus::Invalid);
        let before = p.identities();
        let refused = p
            .run(p.client.acknowledge(&p.op(), account, held))
            .unwrap_err();
        local(&refused, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(before, p.identities());

        // A later matching representation cannot erase the terminal fact.
        refresh(p, account, &order, "valid");
        let stopped = p
            .client
            .dns01(&p.op(), p.account_key(), &order, &wildcard)
            .unwrap_err();
        local(
            &stopped,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
    });
}

// A local route refusal alone establishes no ambiguity or terminal failure.
// An earlier sibling deadline still retracts the previous approval (design §7.2).
#[test]
fn a_denied_pending_route_tightens_the_window_for_an_independent_sibling() {
    const END: u64 = NOW + 10;
    both(9, &[3, 5, 9], |p, account| {
        let order = p.profiled_order(account, "pending");
        let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
        let original = STAR.material(p, &order, &wildcard);
        let txt = original.value().to_owned();
        let approval = original.approve(OWNER, &txt).unwrap();
        let denied = ORDINARY
            .challenge_body(p, "pending")
            .replace(&p.url(ORDINARY.challenge), "https://other.invalid/dns");
        let body = ORDINARY
            .authorization_body(p, "pending", &denied)
            .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:10Z");
        p.queue(p.kid(APEX, "BQ", "", &Reply::json(200, &body)));
        let member = ORDINARY.member(p, &order);
        let refusal = p
            .run(p.client.read_authorization(&p.op(), account, member))
            .unwrap_err();
        assert_eq!(refusal.kind, FailureKind::PolicyDenied);
        let before = (p.signatures(), p.debits.get());
        let stopped = p
            .run(p.client.acknowledge(&p.op(), account, approval))
            .unwrap_err();
        local(&stopped, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(before, (p.signatures(), p.debits.get()));

        p.utc.store(END - 1, Relaxed);
        let fresh = STAR
            .material(p, &order, &wildcard)
            .approve(OWNER, &txt)
            .unwrap();
        p.expect_retained_expiry(UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap());
        p.nonce("Bg");
        let body = STAR.challenge_body(p, "valid");
        p.queue(
            p.kid(STAR.challenge, "Bg", "{}", &STAR.response(&body, "Bw"))
                .effect(),
        );
        let accepted = p
            .run(p.client.acknowledge(&p.op(), account, fresh))
            .unwrap();
        cold(&accepted.evidence);
        post(
            &accepted.evidence,
            Purpose::Acknowledge,
            200,
            Certainty::Confirmed,
        );
        assert_eq!(accepted.value.status(), &ChallengeStatus::Valid);
    });
}

// RFC 8555 §§7.1.4–6 and local policy in §§3.2 and 7.2. A temporary stop
// differs from terminal failure. Recovery cannot reactivate the old approval.
#[test]
fn unresolved_siblings_require_a_new_authorization_read_and_approval() {
    for (status, challenge, malformed) in [
        ("other", "pending", false),
        ("pending", "other", false),
        ("pending", "pending", true),
    ] {
        both(10, &[3, 5, 10], |p, account| {
            let order = p.profiled_order(account, "pending");
            let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
            let held = STAR.material(p, &order, &wildcard);
            let value = held.value().to_owned();
            let representation =
                ORDINARY.authorization_body(p, status, &ORDINARY.challenge_body(p, challenge));
            let body = if malformed { "{" } else { &representation };
            p.queue(p.kid(APEX, "BQ", "", &Reply::json(200, body)));
            let result = p.run(p.client.read_authorization(
                &p.op(),
                account,
                ORDINARY.member(p, &order),
            ));
            if malformed {
                assert_eq!(result.unwrap_err().kind, FailureKind::InvalidResponse);
            } else {
                let read = result.unwrap();
                assert!(read.value.status().as_str().eq(status));
                if status == "pending" {
                    assert!(matches!(
                        read.value.challenge().unwrap().details().status(),
                        ChallengeStatus::Unknown(_)
                    ));
                }
            }
            let stopped = p
                .client
                .dns01(&p.op(), p.account_key(), &order, &wildcard)
                .unwrap_err();
            local(
                &stopped,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
            refresh(p, account, &order, "pending");
            assert_eq!(
                held.approve(OWNER, &value).unwrap_err(),
                FailureKind::BindingMismatch
            );
            let fresh = STAR
                .material(p, &order, &wildcard)
                .approve(OWNER, &value)
                .unwrap();
            STAR.acknowledge(p, account, &wildcard, fresh, ("Bw", "CA"));
        });
    }
}

// RFC 8555 §7.1.4 and design §7.2. A pending representation need not
// repeat expires. It cannot remove a previously learned sibling deadline.
#[test]
fn a_missing_optional_expiry_does_not_extend_a_sibling_window_at_dispatch() {
    const END: u64 = NOW + 10;
    for at in [END - 1, END] {
        let (requests, effects): (usize, &[usize]) = if at == END {
            (8, &[3, 5])
        } else {
            (9, &[3, 5, 9])
        };
        both(requests, effects, |p, account| {
            let order = p.profiled_order(account, "pending");
            let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
            let challenge = ORDINARY.challenge_body(p, "pending");
            let first = ORDINARY
                .authorization_body(p, "pending", &challenge)
                .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:10Z");
            let later = first.replace(r#""expires":"2030-01-01T00:00:10Z","#, "");
            for (input, body, next) in [("BQ", &first, "Bg"), ("Bg", &later, "Bw")] {
                p.queue(p.kid(APEX, input, "", &Reply::json(200, body).nonce(next)));
                let observed = p
                    .run(
                        p.client
                            .read_authorization(&p.op(), account, ORDINARY.member(p, &order)),
                    )
                    .unwrap();
                assert_eq!(
                    observed.value.observation().expires().is_some(),
                    input == "BQ"
                );
            }
            let held = STAR.material(p, &order, &wildcard);
            let value = held.value().to_owned();
            let approval = held.approve(OWNER, &value).unwrap();
            p.expect_retained_expiry(UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap());
            let utc = Arc::clone(&p.utc);
            p.before_dispatch(Purpose::Acknowledge, move || utc.store(at, Relaxed));
            if at < END {
                STAR.acknowledge(p, account, &wildcard, approval, ("Bw", "CA"));
            } else {
                let stopped = p
                    .run(p.client.acknowledge(&p.op(), account, approval))
                    .unwrap_err();
                assert_eq!(
                    (stopped.kind, stopped.stage, stopped.effect),
                    (FailureKind::Deadline, Stage::Signed, Certainty::Unsent)
                );
                assert!(!stopped.evidence.decisive_attempt().unwrap().dispatched());
                let local_stop = p
                    .client
                    .dns01(&p.op(), p.account_key(), &order, &wildcard)
                    .unwrap_err();
                local(&local_stop, FailureKind::Deadline, Certainty::NotApplicable);
            }
        });
    }
}

// Design §7.2. The sibling's deadline stops validation work, while a
// reconciliation read depends on the selected authorization alone.
#[test]
fn an_expired_sibling_leaves_the_selected_challenge_readable() {
    for cached in [false, true] {
        both(if cached { 8 } else { 9 }, &[3, 5], |p, account| {
            let order = p.profiled_order(account, "pending");
            let apex = ORDINARY.observe(p, account, &order, "pending", ("BA", "BQ"));
            let expired = STAR
                .authorization_body(p, "valid", &STAR.challenge_body(p, "valid"))
                .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:00Z");
            let reply = Reply::json(200, &expired);
            let reply = if cached { reply.nonce("Bg") } else { reply };
            p.queue(p.kid(WILDCARD, "BQ", "", &reply));
            p.run(
                p.client
                    .read_authorization(&p.op(), account, STAR.member(p, &order)),
            )
            .unwrap();
            let denied = p
                .client
                .dns01(&p.op(), p.account_key(), &order, &apex)
                .unwrap_err();
            local(&denied, FailureKind::Deadline, Certainty::NotApplicable);
            if !cached {
                p.nonce("Bg");
            }
            let body = ORDINARY.challenge_body(p, "pending");
            p.queue(p.kid(
                ORDINARY.challenge,
                "Bg",
                "",
                &ORDINARY.response(&body, "Bw"),
            ));
            let read = p
                .run(
                    p.client
                        .read_challenge(&p.op(), account, apex.challenge().unwrap()),
                )
                .unwrap();
            if !cached {
                cold(&read.evidence);
            }
            post(
                &read.evidence,
                Purpose::ReadChallenge,
                200,
                Certainty::NotApplicable,
            );
            assert_eq!(read.value.status(), &ChallengeStatus::Pending);
        });
    }
}

// RFC 8555 §§7.1.5–6 and design §7.2. An unknown direct state also
// suspends a sibling. Reconcile through the authorization, without replay.
#[test]
fn an_unknown_direct_state_suspends_siblings_until_the_parent_is_refreshed() {
    both(10, &[3, 5, 10], |p, account| {
        let order = p.profiled_order(account, "pending");
        let wildcard = STAR.observe(p, account, &order, "pending", ("BA", "BQ"));
        let held = STAR.material(p, &order, &wildcard);
        let value = held.value().to_owned();
        let apex = ORDINARY.observe(p, account, &order, "pending", ("BQ", "Bg"));
        let body = ORDINARY.challenge_body(p, "other");
        p.queue(p.kid(
            ORDINARY.challenge,
            "Bg",
            "",
            &ORDINARY.response(&body, "Bw"),
        ));
        let read = p
            .run(
                p.client
                    .read_challenge(&p.op(), account, apex.challenge().unwrap()),
            )
            .unwrap();
        assert!(matches!(read.value.status(), ChallengeStatus::Unknown(_)));
        let stopped = p
            .client
            .dns01(&p.op(), p.account_key(), &order, &wildcard)
            .unwrap_err();
        local(
            &stopped,
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        ORDINARY.observe(p, account, &order, "pending", ("Bw", "CA"));
        assert_eq!(
            held.approve(OWNER, &value).unwrap_err(),
            FailureKind::BindingMismatch
        );
        let fresh = STAR
            .material(p, &order, &wildcard)
            .approve(OWNER, &value)
            .unwrap();
        STAR.acknowledge(p, account, &wildcard, fresh, ("CA", "CQ"));
    });
}
