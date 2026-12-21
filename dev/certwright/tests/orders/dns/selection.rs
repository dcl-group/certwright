//! RFC 8555 §§7.1.4 and 7.5.1, design §7.2. Retain the checked member and
//! expiry even if the client cannot determine which challenge to use.

use std::{
    sync::atomic::Ordering::Relaxed,
    time::{Duration, UNIX_EPOCH},
};

use certwright::{AuthorizationRef, AuthorizationStatus, Certainty, FailureKind, Purpose, Stage};

use super::{
    APEX, Bound, Choice, ECHO, FINALIZE, ORDER, ORDINARY, OWNER, Peer, Reply, STAR, both, local,
    post,
};
use crate::{CREATE, NEW_ORDER, peer::NOW};

#[derive(Clone, Copy)]
enum Offer {
    Missing,
    Multiple,
    SharedUrl,
    Denied,
}

const UNRESOLVED: [Offer; 3] = [Offer::Missing, Offer::Multiple, Offer::SharedUrl];

impl Offer {
    fn body(self, p: &Peer, member: Choice) -> String {
        let dns = member.challenge_body(p, "pending");
        let other = dns.replace("dns-01", "http-01");
        let choices = match self {
            Self::Missing => other,
            Self::Multiple => {
                let failed = member
                    .challenge_body(p, "invalid")
                    .replace(member.challenge, "/second");
                format!("{dns},{failed}")
            }
            Self::SharedUrl => format!("{other},{dns}"),
            Self::Denied => dns.replace(&p.url(member.challenge), "https://other.invalid/dns"),
        };
        member.authorization_body(p, "pending", &choices)
    }

    fn error(self) -> FailureKind {
        match self {
            Self::Missing => FailureKind::Unsupported,
            Self::Multiple | Self::SharedUrl => FailureKind::InvalidResponse,
            Self::Denied => FailureKind::PolicyDenied,
        }
    }
}

#[test]
fn an_unusable_choice_still_binds_the_member_before_diagnosis() {
    for choice in [STAR, ORDINARY] {
        for offer in UNRESOLVED.into_iter().chain([Offer::Denied]) {
            both(9, &[3, 5], |p, account| {
                let order = p.profiled_order(account, "pending");
                let member = choice.member(p, &order);
                let body = offer.body(p, choice);
                p.queue(p.kid(choice.authorization, "BA", "", &Reply::json(200, &body)));
                let refused = p
                    .run(p.client.read_authorization(&p.op(), account, member))
                    .unwrap_err();
                assert_eq!(
                    (refused.kind, refused.stage),
                    (offer.error(), Stage::BodyComplete)
                );
                let row = post(
                    &refused.evidence,
                    Purpose::ReadAuthorization,
                    200,
                    Certainty::NotApplicable,
                );
                p.nonce("BQ");
                let invalid = p.order("invalid", ECHO);
                p.queue(p.kid(ORDER, "BQ", "", &Reply::json(200, &invalid).nonce("Bg")));
                let current = p
                    .run(p.client.read_order(&p.op(), account, order.reference()))
                    .unwrap()
                    .value;

                // Both names are in the order. The same URL cannot change its wildcard flag.
                let changed = Choice {
                    wildcard: !choice.wildcard,
                    ..choice
                };
                let invalid =
                    changed.authorization_body(p, "invalid", &changed.challenge_body(p, "invalid"));
                p.queue(p.kid(choice.authorization, "Bg", "", &Reply::json(200, &invalid)));
                let wrong = p
                    .run(p.client.inspect_authorization(
                        &p.op(),
                        account,
                        choice.member(p, &current),
                    ))
                    .unwrap_err();
                assert_eq!(
                    (wrong.kind, wrong.stage),
                    (FailureKind::BindingMismatch, Stage::BodyComplete)
                );
                assert!(
                    wrong
                        .evidence
                        .decisive_attempt()
                        .unwrap()
                        .issuance
                        .authorization()
                        .is_none()
                );
                let prior = row.issuance.authorization().unwrap();
                assert_eq!(prior.name().is_wildcard(), choice.wildcard);
                assert_eq!(prior.url(), member.url());
                assert_eq!(prior.creation(), current.reference().intent().creation());
                assert_eq!(prior.status(), &AuthorizationStatus::Pending);
                assert!(row.settled && row.issuance.challenge().is_none());
            });
        }
    }
}

#[test]
fn an_unusable_choice_preserves_the_shared_deadline_after_a_refresh_without_expiry() {
    for inspection in [false, true] {
        for offer in UNRESOLVED {
            shared_deadline(inspection, offer, false);
        }
    }
}

// A usable challenge type with an unapproved target does not resolve a
// suspension, including one learned on a different, now invalid order.
#[test]
fn a_denied_challenge_route_cannot_lift_a_suspension_or_extend_its_deadline() {
    for inspection in [false, true] {
        for offer in UNRESOLVED {
            shared_deadline(inspection, offer, true);
        }
    }
}

fn denied_refresh(
    p: &Peer,
    account: &Bound<'_>,
    member: &AuthorizationRef,
    nonce: &'static str,
    body: &str,
) -> Option<std::time::SystemTime> {
    p.nonce(nonce);
    p.queue(p.kid(APEX, nonce, "", &Reply::json(200, body)));
    let refused = p
        .run(p.client.read_authorization(&p.op(), account, member))
        .unwrap_err();
    assert_eq!(
        (refused.kind, refused.stage),
        (FailureKind::PolicyDenied, Stage::BodyComplete)
    );
    let row = refused.evidence.decisive_attempt().unwrap();
    let facts = row.issuance.authorization().unwrap();
    assert!(row.settled && row.issuance.challenge().is_none());
    facts.expires()
}

fn shared_deadline(inspection: bool, offer: Offer, denied: bool) {
    const END: u64 = NOW + 10;
    both(if denied { 14 } else { 10 }, &[3, 5, 6], |p, account| {
        let prior = p.profiled_order(account, "invalid");
        let pending = p.order("pending", "").replace(FINALIZE, "/submit/other");
        let next = Reply::json(201, &pending)
            .field("Location", "/order/other")
            .nonce("BQ");
        p.queue(p.kid(NEW_ORDER, "BA", CREATE, &next).effect());
        let live = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap()
            .value;
        let wildcard = STAR.observe(p, account, &live, "pending", ("BQ", "Bg"));
        let stale = STAR.material(p, &live, &wildcard);
        let txt = stale.value().to_owned();
        let body = offer
            .body(p, ORDINARY)
            .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:10Z");
        let old = ORDINARY.member(p, &prior);
        let member = ORDINARY.member(p, &live);
        assert_eq!(old.url(), member.url());
        p.queue(p.kid(APEX, "Bg", "", &Reply::json(200, &body)));
        let evidence = if inspection {
            p.run(p.client.inspect_authorization(&p.op(), account, old))
                .unwrap()
                .evidence
        } else {
            let failure = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap_err();
            assert_eq!(failure.kind, offer.error());
            *failure.evidence
        };
        assert_eq!(
            stale.approve(OWNER, &txt).unwrap_err(),
            FailureKind::BindingMismatch
        );
        let check_suspension = || {
            let blocked = p
                .client
                .dns01(&p.op(), p.account_key(), &live, &wildcard)
                .unwrap_err();
            local(
                &blocked,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        };
        check_suspension();
        if denied {
            let body = Offer::Denied.body(p, ORDINARY);
            let omitted = body.replace(r#""expires":"2030-01-03T00:00:00Z","#, "");
            assert!(denied_refresh(p, account, member, "CQ", &omitted).is_none());
            check_suspension();
            let later = denied_refresh(p, account, member, "Cg", &body).unwrap();
            let cutoff = UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap();
            assert!(later > cutoff);
            check_suspension();
        }

        p.nonce("Bw");
        let later = ORDINARY
            .authorization_body(p, "pending", &ORDINARY.challenge_body(p, "pending"))
            .replace(r#""expires":"2030-01-03T00:00:00Z","#, "");
        p.queue(p.kid(APEX, "Bw", "", &Reply::json(200, &later).nonce("CA")));
        let fresh = p
            .run(p.client.read_authorization(&p.op(), account, member))
            .unwrap()
            .value;
        assert!(fresh.observation().expires().is_none());
        p.utc.store(END - 1, Relaxed);
        for auth in [&fresh, &wildcard] {
            p.client
                .dns01(&p.op(), p.account_key(), &live, auth)
                .unwrap();
        }
        p.utc.store(END, Relaxed);
        for auth in [&fresh, &wildcard] {
            let stopped = p
                .client
                .dns01(&p.op(), p.account_key(), &live, auth)
                .unwrap_err();
            local(&stopped, FailureKind::Deadline, Certainty::NotApplicable);
        }
        let facts = evidence
            .decisive_attempt()
            .unwrap()
            .issuance
            .authorization()
            .unwrap();
        assert_eq!(
            facts.expires(),
            UNIX_EPOCH.checked_add(Duration::from_secs(END))
        );
    });
}

// A refused read may reduce the known window, but a later date on the same
// unresolved observation cannot replace a shorter bound. Only a separate,
// successful read with an explicit expiry can provide a fresh window.
#[test]
fn an_unresolved_choice_cannot_extend_a_previously_known_deadline() {
    const END: u64 = NOW + 10;
    for offer in UNRESOLVED.into_iter().chain([Offer::Denied]) {
        both(10, &[3, 5], |p, account| {
            let order = p.profiled_order(account, "pending");
            let member = ORDINARY.member(p, &order);
            let accepted =
                ORDINARY.authorization_body(p, "pending", &ORDINARY.challenge_body(p, "pending"));
            let early = accepted.replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:10Z");
            p.queue(p.kid(APEX, "BA", "", &Reply::json(200, &early).nonce("BQ")));
            let first = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap();
            let cutoff = UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap();
            assert_eq!(first.value.observation().expires(), Some(cutoff));
            p.queue(p.kid(APEX, "BQ", "", &Reply::json(200, &offer.body(p, ORDINARY))));
            let failed = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap_err();
            assert_eq!(failed.kind, offer.error());
            let checked = failed
                .evidence
                .decisive_attempt()
                .unwrap()
                .issuance
                .authorization()
                .unwrap();
            assert!(checked.expires().unwrap() > cutoff);

            let omitted = accepted.replace(r#""expires":"2030-01-03T00:00:00Z","#, "");
            p.nonce("Bg");
            p.queue(p.kid(APEX, "Bg", "", &Reply::json(200, &omitted).nonce("Bw")));
            let fresh = p
                .run(p.client.read_authorization(&p.op(), account, member))
                .unwrap();
            assert!(fresh.value.observation().expires().is_none());
            p.utc.store(END, Relaxed);
            let stopped = p
                .client
                .dns01(&p.op(), p.account_key(), &order, &fresh.value)
                .unwrap_err();
            local(&stopped, FailureKind::Deadline, Certainty::NotApplicable);

            let renewed = ORDINARY.observe(p, account, &order, "pending", ("Bw", "CA"));
            assert!(renewed.observation().expires().unwrap() > cutoff);
            ORDINARY.material(p, &order, &renewed);
        });
    }
}

// A direct POST-as-GET reconciles the selected member. It cannot spend a
// new signature or nonce past that member's last known expiry (design §7.2).
#[test]
fn direct_challenge_reads_honor_a_retained_deadline_with_or_without_a_nonce() {
    const END: u64 = NOW + 10;
    for offer in UNRESOLVED.into_iter().chain([Offer::Denied]) {
        for cold in [false, true] {
            for at in [END, END - 1] {
                let requests = match (at < END, cold) {
                    (false, _) => 8,
                    (true, false) => 9,
                    (true, true) => 10,
                };
                both(requests, &[3, 5], |p, account| {
                    let order = p.profiled_order(account, "pending");
                    let member = ORDINARY.member(p, &order);
                    let early = offer
                        .body(p, ORDINARY)
                        .replace("2030-01-03T00:00:00Z", "2030-01-01T00:00:10Z");
                    p.queue(p.kid(APEX, "BA", "", &Reply::json(200, &early)));
                    let refused = p
                        .run(p.client.read_authorization(&p.op(), account, member))
                        .unwrap_err();
                    assert_eq!(refused.kind, offer.error());
                    p.nonce("BQ");
                    let later = ORDINARY
                        .authorization_body(p, "pending", &ORDINARY.challenge_body(p, "pending"))
                        .replace(r#""expires":"2030-01-03T00:00:00Z","#, "");
                    let reply = Reply::json(200, &later);
                    let reply = if cold { reply } else { reply.nonce("Bg") };
                    p.queue(p.kid(APEX, "BQ", "", &reply));
                    let current = p
                        .run(p.client.read_authorization(&p.op(), account, member))
                        .unwrap()
                        .value;
                    assert!(current.observation().expires().is_none());
                    let reference = current.challenge().unwrap();
                    p.utc.store(at, Relaxed);
                    if at == END {
                        let before = (p.signatures(), p.debits.get());
                        let stopped = p
                            .run(p.client.read_challenge(&p.op(), account, reference))
                            .unwrap_err();
                        local(&stopped, FailureKind::Deadline, Certainty::NotApplicable);
                        assert_eq!(before, (p.signatures(), p.debits.get()));
                        return;
                    }
                    if cold {
                        p.nonce("Bg");
                    }
                    let deadline = UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap();
                    p.expect_retained_expiry(deadline);
                    let body = ORDINARY.challenge_body(p, "pending");
                    p.queue(p.kid(
                        ORDINARY.challenge,
                        "Bg",
                        "",
                        &ORDINARY.response(&body, "Bw"),
                    ));
                    let result = p
                        .run(p.client.read_challenge(&p.op(), account, reference))
                        .unwrap();
                    if cold {
                        crate::peer::cold(&result.evidence);
                    }
                    post(
                        &result.evidence,
                        Purpose::ReadChallenge,
                        200,
                        Certainty::NotApplicable,
                    );
                    assert!(
                        result
                            .value
                            .reference()
                            .authorization_observation()
                            .expires()
                            .is_none()
                    );
                });
            }
        }
    }
}
