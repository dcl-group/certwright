//! Deterministic account and DNS decision boundaries. The peer tests check real cryptography.
//! RFC 8555 §§7.1.3–7.1.6, 7.4, 7.5 and 8.4. Design §§7.2–7.4 and 10.3.

use crate::{
    Account, AccountIdentity, AuthorizationSnapshot, Certainty, ChallengeStatus, CorrelationToken,
    DnsApproval, DnsNames, FailureKind, Observer, OrderInput, OrderSnapshot, PendingAccount,
    Registration, VolatileObserver,
};

use super::{
    CORRELATION, Inventory, Key, Log, Mark, Reply, Scenario, drive, lifecycle::op, scenario, setup,
};

mod download;
#[cfg(feature = "aws-lc-rs")]
mod listing;

type Host<'a> = Account<'a, Key, Inventory>;

const PENDING: &[u8] = br#"{
    "identifiers":[{"type":"dns","value":"First.example"}],"status":"pending",
    "authorizations":["https://ca.example/a"],"finalize":"https://ca.example/f",
    "expires":"2040-01-01T00:00:00Z"}"#;
const AUTH: &[u8] = br#"{
    "status":"pending","identifier":{"type":"dns","value":"first.example"},
    "challenges":[{"type":"dns-01","url":"https://ca.example/c","status":"pending",
    "token":"private-token-01-23456"}]}"#;
const PROCESSING: &[u8] = br#"{"type":"dns-01","url":"https://ca.example/c","status":"processing",
    "token":"private-token-01-23456","error":{"type":"urn:ietf:params:acme:error:dns"}}"#;
const VALID: &[u8] = br#"{"status":"valid","identifier":{"type":"dns","value":"first.example"},
    "expires":"2040-02-01T00:00:00Z","challenges":[]}"#;

fn body(expected: &'static str, supplied: &'static str, bytes: &'static [u8]) -> Reply {
    Reply {
        bytes,
        ..Reply::success(expected, Some(supplied))
    }
}

fn account_script() -> Vec<Reply> {
    vec![
        Reply::head(200, Some("AA")),
        Reply {
            bytes: br#"{"status":"valid","orders":"https://ca.example/orders"}"#,
            status: 201,
            extra: &[("Location", b"/id")],
            ..Reply::success("AA", None)
        },
        Reply::head(200, Some("AQ")),
    ]
}

fn script(order: &'static [u8], extra: impl IntoIterator<Item = Reply>) -> Vec<Reply> {
    let mut replies = account_script();
    replies.push(Reply {
        status: 201,
        extra: &[("Location", b"/o")],
        ..body("AQ", "Ag", order)
    });
    replies.extend(extra);
    replies
}

fn isolated(replies: Vec<Reply>) -> Scenario<VolatileObserver> {
    scenario(Log::default(), replies, |_, inventory| {
        VolatileObserver::for_account(inventory).unwrap()
    })
}

fn registered<O: Observer>(h: &Scenario<O>, test: impl FnOnce(&Host<'_>, &CorrelationToken)) {
    let tag = CorrelationToken::new(CORRELATION).unwrap();
    let identity = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
    let account = drive(h.client.register_account(
        &op(h, &tag, 1),
        &PendingAccount::new(&identity),
        Registration::new(),
    ))
    .unwrap()
    .value;
    h.registry
        .isolated
        .record_confirmation(
            h.client.scope(),
            &h.claim,
            account.reference().reference().url(),
        )
        .unwrap();
    test(&Account::new(&identity, account.usable().unwrap()), &tag);
    assert!(h.client.transport.queue.lock().unwrap().is_empty());
}

fn order<O: Observer>(
    h: &Scenario<O>,
    account: &Host<'_>,
    tag: &CorrelationToken,
) -> OrderSnapshot {
    let input = OrderInput::new(DnsNames::parse(["first.example"], h.client.limits()).unwrap());
    drive(h.client.new_order(&op(h, tag, 2), account, input))
        .unwrap()
        .value
}

fn approval<O: Observer>(
    h: &Scenario<O>,
    order: &OrderSnapshot,
    auth: &AuthorizationSnapshot,
    tag: &CorrelationToken,
) -> DnsApproval {
    let local = h
        .client
        .dns01(&op(h, tag, 20), &h.key.public, order, auth)
        .unwrap();
    assert!(local.evidence.attempts.is_empty());
    let owner = local.value.owner().to_owned();
    let value = local.value.value().to_owned();
    assert_eq!(owner, "_acme-challenge.first.example");
    for secret in [owner.as_str(), value.as_str(), "private-token"] {
        assert!(!format!("{local:?} {:?} {auth:?}", local.value).contains(secret));
    }
    local.value.approve(&owner, &value).unwrap()
}

#[test]
fn pending_authorization_requires_a_fresh_exact_publication_and_distinct_signed_payload() {
    let h = isolated(script(
        PENDING,
        [
            body("Ag", "Aw", AUTH),
            body("Aw", "BA", AUTH),
            Reply {
                extra: &[("Link", br#"</a>; rel="up""#)],
                ..body("BA", "BQ", PROCESSING)
            },
            body("BQ", "Bg", VALID),
        ],
    ));
    registered(&h, |account, tag| {
        let c = &h.client;
        let parent = order(&h, account, tag);
        let reference = &parent.authorizations()[0];
        let read = |step| {
            drive(c.read_authorization(&op(&h, tag, step), account, reference))
                .unwrap()
                .value
        };
        let first = read(3);
        for (owner, txt) in [
            ("wrong.example", false),
            ("_acme-challenge.first.example", true),
        ] {
            let input = c
                .dns01(&op(&h, tag, 10), &h.key.public, &parent, &first)
                .unwrap()
                .value;
            let value = if txt {
                String::new()
            } else {
                input.value().to_owned()
            };
            assert_eq!(
                input.approve(owner, &value).unwrap_err(),
                FailureKind::BindingMismatch
            );
        }
        let stale = approval(&h, &parent, &first, tag);
        let current = read(4);
        let failure = drive(c.acknowledge(&op(&h, tag, 5), account, stale)).unwrap_err();
        assert_eq!(failure.effect, Certainty::Unsent);
        assert!(failure.evidence.attempts.is_empty());
        let approved = approval(&h, &parent, &current, tag);
        let sibling = approval(&h, &parent, &current, tag);
        let reply = drive(c.acknowledge(&op(&h, tag, 6), account, approved)).unwrap();
        assert_eq!(reply.value.status(), &ChallengeStatus::Processing);
        assert!(reply.value.error().is_some());
        assert_eq!(
            reply.evidence.decisive_attempt().unwrap().effect,
            Certainty::Confirmed
        );
        let old = drive(c.acknowledge(&op(&h, tag, 7), account, sibling)).unwrap_err();
        assert!(old.evidence.attempts.is_empty());
        let done = read(8);
        assert_eq!(done.status(), &crate::AuthorizationStatus::Valid);
        assert!(done.challenge().is_none());
        assert_eq!(h.log.count(Mark::Write), 6);
    });
}

#[test]
fn durable_rejection_permits_only_a_fresh_signature_for_the_same_approved_challenge() {
    let h = setup(
        Log::default(),
        script(
            PENDING,
            [
                body("Ag", "Aw", AUTH),
                Reply::rejection("Aw", Some("BA")),
                body("BA", "BQ", PROCESSING),
            ],
        ),
    );
    registered(&h, |account, tag| {
        let order = order(&h, account, tag);
        let auth = drive(h.client.read_authorization(
            &op(&h, tag, 3),
            account,
            &order.authorizations()[0],
        ))
        .unwrap();
        let approved = approval(&h, &order, &auth.value, tag);
        let result = drive(h.client.acknowledge(&op(&h, tag, 4), account, approved)).unwrap();
        let [first, second] = &result.evidence.attempts[..] else {
            panic!("one retry")
        };
        assert!(first.rejection.unwrap().acknowledged && first.settled);
        assert_eq!(second.retry_of, Some(first.id));
        assert_eq!(second.effect, Certainty::Confirmed);
        assert_eq!(h.log.count(Mark::Reject), 1);
    });
}

#[test]
fn read_only_challenge_comparison_refuses_a_competing_parent_or_a_different_token() {
    const CONFLICT: &[(&str, &[u8])] = &[("Link", br#"</a>; rel="up", </other>; rel="up""#)];
    for (fields, response) in [
        (CONFLICT, PROCESSING),
        (
            &[][..],
            br#"{"type":"dns-01","url":"https://ca.example/c","status":"pending",
        "token":"private-token-01-23457"}"#
                .as_slice(),
        ),
    ] {
        let h = isolated(script(
            PENDING,
            [
                body("Ag", "Aw", AUTH),
                Reply {
                    extra: fields,
                    ..body("Aw", "BA", response)
                },
            ],
        ));
        registered(&h, |account, tag| {
            let order = order(&h, account, tag);
            let auth = drive(h.client.read_authorization(
                &op(&h, tag, 3),
                account,
                &order.authorizations()[0],
            ))
            .unwrap();
            let stale = approval(&h, &order, &auth.value, tag);
            let failed = drive(h.client.read_challenge(
                &op(&h, tag, 4),
                account,
                auth.value.challenge().unwrap(),
            ))
            .unwrap_err();
            assert_eq!(failed.kind, FailureKind::BindingMismatch);
            assert_eq!(failed.effect, Certainty::NotApplicable);
            let refused = drive(h.client.acknowledge(&op(&h, tag, 5), account, stale)).unwrap_err();
            assert!(refused.evidence.attempts.is_empty());
        });
    }
}

#[test]
fn an_uncertain_trigger_survives_two_pending_reads_and_a_new_approval() {
    // Design §10.3. Neither read rules out a delayed validation. The volatile journal
    // has no operator transaction that can close an uncertain submission.
    const DIRECT: &[u8] = br#"{"type":"dns-01","url":"https://ca.example/c","status":"pending",
        "token":"private-token-01-23456"}"#;
    let h = isolated(script(
        PENDING,
        [
            body("Ag", "Aw", AUTH),
            Reply {
                lost: true,
                ..body("Aw", "BA", PROCESSING)
            },
            Reply::head(200, Some("BQ")),
            body("BQ", "Bg", DIRECT),
            body("Bg", "Bw", AUTH),
        ],
    ));
    registered(&h, |account, tag| {
        let parent = order(&h, account, tag);
        let reference = &parent.authorizations()[0];
        let first = drive(
            h.client
                .read_authorization(&op(&h, tag, 3), account, reference),
        )
        .unwrap()
        .value;
        let initial = approval(&h, &parent, &first, tag);
        let lost = drive(h.client.acknowledge(&op(&h, tag, 4), account, initial)).unwrap_err();
        assert_eq!(lost.effect, Certainty::Unknown);
        let direct = drive(h.client.read_challenge(
            &op(&h, tag, 5),
            account,
            first.challenge().unwrap(),
        ))
        .unwrap();
        assert_eq!(direct.value.status(), &ChallengeStatus::Pending);
        let after = drive(
            h.client
                .read_authorization(&op(&h, tag, 6), account, reference),
        )
        .unwrap()
        .value;
        let next = approval(&h, &parent, &after, tag);
        let refused = drive(h.client.acknowledge(&op(&h, tag, 7), account, next)).unwrap_err();
        assert_eq!(
            (refused.kind, refused.effect),
            (FailureKind::PolicyDenied, Certainty::Unsent)
        );
        assert!(
            refused
                .evidence
                .attempts
                .iter()
                .all(|row| !row.dispatched())
        );
        assert_eq!(h.log.count(Mark::Write), 6);
    });
}

// Design §7.2. The signed client can refuse a trigger before attempting
// admission. Check the observer's own state at each settlement as well.
#[test]
fn the_journal_preserves_a_suspension_and_cutoff_across_a_refused_route() {
    const MISSING: &[u8] =
        br#"{"status":"pending","identifier":{"type":"dns","value":"first.example"},
        "expires":"2030-01-02T00:00:00Z","challenges":[]}"#;
    const DENIED: &[u8] =
        br#"{"status":"pending","identifier":{"type":"dns","value":"first.example"},
        "expires":"2031-01-02T00:00:00Z","challenges":[{"type":"dns-01",
        "url":"https://other.invalid/dns","status":"pending","token":"private-token-01-23456"}]}"#;
    let h = isolated(script(
        PENDING,
        [
            Reply {
                bytes: MISSING,
                ..Reply::success("Ag", None)
            },
            Reply::head(200, Some("Aw")),
            Reply {
                bytes: DENIED,
                ..Reply::success("Aw", None)
            },
            Reply::head(200, Some("BA")),
            body("BA", "BQ", AUTH),
            body("BQ", "Bg", VALID),
        ],
    ));
    registered(&h, |account, tag| {
        let snapshot = order(&h, account, tag);
        let member = &snapshot.authorizations()[0];
        let read = |step| {
            drive(
                h.client
                    .read_authorization(&op(&h, tag, step), account, member),
            )
        };
        let stored = || h.client.observer.member_for_test(member.url()).unwrap();
        let omitted = read(3).unwrap_err();
        assert_eq!(omitted.kind, FailureKind::Unsupported);
        let earlier = omitted
            .evidence
            .decisive_attempt()
            .unwrap()
            .issuance
            .authorization()
            .unwrap()
            .expires()
            .unwrap();
        assert_eq!(stored(), (true, Some(earlier), false));
        let refused = read(4).unwrap_err();
        assert_eq!(
            (refused.kind, refused.stage),
            (FailureKind::PolicyDenied, crate::Stage::BodyComplete)
        );
        let observed = refused
            .evidence
            .decisive_attempt()
            .unwrap()
            .issuance
            .authorization()
            .unwrap();
        assert!(observed.expires().unwrap() > earlier);
        assert_eq!(stored(), (true, Some(earlier), false));
        let pending = read(5).unwrap().value;
        assert!(pending.observation().expires().is_none());
        assert_eq!(stored(), (false, Some(earlier), true));
        let valid = read(6).unwrap().value;
        let renewed = valid.observation().expires().unwrap();
        assert!(renewed > earlier);
        assert_eq!(stored(), (false, Some(renewed), false));
    });
}
