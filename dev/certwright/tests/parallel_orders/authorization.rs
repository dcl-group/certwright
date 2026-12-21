//! Two creations share one authorization. Reverse journal and local completion order
//! independently of admission order (design §§4.1, 7.2, 7.4 and 10.1).

use std::{pin::pin, time::SystemTime};

use certwright::{
    AttemptId, AuthorizationRef, AuthorizationSnapshot, AuthorizationStatus, Certainty,
    FailureKind, ObservationId, OrderOrigin, OrderStatus, Outcome, Purpose, Stage,
};

use super::{
    Bound, FIRST, Peer, SECOND, SHARED, blocked, both, create_pair, leaf, peer::instant, signed,
};

// RFC 8555 §§7.1.4 and 7.1.6. A valid status can have no remaining lifetime on the local clock.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Terminal,
    Unknown,
    Elapsed,
    Short,
    Valid,
    Fresh,
}

impl Reply {
    fn status(self) -> &'static str {
        match self {
            Self::Terminal => "revoked",
            Self::Unknown => "underReview",
            _ => "valid",
        }
    }

    fn expiry(self) -> Option<(&'static str, SystemTime)> {
        match self {
            Self::Terminal | Self::Unknown => None,
            Self::Elapsed => Some(("2030-01-01T00:00:00Z", instant(0))),
            Self::Short => Some(("2030-01-01T00:00:30Z", instant(30))),
            Self::Valid => Some(("2030-01-01T00:01:00Z", instant(60))),
            Self::Fresh => Some(("2030-01-01T00:02:00Z", instant(120))),
        }
    }

    fn body(self) -> String {
        let expiry = self
            .expiry()
            .map_or_else(String::new, |(time, _)| format!(r#","expires":"{time}""#));
        format!(
            r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"status":"{}"{expiry},"challenges":[]}}"#,
            self.status()
        )
    }

    fn refusal(self) -> Option<FailureKind> {
        match self {
            Self::Terminal => Some(FailureKind::BindingMismatch),
            Self::Unknown => Some(FailureKind::PolicyDenied),
            Self::Elapsed => Some(FailureKind::Deadline),
            _ => None,
        }
    }

    fn check(
        self,
        parent: &AuthorizationRef,
        result: &Outcome<AuthorizationSnapshot>,
        publishes: bool,
    ) -> AttemptId {
        let evidence = match result {
            Ok(success) => {
                assert!(publishes);
                assert!(success.value.status().as_str().eq(self.status()));
                assert_eq!(success.value.reference().url(), parent.url());
                &success.evidence
            }
            Err(failure) => {
                assert!(!publishes);
                assert_eq!(
                    (failure.kind, failure.stage, failure.effect),
                    (
                        FailureKind::BindingMismatch,
                        Stage::BodyComplete,
                        Certainty::NotApplicable
                    )
                );
                &failure.evidence
            }
        };
        let row = evidence.decisive_attempt().unwrap();
        assert_eq!(
            (row.purpose, row.effect),
            (Purpose::ReadAuthorization, Certainty::NotApplicable)
        );
        assert_eq!(
            row.stage,
            if publishes {
                Stage::Validated
            } else {
                Stage::BodyComplete
            }
        );
        assert_eq!(row.body_bytes, Some(self.body().len()));
        let facts = row.issuance.authorization().unwrap();
        assert_eq!(
            facts.creation(),
            parent.order().reference().intent().creation()
        );
        assert_eq!(facts.url(), parent.url());
        assert_eq!(
            facts.observed_by(),
            ObservationId::new(evidence.journal.unwrap(), row.id)
        );
        assert_eq!(facts.observed_at(), instant(0));
        assert!(facts.status().as_str().eq(self.status()));
        assert_eq!(facts.expires(), self.expiry().map(|(_, time)| time));
        row.id
    }
}

#[test]
fn a_shared_terminal_failure_survives_reversed_settlement_and_a_fresh_read() {
    schedules(Reply::Terminal);
}

#[test]
fn an_unknown_shared_status_requires_an_independent_refresh() {
    schedules(Reply::Unknown);
}

#[test]
fn an_elapsed_shared_deadline_blocks_both_orders_until_refresh() {
    schedules(Reply::Elapsed);
}

#[test]
fn a_shorter_shared_window_limits_both_nonce_and_submission() {
    schedules(Reply::Short);
}

#[test]
fn agreeing_reads_keep_the_shared_member_usable() {
    schedules(Reply::Valid);
}

fn schedules(reply: Reply) {
    // The setup spends seven credits. Two reads with one nonce child spend three more.
    // The terminal case ends after a fresh read. Other cases complete one submission.
    let (requests, effects): (usize, &[usize]) = match reply {
        Reply::Terminal => (12, &[3, 5, 7]),
        Reply::Unknown | Reply::Elapsed => (13, &[3, 5, 7, 13]),
        _ => (12, &[3, 5, 7, 12]),
    };
    for restriction_admitted_first in [true, false] {
        for older_delivered_first in [true, false] {
            both(requests, effects, |p, account, _| {
                let orders = create_pair(p, account, &SECOND);
                let keys = [leaf(), leaf()];
                let csrs = [
                    signed(&keys[0], FIRST.names),
                    signed(&keys[1], SECOND.names),
                ];
                let check = || {
                    if let Some(reason) = reply.refusal() {
                        for (order, der) in orders.iter().zip(&csrs) {
                            blocked(p, account, order, der, reason);
                        }
                    }
                };
                let members = [
                    &orders[0].authorizations()[0],
                    &orders[1].authorizations()[0],
                ];
                assert_eq!(members[0].url(), members[1].url());
                let mut pair = [(members[0], reply), (members[1], Reply::Valid)];
                if !restriction_admitted_first {
                    pair.reverse();
                }
                overlap(p, account, pair, older_delivered_first, check);
                check();
                p.log().totals(10, 1, 0, 0);

                let (nonce, credits, window) = if reply.refusal().is_some() {
                    // A read started after both transactions can lift a suspension or set
                    // a fresh deadline. It cannot revoke a previously learned terminal fact.
                    p.nonce("Bw");
                    p.enqueue(p.post(SHARED, "Bw", "", &Reply::Fresh.body(), Some("CA"), None));
                    let op = p.op(2);
                    let fresh = p.run(&op, p.client.read_authorization(&op, account, members[0]));
                    Reply::Fresh.check(members[0], &fresh, true);
                    if reply == Reply::Terminal {
                        check();
                        p.log().totals(requests, 1, 0, 0);
                        return;
                    }
                    ("CA", 1, instant(120))
                } else {
                    p.nonce("Bw");
                    ("Bw", 2, reply.expiry().unwrap().1)
                };
                p.enqueue(SECOND.submission(p, nonce, &csrs[1], "processing", None));
                let op = p.op(credits);
                let ready = orders[1].ready().unwrap();
                let result = p
                    .run(&op, p.client.finalize_csr(&op, account, &ready, &csrs[1]))
                    .unwrap();
                SECOND.check(p, &result, OrderOrigin::Finalized, &OrderStatus::Processing);
                assert_eq!(
                    result.value.reference().intent().creation(),
                    orders[1].reference().intent().creation()
                );
                p.log().window(&result.evidence, window);
                p.log().totals(requests, 2, 0, 0);
            });
        }
    }
}

fn overlap(
    p: &Peer,
    account: &Bound<'_>,
    [(old, earlier), (new, later)]: [(&AuthorizationRef, Reply); 2],
    older_first: bool,
    check: impl Fn(),
) {
    p.enqueue(p.post(SHARED, "BQ", "", &earlier.body(), None, None));
    p.nonce("Bg");
    p.enqueue(p.post(SHARED, "Bg", "", &later.body(), None, None));
    let a = p.op(1);
    let b = p.op(2);
    let mut left = pin!(p.client.read_authorization(&a, account, old));
    let mut right = pin!(p.client.read_authorization(&b, account, new));
    p.park(&p.gates.headers, left.as_mut());
    p.park(&p.gates.headers, right.as_mut());
    p.log().pending(&[a.operation, b.operation]);

    // The client has applied the first body locally. Delay just that transaction
    // while the other completes, then compare the retained fields and order of commits.
    let (mut held, first, other, second, first_reply) = if older_first {
        (left, &a, right, &b, earlier)
    } else {
        (right, &b, left, &a, later)
    };
    p.park(&p.gates.settlement, held.as_mut());
    p.log().pending(&[a.operation, b.operation]);
    assert_eq!(p.log().decoded.len(), 1);
    // A terminal fact must already stop both orders before either journal commit.
    if first_reply == Reply::Terminal {
        check();
    }
    let committed = p.run(second, other);
    p.log().pending(&[first.operation]);
    check();
    let delayed = p.run(first, held);
    let (old_result, new_result) = if older_first {
        (&delayed, &committed)
    } else {
        (&committed, &delayed)
    };
    let old_id = earlier.check(old, old_result, false);
    let latest_publishes = !older_first || !matches!(earlier, Reply::Terminal | Reply::Unknown);
    let new_id = later.check(new, new_result, latest_publishes);

    let log = p.log();
    let order = if older_first {
        [old_id, new_id]
    } else {
        [new_id, old_id]
    };
    assert_eq!(log.decoded, order);
    let mut saved = log.committed.iter().rev().take(2);
    for id in order {
        let row = saved.next().unwrap();
        assert_eq!(row.id, id);
        let (member, reply) = if id == old_id {
            (old, earlier)
        } else {
            (new, later)
        };
        let facts = row.issuance.authorization().unwrap();
        assert_eq!(
            facts.creation(),
            member.order().reference().intent().creation()
        );
        assert!(facts.status().as_str().eq(reply.status()));
        assert_eq!(facts.expires(), reply.expiry().map(|(_, time)| time));
    }
}

// RFC 8555 §§7.1.4–6. Failure of the separate wildcard cannot withdraw the common apex.
// Check the second order's already signed CSR on both sides of that observation.
#[test]
fn a_terminal_private_member_leaves_the_other_submission_live() {
    both(11, &[3, 5, 7, 11], |p, account, _| {
        let [first, second] = create_pair(p, account, &SECOND);
        let [apex, wildcard] = first.authorizations() else {
            panic!("expected two members")
        };
        p.enqueue(p.post(SHARED, "BQ", "", &Reply::Valid.body(), Some("Bg"), None));
        let op = p.op(1);
        let valid = p.run(&op, p.client.read_authorization(&op, account, apex));
        Reply::Valid.check(apex, &valid, true);

        let key = leaf();
        let der = signed(&key, SECOND.names);
        let submit = p.op(1);
        let ready = second.ready().unwrap();
        let mut held = pin!(p.client.finalize_csr(&submit, account, &ready, &der));
        p.park(&p.gates.dispatch, held.as_mut());

        let invalid = r#"{"identifier":{"type":"dns","value":"leaf.test"},"wildcard":true,"status":"invalid","challenges":[]}"#;
        p.nonce("Bw");
        p.enqueue(p.post(FIRST.members[1], "Bw", "", invalid, None, None));
        let op = p.op(2);
        let observed = p
            .run(&op, p.client.read_authorization(&op, account, wildcard))
            .unwrap();
        assert_eq!(
            observed.value.status(),
            &certwright::AuthorizationStatus::Invalid
        );
        blocked(
            p,
            account,
            &first,
            &signed(&leaf(), FIRST.names),
            FailureKind::BindingMismatch,
        );

        p.enqueue(SECOND.submission(p, "Bg", &der, "processing", None));
        let result = p.run(&submit, held).unwrap();
        SECOND.check(p, &result, OrderOrigin::Finalized, &OrderStatus::Processing);
        p.log().window(&result.evidence, instant(60));
        p.log().totals(11, 2, 0, 0);
    });
}

// RFC 8555 §§7.1.3, 7.1.6 and 7.5. The first order is invalid and the second
// remains ready. A late diagnostic failure must still stop their shared member.
#[test]
fn a_delayed_inspection_restricts_a_shared_member_without_restoring_its_parent() {
    delayed_inspection(&AuthorizationStatus::Revoked, |_| Reply::Terminal.body());
}

// An earlier read can finish after a valid refresh. Missing or ambiguous DNS-01
// evidence suspends the winner until a read started after that observation.
#[test]
fn a_delayed_ambiguous_inspection_requires_an_independent_refresh() {
    for missing in [true, false] {
        delayed_inspection(&AuthorizationStatus::Pending, |p| {
            let challenges = if missing {
                String::new()
            } else {
                format!(
                    r#"{{"type":"dns-01","url":"{}","status":"invalid","token":"synthetic-pending-token_1"}},{{"type":"dns-01","url":"{}","status":"pending","token":"synthetic-pending-token_2"}}"#,
                    p.url("/challenge/1"),
                    p.url("/challenge/2")
                )
            };
            format!(
                r#"{{"identifier":{{"type":"dns","value":"leaf.test"}},"status":"pending","challenges":[{challenges}]}}"#
            )
        });
    }
}

fn delayed_inspection(status: &AuthorizationStatus, body: impl Fn(&Peer) -> String) {
    let terminal = status == &AuthorizationStatus::Revoked;
    let (requests, effects, denial): (_, &[usize], _) = if terminal {
        (11, &[3, 5, 7], FailureKind::BindingMismatch)
    } else {
        (14, &[3, 5, 7, 14], FailureKind::PolicyDenied)
    };
    both(requests, effects, |p, account, wrong| {
        let [first, second] = create_pair(p, account, &SECOND);
        p.enqueue(p.post(
            FIRST.order,
            "BQ",
            "",
            &FIRST.body(p, "invalid"),
            Some("Bg"),
            None,
        ));
        let read = p.op(1);
        let invalid = p
            .run(
                &read,
                p.client.read_order(&read, account, first.reference()),
            )
            .unwrap();
        FIRST.check(p, &invalid, OrderOrigin::Read, &OrderStatus::Invalid);
        let stopped = &invalid.value.authorizations()[0];
        let live = &second.authorizations()[0];
        assert_eq!(stopped.url(), live.url());
        let op = p.op(1);
        let denied = p
            .run(&op, p.client.inspect_authorization(&op, wrong, stopped))
            .unwrap_err();
        assert_eq!(
            (denied.kind, denied.stage),
            (FailureKind::BindingMismatch, Stage::Local)
        );
        assert!(denied.evidence.attempts.is_empty());

        p.enqueue(p.post(SHARED, "Bg", "", &body(p), None, None));
        let prior = p.op(1);
        let mut inspection = pin!(p.client.inspect_authorization(&prior, account, stopped));
        p.park(&p.gates.headers, inspection.as_mut());
        p.nonce("Bw");
        p.enqueue(p.post(SHARED, "Bw", "", &Reply::Valid.body(), None, None));
        let next = p.op(2);
        let refreshed = p.run(&next, p.client.read_authorization(&next, account, live));
        Reply::Valid.check(live, &refreshed, true);
        let der = signed(&leaf(), SECOND.names);
        p.park(&p.gates.settlement, inspection.as_mut());
        blocked(p, account, &second, &der, denial);
        let late = p.run(&prior, inspection).unwrap_err();
        assert_eq!(
            (late.kind, late.stage, late.effect),
            (
                FailureKind::BindingMismatch,
                Stage::BodyComplete,
                Certainty::NotApplicable
            )
        );
        let row = late.evidence.decisive_attempt().unwrap();
        let facts = row.issuance.authorization().unwrap();
        assert_eq!(facts.creation(), first.reference().intent().creation());
        assert_eq!(facts.status(), status);
        assert!(row.headers_recorded && row.settled);
        assert!(first.ready().is_none() && invalid.value.ready().is_none());
        blocked(p, account, &second, &der, denial);
        p.log().totals(11, 1, 0, 0);
        if !terminal {
            p.nonce("CA");
            p.enqueue(p.post(SHARED, "CA", "", &Reply::Fresh.body(), Some("CQ"), None));
            let op = p.op(2);
            let fresh = p.run(&op, p.client.read_authorization(&op, account, live));
            Reply::Fresh.check(live, &fresh, true);
            p.enqueue(SECOND.submission(p, "CQ", &der, "processing", None));
            let submit = p.op(1);
            let ready = second.ready().unwrap();
            let result = p
                .run(
                    &submit,
                    p.client.finalize_csr(&submit, account, &ready, &der),
                )
                .unwrap();
            SECOND.check(p, &result, OrderOrigin::Finalized, &OrderStatus::Processing);
            p.log().totals(requests, 2, 0, 0);
        }
    });
}

// Admission may be delayed before or after a grant. Only the newest read
// can change the journal's active member (design §§7.2 and 10.1).
#[test]
fn a_superseded_inspection_cannot_replace_a_newer_refresh_at_admission() {
    for before in [true, false] {
        both(10, &[3, 5, 7, 10], |p, account, _| {
            let [first, second] = create_pair(p, account, &SECOND);
            p.enqueue(p.post(
                FIRST.order,
                "BQ",
                "",
                &FIRST.body(p, "invalid"),
                Some("Bg"),
                None,
            ));
            let read = p.op(1);
            let invalid = p
                .run(
                    &read,
                    p.client.read_order(&read, account, first.reference()),
                )
                .unwrap()
                .value;
            let old = &invalid.authorizations()[0];
            let fresh = &second.authorizations()[0];
            assert_eq!(old.url(), fresh.url());
            let earlier = p.op(1);
            let mut inspection = pin!(p.client.inspect_authorization(&earlier, account, old));
            let gate = if before {
                &p.gates.before_admission
            } else {
                &p.gates.after_admission
            };
            p.park(gate, inspection.as_mut());
            p.enqueue(p.post(SHARED, "Bg", "", &Reply::Fresh.body(), Some("Bw"), None));
            let op = p.op(1);
            let result = p.run(&op, p.client.read_authorization(&op, account, fresh));
            Reply::Fresh.check(fresh, &result, true);

            let stopped = p.run(&earlier, inspection).unwrap_err();
            let [attempt] = stopped.evidence.attempts.as_slice() else {
                panic!("expected one superseded inspection");
            };
            assert!(!attempt.dispatched() && !attempt.handed_off());
            assert_eq!(stopped.effect, Certainty::NotApplicable);

            let der = signed(&leaf(), SECOND.names);
            let ready = second.ready().unwrap();
            p.enqueue(SECOND.submission(p, "Bw", &der, "processing", None));
            let op = p.op(1);
            let submitted = p
                .run(&op, p.client.finalize_csr(&op, account, &ready, &der))
                .unwrap();
            SECOND.check(
                p,
                &submitted,
                OrderOrigin::Finalized,
                &OrderStatus::Processing,
            );
            p.log().window(&submitted.evidence, instant(120));
            let expected = if before {
                (FailureKind::PolicyDenied, Stage::Allocated)
            } else {
                (FailureKind::BindingMismatch, Stage::Admitted)
            };
            assert_eq!((stopped.kind, stopped.stage), expected);
        });
    }
}
