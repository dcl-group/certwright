//! Unsigned newNonce errors must respect both the body grant and the eligibility rules.
//! RFC 8555 sections 6.5 and 7.2, design sections 4.3 and 5.2.

use crate::{Certainty, FailureKind, Method, NonceStatus, Receipt};

use super::{Access, Log, Mark, Reply, drive, setup};

// A valid problem remains valid with trailing JSON whitespace (RFC 8259 §2).
const LIMIT: usize = 65_536;
const BODY: &[u8] = br#"{"type":"urn:ietf:params:acme:error:badNonce","status":400}"#;
static PADDED: [u8; LIMIT + 1] = {
    let mut pad = [b' '; LIMIT + 1];
    let mut at = 0;
    while at < BODY.len() {
        pad[at] = BODY[at];
        at += 1;
    }
    pad
};

#[test]
fn exact_and_excess_get_errors_never_supply_a_replacement_or_refill_the_pool() {
    type Fields = &'static [(&'static str, &'static [u8])];
    let declared: Fields = &[("content-length", b"65536")];
    let excess: Fields = &[("content-length", b"65537")];
    for (fields, len, reads, expected) in [
        (declared, LIMIT, 1, FailureKind::Acme),
        (excess, LIMIT + 1, 0, FailureKind::InvalidResponse),
        (&[], LIMIT, 1, FailureKind::Acme),
        (&[], LIMIT + 1, 1, FailureKind::InvalidResponse),
    ] {
        let h = setup(
            Log::default(),
            vec![
                Reply::head(405, None),
                Reply {
                    status: 400,
                    extra: fields,
                    bytes: &PADDED[..len],
                    ..Reply::get(Some("AA"))
                },
                Reply::head(200, Some("AQ")),
                Reply::success("AQ", None),
            ],
        );
        let failure = h.register(1, 5).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (expected, Certainty::Unsent)
        );
        let decisive = failure.evidence.decisive_attempt().unwrap();
        assert_eq!(decisive.method, Method::Get);
        assert!(decisive.settled && decisive.headers_recorded && decisive.rejection.is_none());
        let Some(Receipt::Headers(head)) = &decisive.metadata else {
            panic!("expected an accepted response head");
        };
        assert_eq!(head.nonce_status(), NonceStatus::Valid);
        assert_eq!(failure.problem.is_some(), expected == FailureKind::Acme);
        assert_eq!(h.log.count(Mark::Body), reads);
        assert_eq!(h.log.count(Mark::Debit), 2);
        assert_eq!(h.log.count(Mark::Sign), 0);
        assert_eq!(h.log.count(Mark::Reject), 0);
        assert_eq!(h.log.count(Mark::Release), 1);
        let lookup = Access::Lookup {
            payload: br#"{"onlyReturnExisting":true}"#,
        };
        let success = drive(h.submit(2, 2, lookup)).unwrap();
        assert_eq!(success.evidence.attempts.len(), 2);
        assert_eq!(h.log.count(Mark::Debit), 4);
        assert_eq!(h.log.count(Mark::Sign), 1);
    }
}

// Design sections 6.3 and 4.1. A registration authorizes its unsigned child independently.
// Neither may transfer its request after the accepted registration metadata changes.
#[test]
fn the_observation_guard_reaches_a_registration_and_its_own_nonce_child() {
    use super::{StopAt, registration};
    use crate::{Purpose, ReleaseKind};
    use std::pin::pin;

    for purpose in [Purpose::NewNonce, Purpose::NewAccount] {
        for cut in [StopAt::BeforeRecord, StopAt::AfterRecord] {
            let post = purpose == Purpose::NewAccount;
            let h = setup(
                Log {
                    pause_dispatch: Some((purpose, cut)),
                    ..Log::default()
                },
                if post {
                    vec![Reply::head(200, Some("AA"))]
                } else {
                    Vec::new()
                },
            );
            let mut work = pin!(h.submit(
                1,
                3,
                Access::Register {
                    external: None,
                    encode: &registration,
                }
            ));
            assert!(super::super::poll(work.as_mut()).is_pending());
            let replacement = h
                .client
                .install_fixture(
                    br#"{
                "newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account",
                "newOrder":"https://ca.example/order","meta":{"externalAccountRequired":true}
            }"#,
                )
                .unwrap();
            assert_eq!(
                h.directory.endpoint_revision(),
                replacement.endpoint_revision()
            );
            h.log.control.release();
            let failure = drive(work).unwrap_err();
            assert_eq!(
                (failure.kind, failure.effect),
                (FailureKind::BindingMismatch, Certainty::Unsent)
            );
            let debited = cut == StopAt::AfterRecord;
            let count = usize::from(post) + usize::from(debited);
            assert_eq!(h.log.count(Mark::Debit), count);
            assert_eq!(h.log.count(Mark::Settle), count);
            assert_eq!(h.log.count(Mark::Head), usize::from(post));
            assert_eq!(h.log.count(Mark::Sign), usize::from(post));
            assert_eq!(h.log.count(Mark::Write), 0);
            let [parent, child] = failure.evidence.attempts.as_slice() else {
                panic!("expected parent and nonce child")
            };
            assert!(child.pin.is_none());
            assert_eq!(child.parent, Some(parent.id));
            let kind = if post && debited {
                ReleaseKind::Settled
            } else {
                ReleaseKind::Fenced
            };
            assert_eq!(parent.pin.as_ref().unwrap().released, Some(kind));
        }
    }
}

// Design sections 4.1 and 4.4. The connector, parent permit and operation can have different deadlines.
#[test]
fn the_child_timeout_does_not_imply_parent_permit_expiry() {
    use super::{OPERATION, SECOND};

    for (lifetime, now, reason) in [
        (OPERATION, SECOND, FailureKind::Deadline),
        (SECOND, SECOND, FailureKind::PermitExpired),
        (OPERATION, OPERATION, FailureKind::Deadline),
    ] {
        for method in [Method::Head, Method::Get] {
            let replies = match method {
                Method::Head => vec![Reply::head(200, Some("AA"))],
                Method::Get => vec![Reply::head(405, None), Reply::get(Some("AA"))],
                Method::Post | Method::TlsProbe => panic!("expected nonce acquisition"),
            };
            let count = replies.len();
            let h = setup(
                Log {
                    permit_lifetime: Some(lifetime),
                    wire_deadline: Some((method, now)),
                    ..Log::default()
                },
                replies,
            );
            let failure = h.register(1, 4).unwrap_err();
            assert_eq!((failure.kind, failure.effect), (reason, Certainty::Unsent));
            let child = failure.evidence.decisive_attempt().unwrap();
            assert_eq!(child.method, method);
            assert!(child.dispatched() && child.settled);
            assert_eq!(*h.log.closed.lock().unwrap(), Some(reason));
            assert_eq!(h.log.count(Mark::Debit), count);
            assert_eq!(h.log.count(Mark::Settle), count);
            assert_eq!(h.log.count(Mark::Sign), 0);
            assert_eq!(h.log.count(Mark::Release), 1);
        }
    }
}

// Design §3.2. Report the owner of the failed transaction while retaining every child row.
#[test]
fn the_decisive_attempt_changes_only_if_parent_cleanup_failed() {
    use crate::{ReleaseKind, Stage};
    for (failure, reason) in [
        (Some((Mark::Close, 1)), FailureKind::Observer),
        (Some((Mark::Release, 1)), FailureKind::Registry),
        (None, FailureKind::InvalidResponse),
    ] {
        let h = setup(
            Log {
                failure,
                ..Log::default()
            },
            vec![Reply::head(404, None)],
        );
        let result = h.register(1, 4).unwrap_err();
        let [parent, child] = result.evidence.attempts.as_slice() else {
            panic!("expected two attempt rows");
        };
        assert_eq!((result.kind, result.effect), (reason, Certainty::Unsent));
        assert_eq!(child.status, Some(404));
        assert!(child.settled && child.headers_recorded && child.dispatched());
        assert!(!parent.dispatched());
        assert_eq!(h.log.count(Mark::Sign), 0);
        let release = parent.pin.as_ref().unwrap().released;
        if failure.is_some() {
            assert_eq!(result.evidence.decisive, Some(parent.id));
            assert_eq!(result.stage, Stage::Admitted);
            assert_eq!(release, None);
        } else {
            assert_eq!(result.evidence.decisive, Some(child.id));
            assert_eq!(result.stage, Stage::Headers);
            assert_eq!(release, Some(ReleaseKind::Fenced));
        }
    }
}

// RFC 8555 §6.7.1 and design §3.2. The failing transaction and the problem may have
// different owners. The parent must never inherit the child's ACME classification.
#[test]
fn parent_cleanup_failure_preserves_the_problem_on_the_nonce_get_only() {
    const DETAIL: &[u8] = br#"{
        "type":"urn:synthetic:child","status":403,"detail":"private-marker",
        "subproblems":[{"type":"urn:synthetic:name","identifier":{"type":"dns","value":"name.invalid"}}]
    }"#;
    for (failure, reason) in [
        (Some((Mark::Close, 1)), FailureKind::Observer),
        (Some((Mark::Release, 1)), FailureKind::Registry),
        (None, FailureKind::Acme),
    ] {
        let h = setup(
            Log {
                failure,
                ..Log::default()
            },
            vec![
                Reply::head(405, None),
                Reply {
                    status: 403,
                    bytes: DETAIL,
                    ..Reply::get(None)
                },
            ],
        );
        let result = h.register(1, 3).unwrap_err();
        let [parent, head, get] = result.evidence.attempts.as_slice() else {
            panic!("expected parent, HEAD and GET")
        };
        assert_eq!((result.kind, result.effect), (reason, Certainty::Unsent));
        assert!(parent.problem.is_none() && head.problem.is_none());
        assert_eq!(get.parent, Some(parent.id));
        assert_eq!(get.method, Method::Get);
        assert!(get.headers_recorded && get.settled);
        let remote = get.problem.as_ref().unwrap();
        assert_eq!(remote.status(), Some(403));
        assert_eq!(remote.problem_type(), "urn:synthetic:child");
        let id = remote.subproblems()[0].identifier().unwrap();
        assert!(id.kind() == "dns" && id.value() == "name.invalid");
        let rendered = format!("{result:?} {:?}", result.evidence);
        assert!(!rendered.contains("private-marker") && !rendered.contains("name.invalid"));
        if failure.is_some() {
            assert_eq!(result.evidence.decisive, Some(parent.id));
            assert!(result.problem.is_none());
        } else {
            assert_eq!(result.evidence.decisive, Some(get.id));
            assert!(
                result
                    .problem
                    .as_ref()
                    .is_some_and(|p| std::ptr::eq(p.as_ref(), remote.as_ref()))
            );
        }
    }
}

// Design §4.1. Preserve the observed child timeout. A completed settlement may
// leave the parent with a different reason to stop before signing.
#[test]
fn parent_authority_is_checked_after_the_timed_out_child_settles() {
    use super::{OPERATION, SECOND, registration};
    use std::pin::pin;

    for method in [Method::Head, Method::Get] {
        for (now, reason) in [
            (SECOND * 2, FailureKind::Deadline),
            (SECOND * 3, FailureKind::PermitExpired),
            (OPERATION, FailureKind::Deadline),
        ] {
            let replies = if method == Method::Get {
                vec![Reply::head(405, None), Reply::get(Some("AA"))]
            } else {
                vec![Reply::head(204, Some("AA"))]
            };
            let count = replies.len();
            let h = setup(
                Log {
                    permit_lifetime: Some(SECOND * 3),
                    wire_deadline: Some((method, SECOND)),
                    commit_timeout: Some(OPERATION),
                    pause_after: Some(Mark::Settle),
                    ..Log::default()
                },
                replies,
            );
            let mut work = pin!(h.submit(
                1,
                4,
                Access::Register {
                    external: None,
                    encode: &registration
                }
            ));
            // Only a settlement received with Deadline may reach this pause.
            assert!(super::super::poll(work.as_mut()).is_pending());
            assert_eq!(h.log.count(Mark::Settle), count);
            assert_eq!(h.log.count(Mark::Close), 0);
            h.log.control.advance_to(now);
            h.log.control.release();
            let failure = drive(work).unwrap_err();
            assert_eq!((failure.kind, failure.effect), (reason, Certainty::Unsent));
            assert_eq!(*h.log.closed.lock().unwrap(), Some(reason));
            let child = failure.evidence.decisive_attempt().unwrap();
            assert_eq!(child.method, method);
            assert!(child.dispatched() && child.settled);
            assert_eq!(h.log.count(Mark::Debit), count);
            assert_eq!(h.log.count(Mark::Settle), count);
            assert_eq!(h.log.count(Mark::Sign), 0);
            assert_eq!(h.log.count(Mark::Release), 1);
        }
    }
}
