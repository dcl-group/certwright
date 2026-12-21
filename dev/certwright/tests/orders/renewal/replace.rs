//! RFC 9773 §5. A replacement is an explicit creation intent with a mandatory echo.

use std::sync::atomic::Ordering;

use certwright::{
    AccountRecord, BindingConflict, Certainty, CreationAction, DnsNames, FailureKind, OrderInput,
    OrderIntent, OrderReference, OrderStatus, ProvisionalOrderRecord, Purpose, Rejection,
    ResumeError, Stage,
};
use certwright_mock::Barrier;

use super::{BASE, CERT_ID, END, approved, issuer, previous};
use crate::{
    ACCOUNT, CREATE, ECHO, FINALIZE, NEW_ORDER, ORDER, PROFILED, Peer, Reply, cold, located,
    peer::{local, renewal},
    pki::{NAMES, leaf, payload, signed},
    post,
    records::version,
};

const REPLACES: &str = r#","replaces":"AQID.AIA""#;

fn request(original: &str) -> String {
    format!("{}{REPLACES}}}", original.strip_suffix('}').unwrap())
}

fn saved(p: &Peer, reference: &OrderReference) -> OrderReference {
    let intent = reference.intent();
    let limits = p.client.limits();
    let time = std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(crate::peer::NOW))
        .unwrap();
    let parent = AccountRecord::new(
        version(92, 3),
        intent.account(),
        time,
        "valid",
        None,
        &p.routes,
        limits,
    )
    .unwrap();
    let version = version(93, 1);
    let row =
        ProvisionalOrderRecord::new(version, &parent, reference, time, &p.routes, limits).unwrap();
    let encoded = row.encode().unwrap();
    let bytes = encoded.as_bytes();
    let base = OrderIntent::from_trusted(
        intent.account(),
        intent.operation(),
        intent.creation(),
        intent.names().clone(),
        intent.requested_profile(),
        limits,
    )
    .unwrap();
    let trusted = |binding| {
        OrderReference::from_trusted(binding, reference.url(), &p.routes, limits).unwrap()
    };
    let decode = |body: &[u8], original: &OrderReference| {
        ProvisionalOrderRecord::decode(body, version, &parent, original, &p.routes, limits)
    };
    assert_eq!(
        decode(bytes, &trusted(base.clone())).unwrap_err(),
        ResumeError::BindingMismatch
    );
    let prior = intent.predecessor().unwrap();
    assert!(prior.is_withdrawn());
    let original = trusted(base.with_replacement(prior).unwrap());
    let mut doc: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(doc["replaces"], CERT_ID);
    doc.as_object_mut().unwrap().remove("replaces");
    assert!(decode(&serde_json::to_vec(&doc).unwrap(), &original).is_err());
    for changed in ["AQID.AIE", "AQID.gA", "", "a.a"] {
        doc["replaces"] = serde_json::json!(changed);
        assert!(decode(&serde_json::to_vec(&doc).unwrap(), &original).is_err());
    }
    let restored = decode(bytes, &original).unwrap();
    assert_eq!(restored.encode().unwrap().as_bytes(), bytes);
    restored.reference().clone()
}

#[test]
fn replacement_uses_the_same_predecessor_through_finalization_and_resume() {
    renewal(BASE, 7, &[3, 5, 7], |p, account| {
        let prior = approved(p);
        let echo = format!("{ECHO}{REPLACES}");
        p.nonce("Aw");
        p.queue(
            p.kid(
                NEW_ORDER,
                "Aw",
                &request(PROFILED),
                &located(&p.order("pending", &echo)).nonce("BA"),
            )
            .effect(),
        );
        let created = p
            .run(
                p.client
                    .new_order(&p.op(), account, p.profiled().replacing(&prior)),
            )
            .unwrap();
        cold(&created.evidence);
        let reference = created.value.reference();
        let bound = reference.intent().predecessor().unwrap();
        assert_eq!(bound.identifier().as_str(), CERT_ID);
        assert_eq!(bound.digest(), prior.certificate().digest());
        // Historical reconciliation never depends on a renewed permission to create.
        prior.certificate().withdraw();
        let stored = p.project(&created.value);
        assert!(
            stored
                .reference()
                .intent()
                .predecessor()
                .unwrap()
                .is_withdrawn()
        );
        p.queue(p.kid(
            ORDER,
            "BA",
            "",
            &Reply::json(200, &p.order("ready", &echo)).nonce("BQ"),
        ));
        let read = p
            .run(p.client.read_order(&p.op(), account, stored.reference()))
            .unwrap();
        let ready = read.value.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        p.queue(
            p.kid(
                FINALIZE,
                "BQ",
                &payload(&der),
                &Reply::json(200, &p.order("processing", &echo)),
            )
            .effect(),
        );
        let done = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap();
        assert_eq!(done.value.status(), &OrderStatus::Processing);
        assert_eq!(
            done.value.reference().intent().creation(),
            reference.intent().creation()
        );
        p.project(&done.value);
    });
}

#[test]
fn a_missing_or_inconsistent_echo_requires_an_independent_bound_read() {
    for echo in ["", r#","replaces":"AQID.AIE""#] {
        renewal(BASE, 10, &[3, 5], |p, account| {
            let prior = approved(p);
            p.nonce("Aw");
            p.queue(
                p.kid(
                    NEW_ORDER,
                    "Aw",
                    &request(CREATE),
                    &located(&p.order("ready", echo)),
                )
                .effect(),
            );
            let failed = p
                .run(
                    p.client
                        .new_order(&p.op(), account, p.input().replacing(&prior)),
                )
                .unwrap_err();
            post(&failed.evidence, Purpose::NewOrder, 201, Certainty::Unknown);
            assert_eq!(
                failed.evidence.binding_conflict,
                Some(BindingConflict::Provisional)
            );
            assert_eq!(failed.creation_action(), CreationAction::ReconcileLocation);
            let reference = failed.evidence.provisional_order.as_ref().unwrap();
            prior.certificate().withdraw();
            let restored = saved(p, reference);
            p.nonce("BA");
            p.queue(p.kid(
                ORDER,
                "BA",
                "",
                &Reply::json(200, &p.order("ready", REPLACES)).nonce("BQ"),
            ));
            let current = p
                .run(p.client.read_order(&p.op(), account, &restored))
                .unwrap();
            let ready = current.value.ready().unwrap();
            p.queue(p.kid(
                ORDER,
                "BQ",
                "",
                &Reply::json(200, &p.order("ready", echo)).nonce("Bg"),
            ));
            let bad_read = p
                .run(
                    p.client
                        .read_order(&p.op(), account, current.value.reference()),
                )
                .unwrap_err();
            assert_eq!(
                bad_read.evidence.binding_conflict,
                Some(BindingConflict::Provisional)
            );
            assert!(current.value.ready().is_none());
            let blocked = p
                .run(p.client.finalize_csr(&p.op(), account, &ready, &[]))
                .unwrap_err();
            local(&blocked, FailureKind::BindingMismatch, Certainty::Unsent);
            // The incorrect echo did not authorize caching its otherwise valid nonce.
            p.nonce("Bw");
            p.queue(p.kid(
                ORDER,
                "Bw",
                "",
                &Reply::json(200, &p.order("ready", REPLACES)),
            ));
            let later = p
                .run(p.client.read_order(&p.op(), account, &restored))
                .unwrap();
            cold(&later.evidence);
            assert!(later.value.ready().is_some() && current.value.ready().is_none());
        });
    }
}

#[test]
fn a_missing_finalize_echo_keeps_the_submission_uncertain() {
    renewal(BASE, 6, &[3, 5, 6], |p, account| {
        p.nonce("Aw");
        p.queue(
            p.kid(
                NEW_ORDER,
                "Aw",
                &request(CREATE),
                &located(&p.order("ready", REPLACES)).nonce("BA"),
            )
            .effect(),
        );
        let begun = p
            .run(
                p.client
                    .new_order(&p.op(), account, p.input().replacing(&approved(p))),
            )
            .unwrap();
        let ready = begun.value.ready().unwrap();
        let der = signed(&leaf(), NAMES);
        p.queue(
            p.kid(
                FINALIZE,
                "BA",
                &payload(&der),
                &Reply::json(200, &p.order("processing", "")),
            )
            .effect(),
        );
        let failed = p
            .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
            .unwrap_err();
        post(&failed.evidence, Purpose::Finalize, 200, Certainty::Unknown);
        assert_eq!(
            failed.evidence.binding_conflict,
            Some(BindingConflict::Provisional)
        );
        assert!(begun.value.ready().is_none());
    });
}

#[test]
fn wildcard_coverage_or_another_account_cannot_authorize_replacement() {
    renewal(BASE, 3, &[3], |p, account| {
        let before = p.identities();
        let other = issuer(p, "/account/other");
        let same = issuer(p, ACCOUNT);
        for (binding, names) in [(&same, &["*.leaf.test"]), (&other, &["host.leaf.test"])] {
            let prior = previous(p, binding, names).approve().unwrap();
            let input =
                OrderInput::new(DnsNames::parse(["host.leaf.test"], p.client.limits()).unwrap())
                    .replacing(&prior);
            let error = p
                .run(p.client.new_order(&p.op(), account, input))
                .unwrap_err();
            local(&error, FailureKind::BindingMismatch, Certainty::Unsent);
        }
        assert_eq!(p.identities(), before);
    });
}

#[test]
fn a_withdrawal_or_expiry_before_the_replacement_debit_prevents_the_post() {
    for expire in [false, true] {
        renewal(BASE, 4, &[3], |p, account| {
            let prior = approved(p);
            let copy = prior.certificate().clone();
            let utc = p.utc.clone();
            p.nonce("Aw");
            p.before_dispatch(Purpose::NewOrder, move || {
                if expire {
                    utc.store(END, Ordering::SeqCst);
                } else {
                    copy.withdraw();
                }
            });
            let input = p.input().replacing(&prior);
            let failed = p
                .run(p.client.new_order(&p.op(), account, input.clone()))
                .unwrap_err();
            assert_eq!(
                (failed.effect, failed.stage),
                (Certainty::Unsent, Stage::Signed)
            );
            assert_eq!(
                failed.kind,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::BindingMismatch
                }
            );
            cold(&failed.evidence);
            assert!(!failed.evidence.attempts[0].dispatched());
            let refused = p
                .run(p.client.new_order(&p.op(), account, input))
                .unwrap_err();
            local(
                &refused,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::PolicyDenied
                },
                Certainty::Unsent,
            );
        });
    }
}

#[test]
fn both_nonce_and_replacement_receipts_expire_before_handoff() {
    for (purpose, requests) in [(Purpose::NewNonce, 3), (Purpose::NewOrder, 4)] {
        for expire in [true, false] {
            renewal(BASE, requests, &[3], |p, account| {
                let prior = approved(p);
                let other = prior.certificate().clone();
                let utc = p.utc.clone();
                if purpose == Purpose::NewOrder {
                    p.nonce("Aw");
                }
                p.expect_no_request();
                p.after_dispatch(purpose, move || {
                    if expire {
                        utc.store(END, Ordering::SeqCst);
                    } else {
                        other.withdraw();
                    }
                });
                let failed = p
                    .run(
                        p.client
                            .new_order(&p.op(), account, p.input().replacing(&prior)),
                    )
                    .unwrap_err();
                assert_eq!(failed.effect, Certainty::Unsent);
                assert_eq!(
                    failed.kind,
                    if expire {
                        FailureKind::Deadline
                    } else {
                        FailureKind::BindingMismatch
                    }
                );
                let [parent, child] = failed.evidence.attempts.as_slice() else {
                    panic!("expected a creation and one nonce exchange")
                };
                let stopped = if purpose == Purpose::NewNonce {
                    assert_eq!(parent.stage, Stage::Admitted);
                    assert!(!parent.dispatched());
                    child
                } else {
                    assert!(child.handed_off() && child.settled);
                    parent
                };
                assert_eq!(stopped.stage, Stage::Dispatched);
                assert!(stopped.dispatched() && stopped.settled && !stopped.handed_off());
                assert_eq!(p.debits.get(), requests.checked_add(1).unwrap());
            });
        }
    }
}

#[test]
fn only_definitive_replacement_rejections_allow_a_separately_budgeted_creation() {
    // RFC 9773 §5 and RFC 8555 §6.7. Neither exact problem can trigger automatic replay.
    for (status, kind, expected) in [
        (409, "alreadyReplaced", Rejection::AlreadyReplaced),
        (400, "malformed", Rejection::MalformedOrder),
    ] {
        renewal(BASE, 7, &[3, 7], |p, account| {
            let body =
                format!(r#"{{"type":"urn:ietf:params:acme:error:{kind}","status":{status}}}"#);
            p.nonce("Aw");
            p.queue(p.kid(
                NEW_ORDER,
                "Aw",
                &request(CREATE),
                &Reply::problem(status, &body),
            ));
            let failed = p
                .run(
                    p.client
                        .new_order(&p.op(), account, p.input().replacing(&approved(p))),
                )
                .unwrap_err();
            assert_eq!(failed.kind, FailureKind::Acme);
            let row = post(
                &failed.evidence,
                Purpose::NewOrder,
                status,
                Certainty::Rejected,
            );
            assert_eq!(row.rejection.unwrap().reason, expected);
            assert!(row.rejection.unwrap().acknowledged);
            assert_eq!(failed.creation_action(), CreationAction::Stop);
            // Caller now authorizes another operation under its own grant.
            p.nonce("BA");
            p.queue(
                p.kid(NEW_ORDER, "BA", CREATE, &located(&p.order("pending", "")))
                    .effect(),
            );
            let separate = p
                .run(p.client.new_order(&p.op(), account, p.input()))
                .unwrap();
            assert_ne!(separate.evidence.operation, failed.evidence.operation);
            assert!(separate.value.reference().intent().predecessor().is_none());
        });
    }
}

#[test]
fn uncertainty_cannot_remove_the_hint_or_reuse_it_for_an_overlapping_set() {
    for (code, body) in [
        (
            409,
            r#"{"type":"urn:ietf:params:acme:error:alreadyReplaced","status":400}"#,
        ),
        (
            400,
            r#"{"type":"urn:ietf:params:acme:error:alreadyReplaced"}"#,
        ),
        (409, r#"{"type":"urn:ietf:params:acme:error:malformed"}"#),
        (
            409,
            r#"{"type":"urn:example:parent","subproblems":[{"type":"urn:ietf:params:acme:error:alreadyReplaced"}]}"#,
        ),
        (201, ""),
    ] {
        let effects: &[usize] = if code == 201 { &[3, 5] } else { &[3] };
        renewal(BASE, 5, effects, |p, account| {
            let prior = approved(p);
            p.nonce("Aw");
            let reply = if code == 201 {
                p.order("ready", REPLACES)
            } else {
                body.to_owned()
            };
            let step = if code == 201 {
                p.kid(NEW_ORDER, "Aw", &request(CREATE), &located(&reply))
                    .effect()
                    .disconnect_at(Barrier::AfterHead)
                    .unwrap()
            } else {
                p.kid(
                    NEW_ORDER,
                    "Aw",
                    &request(CREATE),
                    &Reply::problem(code, &reply),
                )
            };
            p.queue(step);
            let failed = p
                .run(
                    p.client
                        .new_order(&p.op(), account, p.input().replacing(&prior)),
                )
                .unwrap_err();
            let row = post(
                &failed.evidence,
                Purpose::NewOrder,
                code,
                Certainty::Unknown,
            );
            assert!(row.rejection.is_none());
            let partial =
                OrderInput::new(DnsNames::parse(["leaf.test"], p.client.limits()).unwrap())
                    .replacing(&prior);
            for input in [p.input(), partial] {
                let denied = p
                    .run(p.client.new_order(&p.op(), account, input))
                    .unwrap_err();
                assert_eq!(
                    (denied.kind, denied.effect),
                    (FailureKind::PolicyDenied, Certainty::Unsent)
                );
                assert!(
                    !denied
                        .evidence
                        .attempts
                        .iter()
                        .any(certwright::AttemptSummary::dispatched)
                );
            }
        });
    }
}
