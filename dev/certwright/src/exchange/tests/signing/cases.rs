//! Replay and debit controls in RFC 8555 sections 6.5 and 7.2 and design sections 4.1 and 5.2.

use std::{
    pin::pin,
    sync::{Arc, atomic::Ordering::SeqCst},
};

use crate::{
    Certainty, EabHandle, FailureKind, Method, NonceStatus, Receipt, Rejection, ReleaseKind, Stage,
    Target, VolatileObserver,
};

use super::{
    Access, Log, Mark, Reply, SECOND, drive, registration, registration_with_eab, scenario, setup,
};

use Mark::{
    Admit, Allocate, Body, Close, Debit, Head, Mac, Reject, Release, Reserve, Settle, Sign, Verify,
};

fn fresh() -> Reply {
    Reply::head(200, Some("AA"))
}

#[test]
fn the_durable_retry_uses_the_error_nonce_after_release_and_new_admission() {
    let h = setup(
        Log::default(),
        vec![
            fresh(),
            Reply::rejection("AA", Some("AQ")),
            Reply::success("AQ", None),
        ],
    );
    let result = h.register(1, 3).unwrap();
    let events = h.log.marks.lock().unwrap();
    assert_eq!(
        *events,
        [
            Allocate,
            Reserve,
            Admit,
            Allocate,
            Admit,
            Debit,
            Head,
            Settle,
            Sign,
            Verify,
            Debit,
            Mark::Write,
            Head,
            Body,
            Reject,
            Settle,
            Release,
            Allocate,
            Reserve,
            Admit,
            Sign,
            Verify,
            Debit,
            Mark::Write,
            Head,
            Body,
            Settle,
            Release
        ]
    );
    let [first, child, second] = result.evidence.attempts.as_slice() else {
        panic!("expected three attempts");
    };
    assert_eq!(first.effect, Certainty::Rejected);
    assert_eq!(first.rejection.unwrap().reason, Rejection::BadNonce);
    assert!(first.rejection.unwrap().acknowledged && first.settled);
    assert!(
        first
            .problem
            .as_ref()
            .is_some_and(|p| p.problem_type() == "urn:ietf:params:acme:error:badNonce")
    );
    assert!(child.problem.is_none() && second.problem.is_none());
    assert_eq!(child.parent, Some(first.id));
    assert_eq!(child.method, Method::Head);
    assert!(child.pin.is_none());
    assert_eq!(second.retry_of, Some(first.id));
    assert_eq!(second.effect, Certainty::Confirmed);
    assert_eq!(result.evidence.decisive, Some(second.id));
    assert_ne!(
        first.pin.as_ref().unwrap().id,
        second.pin.as_ref().unwrap().id
    );
    for a in [first, second] {
        assert_eq!(a.pin.as_ref().unwrap().released, Some(ReleaseKind::Settled));
    }
}

#[test]
fn two_credits_leave_no_post_signature_or_reusable_value_after_fallback() {
    for head in [
        Reply::head(405, Some("BA")),
        Reply::head(501, None),
        Reply::head(200, None),
        Reply::head(204, Some("A")),
    ] {
        let h = setup(
            Log::default(),
            vec![
                head,
                Reply::get(Some("AA")),
                fresh(),
                Reply::success("AA", None),
            ],
        );
        let failure = h.register(1, 2).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::BudgetExhausted, Certainty::Unsent)
        );
        assert_eq!(failure.evidence.attempts.len(), 3);
        assert_eq!(h.log.count(Debit), 2);
        assert_eq!(h.log.count(Sign), 0);
        assert_eq!(h.log.count(Release), 1);
        assert_eq!(h.log.count(Close), 1);
        h.register(2, 2).unwrap();
        assert_eq!(h.log.count(Debit), 4);
        assert_eq!(h.log.count(Sign), 1);
    }
}

#[test]
fn missing_no_store_is_diagnostic_and_duplicate_fields_allow_one_fallback() {
    let head = Reply {
        stored: true,
        extra: &[("Replay-Nonce", b"AQ")],
        ..fresh()
    };
    let get = Reply {
        stored: true,
        ..Reply::get(Some("Ag"))
    };
    let h = setup(
        Log::default(),
        vec![
            head,
            get,
            Reply::success("Ag", Some("Aw")),
            Reply::success("Aw", None),
        ],
    );
    let result = h.register(1, 3).unwrap();
    let [_, head, get] = result.evidence.attempts.as_slice() else {
        panic!("missing attempt");
    };
    for (a, status) in [(head, NonceStatus::Multiple), (get, NonceStatus::Valid)] {
        let Some(Receipt::Headers(metadata)) = a.metadata.as_ref() else {
            panic!("missing head");
        };
        assert_eq!(metadata.nonce_status(), status);
        assert!(!metadata.no_store());
    }
    let cached = h.register(2, 1).unwrap();
    assert_eq!(cached.evidence.attempts.len(), 1);
    assert_eq!(h.log.count(Debit), 4);
}

// Design §5.2. The retry must own the replacement during accounting and pin cleanup.
#[test]
fn the_replacement_is_exclusive_before_settlement_and_dropped_with_the_owner() {
    use crate::nonce::{self, Partition};

    let h = setup(
        Log {
            pause_after: Some(Reject),
            ..Log::default()
        },
        vec![fresh(), Reply::rejection("AA", Some("AQ"))],
    );
    let compete = || {
        let partition = Partition::Pending(h.claim.fingerprint());
        let revision = h.directory.endpoint_revision();
        let mut other = h.client.nonces.begin(revision, partition).unwrap();
        let value = nonce::parse([b"AQ".as_slice()].into_iter(), h.client.limits())
            .1
            .unwrap();
        other.reserve(value, std::time::Duration::ZERO, std::time::Duration::ZERO)
    };
    {
        let mut future = pin!(h.submit(
            1,
            3,
            Access::Register {
                external: None,
                encode: &registration,
            }
        ));
        assert!(super::super::poll(future.as_mut()).is_pending());
        assert_eq!(h.log.count(Reject), 1);
        assert_eq!(h.log.count(Settle), 2);
        assert_eq!(h.log.count(Release), 0);
        assert_eq!(compete(), Err(FailureKind::InvalidResponse));
    }
    assert_eq!(h.log.count(Sign), 1);
    assert_eq!(h.log.count(Release), 0);
    // Dropping a future clears the in-memory exclusion and never returns a checkout to the cache.
    assert_eq!(compete(), Ok(()));
}

// RFC 8555 §6.5 and design §§4.3, 5.2. A replacement has its own reservation. It cannot
// evict a reusable grant, even when every partition belongs to another pending account.
#[test]
fn retry_preserves_all_sixty_four_cached_nonces() {
    use crate::{
        KeyFingerprint,
        nonce::{self, Partition},
    };
    use base64ct::{Base64UrlUnpadded, Encoding};
    use std::time::Duration;

    let h = setup(
        Log::default(),
        vec![
            fresh(),
            Reply::rejection("AA", Some("AQ")),
            Reply::success("AQ", None),
        ],
    );
    let limits = h.client.limits();
    assert_eq!((limits.partition_nonces(), limits.cached_nonces()), (8, 64));
    let revision = h.directory.endpoint_revision();
    let now = Duration::ZERO;
    let partition = |n| Partition::Pending(KeyFingerprint::from_v1([n; 32]));
    let values: Vec<_> = (32..96)
        .map(|v| {
            let mut out = [0; 2];
            Base64UrlUnpadded::encode(&[v], &mut out).unwrap();
            out
        })
        .collect();
    let (partitions, []) = values.as_chunks::<8>() else {
        panic!("expected full partitions");
    };
    assert_eq!(partitions.len(), 8);
    for (n, chunk) in (16..24).zip(partitions) {
        let session = h.client.nonces.begin(revision, partition(n)).unwrap();
        for item in chunk {
            let grant = nonce::parse([item.as_slice()].into_iter(), limits)
                .1
                .unwrap();
            session.cache(grant, now, now).unwrap();
        }
    }

    let result = h.register(1, 3).unwrap();
    let [first, child, retry] = result.evidence.attempts.as_slice() else {
        panic!("expected one acquisition and two signed attempts");
    };
    assert_eq!(child.method, Method::Head);
    assert_eq!(child.parent, Some(first.id));
    assert_eq!(first.effect, Certainty::Rejected);
    assert!(first.rejection.unwrap().acknowledged && first.settled);
    assert_eq!(retry.retry_of, Some(first.id));
    assert_eq!(retry.effect, Certainty::Confirmed);
    assert_eq!(h.log.count(Sign), 2);
    assert_eq!(h.log.count(Debit), 3);
    assert_eq!(h.log.count(Reject), 1);
    assert_eq!(h.log.count(Release), 2);

    for (n, chunk) in (16..24).zip(partitions) {
        for expected in chunk.iter().rev() {
            let mut session = h.client.nonces.begin(revision, partition(n)).unwrap();
            assert!(session.checkout(now).unwrap());
            assert!(session.current(now).unwrap() == expected.as_slice());
        }
        let mut empty = h.client.nonces.begin(revision, partition(n)).unwrap();
        assert!(!empty.checkout(now).unwrap());
    }
    let pending = Partition::Pending(h.claim.fingerprint());
    let mut own = h.client.nonces.begin(revision, pending).unwrap();
    assert!(!own.checkout(now).unwrap());
}

#[test]
fn local_capacity_failure_does_not_hide_the_rejection_or_trigger_a_fetch() {
    use crate::nonce::{self, Partition};
    use base64ct::{Base64UrlUnpadded, Encoding};
    use std::time::Duration;

    let h = setup(
        Log::default(),
        vec![fresh(), Reply::rejection("AA", Some("AQ"))],
    );
    let revision = h.directory.endpoint_revision();
    let mut held = Vec::new();
    for index in 0_u16..1023 {
        let partition = Partition::Pending(h.claim.fingerprint());
        let mut other = h.client.nonces.begin(revision, partition).unwrap();
        let mut bytes = [0; 3];
        let text = Base64UrlUnpadded::encode(&index.to_be_bytes(), &mut bytes).unwrap();
        let value = nonce::parse([text.as_bytes()].into_iter(), h.client.limits())
            .1
            .unwrap();
        other
            .reserve(value, Duration::ZERO, Duration::ZERO)
            .unwrap();
        held.push(other);
    }
    let failure = h.register(1, 4).unwrap_err();
    assert_eq!(failure.effect, Certainty::Rejected);
    assert_eq!(failure.kind, FailureKind::BudgetExhausted);
    assert!(failure.problem.is_some());
    assert_eq!(h.log.count(Release), 1);
    assert_eq!(h.log.count(Sign), 1);
    assert_eq!(h.log.count(Debit), 2);
}

#[test]
fn a_rejection_alone_never_creates_a_retry_or_substitute_fetch() {
    for replacement in [None, Some("A"), Some("AA"), Some("AB")] {
        let h = setup(
            Log::default(),
            vec![fresh(), Reply::rejection("AA", replacement)],
        );
        let failure = h.register(1, 8).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect),
            (FailureKind::Acme, Certainty::Rejected)
        );
        assert_eq!(h.log.count(Sign), 1);
        assert_eq!(h.log.count(Reject), 1);
        assert_eq!(h.log.count(Release), 1);
    }
    let h = setup(
        Log::default(),
        vec![
            fresh(),
            Reply::rejection("AA", Some("AQ")),
            Reply::rejection("AQ", Some("AA")),
        ],
    );
    let failure = h.register(1, 8).unwrap_err();
    assert_eq!(failure.effect, Certainty::Rejected);
    assert_eq!(h.log.count(Sign), 2);
}

#[test]
fn an_ephemeral_journal_stops_on_the_first_definitive_rejection() {
    let h = scenario(
        Log::default(),
        vec![fresh(), Reply::rejection("AA", Some("AQ"))],
        |_, registry| VolatileObserver::for_account(registry).unwrap(),
    );
    let failure = h.register(1, 8).unwrap_err();
    assert_eq!(failure.effect, Certainty::Rejected);
    assert!(
        failure
            .evidence
            .decisive_attempt()
            .unwrap()
            .rejection
            .unwrap()
            .acknowledged
    );
    assert_eq!(h.log.count(Sign), 1);
    assert_eq!(h.log.count(Release), 1);
}

#[test]
fn an_interrupted_nonce_problem_blocks_the_scope_without_inventing_a_hold() {
    // RFC 8555 §6.6 and design §10.2. A 403 can hide a body-only rate limit.
    for lost in [false, true] {
        let h = scenario(
            Log::default(),
            vec![
                Reply::head(405, None),
                Reply {
                    status: 403,
                    bytes: br#"{"type":"urn:other"}"#,
                    lost,
                    ..Reply::get(None)
                },
                fresh(),
                Reply::success("AA", None),
            ],
            |_, registry| VolatileObserver::for_account(registry).unwrap(),
        );
        let failure = h.register(1, 3).unwrap_err();
        assert_eq!(failure.effect, Certainty::Unsent);
        assert_eq!(failure.problem.is_none(), lost);
        let [parent, head, get] = failure.evidence.attempts.as_slice() else {
            panic!("expected exactly two child attempts")
        };
        assert!(!parent.dispatched());
        assert!(head.dispatched() && head.settled && get.dispatched() && get.settled);
        assert!(get.headers_recorded && !get.body_limit_recorded);
        assert_eq!(get.body_bytes.is_none(), lost);
        assert_eq!(h.log.count(Sign), 0);
        assert_eq!(h.log.count(Body), 1);
        assert_eq!(h.log.count(Release), 1);
        if lost {
            assert_eq!(failure.kind, FailureKind::Transport);
            assert_eq!(
                h.register(2, 2).unwrap_err().kind,
                FailureKind::PolicyDenied
            );
            assert_eq!(h.log.count(Sign), 0);
            assert_eq!(h.log.count(Body), 1);
        } else {
            assert_eq!(failure.kind, FailureKind::Acme);
            h.register(2, 2).unwrap();
        }
    }
}

#[test]
fn a_warm_nonce_never_replaces_the_sixth_rejection() {
    let mut replies = vec![fresh()];
    for (prior, next) in [
        ("AA", "AQ"),
        ("AQ", "Ag"),
        ("Ag", "Aw"),
        ("Aw", "BA"),
        ("BA", "BQ"),
        ("BQ", "Bg"),
    ] {
        replies.push(Reply::rejection(prior, Some(next)));
    }
    let h = setup(Log::default(), replies);
    let failure = h.register(1, u32::MAX).unwrap_err();
    assert_eq!(failure.effect, Certainty::Rejected);
    assert_eq!(h.log.count(Sign), 6);
    assert_eq!(h.log.count(Reject), 6);
    assert_eq!(h.log.count(Release), 6);
    assert_eq!(h.log.count(Debit), 7);
}

#[test]
fn lookup_has_no_side_effect_even_on_a_fresh_unclassified_key() {
    let h = setup(Log::default(), vec![]);
    let failure = drive(h.submit(
        1,
        2,
        Access::Lookup {
            payload: br#"{"onlyReturnExisting":true}"#,
        },
    ))
    .unwrap_err();
    assert_eq!(failure.kind, FailureKind::KeyConflict);
    assert!(failure.evidence.attempts.is_empty());
    assert_eq!(h.log.public.load(SeqCst), 0);
    assert_eq!(h.log.count(Reserve), 0);
}

#[test]
fn bound_access_rechecks_the_exact_registered_account_and_uses_a_separate_partition() {
    let h = setup(
        Log::default(),
        vec![
            fresh(),
            Reply::success("AA", Some("AQ")),
            Reply::head(204, Some("Ag")),
            Reply::success("Ag", None),
        ],
    );
    h.register(1, 2).unwrap();
    let target = |s| Target::parse(s, h.client.limits()).unwrap();
    let kid = target("https://ca.example/id");
    h.registry
        .isolated
        .record_confirmation(h.client.scope(), &h.claim, &kid)
        .unwrap();
    let previous = h.log.public.load(SeqCst);
    let other = target("https://ca.example/elsewhere");
    let wrong = drive(h.submit(
        2,
        2,
        Access::Account {
            kid: &other,
            payload: b"{}",
        },
    ))
    .unwrap_err();
    assert_eq!(wrong.kind, FailureKind::KeyConflict);
    assert_eq!(h.log.public.load(SeqCst), previous);
    drive(h.submit(
        3,
        2,
        Access::Account {
            kid: &kid,
            payload: b"{}",
        },
    ))
    .unwrap();
    assert_eq!(h.log.count(Sign), 2);
    assert_eq!(h.log.count(Reserve), 1);
    assert_eq!(h.log.count(Debit), 4);
}

// Design sections 2.1, 5.3 and 6.3. A capability check can inspect a secret handle.
#[test]
fn an_unrelated_claim_stops_before_even_probing_the_matching_local_credential() {
    use crate::{AccountClaim, DirectoryUrl, ProviderId, RegistryId, Scope};

    for selection in 0..3 {
        let mut h = setup(Log::default(), vec![]);
        let scope = h.client.scope();
        let credential = EabHandle::new(
            scope.clone(),
            h.directory.data().new_account().clone(),
            h.claim.fingerprint(),
            "synthetic-id",
            Arc::new(()),
            32,
            h.client.limits(),
        )
        .unwrap();
        let mut provider = scope.provider();
        let mut directory = scope.directory().clone();
        let mut registry = h.claim.registry();
        let expected = match selection {
            0 => {
                provider = ProviderId::new([12; 16]).unwrap();
                FailureKind::KeyConflict
            }
            1 => {
                directory =
                    DirectoryUrl::new("https://ca.example/other", h.client.limits()).unwrap();
                FailureKind::KeyConflict
            }
            _ => {
                registry = RegistryId::new([12; 16]).unwrap();
                FailureKind::Registry
            }
        };
        let other = Scope::new(provider, scope.generation(), directory);
        h.claim = AccountClaim::new(registry, &other, h.claim.account(), h.claim.fingerprint());
        let op = h.submit(
            1,
            2,
            Access::Register {
                external: Some(&credential),
                encode: &registration,
            },
        );
        let failure = drive(op).unwrap_err();
        assert_eq!(failure.kind, expected);
        assert!(failure.evidence.attempts.is_empty());
        assert_eq!(h.log.public.load(SeqCst), 0);
        assert_eq!(h.log.capability.load(SeqCst), 0);
        assert!(h.log.marks.lock().unwrap().is_empty());
    }
}

#[test]
fn credential_scope_and_embedded_binding_are_stable_across_retries() {
    let h = setup(
        Log::default(),
        vec![
            fresh(),
            Reply::rejection("AA", Some("AQ")),
            Reply::success("AQ", None),
        ],
    );
    let make = |target| {
        EabHandle::new(
            h.client.scope().clone(),
            target,
            h.claim.fingerprint(),
            "synthetic-id",
            Arc::new(()),
            32,
            h.client.limits(),
        )
        .unwrap()
    };
    let wrong = make(h.directory.data().new_order().clone());
    let failure = drive(h.submit(
        1,
        3,
        Access::Register {
            external: Some(&wrong),
            encode: &registration,
        },
    ))
    .unwrap_err();
    assert_eq!(failure.kind, FailureKind::BindingMismatch);
    assert_eq!(h.log.count(Mac), 0);
    assert_eq!(h.log.capability.load(SeqCst), 0);
    assert_eq!(h.log.count(Admit), 0);
    let handle = make(h.directory.data().new_account().clone());
    drive(h.submit(
        2,
        3,
        Access::Register {
            external: Some(&handle),
            encode: &registration_with_eab,
        },
    ))
    .unwrap();
    assert_eq!(h.log.count(Mac), 1);
    assert!(h.log.capability.load(SeqCst) > 0);
    assert_eq!(h.log.count(Sign), 2);
    assert_eq!(h.log.count(Release), 2);
}

#[test]
fn interrupted_journal_or_inventory_work_never_produces_an_extra_post() {
    for (failure, reason, signatures) in [
        ((Allocate, 1), FailureKind::Observer, 0),
        ((Reserve, 1), FailureKind::Registry, 0),
        ((Admit, 1), FailureKind::Observer, 0),
        ((Allocate, 2), FailureKind::Observer, 0),
        ((Admit, 2), FailureKind::Observer, 0),
        ((Debit, 1), FailureKind::Observer, 0),
        ((Head, 1), FailureKind::Observer, 0),
        ((Settle, 1), FailureKind::Observer, 0),
        ((Sign, 1), FailureKind::Signer, 1),
        ((Verify, 1), FailureKind::Crypto, 1),
        ((Debit, 2), FailureKind::Observer, 1),
        ((Head, 2), FailureKind::Observer, 1),
        ((Reject, 1), FailureKind::Observer, 1),
        ((Settle, 2), FailureKind::Observer, 1),
        ((Release, 1), FailureKind::Registry, 1),
        ((Allocate, 3), FailureKind::Observer, 1),
        ((Reserve, 2), FailureKind::Registry, 1),
        ((Admit, 3), FailureKind::Observer, 1),
    ] {
        let h = setup(
            Log {
                failure: Some(failure),
                ..Log::default()
            },
            vec![fresh(), Reply::rejection("AA", Some("AQ"))],
        );
        let error = h.register(1, 8).unwrap_err();
        assert_eq!(error.kind, reason, "{failure:?}");
        assert_eq!(h.log.count(Sign), signatures);
        assert!(h.log.count(Debit) <= 2);
        if matches!(failure, (Reject, 1) | (Settle | Debit | Head, 2)) {
            assert_eq!(h.log.count(Release), 0);
        }
        if matches!(
            failure,
            (Reject | Release, 1) | (Settle | Reserve, 2) | (Allocate | Admit, 3)
        ) {
            assert_eq!(error.effect, Certainty::Rejected);
        }
    }
}

#[test]
fn a_stop_while_the_signer_is_pending_closes_the_parent_and_discards_the_checkout() {
    let h = setup(
        Log {
            pause_after: Some(Sign),
            ..Log::default()
        },
        vec![fresh()],
    );
    let mut work = pin!(h.submit(
        1,
        2,
        Access::Register {
            external: None,
            encode: &registration
        }
    ));
    assert!(super::super::poll(work.as_mut()).is_pending());
    assert_eq!(h.log.count(Sign), 1);
    h.log.control.cancel();
    let error = drive(work).unwrap_err();
    assert_eq!(
        (error.kind, error.effect),
        (FailureKind::Cancelled, Certainty::Unsent)
    );
    assert_eq!(h.log.count(Close), 1);
    assert_eq!(h.log.count(Release), 1);
    assert_eq!(h.log.count(Debit), 1);
    assert_eq!(h.log.count(Verify), 0);
}

#[test]
fn expired_or_stopped_signature_cannot_dispatch() {
    for (stop, delay, reason) in [
        (
            Some(Sign),
            std::time::Duration::ZERO,
            FailureKind::Cancelled,
        ),
        (None, SECOND, FailureKind::PermitExpired),
    ] {
        let h = setup(
            Log {
                stop,
                signer_delay: delay,
                ..Log::default()
            },
            vec![fresh()],
        );
        let failure = h.register(1, 2).unwrap_err();
        assert_eq!(
            (failure.kind, failure.effect, failure.stage),
            (reason, Certainty::Unsent, Stage::Signed)
        );
        assert_eq!(h.log.count(Debit), 1);
        assert_eq!(h.log.count(Sign), 1);
        assert_eq!(h.log.count(Close), 1);
        assert_eq!(h.log.count(Release), 1);
    }
}

#[test]
fn no_retry_uses_the_nonce_from_an_incomplete_or_unrelated_response() {
    for reply in [
        Reply {
            lost: true,
            ..Reply::rejection("AA", Some("AQ"))
        },
        Reply {
            status: 403,
            ..Reply::rejection("AA", Some("AQ"))
        },
        Reply {
            bytes: br#"{"type":"urn:other"}"#,
            ..Reply::rejection("AA", Some("AQ"))
        },
        Reply {
            bytes: br#"{"type":"urn:ietf:params:acme:error:badNonce","status":403}"#,
            ..Reply::rejection("AA", Some("AQ"))
        },
        Reply {
            extra: &[("transfer-encoding", b"gzip")],
            ..Reply::rejection("AA", Some("AQ"))
        },
    ] {
        let h = setup(Log::default(), vec![fresh(), reply]);
        let failure = h.register(1, 8).unwrap_err();
        assert_eq!(failure.effect, Certainty::Unknown);
        assert_eq!(h.log.count(Sign), 1);
        assert_eq!(h.log.count(Reject), 0);
        assert_eq!(h.log.count(Release), 0);
        let blocked = h.register(2, 8).unwrap_err();
        assert!(matches!(blocked.kind, FailureKind::Deferred(_)));
        assert_eq!(h.log.count(Debit), 2);
    }
}

#[test]
fn uncertain_or_ineligible_acquisitions_do_not_fall_back() {
    for (head, kind) in [
        (Reply::head(429, Some("AA")), FailureKind::RateLimited),
        (Reply::head(503, None), FailureKind::Unavailable),
        (Reply::head(404, None), FailureKind::InvalidResponse),
        (Reply::head(302, Some("AA")), FailureKind::InvalidResponse),
        (
            Reply {
                extra: &[("content-encoding", b"gzip")],
                ..fresh()
            },
            FailureKind::InvalidResponse,
        ),
        (
            Reply {
                extra: &[("content-length", b"2"), ("content-length", b"3")],
                ..fresh()
            },
            FailureKind::InvalidResponse,
        ),
    ] {
        let h = setup(Log::default(), vec![head]);
        let failure = h.register(1, 8).unwrap_err();
        assert_eq!((failure.kind, failure.effect), (kind, Certainty::Unsent));
        assert_eq!(
            failure.evidence.decisive_attempt().unwrap().method,
            Method::Head
        );
        assert_eq!(h.log.count(Debit), 1);
        assert_eq!(h.log.count(Sign), 0);
        assert_eq!(h.log.count(Release), 1);
    }
    for get in [
        Reply::get(None),
        Reply::get(Some("bad=")),
        Reply {
            status: 200,
            ..Reply::get(Some("AA"))
        },
    ] {
        let h = setup(Log::default(), vec![Reply::head(200, None), get]);
        let failure = h.register(1, 8).unwrap_err();
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        assert_eq!(
            failure.evidence.decisive_attempt().unwrap().method,
            Method::Get
        );
        assert_eq!(h.log.count(Debit), 2);
        assert_eq!(h.log.count(Sign), 0);
    }
}

#[test]
fn repeated_allocation_fails_before_debit() {
    let h = setup(
        Log {
            repeat_id: true,
            ..Log::default()
        },
        vec![],
    );
    let failure = h.register(1, 2).unwrap_err();
    assert_eq!(
        (failure.kind, failure.effect),
        (FailureKind::Observer, Certainty::Unsent)
    );
    assert_eq!(h.log.count(Debit), 0);
    assert_eq!(h.log.count(Sign), 0);
}

// Design sections 4.1, 5.2 and 6.1. Publication can change the metadata, the executable map, or both.
#[test]
fn refresh_keeps_eligible_cache_entries_but_a_restored_endpoint_map_stays_cold() {
    const CHANGED: &[u8] = br#"{
        "newNonce":"https://ca.example/new","newAccount":"https://ca.example/account",
        "newOrder":"https://ca.example/order"
    }"#;
    let mut h = setup(
        Log::default(),
        vec![
            fresh(),
            Reply::success("AA", Some("AQ")),
            Reply::success("AQ", Some("Ag")),
            Reply::head(200, Some("Aw")),
            Reply::success("Aw", Some("BA")),
            Reply::head(204, Some("BQ")),
            Reply::success("BQ", None),
        ],
    );
    let lookup = || Access::Lookup {
        payload: br#"{"onlyReturnExisting":true}"#,
    };
    h.register(1, 2).unwrap();
    let first = h.directory.endpoint_revision();
    h.log.control.advance_to(SECOND);
    let next = h.client.install_fixture(super::ENDPOINTS).unwrap();
    assert_eq!(next.endpoint_revision(), first);
    // Registration consent attaches to one observation. Lookup uses the endpoint map.
    assert_eq!(
        h.register(2, 1).unwrap_err().kind,
        FailureKind::BindingMismatch
    );
    let warm = drive(h.submit(3, 1, lookup())).unwrap();
    assert_eq!(warm.evidence.attempts.len(), 1);
    let changed = h.client.install_fixture(CHANGED).unwrap();
    assert_eq!(changed.endpoint_revision(), first + 1);
    let restored = h.client.install_fixture(super::ENDPOINTS).unwrap();
    assert_eq!(restored.endpoint_revision(), first + 2);
    let old = drive(h.submit(4, 2, lookup())).unwrap_err();
    assert_eq!(old.kind, FailureKind::BindingMismatch);
    assert!(old.evidence.attempts.is_empty());
    assert_eq!(h.log.count(Debit), 3);
    h.directory = restored;
    assert_eq!(
        drive(h.submit(5, 2, lookup()))
            .unwrap()
            .evidence
            .attempts
            .len(),
        2
    );
    let expiry = SECOND + h.client.limits().nonce_lifetime();
    h.log.control.advance_to(expiry);
    assert_eq!(
        drive(h.submit(6, 2, lookup()))
            .unwrap()
            .evidence
            .attempts
            .len(),
        2
    );
    assert_eq!(h.log.count(Sign), 4);
    assert_eq!(h.log.count(Debit), 7);
}

#[test]
fn a_concurrent_confirmation_fences_registration_after_a_durable_rejection() {
    for changes in 0..=2 {
        let h = setup(
            Log {
                pause_after: Some(Reject),
                ..Log::default()
            },
            vec![fresh(), Reply::rejection("AA", Some("AQ"))],
        );
        let mut future = pin!(h.submit(
            1,
            4,
            Access::Register {
                external: None,
                encode: &registration,
            }
        ));
        assert!(super::super::poll(future.as_mut()).is_pending());
        assert_eq!(h.log.count(Reject), 1);
        let scope = h.client.scope();
        let other = &h.registry.isolated;
        let account = Target::parse("https://ca.example/id", h.client.limits()).unwrap();
        other
            .record_confirmation(scope, &h.claim, &account)
            .unwrap();
        if changes > 0 {
            other.retire(scope, &h.claim).unwrap();
        }
        if changes > 1 {
            other.purge(scope, &h.claim).unwrap();
        }
        h.log.control.release();
        let failure = drive(future).unwrap_err();
        assert_eq!(failure.kind, FailureKind::KeyConflict);
        assert_eq!(failure.effect, Certainty::Rejected);
        assert_eq!(h.log.count(Sign), 1);
        assert_eq!(h.log.count(Admit), 2);
        assert_eq!(h.log.count(Debit), 2);
        assert_eq!(h.log.count(Reserve), 1);
        // Design §5.5. Fence even the attempt whose reservation was refused.
        assert_eq!(h.log.count(Release), 2);
        let [first, _, next] = failure.evidence.attempts.as_slice() else {
            panic!("expected two parent allocations and one nonce");
        };
        assert_eq!(next.retry_of, Some(first.id));
        assert_eq!(
            first.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Settled)
        );
        assert_eq!(next.pin.as_ref().unwrap().id, None);
        assert_eq!(
            next.pin.as_ref().unwrap().released,
            Some(ReleaseKind::Fenced)
        );
        assert!(!next.dispatched());
    }
}

#[test]
fn observed_success_can_leave_the_mutation_unknown_at_settlement() {
    // Design sections 3.2 and 6.2. A valid snapshot does not necessarily confirm a requested change.
    for expected in [Certainty::Unknown, Certainty::Confirmed] {
        let h = setup(
            Log {
                mutation: Some(expected),
                ..Log::default()
            },
            vec![fresh(), Reply::success("AA", None)],
        );
        let observed = h.register(1, 2).unwrap();
        let decisive = observed.evidence.decisive_attempt().unwrap();
        assert_eq!(decisive.stage, Stage::Validated);
        assert!(decisive.settled);
        assert_eq!(decisive.effect, expected);
        assert_eq!(
            h.log.effects.lock().unwrap().as_slice(),
            [Certainty::NotApplicable, expected]
        );
        assert_eq!(
            h.log.count(Release),
            usize::from(expected == Certainty::Confirmed)
        );
    }
}
