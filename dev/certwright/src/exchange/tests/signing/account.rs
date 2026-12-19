//! Account evidence from the original JWK request. Design §§6.2 and 10.1.

use std::sync::atomic::Ordering::SeqCst;

use crate::{
    AccountClaim, AccountReference, Certainty, CorrelationToken, ExternalAssociation, FailureKind,
    KeyFingerprint, OperationContext, OperationId, ProvisionalAccountLocation, RoutingPolicy,
    Scope, Stage, Target,
};

use super::{Access, CORRELATION, Log, Mark, OPERATION, Reply, SECOND, drive, journal_id, setup};

const LOCATION: &[(&str, &[u8])] = &[("Location", b"/account/%61?ref=%2F")];

#[test]
fn an_unusable_success_only_preserves_the_original_account_comparison() {
    // RFC 8555 §§7.3 and 7.3.1. A lookup never creates an account.
    for (lookup, status, keep) in [
        (false, 200, true),
        (false, 201, true),
        (true, 200, true),
        (true, 201, false),
        (false, 302, false),
        (false, 400, false),
        (true, 403, false),
        (false, 503, false),
    ] {
        let log = Log {
            external_role: lookup.then_some(Ok(crate::AccountRole::Pending)),
            ..Log::default()
        };
        let h = setup(
            log,
            vec![
                Reply::head(200, Some("AA")),
                Reply {
                    status,
                    extra: LOCATION,
                    bytes: b"{",
                    ..Reply::success("AA", None)
                },
            ],
        );
        let outcome = if lookup {
            drive(h.submit(
                1,
                2,
                Access::Lookup {
                    payload: br#"{"onlyReturnExisting":true}"#,
                },
            ))
        } else {
            h.register(1, 2)
        };
        let failure = outcome.unwrap_err();
        assert_eq!(
            failure.effect,
            if lookup {
                Certainty::NotApplicable
            } else {
                Certainty::Unknown
            }
        );
        assert!(!format!("{failure:?} {:?}", failure.evidence).contains("%61"));
        let evidence = &failure.evidence;
        assert_eq!(evidence.provisional_account.is_some(), keep);
        if let Some(partial) = &evidence.provisional_account {
            assert_eq!(partial.claim(), &h.claim);
            assert_eq!(partial.scope(), h.client.scope());
            assert_eq!(partial.operation(), evidence.operation);
            assert_eq!(partial.journal(), journal_id());
            assert_eq!(Some(partial.attempt()), evidence.decisive);
            assert_eq!(partial.as_str(), "https://ca.example/account/%61?ref=%2F");
            let restored = ProvisionalAccountLocation::restore(
                &h.client.routing,
                partial.claim(),
                partial.operation(),
                partial.journal(),
                partial.attempt(),
                partial.as_str(),
                h.client.limits(),
            )
            .unwrap();
            assert_eq!(restored.as_str(), partial.as_str());
            assert_eq!(restored.claim(), partial.claim());
        }
        assert_eq!(h.log.count(Mark::Write), 1);
    }
}

#[test]
fn nonce_or_refused_locations_cannot_become_account_comparisons() {
    for replies in [
        vec![Reply {
            extra: LOCATION,
            ..Reply::head(500, None)
        }],
        vec![
            Reply::head(200, Some("AA")),
            Reply {
                bytes: b"{",
                extra: &[("Location", b"https://unapproved.example/account")],
                ..Reply::success("AA", None)
            },
        ],
        vec![
            Reply::head(200, Some("AA")),
            Reply {
                bytes: b"{",
                extra: &[("Location", b"/a"), ("Location", b"/a")],
                ..Reply::success("AA", None)
            },
        ],
    ] {
        let h = setup(Log::default(), replies);
        assert!(
            h.register(1, 2)
                .unwrap_err()
                .evidence
                .provisional_account
                .is_none()
        );
    }
}

#[test]
fn the_local_refresh_reference_checks_scope_before_the_signer_and_never_admits() {
    let h = setup(Log::default(), vec![]);
    let op = OperationContext {
        scope: h.client.scope(),
        operation: OperationId::new([2; 16]).unwrap(),
        correlation: &CorrelationToken::new(CORRELATION).unwrap(),
        deadline: h.client.deadline_after(OPERATION).unwrap(),
        cancellation: h.log.control.as_ref(),
        attempt_limit: 1,
        commit_timeout: SECOND,
    };
    let limits = h.client.limits();
    let target = Target::parse("https://ca.example/account/%61?ref=%2F", limits).unwrap();
    let next = Scope::new(
        op.scope.provider(),
        op.scope.generation() + 1,
        op.scope.directory().clone(),
    );
    let saved =
        AccountReference::from_trusted(&RoutingPolicy::new(next), &h.claim, &target, limits)
            .unwrap();
    let mismatch = h.client.resume_account(&op, &h.key, &saved).unwrap_err();
    assert_eq!(mismatch.kind, FailureKind::BindingMismatch);
    assert_eq!(mismatch.stage, Stage::Local);
    assert_eq!(mismatch.effect, Certainty::NotApplicable);
    assert!(mismatch.evidence.attempts.is_empty());
    assert_eq!(h.log.public.load(SeqCst), 0);
    let wrong = AccountClaim::new(
        h.claim.registry(),
        op.scope,
        h.claim.account(),
        KeyFingerprint::from_v1([1; 32]),
    );
    let saved = AccountReference::from_trusted(&h.client.routing, &wrong, &target, limits).unwrap();
    let conflict = h.client.resume_account(&op, &h.key, &saved).unwrap_err();
    assert_eq!(conflict.kind, FailureKind::KeyConflict);
    let saved =
        AccountReference::from_trusted(&h.client.routing, &h.claim, &target, limits).unwrap();
    assert_eq!(saved.association(), ExternalAssociation::Unproven);
    let saved = saved.with_verified_external_association();
    let observed = h.client.resume_account(&op, &h.key, &saved).unwrap();
    assert!(observed.evidence.attempts.is_empty());
    assert_eq!(h.log.public.load(SeqCst), 2);
    let restored = observed.value.reference();
    assert_eq!(restored.url(), &target);
    assert_eq!(restored.claim(), &h.claim);
    assert_eq!(restored.association(), ExternalAssociation::Attested);
    assert!(h.log.marks.lock().unwrap().is_empty());
    assert!(!format!("{observed:?} {saved:?} {restored:?}").contains("%61"));
}

// Design §§4.3 and 10.1. The original directory may exceed a stricter local profile.
#[test]
fn local_restoration_checks_the_active_directory_length_before_the_signer() {
    for delta in [0, 1] {
        let mut h = setup(Log::default(), vec![]);
        let limits = h.client.limits();
        let url = Target::parse("https://ca.example/id", limits).unwrap();
        let saved =
            AccountReference::from_trusted(&h.client.routing, &h.claim, &url, limits).unwrap();
        let size = h.client.scope().directory().target().as_str().len();
        h.client.limits = limits
            .clone()
            .with_directory_url_bytes(size - delta)
            .unwrap();
        let tag = CorrelationToken::new(CORRELATION).unwrap();
        let op = super::lifecycle::op(&h, &tag, 1);
        let result = h.client.resume_account(&op, &h.key, &saved);
        if delta == 0 {
            assert!(result.unwrap().evidence.attempts.is_empty());
            assert_eq!(h.log.public.load(SeqCst), 1);
        } else {
            let mismatch = result.unwrap_err();
            assert_eq!(mismatch.kind, FailureKind::PolicyDenied);
            assert_eq!(mismatch.stage, Stage::Local);
            assert_eq!(mismatch.effect, Certainty::NotApplicable);
            assert!(mismatch.evidence.attempts.is_empty());
            assert_eq!(h.log.public.load(SeqCst), 0);
        }
        assert!(h.log.marks.lock().unwrap().is_empty());
    }
}
