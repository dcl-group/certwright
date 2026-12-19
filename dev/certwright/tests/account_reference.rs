//! Public recovery references (RFC 8555 §7.3 and design sections 6.2 and 10.1).
#![cfg(test)]

use std::time::Duration;

use certwright::{
    AccountClaim, AccountId, AccountReference, AttemptId, DirectoryUrl, ExternalAssociation,
    FailureKind, JournalId, KeyFingerprint, Limits, OperationId, ProviderId,
    ProvisionalAccountLocation, RegistryId, RoutingPolicy, Scope, Target,
};

#[test]
fn restored_account_evidence_stays_bound_to_the_claim_route_and_store() {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, second).unwrap();
    let scope = Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        1,
        DirectoryUrl::new("https://ca.example/directory", &limits).unwrap(),
    );
    let claim = AccountClaim::new(
        RegistryId::new([2; 16]).unwrap(),
        &scope,
        AccountId::new([3; 16]).unwrap(),
        KeyFingerprint::from_v1([4; 32]),
    );
    let routing = RoutingPolicy::new(scope.clone());
    let url = Target::parse("https://ca.example/private-MARKER/%61?ref=%2F", &limits).unwrap();
    let saved = AccountReference::from_trusted(&routing, &claim, &url, &limits).unwrap();
    assert_eq!(saved.url(), &url);
    assert_eq!(saved.scope(), &scope);
    assert_eq!(saved.claim(), &claim);
    assert_eq!(saved.association(), ExternalAssociation::Unproven);
    let operation = OperationId::new([5; 16]).unwrap();
    let journal = JournalId::new([6; 16]).unwrap();
    let attempt = AttemptId::new([7; 16]).unwrap();
    let restore = |policy, issuer, address| {
        ProvisionalAccountLocation::restore(
            policy, &claim, operation, issuer, attempt, address, &limits,
        )
    };
    let observed = restore(&routing, journal, url.as_str()).unwrap();
    assert_eq!(observed.as_str(), url.as_str());
    assert_eq!(observed.operation(), operation);
    assert_eq!(observed.attempt(), attempt);
    assert_eq!(observed.journal(), journal);
    assert!(!format!("{saved:?} {observed:?}").contains("MARKER"));
    assert_eq!(
        restore(&routing, JournalId::new([2; 16]).unwrap(), url.as_str()).unwrap_err(),
        FailureKind::BindingMismatch
    );
    let other = RoutingPolicy::new(Scope::new(
        ProviderId::new([8; 16]).unwrap(),
        1,
        scope.directory().clone(),
    ));
    assert_eq!(
        AccountReference::from_trusted(&other, &claim, &url, &limits).unwrap_err(),
        FailureKind::KeyConflict
    );
    assert_eq!(
        restore(&other, journal, url.as_str()).unwrap_err(),
        FailureKind::KeyConflict
    );
    assert_eq!(
        restore(&routing, journal, "https://other.example/id").unwrap_err(),
        FailureKind::PolicyDenied
    );
    let short = limits.clone().with_url_bytes(20).unwrap();
    assert_eq!(
        AccountReference::from_trusted(&routing, &claim, &url, &short).unwrap_err(),
        FailureKind::PolicyDenied
    );
}
