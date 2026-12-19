//! Public restoration inputs from an authenticated host, design §§3.1, 7.1 and 10.1.
#![cfg(test)]

use std::time::Duration;

use certwright::{
    AccountClaim, AccountId, AccountReference, AttemptId, DirectoryUrl, DnsNames, FailureKind,
    JournalId, KeyFingerprint, Limits, ObservationId, OperationId, OrderInput, OrderIntent,
    OrderReference, ProviderId, Purpose, RegistryId, RoutingPolicy, Scope, Target,
};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn routes(generation: u64) -> RoutingPolicy {
    let directory = DirectoryUrl::new("https://ca.example/directory", &limits()).unwrap();
    RoutingPolicy::new(Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        generation,
        directory,
    ))
}

fn intent(
    namespace: u8,
    profile: Option<&str>,
    active: &Limits,
) -> Result<OrderIntent, FailureKind> {
    let routes = routes(1);
    let account = Target::parse("https://ca.example/account/2", &limits()).unwrap();
    let claim = AccountClaim::new(
        RegistryId::new([2; 16]).unwrap(),
        routes.scope(),
        AccountId::new([3; 16]).unwrap(),
        KeyFingerprint::from_v1([4; 32]),
    );
    let parent = AccountReference::from_trusted(&routes, &claim, &account, &limits()).unwrap();
    let creation = ObservationId::new(
        JournalId::new([namespace; 16]).unwrap(),
        AttemptId::new([5; 16]).unwrap(),
    );
    let names = DnsNames::parse(["private.example", "*.private.example"], &limits()).unwrap();
    let input = OrderInput::new(names);
    assert!(input.profile().is_none());
    assert!(!format!("{input:?}").contains("private"));
    OrderIntent::from_trusted(
        &parent,
        OperationId::new([7; 16]).unwrap(),
        creation,
        input.names().clone(),
        profile,
        active,
    )
}

#[test]
fn the_journal_namespace_and_requested_profile_are_part_of_the_evidence() {
    let first = intent(6, Some("Exact"), &limits()).unwrap();
    let second = intent(8, None, &limits()).unwrap();
    assert_eq!(first.creation().attempt(), second.creation().attempt());
    assert_ne!(first.creation(), second.creation());
    assert_eq!(first.requested_profile(), Some("Exact"));
    assert_eq!(first.names().len(), 2);
    assert_eq!(first.operation().as_bytes(), &[7; 16]);
    assert!(matches!(
        intent(2, None, &limits()),
        Err(FailureKind::BindingMismatch)
    ));
    for bad in ["", "\u{7f}", "\u{85}", &"a".repeat(257)] {
        assert!(matches!(
            intent(6, Some(bad), &limits()),
            Err(FailureKind::InvalidInput)
        ));
    }
    assert!(intent(6, None, &limits().with_identifiers(1).unwrap()).is_err());
}

#[test]
fn provisional_read_checks_exact_target_and_current_purpose() {
    let target = Target::parse("https://other.example/Order/%61?private=%2f", &limits()).unwrap();
    let restore = |grant, generation, caps: &Limits| {
        let routes = routes(generation).with_origin(grant, &target).unwrap();
        OrderReference::from_trusted(
            intent(6, Some("Exact"), &limits()).unwrap(),
            &target,
            &routes,
            caps,
        )
    };
    let reference = restore(Purpose::ReadOrder, 1, &limits()).unwrap();
    assert_eq!(reference.url(), &target);
    assert_eq!(reference.intent().account().scope(), routes(1).scope());
    let debug = format!("{reference:#?} {:?}", reference.intent());
    assert!(!debug.contains("private") && !debug.contains("Exact"));
    assert_eq!(
        restore(Purpose::NewOrder, 1, &limits()).unwrap_err(),
        FailureKind::PolicyDenied
    );
    assert_eq!(
        restore(Purpose::ReadOrder, 2, &limits()).unwrap_err(),
        FailureKind::BindingMismatch
    );
    let small = limits().with_profile_name_bytes(4).unwrap();
    assert_eq!(
        restore(Purpose::ReadOrder, 1, &small).unwrap_err(),
        FailureKind::InvalidInput
    );
}
