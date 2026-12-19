//! Design §§3.1, 4.2, 6.2 and 10.1. Change one independently trusted fact at a time.

use std::{net::Ipv4Addr, time::UNIX_EPOCH};

use certwright::{
    DirectoryUrl, ProviderId, Purpose, RecordId, RecordVersion, ResumeError, RoutingPolicy, Scope,
    Target,
};

use super::{Context, FIELDS, object, reference};

#[test]
fn current_index_requires_both_coordinates_even_across_a_backup_restore() {
    let mut context = Context::new();
    assert!(RecordId::new([0; 16]).is_err());
    let original = context.version;
    let id = original.id();
    let other = RecordId::new([1; 16]).unwrap();
    let backup = object(&FIELDS);
    for version in [RecordVersion::new(id, 1), RecordVersion::new(other, 0)] {
        assert_ne!(original, version);
        context.version = version;
        assert_eq!(
            context.restore(&backup).unwrap_err(),
            ResumeError::VersionMismatch
        );
        let current = context
            .project(UNIX_EPOCH, "valid")
            .unwrap()
            .encode()
            .unwrap();
        context.version = original;
        assert_eq!(
            context.restore(&current).unwrap_err(),
            ResumeError::VersionMismatch
        );
    }
}

#[test]
fn every_scope_component_must_match_the_record_reference_and_active_policy() {
    let mut context = Context::new();
    let scope = context.routing.scope().clone();
    let other_directory =
        DirectoryUrl::new("https://CA.example:443/directory?x=%2F", &context.limits).unwrap();
    for other in [
        Scope::new(
            ProviderId::new([7; 16]).unwrap(),
            9,
            scope.directory().clone(),
        ),
        Scope::new(scope.provider(), 10, scope.directory().clone()),
        Scope::new(scope.provider(), 9, other_directory),
    ] {
        context.routing = RoutingPolicy::new(other);
        let trusted = context.trusted.clone();
        assert_eq!(
            context.project(UNIX_EPOCH, "valid").unwrap_err(),
            ResumeError::BindingMismatch,
        );
        context.trusted = reference(&context.routing, trusted.url(), 0xf9);
        assert_eq!(
            context.restore(object(&FIELDS)).unwrap_err(),
            ResumeError::BindingMismatch
        );
        let foreign = context
            .project(UNIX_EPOCH, "valid")
            .unwrap()
            .encode()
            .unwrap();
        context.trusted = trusted;
        assert_eq!(
            context.restore(&foreign).unwrap_err(),
            ResumeError::BindingMismatch
        );
    }
}

#[test]
fn the_original_inventory_fingerprint_and_exact_account_url_are_mandatory() {
    // RFC 8555 §6.4 and design §5.4. Equivalent origins and normalized queries do not suffice.
    let mut context = Context::new();
    let account = context.trusted.url().clone();
    context.trusted = reference(&context.routing, &account, 0xf8);
    assert_eq!(
        context.restore(object(&FIELDS)).unwrap_err(),
        ResumeError::BindingMismatch
    );
    for url in [
        "https://CA.example:443/other?x=%2F&x=%2f",
        "https://ca.example:443/account%41?x=%2F&x=%2f",
        "https://CA.example/account%41?x=%2F&x=%2f",
        "https://CA.example:443/accountA?x=%2F&x=%2f",
        "https://CA.example:443/account%41?x=%2f&x=%2F",
        "https://CA.example:443/account%41?x=%2F",
    ] {
        let changed = Target::parse(url, &context.limits).unwrap();
        assert!(account.same_origin(&changed));
        context.trusted = reference(&context.routing, &changed, 0xf9);
        assert_eq!(
            context.restore(object(&FIELDS)).unwrap_err(),
            ResumeError::BindingMismatch
        );
    }
}

#[test]
fn registration_or_update_permissions_cannot_replace_the_read_or_listing_route() {
    // Design §§4.2 and 6.2. Exercise secondary origins in both directions.
    let mut context = Context::new();
    let account = Target::parse("https://accounts.example/entry?", &context.limits).unwrap();
    let orders = Target::parse("https://pages.example?x=%2f&x=%2F", &context.limits).unwrap();
    let base = context
        .routing
        .clone()
        .with_origin(Purpose::NewAccount, &account)
        .unwrap()
        .with_origin(Purpose::UpdateContacts, &account)
        .unwrap()
        .with_origin(Purpose::ReadAccount, &orders)
        .unwrap();
    let read = base
        .clone()
        .with_origin(Purpose::ReadAccount, &account)
        .unwrap();
    let listing = base.with_origin(Purpose::ListOrders, &orders).unwrap();
    context.routing = read
        .clone()
        .with_origin(Purpose::ListOrders, &orders)
        .unwrap();
    context.trusted = reference(&context.routing, &account, 0xf9);
    context.orders = Some(orders);
    let saved = context
        .project(UNIX_EPOCH, "valid")
        .unwrap()
        .encode()
        .unwrap();
    let restored = context.restore(&saved).unwrap();
    assert_eq!(restored.reference().url(), &account);
    assert_eq!(restored.orders(), context.orders.as_ref());
    for policy in [listing, read] {
        context.routing = policy;
        assert_eq!(
            context.restore(&saved).unwrap_err(),
            ResumeError::PolicyDenied
        );
        assert_eq!(
            context.project(UNIX_EPOCH, "valid").unwrap_err(),
            ResumeError::PolicyDenied,
        );
    }
    context.orders = None;
    assert!(context.project(UNIX_EPOCH, "valid").is_ok());
}

#[test]
fn loopback_pins_are_local_to_each_purpose_including_the_directory() {
    // RFC 6761 §6.3 and design §4.2. These are local decisions with no socket or resolver.
    let mut context = Context::new();
    let directory = DirectoryUrl::new("https://localhost/d", &context.limits).unwrap();
    let scope = Scope::new(context.routing.scope().provider(), 9, directory.clone());
    let account = Target::parse("https://localhost/a", &context.limits).unwrap();
    let orders = Target::parse("https://localhost/o", &context.limits).unwrap();
    let pin = Ipv4Addr::LOCALHOST.into();
    context.routing = RoutingPolicy::new(scope)
        .with_address(Purpose::ReadAccount, &account, pin)
        .unwrap()
        .with_address(Purpose::ListOrders, &orders, pin)
        .unwrap();
    context.trusted = reference(&context.routing, &account, 0xf9);
    context.orders = Some(orders);
    let unpinned = context.routing.clone();
    assert_eq!(
        context.project(UNIX_EPOCH, "valid").unwrap_err(),
        ResumeError::PolicyDenied
    );
    context.routing = context
        .routing
        .with_address(Purpose::Directory, directory.target(), pin)
        .unwrap();
    let encoded = context
        .project(UNIX_EPOCH, "valid")
        .unwrap()
        .encode()
        .unwrap();
    assert!(context.restore(&encoded).is_ok());
    context.routing = unpinned;
    assert_eq!(
        context.restore(&encoded).unwrap_err(),
        ResumeError::PolicyDenied
    );
}
