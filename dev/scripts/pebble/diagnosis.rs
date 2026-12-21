//! RFC 8555 §§6.3, 6.7, 7.1.3–7.1.6, 7.5 and 8.4. The order fails before
//! the caller refreshes either name. Separate HTTP accounting from per-name policy.

use std::collections::BTreeSet;

use certwright::{
    AuthorizationStatus, ChallengeStatus, OrderSnapshot, OrderStatus, Purpose,
    ValidationProblemKind,
};

use super::{Active, Case, Context, dns, materials, poll_order, propagate};

pub(super) async fn order_first(
    c: &Context,
    account: &Active<'_>,
    order: OrderSnapshot,
    case: Case,
) {
    // Both names are pending and share an owner. Request validation only for the wildcard.
    let pending = materials(c, account, &order, case).await;
    assert_eq!(pending.len(), 2);
    let chosen = pending
        .into_iter()
        .find(|m| {
            m.challenge()
                .authorization_observation()
                .name()
                .is_wildcard()
        })
        .unwrap();
    let expected = chosen.challenge().authorization_observation().clone();
    let (owner, mut approvals) = propagate(vec![chosen], true);
    let before = dns::count(&owner);
    let approval = approvals.pop().unwrap();
    c.check(
        c.client.acknowledge(&c.op(), account, approval).await,
        Purpose::Acknowledge,
    );
    let current = poll_order(c, account, order, OrderStatus::Invalid).await;
    assert!(current.ready().is_none() && current.certificate().is_none());
    let queries = dns::count(&owner).checked_sub(before).unwrap();
    assert!(queries > 0);
    dns::clear(&owner);

    // Look up each member by URL, independent of order or challenge array positions.
    // A repeat observation of the same failure costs a read, not another name debit.
    let members = current.authorizations();
    let repeated = members.iter().find(|m| m.url() == expected.url()).unwrap();
    let mut failed = BTreeSet::new();
    let mut pending = 0_usize;
    let mut reads = BTreeSet::new();
    for member in members.iter().chain([repeated]) {
        let facts = c
            .check(
                c.client
                    .inspect_authorization(&c.op(), account, member)
                    .await,
                Purpose::ReadAuthorization,
            )
            .0;
        assert!(reads.insert(facts.observed_by()));
        assert_eq!(facts.creation(), expected.creation());
        assert_eq!(facts.url(), member.url());
        if facts.url() != expected.url() {
            assert!(!facts.name().is_wildcard() && facts.name().as_str() == case.names[0]);
            assert_eq!(facts.status(), &AuthorizationStatus::Pending);
            pending = pending.checked_add(1).unwrap();
            continue;
        }
        assert_eq!(facts.name(), expected.name());
        assert_eq!(facts.status(), &AuthorizationStatus::Invalid);
        let challenge = facts
            .challenges()
            .iter()
            .find(|x| x.challenge_type() == "dns-01")
            .unwrap();
        assert_eq!(challenge.status(), &ChallengeStatus::Invalid);
        // Pebble v2.10.3 va/va.go validateDNS01 reports a TXT mismatch as unauthorized.
        assert_eq!(
            challenge.error().unwrap().validation_kind(),
            ValidationProblemKind::Unauthorized
        );
        failed.insert(facts.name().clone());
    }
    assert_eq!((reads.len(), pending, failed.len()), (3, 1, 1));
    assert!(failed.contains(expected.name()));
    println!("case 7 rejected with {queries} issuer TXT queries, owner cleared");
    println!("3 diagnostic reads, 1 pending sibling and 1 distinct failed name");
}
