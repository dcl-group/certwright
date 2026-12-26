//! Exercise compatible TLS 1.2 and required hybrid TLS 1.3 throughout each ACME workflow.

use certwright::{Evidence, NegotiatedTls, RoutingPolicy, Scope, TlsGroup, TlsPolicy, TlsVersion};
use certwright_mock::{Event, TlsGroup as PeerGroup, TlsVersion as PeerVersion};

pub(super) fn routes(scope: Scope, version: PeerVersion) -> RoutingPolicy {
    let policy = match version {
        PeerVersion::Tls12 => TlsPolicy::PreferHybrid,
        PeerVersion::Tls13 => TlsPolicy::RequireHybrid,
        _ => panic!("choose one TLS version"),
    };
    RoutingPolicy::new(scope).with_tls_policy(policy)
}

pub(super) fn check_peer(event: &Event, version: PeerVersion) {
    assert_eq!(event.tls, Some(version));
    if version == PeerVersion::Tls13 {
        assert_eq!(event.group, Some(PeerGroup::X25519MlKem768));
    } else {
        assert!(event.group.is_some() && event.group != Some(PeerGroup::X25519MlKem768));
    }
}

pub(super) fn check_client(evidence: &Evidence, routes: &RoutingPolicy) {
    for row in &evidence.attempts {
        if let Some(head) = &row.metadata {
            assert!(head.tls().is_some());
            assert_eq!(row.tls, head.tls());
        }
        if let Some(tls) = row.tls {
            if routes.tls_policy() == TlsPolicy::RequireHybrid {
                assert_eq!(
                    tls,
                    NegotiatedTls::new(TlsVersion::Tls13, TlsGroup::X25519MLKEM768)
                );
            } else {
                assert_eq!(tls.version(), TlsVersion::Tls12);
            }
        }
    }
}
