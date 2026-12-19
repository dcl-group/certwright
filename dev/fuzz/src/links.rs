//! RFC 8288 §3, RFC 8555 §7.1 and design §§4.2 and 8.2. Compare an index against a
//! configured directory distinct from the actual response target. Never follow a link.

use certwright::{DirectoryUrl, ProviderId, Purpose, Receipt, RoutingPolicy, Scope, Target};

use crate::{
    BASE, DIRECTORY, limits, measured, parts,
    protocol::{self, IndexStatus, LinkStatus, Relation, ResponseInfo},
    sample,
    transport::ResponseFields,
};

fn exercise(input: &[u8]) -> Option<ResponseInfo> {
    let mut fields = Vec::new();
    if !input.is_empty() {
        fields.extend(parts(input).map(|p| ("Link", p)));
    }
    fields.push(("Content-Type", b"application/json"));
    let response = sample(200, &fields, DIRECTORY);
    let caps = limits();
    let target = Target::parse(BASE, &caps).unwrap();
    let directory = DirectoryUrl::new("https://ca.example/directory", &caps).unwrap();
    let policy = RoutingPolicy::new(Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory));
    let inspect = |fields: &[_]| {
        measured(|| {
            let (projected, _) = ResponseFields::project(fields.iter().copied(), &caps).ok()?;
            Some(protocol::inspect(
                &projected,
                &target,
                &policy,
                &caps,
                Purpose::NewOrder,
            ))
        })
    };
    let Some(info) = inspect(&fields) else {
        assert!(response.receipt().is_none() && response.outcome.is_err() && response.reads == 0);
        return None;
    };
    assert!(response.outcome.is_ok());
    let Some(Receipt::Headers(receipt)) = response.receipt() else {
        panic!("missing directory head")
    };
    assert_eq!(
        receipt.info().index(),
        certwright::IndexStatus::NotApplicable
    );
    assert_ne!(info.index(), IndexStatus::NotApplicable);
    let links = receipt.info().links();
    assert!(links.len() <= 32);
    assert_eq!(links.len(), info.links().len());
    for (public, resource) in links.iter().zip(info.links()) {
        assert!(public.target().len() <= 8192);
        let parsed = Target::parse(public.target(), &caps).unwrap();
        assert!(parsed.same_origin(receipt.target()));
        assert_eq!(parsed, Target::parse(resource.target(), &caps).unwrap());
        let kinds = resource.relations().iter().map(|kind| match kind {
            Relation::Alternate => certwright::Relation::Alternate,
            Relation::OptionalAlternate => certwright::Relation::OptionalAlternate,
            Relation::Next => certwright::Relation::Next,
            Relation::Up => certwright::Relation::Up,
        });
        assert!(public.relations().iter().copied().eq(kinds));
    }
    for human in [info.help(), info.terms_of_service_links()] {
        assert!(human.len() <= 32 && human.iter().all(|link| link.as_str().len() <= 8192));
    }
    if info.link_status() != LinkStatus::Valid {
        assert!(
            info.links().is_empty()
                && info.help().is_empty()
                && info.terms_of_service_links().is_empty()
        );
    }
    // Appending one known matching index cannot erase a diagnostic or create a resource.
    fields.push(("Link", b"</directory>; rel=index"));
    if let Some(added) = inspect(&fields) {
        let expected = match info.index() {
            _ if added.link_status() == LinkStatus::TooMany => IndexStatus::Invalid,
            IndexStatus::Missing | IndexStatus::Match => IndexStatus::Match,
            IndexStatus::Mismatch | IndexStatus::Ambiguous => IndexStatus::Ambiguous,
            IndexStatus::Invalid => IndexStatus::Invalid,
            IndexStatus::NotApplicable => panic!("missing resource context"),
        };
        assert_eq!(added.index(), expected);
        if added.link_status() == LinkStatus::TooMany {
            assert!(added.links().is_empty());
        } else {
            assert_eq!(added.links().len(), info.links().len());
            assert!(
                info.links()
                    .iter()
                    .zip(added.links())
                    .all(|(a, b)| a.target() == b.target() && a.relations() == b.relations())
            );
        }
    }
    Some(info)
}

/// Check directory and resource Link observations for the same decoded fields.
///
/// # Panics
///
/// Reports unsafe targets, excess observations, promoted indexes or incorrect index precedence.
pub fn link(input: &[u8]) {
    exercise(input);
}

#[cfg(test)]
mod tests {
    use crate::protocol::Relation;

    use super::{IndexStatus::*, LinkStatus, exercise};

    #[test]
    fn exact_spelling_and_anchor_select_the_applicable_index() {
        // RFC 3986 §5.2, RFC 8288 §§3.1–3.3 and RFC 8555 §7.1. No directory substitution.
        let absent = exercise(b"").unwrap();
        assert_eq!(
            (absent.link_status(), absent.index()),
            (LinkStatus::Missing, Missing)
        );
        for (input, expected) in [
            (b"</directory>; rel=index".as_slice(), Match),
            (
                br#"<../directory>; rel="InDeX"; anchor="/certificates/7""#,
                Match,
            ),
            (b"</directory>; rel=index\0<../directory>; rel=index", Match),
            (b"<https://ca.example:443/directory>; rel=index", Mismatch),
            (b"<https://other.example/directory>; rel=index", Mismatch),
            (b"<>; rel=index", Mismatch),
            (br#"</directory>; rel=index; anchor="/other""#, Missing),
            (br##"</directory>; rel=index; anchor="#part""##, Missing),
            (br#"</directory>; rel=index; anchor="urn:other""#, Missing),
            (b"</directory>; rel=not-index", Missing),
            (b"<%2e/x>; rel=index", Invalid),
            (br#"</directory>; rel=index; anchor="/a%2fb""#, Invalid),
            (br#"</directory>; rel="index next""#, Ambiguous),
        ] {
            let info = exercise(input).unwrap();
            assert_eq!(
                (info.link_status(), info.index()),
                (LinkStatus::Valid, expected)
            );
            assert!(info.links().is_empty());
        }
    }

    #[test]
    fn invalid_beats_ambiguous_and_mismatch_in_either_order() {
        // Design §4.2. An unsafe index alone cannot erase an independent resource link.
        let matched = b"</directory>; rel=index".as_slice();
        let other = b"</other>; rel=index".as_slice();
        let unsafe_index = br#"<%2e/path>; rel="index help""#.as_slice();
        let unsafe_anchor = br#"</directory>; rel="index help"; anchor="/a%2fb""#.as_slice();
        let mixed = br#"</directory>; rel="up INDEX alternate""#.as_slice();
        for (a, b, expected) in [
            (other, other, Mismatch),
            (other, b"</second>; rel=index".as_slice(), Ambiguous),
            (other, matched, Ambiguous),
            (other, mixed, Ambiguous),
            (matched, unsafe_index, Invalid),
            (other, unsafe_index, Invalid),
            (mixed, unsafe_index, Invalid),
            (matched, unsafe_anchor, Invalid),
            (mixed, unsafe_anchor, Invalid),
        ] {
            for (first, last) in [(a, b), (b, a)] {
                let input = [first, b"\0<8>; rel=next\0", last].concat();
                let info = exercise(&input).unwrap();
                assert_eq!(info.index(), expected);
                assert_eq!(info.links().len(), 1);
                assert!(info.links()[0].target().ends_with("/certificates/8"));
                assert_eq!(info.links()[0].relations(), [Relation::Next]);
                assert!(info.help().is_empty());
            }
        }
    }

    #[test]
    fn mixed_indexes_preserve_only_independent_human_metadata() {
        // RFC 8555 §§6.6 and 7.3.3, RFC 8288 §3.3 and design §4.2.
        for (relations, expected) in [
            ("index help terms-of-service", Match),
            ("next INDEX help terms-of-service", Ambiguous),
            ("index help alternate up terms-of-service", Ambiguous),
            (
                "index acme-optional-alternate help terms-of-service",
                Ambiguous,
            ),
        ] {
            let input = format!(r#"</directory>; rel="{relations}""#);
            let info = exercise(input.as_bytes()).unwrap();
            assert_eq!(info.index(), expected);
            assert!(info.links().is_empty());
            for human in [info.help(), info.terms_of_service_links()] {
                assert_eq!(human.len(), 1);
                assert!(
                    human[0]
                        .display_url()
                        .is_some_and(|url| url == "https://ca.example/directory")
                );
            }
        }
    }

    #[test]
    fn malformed_or_excess_lists_invalidate_earlier_observations() {
        // RFC 8288 §3, design §§4.3 and 8.2. Count values before deduplication.
        for tail in [
            b"<x>; rel=index; rel=up".as_slice(),
            b"<x>; rel=\"index",
            b"<x; rel=index",
        ] {
            let input = [b"<8>; rel=up, </directory>; rel=index\0".as_slice(), tail].concat();
            let info = exercise(&input).unwrap();
            assert_eq!(
                (info.link_status(), info.index()),
                (LinkStatus::Invalid, Invalid)
            );
        }
        for (count, status, index) in [
            (31, LinkStatus::Valid, Match),
            (32, LinkStatus::Valid, Match),
            (33, LinkStatus::TooMany, Invalid),
        ] {
            let input = vec!["</directory>; rel=index"; count].join(",");
            let info = exercise(input.as_bytes()).unwrap();
            assert_eq!((info.link_status(), info.index()), (status, index));
        }
        assert!(exercise(b"</directory>; rel=index\r").is_none());
    }
}
