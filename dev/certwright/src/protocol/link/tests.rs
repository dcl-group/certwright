//! RFC 8288 §§3.2–3.3, RFC 8555 §§7.1 and 7.4.2, MTC draft 09 §9.1 and design §8.2.

use std::time::Duration;

use crate::{
    DirectoryUrl, Limits, ProviderId, Purpose, ResponseInfo, RoutingPolicy, Scope, Target,
    protocol::inspect, transport::ResponseFields,
};

use super::{IndexStatus, LinkStatus, Relation};

fn download(links: &[&str]) -> ResponseInfo {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, second).unwrap().with_links(3).unwrap();
    let directory = DirectoryUrl::new("https://ca.example/directory", &limits).unwrap();
    let routes = RoutingPolicy::new(Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory));
    let target = Target::parse("https://ca.example/cert/7?q=%2F", &limits).unwrap();
    let fields = links.iter().map(|link| ("Link", link.as_bytes()));
    let (projected, _) = ResponseFields::project(fields, &limits).unwrap();
    inspect(&projected, &target, &routes, &limits, Purpose::Download)
}

#[test]
fn mixed_alternates_reject_the_resource_list_in_either_field_order() {
    for (mixed, independent) in [
        (
            r#"<8>; rel="INDEX alternate help""#,
            "</cert/8>; rel=acme-optional-alternate",
        ),
        (
            r#"<8>; rel="ACME-OPTIONAL-ALTERNATE help index"; anchor="?q=%2F""#,
            "</cert/8>; rel=alternate",
        ),
    ] {
        for (first, last) in [(mixed, independent), (independent, mixed)] {
            let info = download(&[first, "</terms>; rel=terms-of-service", last]);
            assert_eq!(info.index(), IndexStatus::Ambiguous);
            assert_eq!(info.link_status(), LinkStatus::Invalid);
            assert_eq!(info.link_count(), 0);
            assert!(info.links().is_empty());
            assert_eq!(
                info.help()[0].display_url(),
                Some("https://ca.example/cert/8")
            );
            assert_eq!(
                info.terms_of_service_links()[0].display_url(),
                Some("https://ca.example/terms")
            );
            assert!(info.unique_terms_of_service().is_none());
        }
    }
}

#[test]
fn only_applicable_certificate_relations_can_invalidate_an_independent_path() {
    for (field, index) in [
        (r#"<9>; rel="index alternate""#, IndexStatus::Ambiguous),
        (r#"<8>; rel="index next up""#, IndexStatus::Ambiguous),
        (r#"<8>; rel="index not-alternate""#, IndexStatus::Mismatch),
        (
            r#"<8>; rel="index alternate"; anchor="?q=%2f""#,
            IndexStatus::Missing,
        ),
        (
            r#"<8>; rel="index alternate"; anchor="urn:other""#,
            IndexStatus::Missing,
        ),
        (
            r##"<8>; rel="index alternate"; anchor="#part""##,
            IndexStatus::Missing,
        ),
        (
            r#"<8>; rel="index alternate"; anchor="/a%2fb""#,
            IndexStatus::Invalid,
        ),
    ] {
        let info = download(&[field, "<8>; rel=alternate"]);
        assert_eq!(info.index(), index);
        assert_eq!(info.link_status(), LinkStatus::Valid);
        assert_eq!(info.link_count(), 2);
        assert_eq!(info.links().len(), 1);
        assert_eq!(info.links()[0].relations(), &[Relation::Alternate]);
    }
}

#[test]
fn a_mixed_download_does_not_mask_invalid_index_data_or_list_errors() {
    let mixed = r#"<8>; rel="index alternate help""#;
    let unsafe_index = "<http://ca.example/>; rel=index";
    for fields in [[mixed, unsafe_index], [unsafe_index, mixed]] {
        let info = download(&[fields[0], "<8>; rel=acme-optional-alternate", fields[1]]);
        assert_eq!(info.index(), IndexStatus::Invalid);
        assert_eq!(info.link_status(), LinkStatus::Invalid);
        assert_eq!(info.help().len(), 1);
    }
    for (tail, status) in [
        ("<broken", LinkStatus::Invalid),
        (
            "<8>; rel=help, <9>; rel=up, <10>; rel=next",
            LinkStatus::TooMany,
        ),
    ] {
        let info = download(&[mixed, tail]);
        assert_eq!(info.index(), IndexStatus::Invalid);
        assert_eq!(info.link_status(), status);
        assert!(info.links().is_empty() && info.help().is_empty());
    }
}
