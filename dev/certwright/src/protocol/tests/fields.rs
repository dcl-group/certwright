//! RFC 9110 §§5.6, 8.3–8.4 and 10.2.2, RFC 8288 §3, RFC 8555 §7.1.

use crate::{
    ContentCoding, IndexStatus, Limits, LinkStatus, LocationStatus, MediaType, Purpose, Relation,
    ResponseInfo, Target, protocol::inspect, transport::ResponseFields,
};

use super::{limits, routing};

const BASE: &str = "https://ca.example/certificates/7";

fn info(fields: &[(&str, &[u8])], caps: &Limits) -> ResponseInfo {
    let (projected, _) = ResponseFields::project(fields.iter().copied(), caps).unwrap();
    let target = Target::parse(BASE, caps).unwrap();
    inspect(&projected, &target, &routing(caps), caps, Purpose::NewOrder)
}

fn links(fields: &[&str]) -> ResponseInfo {
    let values = fields
        .iter()
        .map(|s| ("Link", s.as_bytes()))
        .collect::<Vec<_>>();
    info(&values, &limits())
}

#[test]
fn validate_the_whole_media_type_and_reject_parameter_smuggling() {
    let caps = limits();
    assert_eq!(info(&[], &caps).media_type(), MediaType::Missing);
    for (raw, media) in [
        ("application/json", MediaType::Json),
        ("application/json;", MediaType::Json),
        ("application/json; ; charset=utf-8; ;", MediaType::Json),
        (
            "\tApPlIcAtIoN/JsOn \t; CHARSET=\"Utf-8\"\t",
            MediaType::Json,
        ),
        (r#"application/json;charset="U\TF-8""#, MediaType::Json),
        (
            "application/problem+JSON;charset=UTF-8",
            MediaType::ProblemJson,
        ),
        ("application/problem+json", MediaType::ProblemJson),
        ("text/plain", MediaType::Unsupported),
    ] {
        let checked = info(&[("CoNtEnT-TyPe", raw.as_bytes())], &caps);
        assert_eq!(checked.media_type(), media);
        assert_eq!(checked.accepts_json(), media == MediaType::Json);
        assert_eq!(checked.accepts_problem(), media == MediaType::ProblemJson);
    }
    let one = ("Content-Type", b"application/json".as_slice());
    assert_eq!(info(&[one, one], &caps).media_type(), MediaType::Ambiguous);
    for bad in [
        "",
        "application",
        "/json",
        "application/",
        "application /json",
        "application/ json",
        "application/json, application/json",
        "application/json; charset=",
        "application/json;charset=utf-8; ;charset=utf-8",
        "application/json; charset =utf-8",
        "application/json; charset= utf-8",
        "application/json;charset=utf-8; CHARSET=utf-8",
        "application/json;charset=utf8",
        "application/json;charset=iso-8859-1",
        "application/json;unknown=ok",
        "application/problem+json; charset=\"utf-8\"junk",
        "application/problem+json; charset=\"utf-8",
    ] {
        let checked = info(&[("Content-Type", bad.as_bytes())], &caps);
        assert_eq!(checked.media_type(), MediaType::Invalid);
        assert!(!checked.accepts_json() && !checked.accepts_problem());
    }
}

#[test]
fn coding_refusal_preserves_independent_location_and_links() {
    let caps = limits();
    let kind = ("Content-Type", b"application/json".as_slice());
    let identity = ("Content-Encoding", b" \tIdEnTiTy\t".as_slice());
    let checked = info(&[kind, identity], &caps);
    assert_eq!(checked.content_coding(), ContentCoding::Identity);
    assert!(checked.accepts_json());
    assert_eq!(
        info(&[kind, identity, identity], &caps).content_coding(),
        ContentCoding::Ambiguous
    );
    for bad in [
        "",
        "gzip",
        "identity,identity",
        "identity;",
        "iden tity",
        "\"identity\"",
        "identity;a=b",
    ] {
        let head = info(
            &[
                kind,
                ("Content-Encoding", bad.as_bytes()),
                ("Location", b"next?a=1,2"),
                ("Link", b"</directory>; rel=index"),
            ],
            &caps,
        );
        assert_eq!(head.content_coding(), ContentCoding::Invalid);
        assert!(!head.accepts_json());
        assert_eq!(
            head.location(),
            Some("https://ca.example/certificates/next?a=1,2")
        );
        assert_eq!(head.index(), IndexStatus::Match);
    }
}

#[test]
fn never_split_location_or_grant_an_unapproved_route() {
    let caps = limits();
    assert_eq!(info(&[], &caps).location_status(), LocationStatus::Missing);
    let valid = ("Location", b"\t ../orders/%2B?a=%2b&a=%2B \t".as_slice());
    let checked = info(&[valid], &caps);
    assert_eq!(checked.location_status(), LocationStatus::Valid);
    assert_eq!(
        checked.location(),
        Some("https://ca.example/orders/%2B?a=%2b&a=%2B")
    );
    let repeated = info(&[valid, valid], &caps);
    assert_eq!(repeated.location_status(), LocationStatus::Ambiguous);
    assert_eq!(repeated.location(), None);
    for raw in [
        "",
        " ",
        "#part",
        "a%2fb",
        "https://user@ca.example/",
        "%2e/x",
        "http://ca.example/x",
    ] {
        assert_eq!(
            info(&[("location", raw.as_bytes())], &caps).location_status(),
            LocationStatus::Invalid
        );
    }
    let foreign = info(&[("location", b"//other.example/path")], &caps);
    assert_eq!(foreign.location_status(), LocationStatus::Denied);
    assert_eq!(foreign.location(), None);
}

#[test]
fn quoted_parameters_context_and_relation_tokens_preserve_exact_targets() {
    let head = links(&[
        r#", <8?a=1,2;x>; title="one\", two;three"; rEL="ALTERNATE  up"; anchor="/certificates/7",,"#,
        r#"<8?a=1,2;x>; rel="up acme-optional-alternate", <9>; rel="not-alternate https://example.test/next""#,
        "<../chain/%2b>; rel=next, <../chain/%2B>; rel=alternate",
        r#"<https://other.example/x>; rel=alternate; anchor="/other""#,
    ]);
    assert_eq!(head.link_status(), LinkStatus::Valid);
    assert_eq!(head.links().len(), 3);
    assert_eq!(
        head.links()[0].target(),
        "https://ca.example/certificates/8?a=1,2;x"
    );
    assert_eq!(
        head.links()[0].relations(),
        [
            Relation::Alternate,
            Relation::Up,
            Relation::OptionalAlternate
        ]
    );
    assert_eq!(head.links()[1].target(), "https://ca.example/chain/%2b");
    assert_eq!(head.links()[1].relations(), [Relation::Next]);
    assert_eq!(head.links()[2].target(), "https://ca.example/chain/%2B");
    assert_eq!(head.links()[2].relations(), [Relation::Alternate]);
}

#[test]
fn malformed_or_unapproved_resource_lists_cannot_leave_partial_paths() {
    for bad in [
        "<8>; rel=alternate; REL=alternate",
        "<8>; rel=up; anchor=x; anCHOR=x",
        "<8>; rel",
        "<8>; title=x",
        "<8>; rel=\"\"",
        "<8>; rel=\" alternate\"",
        "<8>; rel=\"up\talternate\"",
        "<8>; rel=\"alternate",
        "<8; rel=up",
        "<8>; rel=alternate <9>; rel=next",
        "<8>; rel=alternate; title=\"dangling\\",
        "<https://other.example/8>; rel=alternate",
        "<8#frag>; rel=up",
        "<https://user@ca.example/>; rel=next",
        "<%2e/x>; rel=up",
    ] {
        let checked = links(&["<7>; rel=next", bad]);
        assert_eq!(checked.link_status(), LinkStatus::Invalid);
        assert_eq!(checked.links().len(), 0);
    }
}

#[test]
fn every_occurrence_spends_the_link_budget_before_filtering_or_merging() {
    for (count, ok) in [(31, true), (32, true), (33, false)] {
        let repeated = vec!["<8>; rel=alternate"; count];
        let head = links(&repeated);
        assert_eq!(head.link_status() == LinkStatus::Valid, ok);
        assert_eq!(head.links().len(), usize::from(ok));
        let list = repeated.join(", ");
        let combined = links(&[&list]);
        assert_eq!(combined.link_status(), head.link_status());
        assert_eq!(combined.links().len(), usize::from(ok));
    }
    let caps = limits().with_links(1).unwrap();
    for raw in [
        r#"<8>; rel=next; anchor="/other", <9>; rel=next"#,
        "<8>; rel=unknown, <9>; rel=index",
        "</directory>; rel=index, </directory>; rel=index",
    ] {
        let checked = info(&[("Link", raw.as_bytes())], &caps);
        assert_eq!(checked.link_status(), LinkStatus::TooMany);
        assert_eq!(checked.index(), IndexStatus::Invalid);
    }
}

#[test]
fn compare_index_spelling_only_in_the_effective_context_without_promoting_it() {
    // RFC 8555 §7.1 and RFC 8288 §§3.2–3.3, with design §4.2 diagnostic precedence.
    let matched = "</directory>; rel=index";
    let other = "</foreign>; rel=index";
    let invalid = "<http://ca.example/directory>; rel=index";
    let mixed = "</directory>; rel=\"INDEX alternate\"";
    for (fields, status) in [
        (vec![], IndexStatus::Missing),
        (vec![matched], IndexStatus::Match),
        (vec![matched, matched], IndexStatus::Match),
        (vec!["<../directory>; rel=\"INDEX\""], IndexStatus::Match),
        (vec![other], IndexStatus::Mismatch),
        (
            vec!["<https://ca.example:443/directory>; rel=index"],
            IndexStatus::Mismatch,
        ),
        (
            vec!["<https://other.example/directory>; rel=index"],
            IndexStatus::Mismatch,
        ),
        (
            vec!["<https://ca.example/%ZZ>; rel=index"],
            IndexStatus::Invalid,
        ),
        (vec![invalid], IndexStatus::Invalid),
        (
            vec!["</directory>; rel=index; anchor=\"/other\""],
            IndexStatus::Missing,
        ),
        (
            vec!["</directory>; rel=index; anchor=\"/certificates/7\""],
            IndexStatus::Match,
        ),
        (vec![matched, other], IndexStatus::Ambiguous),
        (vec![other, matched], IndexStatus::Ambiguous),
        (vec![mixed], IndexStatus::Ambiguous),
        (vec![matched, other, invalid], IndexStatus::Invalid),
        (vec![invalid, mixed, other], IndexStatus::Invalid),
    ] {
        let checked = links(&fields);
        assert_eq!(checked.index(), status);
        assert_eq!(checked.links().len(), 0);
    }
    for independent in [matched, other, invalid, mixed] {
        let checked = links(&[independent, "<8>; rel=alternate"]);
        assert_eq!(checked.links().len(), 1);
        assert_eq!(
            checked.links()[0].target(),
            "https://ca.example/certificates/8"
        );
    }
    let caps = limits();
    let policy = routing(&caps);
    let (fields, _) = ResponseFields::project([("Link", invalid.as_bytes())], &caps).unwrap();
    let observed = inspect(
        &fields,
        policy.scope().directory().target(),
        &policy,
        &caps,
        Purpose::Directory,
    );
    assert_eq!(observed.index(), IndexStatus::NotApplicable);
}

#[test]
fn keep_human_links_separate_and_redact_all_nested_diagnostics() {
    let checked = info(
        &[
            ("Link", b"<https://other.example/private-MARKER>; rel=help"),
            (
                "Link",
                b"<http://other.example/private-MARKER>; rel=terms-of-service",
            ),
            ("Link", b"<private-MARKER>; rel=alternate"),
            ("Link", b"<https://other.example/private-MARKER>; rel=index"),
            ("Location", b"/private-MARKER"),
        ],
        &limits(),
    );
    assert_eq!(checked.index(), IndexStatus::Mismatch);
    assert_eq!(
        checked.help()[0].display_url(),
        Some("https://other.example/private-MARKER")
    );
    assert_eq!(checked.terms_of_service_links()[0].display_url(), None);
    assert_eq!(checked.links().len(), 1);
    assert_eq!(checked.location_status(), LocationStatus::Valid);
    assert!(
        !format!(
            "{checked:#?} {:?} {:?} {:?}",
            checked.help(),
            checked.terms_of_service_links(),
            checked.links()
        )
        .contains("private-MARKER")
    );
}

#[test]
fn large_quoted_values_and_expanded_relative_references_have_finite_limits() {
    let title = r#"a\",b"#.repeat(10_000);
    let value = format!(r#"<8>; title="{title}"; rel=up"#);
    let checked = links(&[&value]);
    assert_eq!(checked.link_status(), LinkStatus::Valid);
    assert_eq!(checked.links().len(), 1);
    let caps = limits().with_url_bytes(BASE.len()).unwrap();
    let head = info(&[("Location", b"78"), ("Link", b"<78>; rel=next")], &caps);
    assert_eq!(head.location_status(), LocationStatus::Invalid);
    assert_eq!(head.link_status(), LinkStatus::Invalid);
    let exact = info(&[("Location", b"8"), ("Link", b"<8>; rel=next")], &caps);
    assert_eq!(exact.location_status(), LocationStatus::Valid);
    assert_eq!(exact.link_status(), LinkStatus::Valid);
}

#[test]
fn empty_link_targets_keep_the_effective_query_but_blank_locations_are_invalid() {
    // RFC 8288 §3.1 and RFC 3986 §5.2.2. Preserve empty and repeated query components.
    let caps = limits();
    let policy = routing(&caps);
    let links = b"<>; rel=alternate, <8>; rel=next, <>; rel=index, <>; rel=help";
    let (fields, _) = ResponseFields::project(
        [("Location", b" \t ".as_slice()), ("Link", links.as_slice())],
        &caps,
    )
    .unwrap();
    for suffix in ["", "?", "?x=%2b&x=%2B&"] {
        let target = Target::parse(&format!("{BASE}{suffix}"), &caps).unwrap();
        let head = inspect(&fields, &target, &policy, &caps, Purpose::NewOrder);
        assert_eq!(head.location_status(), LocationStatus::Invalid);
        assert_eq!(head.location(), None);
        assert_eq!(head.link_status(), LinkStatus::Valid);
        assert_eq!(head.index(), IndexStatus::Mismatch);
        assert_eq!(head.links().len(), 2);
        assert_eq!(head.links()[0].target(), target.as_str());
        assert_eq!(
            head.links()[1].target(),
            "https://ca.example/certificates/8"
        );
        assert_eq!(head.help()[0].display_url(), Some(target.as_str()));
    }
}

#[test]
fn index_diagnostics_preserve_independent_human_relations_only() {
    // RFC 8288 §3.3, RFC 8555 §6.6 and 7.3.3 and design §4.2.
    for (relations, index) in [
        ("INDEX terms-of-service help", IndexStatus::Mismatch),
        (
            "help INDEX terms-of-service alternate",
            IndexStatus::Ambiguous,
        ),
    ] {
        let field = format!(r#"</docs/terms>; rel="{relations}""#);
        let head = links(&[&field]);
        assert_eq!(head.index(), index);
        assert!(head.links().is_empty());
        for human in [head.help(), head.terms_of_service_links()] {
            assert_eq!(human.len(), 1);
            assert_eq!(
                human[0].display_url(),
                Some("https://ca.example/docs/terms")
            );
        }
    }
    let head = links(&[r#"<%2e/path>; rel="index help""#, "<8>; rel=next"]);
    assert_eq!(head.index(), IndexStatus::Invalid);
    assert!(head.help().is_empty());
    assert_eq!(head.links().len(), 1);
}

#[test]
fn locally_unsafe_index_context_cannot_be_hidden_by_a_matching_index() {
    let matched = "</directory>; rel=index";
    for anchor in ["%2e%2e/subpath", "/a%2fb", "https://user@ca.example/"] {
        let link = format!(r#"<https://other.example/>; rel="index help"; anchor="{anchor}""#);
        for values in [[link.as_str(), matched], [matched, link.as_str()]] {
            let head = links(&values);
            assert_eq!(head.index(), IndexStatus::Invalid);
            assert!(head.links().is_empty());
            assert!(head.help().is_empty());
        }
    }
    for other in ["/other", "#part", "urn:other", "http://ca.example/"] {
        let link = format!(r#"<https://other.example/>; rel=index; anchor="{other}""#);
        assert_eq!(links(&[&link, matched]).index(), IndexStatus::Match);
        assert_eq!(links(&[&link]).index(), IndexStatus::Missing);
    }
}

#[test]
fn an_account_location_needs_a_read_route_after_registration_or_lookup() {
    // RFC 8555 sections 7.3 and 7.3.1. Only a checked account target may survive.
    let caps = limits();
    let endpoint = Target::parse("https://ca.example/register", &caps).unwrap();
    let account = Target::parse("https://identity.example/Account/%61?ref=%2F", &caps).unwrap();
    let (fields, _) =
        ResponseFields::project([("Location", account.as_str().as_bytes())], &caps).unwrap();
    for allowed in [
        Purpose::NewAccount,
        Purpose::UpdateContacts,
        Purpose::ReadAccount,
    ] {
        let routes = routing(&caps).with_origin(allowed, &account).unwrap();
        let reply = inspect(&fields, &endpoint, &routes, &caps, Purpose::NewAccount);
        if allowed == Purpose::ReadAccount {
            assert_eq!(reply.location_status(), LocationStatus::Valid);
            assert_eq!(reply.location(), Some(account.as_str()));
        } else {
            assert_eq!(reply.location_status(), LocationStatus::Denied);
            assert!(reply.location().is_none());
        }
    }
}

#[test]
fn an_unusable_index_does_not_hide_competing_terms_or_block_unrelated_links() {
    // RFC 8288 §3.3 and RFC 8555 §7.3.3. Count applicable relations independently.
    let safe = "</terms>; rel=terms-of-service";
    let related = "<http://other.example/unsafe>; rel=\"index terms-of-service\"";
    let separate = "<http://other.example/unsafe>; rel=index";
    for pair in [[safe, related], [related, safe]] {
        let reply = links(&pair);
        assert_eq!(reply.index(), IndexStatus::Invalid);
        assert_eq!(reply.link_status(), LinkStatus::Valid);
        assert!(reply.unique_terms_of_service().is_none());
        assert_eq!(reply.terms_of_service_links().len(), 1);
    }
    let reply = links(&[safe, separate]);
    assert_eq!(reply.index(), IndexStatus::Invalid);
    assert!(reply.unique_terms_of_service().is_some());
    let other = "<http://other.example/unsafe>; rel=\"index terms-of-service\"; anchor=\"/other\"";
    assert!(links(&[safe, other]).unique_terms_of_service().is_some());
    assert!(links(&[safe, safe]).unique_terms_of_service().is_none());
}

#[test]
fn chain_media_needs_a_single_unparameterized_type_and_identity_coding() {
    // RFC 8555 §§7.4.2 and 9.1. RFC 9110 §5.6.6 ignores empty parameter slots.
    let caps = limits();
    for raw in [
        "application/pem-certificate-chain",
        "Application/PEM-Certificate-Chain; ;",
    ] {
        let field = ("Content-Type", raw.as_bytes());
        let reply = info(&[field], &caps);
        assert!(reply.accepts_pem_chain());
        assert_eq!(reply.media_type(), MediaType::PemChain);
        assert!(!reply.accepts_json() && !reply.accepts_problem());
        assert!(!info(&[field, field], &caps).accepts_pem_chain());
        assert!(!info(&[field, ("Content-Encoding", b"gzip")], &caps).accepts_pem_chain());
    }
    for raw in [
        "application/pem-certificate-chain;charset=utf-8",
        "application/pem-certificate-chain;other=1",
        "application/pem-certificate-chain,application/json",
        "application/problem+json",
        "application/json",
    ] {
        assert!(!info(&[("Content-Type", raw.as_bytes())], &caps).accepts_pem_chain());
    }
}

#[test]
fn a_link_to_an_authorization_or_order_uses_the_read_policy() {
    // RFC 8555 §§7.4 and 7.5.1. The target's origin need not serve the original POST.
    let caps = limits();
    let endpoint = Target::parse(BASE, &caps).unwrap();
    let target = Target::parse("https://ident.example/other?x=%2F", &caps).unwrap();
    let up = format!("<{}>; rel=up", target.as_str());
    let (fields, _) = ResponseFields::project(
        [
            ("Location", target.as_str().as_bytes()),
            ("Link", up.as_bytes()),
        ],
        &caps,
    )
    .unwrap();
    for allowed in [
        Purpose::NewOrder,
        Purpose::Finalize,
        Purpose::ReadOrder,
        Purpose::ReadAuthorization,
        Purpose::ReadChallenge,
        Purpose::Acknowledge,
    ] {
        let policy = routing(&caps).with_origin(allowed, &target).unwrap();
        for purpose in [Purpose::NewOrder, Purpose::Finalize] {
            let info = inspect(&fields, &endpoint, &policy, &caps, purpose);
            assert_eq!(
                info.location(),
                (allowed == Purpose::ReadOrder).then_some(target.as_str())
            );
        }
        for purpose in [Purpose::ReadChallenge, Purpose::Acknowledge] {
            let info = inspect(&fields, &endpoint, &policy, &caps, purpose);
            assert_eq!(
                info.link_status() == LinkStatus::Valid,
                allowed == Purpose::ReadAuthorization
            );
        }
    }
}

#[test]
fn mixed_index_cannot_hide_a_parent_or_next_page() {
    // RFC 8288 §3.3 and design §4.2. Keep the independent index diagnostic.
    let caps = limits();
    let endpoint = Target::parse(BASE, &caps).unwrap();
    for (purpose, relation) in [
        (Purpose::Acknowledge, "up"),
        (Purpose::ReadChallenge, "up"),
        (Purpose::ListOrders, "next"),
    ] {
        let link = format!(r#"</other>; rel="INDEX {relation}""#);
        let (fields, _) = ResponseFields::project([("Link", link.as_bytes())], &caps).unwrap();
        let info = inspect(&fields, &endpoint, &routing(&caps), &caps, purpose);
        assert_eq!(info.index(), IndexStatus::Ambiguous);
        assert_eq!(info.link_status(), LinkStatus::Invalid);
        assert!(info.links().is_empty());
    }
}

#[test]
fn only_the_exact_pebble_header_can_opt_in_to_the_local_profile() {
    // Pebble v2.10.3 wfe/wfe.go:2590. RFC 8555 §9.1 defines no optional parameters.
    let caps = limits();
    let target = Target::parse(BASE, &caps).unwrap();
    let check = |fields: &[(&str, &[u8])]| {
        let (projected, _) = ResponseFields::project(fields.iter().copied(), &caps).unwrap();
        let reply = inspect(
            &projected,
            &target,
            &routing(&caps),
            &caps,
            Purpose::Download,
        );
        assert!(!crate::Formats::PemChain.permits(&reply));
        crate::Formats::LocalPebble.permits(&reply)
    };
    let correct = (
        "Content-Type",
        b"application/pem-certificate-chain; charset=utf-8".as_slice(),
    );
    assert!(check(&[correct]));
    assert!(!check(&[correct, correct]));
    assert!(!check(&[correct, ("Content-Encoding", b"gzip")]));
    for other in [
        "charset=UTF-8",
        "charset=utf-16",
        "charset=utf-8;",
        "charset=utf-8; charset=utf-8",
    ] {
        let raw = format!("application/pem-certificate-chain; {other}");
        assert!(!check(&[("Content-Type", raw.as_bytes())]));
    }
}
