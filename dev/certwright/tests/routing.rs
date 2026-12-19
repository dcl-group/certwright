//! Public wire and policy vectors for design §§3.1, 4.2, 4.3 and 12.3.
#![cfg(test)]

use std::{error::Error, net::Ipv4Addr, time::Duration};

use certwright::{
    DirectoryUrl, FramingPolicy, Limits, ProviderId, Purpose, RouteError, RoutingPolicy, Scope,
    Target,
};

#[path = "support/uri_reference.rs"]
mod uri_reference;

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn target(raw: &str) -> Target {
    Target::parse(raw, &limits()).unwrap()
}

fn scope(raw: &str) -> Scope {
    Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        7,
        DirectoryUrl::new(raw, &limits()).unwrap(),
    )
}

#[test]
fn exact_absolute_authority_and_origin_form_are_independent() {
    // Independent wire values for RFC 8555 §6.4 and RFC 9112 §§3.2–3.2.1.
    for (raw, authority, form, host, port) in [
        ("https://ca.example", "ca.example", "/", "ca.example", 443),
        ("https://Ca.example?", "Ca.example", "/?", "Ca.example", 443),
        (
            "HTTPS://CA.example:443?x=%2F&x=%2f&x=&b=+",
            "CA.example:443",
            "/?x=%2F&x=%2f&x=&b=+",
            "CA.example",
            443,
        ),
        (
            "https://a.example:0443/a//b/%7e%7E/%41?b&a&b?",
            "a.example:0443",
            "/a//b/%7e%7E/%41?b&a&b?",
            "a.example",
            443,
        ),
        (
            "https://[2001:0DB8::a]:65535//a?",
            "[2001:0DB8::a]:65535",
            "//a?",
            "2001:0DB8::a",
            65_535,
        ),
        ("https://127.0.0.1:1/", "127.0.0.1:1", "/", "127.0.0.1", 1),
        (
            "https://a.example/a%2eb/.well-known/.../a:b;c@d?mask=%5C/../%23",
            "a.example",
            "/a%2eb/.well-known/.../a:b;c@d?mask=%5C/../%23",
            "a.example",
            443,
        ),
    ] {
        let value = target(raw);
        assert_eq!(value.as_str(), raw);
        assert_eq!(value.authority(), authority);
        assert_eq!(value.origin_form(), form);
        assert_eq!(value.host(), host);
        assert_eq!(value.port(), port);
        let directory = DirectoryUrl::new(raw, &limits()).unwrap();
        assert_eq!(directory.target(), &value);
        assert_eq!(directory.as_str(), raw);
    }
}

#[test]
fn relative_reference_vectors_preserve_every_other_byte() {
    // RFC 3986 §§5.2–5.4, adapted to a mixed-case HTTPS base and synthetic endpoints.
    let base = target("HTTPS://Ca.example:443/a/b/item;p?q=%2f");
    for (reference, form) in [
        ("", "/a/b/item;p?q=%2f"),
        ("?", "/a/b/item;p?"),
        ("?k=1&k=2", "/a/b/item;p?k=1&k=2"),
        ("?q=/./../%5c", "/a/b/item;p?q=/./../%5c"),
        ("next", "/a/b/next"),
        ("./next", "/a/b/next"),
        ("../next?", "/a/next?"),
        ("..", "/a/"),
        (".", "/a/b/"),
        ("../../..", "/"),
        ("../../../next", "/next"),
        ("/./next", "/next"),
        ("/../next", "/next"),
        (".././%7e/../%7E?q=%2f", "/a/%7E?q=%2f"),
        ("x;key=1/./y/", "/a/b/x;key=1/y/"),
        ("x/../y?z=/../x", "/a/b/y?z=/../x"),
        ("a//./b/../c", "/a/b/a//c"),
        ("..g/./g..", "/a/b/..g/g.."),
        ("./s:part", "/a/b/s:part"),
        ("a%2Eb/.hidden", "/a/b/a%2Eb/.hidden"),
    ] {
        let resolved = base.resolve(reference, &limits()).unwrap();
        assert_eq!(resolved.as_str(), format!("HTTPS://Ca.example:443{form}"));
        assert_eq!(resolved.origin_form(), form);
        assert!(base.same_origin(&resolved));
    }
    for (reference, absolute) in [
        ("//Other.example:443", "HTTPS://Other.example:443"),
        ("//Other.example:99/x?", "HTTPS://Other.example:99/x?"),
        ("https://other.example/%41", "https://other.example/%41"),
    ] {
        let resolved = base.resolve(reference, &limits()).unwrap();
        assert_eq!(resolved.as_str(), absolute);
        assert!(!base.same_origin(&resolved));
    }
    let empty = target("https://ca.example?x=1");
    assert_eq!(
        empty.resolve("?", &limits()).unwrap().as_str(),
        "https://ca.example?"
    );
    assert_eq!(
        empty.resolve("x", &limits()).unwrap().as_str(),
        "https://ca.example/x"
    );
}

#[test]
fn absolute_and_relative_inputs_fail_before_unsafe_resolution() {
    // RFC 3986 §§2–4 and design §4.2 restrictions beyond the URI grammar.
    let base = target("https://ca.example/a/b");
    for invalid in [
        "http://ca.example/x",
        "https:ca.example/x",
        "https:///x",
        "https://:443/x",
        "https://@ca.example/",
        "https://u:p@ca.example/x",
        "https://ca.example/a#",
        "https://ca.example/a#x",
        "https://ca.example/\"",
        "https://ca.example/é",
        "https://ca.example/ a",
        "https://ca.example/\\x",
        "https://ca.example/\t",
        "https://ca.example/\r\nX:",
        "https://ca.example/\0",
        "https://ca.example/%",
        "https://ca.example/?x=%f",
        "https://ca.example/%zz",
        "https://ca.example/.",
        "https://ca.example/../x",
        "https://ca.example/a/./b",
    ] {
        assert!(Target::parse(invalid, &limits()).is_err());
        assert!(DirectoryUrl::new(invalid, &limits()).is_err());
        assert!(base.resolve(invalid, &limits()).is_err());
    }
    for segment in [
        "%2E", "%2e", ".%2E", "%2e.", "%2e%2E", "%2E%2e", "%2e%2e", "%2E%2E", "a%2fb", "a%2Fb",
        "%5c", "%5C", "%23", "%3F", "%3f", "%0A", "%00", "%7f",
    ] {
        let path = format!("a/{segment}/../b");
        assert!(base.resolve(&path, &limits()).is_err());
        assert!(base.resolve(&format!("/{path}"), &limits()).is_err());
        assert!(
            base.resolve(&format!("//ca.example/{path}"), &limits())
                .is_err()
        );
        assert!(Target::parse(&format!("https://ca.example/{segment}/b"), &limits()).is_err());
    }
    for reference in [
        "///x",
        "//",
        "//:1/x",
        "//u@other.example/",
        "//ca.example:/",
        "https:next",
        "#",
        "#fragment",
        "?q=a#",
        "%",
        "a\\b",
        "café",
        "x:y",
        "a b",
    ] {
        assert!(base.resolve(reference, &limits()).is_err());
    }
}

#[test]
fn authority_is_unambiguous_for_dns_ip_and_tls() {
    // RFC 3986 §§3.2.2–3.2.3, 7.4, RFC 1035 §2.3.4 and RFC 1123 §2.1.
    for authority in [
        ".ca.example",
        "ca..example",
        "ca.example.",
        "-ca.example",
        "ca-.example",
        "foo_bar.example",
        "a%2eb.example",
        "ca%40.example",
        "å.example",
        "ca.example:0",
        "ca.example:000",
        "ca.example:",
        "ca.example:65536",
        "ca.example:18446744073709551616",
        "ca.example:+443",
        "ca.example:-1",
        "ca.example:4:43",
        "2147483648",
        "127.1",
        "127.0.1",
        "0127.0.0.1",
        "0177.1",
        "127.0.0.01",
        "127.0.0.1.",
        "1.2.3.4.5",
        "1.2.3.256",
        "0x7f000001",
        "0x7f.1",
        "0X7F.0x00.0x0.0x1",
        "a.123",
        "a.0Xab",
        "[v1.future]",
        "::1",
        "[::1]:",
        "[::1]:0",
        "[::1]:65536",
        "[::ffff:127.1]",
        "[fe80::1%25en0]",
        "[fe80::1%en0]",
    ] {
        let raw = format!("https://{authority}/x");
        assert!(Target::parse(&raw, &limits()).is_err());
    }
    let label = "a".repeat(63);
    let max = format!("{label}.{label}.{label}.{}", "x".repeat(61));
    assert_eq!(max.len(), 253);
    for host in [
        &max,
        "1.ca.example",
        "123.example",
        "a-b.example",
        "xn--bcher-kva.example",
    ] {
        assert_eq!(target(&format!("https://{host}/")).host(), host);
    }
    for host in [format!("{label}b.example"), format!("{max}x")] {
        assert!(Target::parse(&format!("https://{host}/"), &limits()).is_err());
    }
}

#[test]
fn directory_and_other_url_bounds_apply_at_parse_expansion_and_admission() {
    // Independent byte counts from design §4.3.
    let prefix = "https://ca.example/";
    let exact = |n: usize| {
        format!(
            "{prefix}{}",
            "x".repeat(n.checked_sub(prefix.len()).unwrap())
        )
    };
    let limits = limits();
    for n in [511, 512, 513] {
        assert_eq!(DirectoryUrl::new(&exact(n), &limits).is_ok(), n <= 512);
        assert_eq!(Target::parse(&exact(n), &limits).unwrap().as_str().len(), n);
    }

    let base = target(prefix);
    for n in [8_191, 8_192, 8_193] {
        let url = exact(n);
        assert_eq!(Target::parse(&url, &limits).is_ok(), n <= 8_192);
        let expanded = base.resolve(url.strip_prefix(prefix).unwrap(), &limits);
        if n <= 8_192 {
            assert_eq!(expanded.unwrap().as_str(), url);
        } else {
            assert_eq!(expanded, Err(RouteError::TooLong));
        }
    }
    let tighter = limits.clone().with_url_bytes(30).unwrap();
    assert_eq!(
        base.resolve(&"./".repeat(16), &tighter),
        Err(RouteError::TooLong)
    );
    assert!(DirectoryUrl::new(&exact(50), &tighter).is_ok());
    let policy = RoutingPolicy::new(scope(&exact(50)));
    let configured = policy.scope().directory().target();
    assert!(
        policy
            .authorize(Purpose::Directory, configured, &tighter)
            .is_ok()
    );
    assert_eq!(
        policy.authorize(Purpose::NewOrder, configured, &tighter),
        Err(RouteError::TooLong)
    );
    let short = limits.with_directory_url_bytes(49).unwrap();
    assert_eq!(
        policy.authorize(Purpose::Directory, configured, &short),
        Err(RouteError::TooLong)
    );
    assert!(
        policy
            .authorize(Purpose::NewOrder, configured, &short)
            .is_ok()
    );
}

#[test]
fn exact_scope_binding_and_secondary_origin_permissions_are_separate() {
    // RFC 9110 §4.3.1 plus the exact provider and purpose binding in design §§3.1 and 4.2.
    let primary = scope("https://ca.example/dir?x=%7e");
    let directory = primary.directory().target();
    assert_eq!(primary.provider(), ProviderId::new([1; 16]).unwrap());
    assert_eq!(primary.generation(), 7);
    let policy = RoutingPolicy::new(primary.clone());
    assert_eq!(policy.scope(), &primary);
    assert_eq!(policy.required_framing(), FramingPolicy::NormalizedHttp1);
    assert_eq!(policy.clone(), policy);
    assert_ne!(
        policy
            .clone()
            .with_required_framing(FramingPolicy::RawHttp1),
        policy
    );
    for other in [
        Scope::new(
            ProviderId::new([2; 16]).unwrap(),
            7,
            primary.directory().clone(),
        ),
        Scope::new(primary.provider(), 8, primary.directory().clone()),
        scope("https://ca.example/dir?x=%7E"),
        scope("https://ca.example:443/dir?x=%7e"),
        scope("https://CA.example/dir?x=%7e"),
    ] {
        assert_ne!(other, primary);
        assert_ne!(RoutingPolicy::new(other), policy);
    }

    let local = target("HTTPS://Ca.example:0443/dir?x=%7E");
    assert!(directory.same_origin(&local));
    assert_ne!(&local, directory);
    assert_eq!(
        policy.authorize(Purpose::Directory, &local, &limits()),
        Err(RouteError::OriginDenied)
    );
    assert!(
        policy
            .authorize(Purpose::NewAccount, &local, &limits())
            .is_ok()
    );
    assert!(
        policy
            .clone()
            .with_origin(Purpose::Directory, &local)
            .is_err()
    );
    let secondary = directory
        .resolve("//ari.example:8443/path", &limits())
        .unwrap();
    assert!(!directory.same_origin(&secondary));
    assert!(
        policy
            .clone()
            .with_address(Purpose::RenewalInfo, &secondary, Ipv4Addr::LOCALHOST.into())
            .is_err()
    );
    assert!(
        policy
            .clone()
            .with_origin(Purpose::Directory, &secondary)
            .is_err()
    );
    let added = policy
        .clone()
        .with_origin(Purpose::RenewalInfo, &secondary)
        .unwrap();
    assert_ne!(added, policy);
    let ari = target("https://ARI.example:8443/other");
    assert!(
        added
            .authorize(Purpose::RenewalInfo, &ari, &limits())
            .is_ok()
    );
    assert!(
        policy
            .authorize(Purpose::RenewalInfo, &ari, &limits())
            .is_err()
    );
    assert!(
        added
            .authorize(Purpose::NewAccount, &ari, &limits())
            .is_err()
    );
    assert!(
        added
            .authorize(
                Purpose::RenewalInfo,
                &target("https://ari.example/"),
                &limits()
            )
            .is_err()
    );
    assert!(target("https://[2001:0db8:0::a]").same_origin(&target("https://[2001:db8::A]:443/x")));
    assert!(!target("https://[::ffff:127.0.0.1]").same_origin(&target("https://127.0.0.1")));
}

#[test]
fn routine_output_hides_synthetic_inputs_and_dependency_errors() {
    // Design §§12.3–12.4. Exercise both ordinary and alternate debug formatters.
    let marker = "sensitive-marker";
    let scope = scope("https://sensitive-marker.example/sensitive-marker?x=sensitive-marker");
    let directory = scope.directory();
    let value = directory.target();
    let policy = RoutingPolicy::new(scope.clone())
        .with_address(Purpose::Directory, value, Ipv4Addr::LOCALHOST.into())
        .unwrap();
    for output in [
        format!("{scope:?} {scope:#?}"),
        format!("{directory:?} {directory:#?}"),
        format!("{value:?} {value:#?}"),
        format!("{policy:?} {policy:#?}"),
        format!("{:?}", Some(value.clone())),
    ] {
        assert!(!output.contains(marker));
        assert!(!output.contains("127.0.0.1"));
    }
    for error in [
        Target::parse("https://sensitive-marker@ca.example/dir", &limits()).unwrap_err(),
        value
            .resolve("sensitive-marker/%2e", &limits())
            .unwrap_err(),
        value
            .resolve("https://sensitive-marker.example:%", &limits())
            .unwrap_err(),
        policy
            .authorize(
                Purpose::Directory,
                &target("https://sensitive-marker.example/"),
                &limits(),
            )
            .unwrap_err(),
    ] {
        assert!(!format!("{error} {error:?} {error:#?}").contains(marker));
        assert!(error.source().is_none());
    }
}

#[test]
fn account_resource_routes_have_independent_permissions_and_pins() {
    // RFC 8555 `7.3–7.5. The same origin may serve each resource and both challenge actions.
    let scope = scope("https://ca.example/directory");
    let account = target("https://localhost:7443/account/1");
    let local = Ipv4Addr::LOCALHOST.into();
    let purposes = [
        Purpose::NewAccount,
        Purpose::ReadAccount,
        Purpose::UpdateContacts,
        Purpose::ListOrders,
        Purpose::NewOrder,
        Purpose::ReadOrder,
        Purpose::ReadAuthorization,
        Purpose::ReadChallenge,
        Purpose::Acknowledge,
        Purpose::Finalize,
        Purpose::Download,
    ];
    for allowed in purposes {
        let policy = RoutingPolicy::new(scope.clone())
            .with_origin(allowed, &account)
            .unwrap();
        assert_eq!(
            policy.authorize(allowed, &account, &limits()),
            Err(RouteError::AddressDenied)
        );
        let pinned = policy.with_address(allowed, &account, local).unwrap();
        for selected in purposes {
            assert_eq!(
                pinned.authorize(selected, &account, &limits()).is_ok(),
                selected == allowed
            );
        }
    }
}
