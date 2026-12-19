//! DNS order vectors for RFC 8555 §§7.1.3, 7.4 and 8.4, RFC 1035 §2.3.4 and design §7.1.
#![cfg(test)]

use std::{error::Error, time::Duration};

use certwright::{DnsName, DnsNameError, DnsNames, Limits};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(3), Duration::from_secs(10)).unwrap()
}

#[test]
fn identity_retains_the_wildcard_but_the_owner_uses_only_the_base() {
    for base in ["private", "7.test", "l-9.l1.test", "xn--bcher-kva.example"] {
        let apex = DnsName::parse(base).unwrap();
        let wildcard = DnsName::parse(&format!("*.{}", base.to_ascii_uppercase())).unwrap();
        assert_ne!(apex, wildcard);
        assert!(!apex.is_wildcard());
        assert!(wildcard.is_wildcard());
        assert_eq!(apex.base(), base);
        assert_eq!(wildcard.base(), base);
        assert_eq!(apex.as_str(), base);
        assert_eq!(wildcard.as_str(), format!("*.{base}"));
        assert_eq!(apex.dns01_owner(), format!("_acme-challenge.{base}"));
        assert_eq!(wildcard.dns01_owner(), apex.dns01_owner());
    }
}

#[test]
fn invalid_ascii_labels_addresses_and_wildcards_are_not_repaired() {
    for text in [
        "",
        ".",
        "..",
        ".first",
        "last.",
        "a..b",
        "-a",
        "a-",
        "a.-b",
        "a.b-",
        "ab--cd.test",
        "AB--1",
        "xN--",
        "_acme-challenge.test",
        "a_b",
        "a:b",
        " host",
        "host ",
        "a b",
        "a\tb",
        "a\nb",
        "a\rb",
        "a\0b",
        "a\u{7f}b",
        "bücher.example",
        "a。b",
        "a\u{AD}b",
        "a%2eb",
        "a/b",
        "a\\b",
        "a@b",
        "a+b",
        "*",
        "*.",
        "*..x",
        "*.*.test",
        "*x.test",
        "a*.test",
        "a.*.test",
        "a.*",
        "**.test",
        "192.0.2.1",
        "*.192.0.2.1",
        "::1",
        "[::1]",
        "2001:db8::1",
        "*.::ffff:192.0.2.1",
    ] {
        assert_eq!(DnsName::parse(text), Err(DnsNameError::InvalidName));
    }
}

#[test]
fn alabels_require_a_strict_whole_domain_round_trip() {
    // UTS #46 §4, RFC 5890 §2.3.2.1, RFC 5892 Appendix A and RFC 5893 §2.
    // These synthetic labels use the RFC 3492 encoding of the indicated inputs.
    for text in [
        "xn--a.test",         // U+0080
        "xn--0.test",         // truncated Punycode
        "xn--ascii-.test",    // no non-ASCII scalar
        "xn--lsa.test",       // initial combining acute
        "xn--a-xbb.test",     // decomposed a + combining acute
        "xn--ab-5da.test",    // soft hyphen
        "xn--ab-r13a.test",   // ideographic full stop
        "xn----bga.test",     // decoded leading hyphen
        "xn----9fa.test",     // decoded trailing hyphen
        "xn--ab---epa.test",  // decoded reserved hyphens
        "xn--abcd-176a.test", // misplaced non-joiner
        "xn--abcd-676a.test", // misplaced joiner
        "xn--9ca42w.test",    // mixed directions
        "1.xn--4db.test",     // numeric sibling in a Bidi domain
        "xn--4db.1.test",
    ] {
        assert_eq!(DnsName::parse(text), Err(DnsNameError::InvalidName));
    }
    for text in ["XN--4DB.Test", "*.XN--BCHER-KVA.Example", "xn--fa-hia.test"] {
        let name = DnsName::parse(text).unwrap();
        assert_eq!(name.as_str(), text.to_ascii_lowercase());
        assert_eq!(DnsName::parse(name.as_str()).unwrap(), name);
    }
}

#[test]
fn label_and_complete_owner_boundaries_are_independent() {
    for len in [62, 63, 64] {
        let label = "a".repeat(len);
        assert_eq!(DnsName::parse(&label).is_ok(), len <= 63);
        assert_eq!(
            DnsName::parse(&format!("*.{label}.test")).is_ok(),
            len <= 63
        );
    }
    let label = "a".repeat(63);
    for (last, expected) in [(44, 236), (45, 237), (46, 238)] {
        let base = format!("{label}.{label}.{label}.{}", "z".repeat(last));
        assert_eq!(base.len(), expected);
        for prefix in ["", "*."] {
            let result = DnsName::parse(&format!("{prefix}{base}"));
            if expected > 237 {
                assert_eq!(result, Err(DnsNameError::TooLong));
            } else {
                let name = result.unwrap();
                assert_eq!(name.base(), base);
                assert_eq!(name.dns01_owner().len(), expected.checked_add(16).unwrap());
            }
        }
    }
    assert_eq!(
        DnsName::parse(&"a".repeat(1 << 20)),
        Err(DnsNameError::TooLong)
    );
}

#[test]
fn checked_sets_keep_order_but_compare_canonical_membership() {
    let limits = limits();
    let names = DnsNames::parse(["Z.Test", "*.A.Test", "a.test"], &limits).unwrap();
    let reverse = DnsNames::new(names.iter().rev().cloned(), &limits).unwrap();
    assert_eq!(names, reverse);
    assert!(!names.is_empty());
    assert_eq!(names.len(), 3);
    assert!(names.contains(&DnsName::parse("*.a.test").unwrap()));
    assert!(!names.contains(&DnsName::parse("*.z.test").unwrap()));
    let wire = (&names)
        .into_iter()
        .map(DnsName::as_str)
        .collect::<Vec<_>>();
    assert_eq!(wire, ["z.test", "*.a.test", "a.test"]);
    assert_ne!(
        names,
        DnsNames::parse(["a.test", "*.a.test", "*.z.test"], &limits).unwrap()
    );
    assert_ne!(
        names,
        DnsNames::parse(["a.test", "z.test"], &limits).unwrap()
    );
    assert_eq!(
        DnsNames::parse(["a.test", "A.TEST"], &limits),
        Err(DnsNameError::Duplicate)
    );
    assert_eq!(
        DnsNames::parse(["*.XN--FA-HIA", "*.xn--fa-hia"], &limits),
        Err(DnsNameError::Duplicate)
    );
    assert_eq!(DnsNames::new([], &limits), Err(DnsNameError::Empty));
    assert_eq!(
        DnsNames::parse(["a.test", "bad."], &limits),
        Err(DnsNameError::InvalidName)
    );
}

#[test]
fn identifier_limit_stops_unbounded_input_before_parsing_an_excess_item() {
    for cap in [1_usize, 3, 128] {
        let limits = limits().with_identifiers(cap).unwrap();
        let ids = (0..cap).map(|id| format!("n{id}.test"));
        let names = DnsNames::parse(ids.clone(), &limits).unwrap();
        assert_eq!(names.len(), cap);
        assert_eq!(
            DnsNames::parse(ids.chain(std::iter::repeat(String::new())), &limits),
            Err(DnsNameError::TooMany)
        );
        let one = DnsName::parse("extra.test").unwrap();
        assert_eq!(
            DnsNames::new(names.iter().cloned().chain([one]), &limits),
            Err(DnsNameError::TooMany)
        );
    }
    assert!(limits().with_identifiers(129).is_err());
    assert!(limits().with_identifiers(0).is_err());
}

#[test]
fn identities_and_errors_are_redacted_even_in_nested_diagnostics() {
    let marker = "sensitive-marker.test";
    let name = DnsName::parse(marker).unwrap();
    let names = DnsNames::new([name.clone()], &limits()).unwrap();
    let error = DnsNames::parse([marker, marker], &limits()).unwrap_err();
    assert!(error.source().is_none());
    assert!(!format!("{name:?} {names:#?} {error} {error:?}").contains(marker));
    assert_eq!(format!("{name:?}"), "DnsName { .. }");
    assert_eq!(format!("{names:?}"), "DnsNames { .. }");
}
