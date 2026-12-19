//! DNS set comparison for RFC 8555 §7.4 and design §§7.1 and 7.4.

use certwright::{CheckedCsr, CsrError, DnsNames};

use super::{
    Answers, Stage, checked,
    encoding::{CN, EXTENSIONS, ORG, Parts, SAN, extensions, pair, rdn, san, sequence, tlv},
    limits, order, rejected,
};

fn dns(name: &str) -> Vec<u8> {
    tlv(0x82, name)
}

fn with_extensions(items: impl IntoIterator<Item = Vec<u8>>) -> Parts {
    Parts {
        attributes: tlv(0xa0, extensions(items)),
        ..Parts::new()
    }
}

#[test]
fn the_union_can_include_distinct_cns_and_sans_in_any_order() {
    let parts = Parts {
        subject: sequence([
            rdn(CN, tlv(0x13, "other.test")),
            rdn(ORG, tlv(0x0c, "ignored.test")),
            rdn(CN, tlv(0x0c, "LEAF.test")),
        ]),
        ..with_extensions([san([dns("*.leaf.test"), dns("leaf.TEST")])])
    };
    let expected = ["leaf.test", "*.leaf.test", "OTHER.TEST"];
    let result = checked(&parts, &expected).unwrap();
    assert_eq!(result.names(), &order(&expected));
    assert_eq!(result.names().iter().next().unwrap().as_str(), "leaf.test");
    for mismatch in [
        &["leaf.test", "*.leaf.test"][..],
        &["leaf.test", "other.test"],
        &["leaf.test", "*.leaf.test", "other.test", "ignored.test"],
        &["leaf.test", "*.other.test", "other.test"],
        &["leaf.test", "*.leaf.test", "ignored.test"],
    ] {
        assert_eq!(
            checked(&parts, mismatch).unwrap_err(),
            CsrError::NamesMismatch
        );
    }
    let only_san = Parts {
        subject: sequence([]),
        ..with_extensions([san([dns("*.test"), dns("test")])])
    };
    checked(&only_san, &["test", "*.TEST"]).unwrap();
    let no_dns = Parts {
        subject: sequence([rdn(ORG, tlv(0x0c, "leaf.test"))]),
        ..Parts::new()
    };
    assert_eq!(
        checked(&no_dns, &["leaf.test"]).unwrap_err(),
        CsrError::NamesMismatch
    );
}

#[test]
fn normalized_duplicates_are_rejected_within_each_source_independently() {
    let first = rdn(CN, tlv(0x13, "LEAF.test"));
    let second = rdn(CN, tlv(0x0c, "leaf.TEST"));
    rejected(&Parts {
        subject: sequence([first, second]),
        ..Parts::new()
    });
    let mut same_rdn = [
        pair(CN, tlv(0x0c, "leaf.TEST")),
        pair(CN, tlv(0x13, "LEAF.test")),
    ];
    same_rdn.sort();
    rejected(&Parts {
        subject: sequence([tlv(0x31, same_rdn.concat())]),
        ..Parts::new()
    });
    rejected(&with_extensions([san([
        dns("leaf.test"),
        dns("LEAF.test"),
    ])]));
    let one = limits().with_identifiers(1).unwrap();
    let parts = with_extensions([san([dns("LEAF.test")])]);
    let der = parts.der();
    CheckedCsr::from_der(
        &der,
        &order(&["leaf.test"]),
        &Answers::new(&parts.spki, &der),
        &one,
    )
    .unwrap();
}

#[test]
fn all_supported_directory_strings_decode_before_dns_validation() {
    // RFC 5280 Appendix A.1, X520CommonName and X520OrganizationName.
    let text = "LeAf.TeSt";
    let bmp = text
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect::<Vec<_>>();
    let universal = text
        .chars()
        .flat_map(|ch| u32::from(ch).to_be_bytes())
        .collect::<Vec<_>>();
    for value in [
        tlv(0x0c, text),
        tlv(0x13, text),
        tlv(0x14, text),
        tlv(0x1e, bmp),
        tlv(0x1c, universal),
    ] {
        let subject = sequence([
            rdn(&[0x55, 4, 6], tlv(0x13, "ZZ")),
            rdn(ORG, tlv(0x0c, "Synthétique".repeat(4))),
            rdn(CN, value),
        ]);
        checked(
            &Parts {
                subject,
                ..Parts::new()
            },
            &["leaf.test"],
        )
        .unwrap();
    }
    let first = pair(CN, tlv(0x0c, "leaf.test"));
    let second = pair(CN, tlv(0x0c, "next.test"));
    let subject = sequence([tlv(0x31, [first, second].concat())]);
    checked(
        &Parts {
            subject,
            ..Parts::new()
        },
        &["next.test", "leaf.test"],
    )
    .unwrap();
}

#[test]
fn malformed_subjects_and_non_dns_cns_cannot_hide_behind_matching_sans() {
    let matching = || with_extensions([san([dns("leaf.test")])]);
    for value in [
        tlv(0x0c, ""),
        tlv(0x0c, [0xff]),
        tlv(0x13, "_bad"),
        tlv(0x14, [0x80]),
        tlv(0x1e, [0]),
        tlv(0x1e, [0xd8, 0, 0xdc, 0]),
        tlv(0x1c, [0, 0, 1]),
        tlv(0x1c, [0, 0, 0xd8, 0]),
        tlv(0x1c, [0, 0x11, 0, 0]),
        tlv(0x16, "leaf.test"),
        tlv(4, "leaf.test"),
        tlv(5, []),
        tlv(2, [1]),
        tlv(0x0c, "a".repeat(65)),
    ] {
        for kind in [CN, ORG] {
            rejected(&Parts {
                subject: sequence([rdn(kind, value.clone())]),
                ..matching()
            });
        }
    }
    for invalid in [
        "leaf.test\0bad",
        "*.a.*",
        "é.test",
        "xn--a.test",
        "192.0.2.1",
        "leaf.test.",
    ] {
        rejected(&Parts {
            subject: sequence([rdn(CN, tlv(0x0c, invalid))]),
            ..matching()
        });
    }
    for invalid in [
        tlv(0x31, []),
        rdn(&[0x55, 4, 6], tlv(0x13, "Z")),
        rdn(&[0x55, 4, 6], tlv(0x0c, "ZZ")),
        rdn(&[0x55, 4, 0x80, 3], tlv(0x0c, "leaf.test")),
        tlv(0x31, sequence([tlv(6, CN)])),
        tlv(
            0x31,
            sequence([tlv(6, CN), tlv(0x0c, "leaf.test"), tlv(5, [])]),
        ),
        pair(CN, tlv(0x0c, "leaf.test")),
    ] {
        rejected(&Parts {
            subject: sequence([invalid]),
            ..matching()
        });
    }
}

#[test]
fn common_name_and_dns_owner_have_different_length_bounds() {
    let name = format!("{}.test", "a".repeat(59));
    let longer = format!("b{name}");
    assert_eq!(name.len(), 64);
    let cn = |text: &str| Parts {
        subject: sequence([rdn(CN, tlv(0x0c, text))]),
        ..Parts::new()
    };
    checked(&cn(&name), &[&name]).unwrap();
    assert!(checked(&cn(&longer), &[&longer]).is_err());
    let prefix = format!("{}.", "a".repeat(63)).repeat(3);
    let max = format!("{prefix}{}", "z".repeat(45));
    let san_only = Parts {
        subject: sequence([]),
        ..with_extensions([san([dns(&max), dns(&format!("*.{max}")), dns(&longer)])])
    };
    checked(&san_only, &[&longer, &max, &format!("*.{max}")]).unwrap();
    let over = format!("{max}z");
    rejected(&with_extensions([san([dns("leaf.test"), dns(&over)])]));
}

#[test]
fn only_nonempty_dns_general_names_are_accepted() {
    // RFC 5280 §4.2.1.6. Reject every other tag, mixed lists, and constructed [2].
    for tag in [0xa0, 0x81, 0xa2, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88, 0x16] {
        rejected(&with_extensions([san([
            dns("leaf.test"),
            tlv(tag, "leaf.test"),
        ])]));
    }
    rejected(&with_extensions([san([])]));
    for name in [
        dns(""),
        dns("*.a.*"),
        dns("a..b"),
        dns("é.test"),
        dns("xn--a.test"),
        dns("leaf.test\0extra"),
        dns("192.0.2.1"),
        tlv(0x82, [0xff]),
    ] {
        rejected(&with_extensions([san([name])]));
    }
    for invalid in [
        vec![],
        [sequence([dns("leaf.test")]), tlv(5, [])].concat(),
        tlv(0x31, dns("leaf.test")),
        tlv(0x30, [0x82, 0x81, 1, b'a']),
    ] {
        rejected(&with_extensions([pair(SAN, tlv(4, invalid))]));
    }
}

#[test]
fn reject_ambiguous_extension_requests_and_repeated_non_san_oids() {
    let good = san([dns("leaf.test")]);
    let other = san([dns("else.test")]);
    let first = extensions([good.clone()]);
    let second = extensions([other.clone()]);
    for attribute in [
        [first.clone(), first.clone()].concat(),
        [second, first].concat(),
        pair(
            EXTENSIONS,
            tlv(0x31, [sequence([good.clone()]), sequence([other])].concat()),
        ),
        pair(EXTENSIONS, tlv(0x31, sequence([]))),
        pair(EXTENSIONS, sequence([good.clone()])),
        pair(EXTENSIONS, tlv(0x31, tlv(4, &good))),
    ] {
        rejected(&Parts {
            attributes: tlv(0xa0, attribute),
            ..Parts::new()
        });
    }
    rejected(&with_extensions([good.clone(), good.clone()]));
    let unrelated = pair(&[0x55, 29, 19], tlv(4, sequence([])));
    checked(
        &with_extensions([good.clone(), unrelated.clone()]),
        &["leaf.test"],
    )
    .unwrap();
    rejected(&with_extensions([unrelated.clone(), good, unrelated]));
}

#[test]
fn extension_critical_default_octets_and_oid_must_be_canonical() {
    let oid = tlv(6, SAN);
    let inner = sequence([dns("leaf.test")]);
    let value = tlv(4, &inner);
    let critical = sequence([oid.clone(), tlv(1, [0xff]), value.clone()]);
    checked(&with_extensions([critical]), &["leaf.test"]).unwrap();
    for invalid in [
        sequence([oid.clone(), tlv(1, [0]), value.clone()]),
        sequence([oid.clone(), tlv(1, [1]), value.clone()]),
        sequence([oid.clone(), tlv(1, [0xff]), tlv(1, [0xff]), value.clone()]),
        sequence([oid.clone(), value.clone(), tlv(5, [])]),
        sequence([oid.clone(), inner]),
        sequence([oid]),
        pair(&[0x55, 29, 0x80, 17], value.clone()),
        pair(&[0x55, 29, 0x81], value),
        pair(&[0x55, 29, 19], tlv(4, [0x30, 2, 0x05])),
    ] {
        rejected(&with_extensions([invalid]));
    }
}

#[test]
fn lower_identifier_limits_recheck_stored_orders_and_each_source() {
    let one = limits().with_identifiers(1).unwrap();
    let names = order(&["leaf.test", "next.test"]);
    let mut guard = Answers::new(&[], &[]);
    guard.fail = Some(Stage::NoCalls);
    let split = with_extensions([san([dns("next.test")])]);
    assert_eq!(
        CheckedCsr::from_der(&split.der(), &names, &guard, &one).unwrap_err(),
        CsrError::TooManyIdentifiers
    );
    for parts in [
        split,
        with_extensions([san([dns("leaf.test"), dns("next.test")])]),
        Parts {
            subject: sequence([
                rdn(CN, tlv(0x0c, "leaf.test")),
                rdn(CN, tlv(0x0c, "next.test")),
            ]),
            ..Parts::new()
        },
    ] {
        assert_eq!(
            CheckedCsr::from_der(&parts.der(), &order(&["leaf.test"]), &guard, &one).unwrap_err(),
            CsrError::InvalidRequest
        );
    }
    for count in [127_usize, 128, 129] {
        let values = (0..count)
            .map(|i| format!("id{i}.test"))
            .collect::<Vec<_>>();
        let names = DnsNames::parse(values.iter().take(128), &limits()).unwrap();
        let parts = Parts {
            subject: sequence(values.iter().map(|name| rdn(CN, tlv(0x0c, name)))),
            ..with_extensions([san(values.iter().rev().map(|name| dns(name)))])
        };
        let der = parts.der();
        let result =
            CheckedCsr::from_der(&der, &names, &Answers::new(&parts.spki, &der), &limits());
        assert_eq!(result.is_ok(), count <= 128);
    }
}
