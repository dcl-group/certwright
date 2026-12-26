//! Draft-ietf-tls-trust-anchor-ids-08 §§4, 5.3.1 and 7–7.3, and design §§4.3 and 11.3.
//! The repository vectors are shared with an independent binary reader in docs/vectors.
#![cfg(test)]
#![cfg(feature = "mtc")]

use std::fmt::Debug;

use certwright::{CertificateProperties, FailureKind, TrustAnchorPattern};
use serde_json::Value;

fn hex(text: &str) -> Vec<u8> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    assert_eq!(rest, b"");
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn reject(bytes: &[u8]) {
    assert_eq!(
        CertificateProperties::parse(bytes),
        Err(FailureKind::InvalidResponse)
    );
}

fn check_pattern(pattern: TrustAnchorPattern<'_>, expected: &[(&[u8], Option<&[u8]>)]) {
    assert!(
        pattern
            .ranges()
            .map(|r| (r.lower(), r.upper()))
            .eq(expected.iter().copied())
    );
}

fn check_positive(properties: &CertificateProperties, result: &str) {
    assert_eq!(properties.is_empty(), result == "empty");
    let id = properties.trust_anchor_id();
    match result {
        "id-and-two-groups" | "id-32473.1" => {
            let id = id.unwrap();
            assert_eq!(id.as_bytes(), b"\x81\xfd\x59\x01");
            assert!(id.components().eq([&b"\x81\xfd\x59"[..], b"\x01"]));
        }
        "id-zero" => assert!(id.unwrap().components().eq([b"\0"])),
        "id-32-components" => assert!(id.unwrap().components().eq([b"\x01"; 32])),
        "empty" | "preserve-reserved" | "preserve-unknown" | "large-bound" | "finite-upper-128" => {
            assert!(id.is_none());
        }
        _ => panic!("missing vector expectation"),
    }

    let mut groups = properties.trust_anchor_groups();
    match result {
        // Trust Anchor IDs draft 08 §7.3. Check every range in both published patterns.
        "id-and-two-groups" => {
            let first = groups.next().unwrap();
            assert_eq!(first.as_bytes(), hex("910b910b0202648148"));
            check_pattern(
                first,
                &[
                    (b"\x91\x0b", Some(b"\x91\x0b")),
                    (b"\x02", Some(b"\x02")),
                    (b"\x64", Some(b"\x81\x48")),
                ],
            );
            let second = groups.next().unwrap();
            assert_eq!(second.as_bytes(), hex("81fd5981fd5903032a80648148"));
            check_pattern(
                second,
                &[
                    (b"\x81\xfd\x59", Some(b"\x81\xfd\x59")),
                    (b"\x03", Some(b"\x03")),
                    (b"\x2a", None),
                    (b"\x64", Some(b"\x81\x48")),
                ],
            );
        }
        "large-bound" => check_pattern(
            groups.next().unwrap(),
            &[(&hex("8180808080808080808000"), None)],
        ),
        "finite-upper-128" => check_pattern(groups.next().unwrap(), &[(b"\0", Some(b"\x81\0"))]),
        _ => {}
    }
    assert!(groups.next().is_none());

    let mut opaque = properties
        .opaque_properties()
        .map(|p| (p.property_type(), p.data()));
    match result {
        "preserve-reserved" => assert_eq!(opaque.next().unwrap(), (2, &b"\x01\xff"[..])),
        "preserve-unknown" => assert_eq!(opaque.next().unwrap(), (0xfffe, &b"\xab"[..])),
        _ => {}
    }
    assert!(opaque.next().is_none());
}

#[test]
fn all_pinned_binary_vectors() {
    let inputs: Value =
        serde_json::from_slice(include_bytes!("../../../docs/vectors/properties.json")).unwrap();
    let cases = inputs["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    for case in cases {
        let bytes = hex(case["hex"].as_str().unwrap());
        let result = case["result"].as_str().unwrap();
        if result.starts_with("reject-") {
            assert_eq!(
                CertificateProperties::parse(&bytes),
                Err(FailureKind::InvalidResponse),
                "{result}"
            );
        } else {
            let properties = CertificateProperties::parse(&bytes).unwrap();
            assert_eq!(properties.as_bytes(), bytes);
            check_positive(&properties, result);
            // No shorter prefix or appended octet is a complete list.
            for end in 0..bytes.len() {
                reject(&bytes[..end]);
            }
            reject(&[bytes.as_slice(), &[0]].concat());
        }
    }
    reject(&[]);
}

// MTC draft 09 §§8.1–8.2.1, the two type-0 inputs from docs/vectors/boundaries.mjs.
// Different path hints imply nothing about the identity or trustworthiness of the issuer.
#[test]
fn standalone_and_landmark_ids_remain_distinct() {
    let primary = CertificateProperties::parse(&hex("00080000000481fd5964")).unwrap();
    let alternate = CertificateProperties::parse(&hex("000b0000000781fd596401082a")).unwrap();
    let short = primary.trust_anchor_id().unwrap();
    let long = alternate.trust_anchor_id().unwrap();
    assert_ne!(short, long);
    assert!(short.components().eq([&b"\x81\xfd\x59"[..], b"\x64"]));
    assert!(
        long.components()
            .eq([&b"\x81\xfd\x59"[..], b"\x64", b"\x01", b"\x08", b"\x2a"])
    );
}

fn frame(data: &[u8]) -> Vec<u8> {
    let size = u16::try_from(data.len()).unwrap().to_be_bytes();
    [size.as_slice(), data].concat()
}

fn entry(kind: u16, data: &[u8]) -> Vec<u8> {
    [kind.to_be_bytes().as_slice(), &frame(data)].concat()
}

fn groups(patterns: &[u8]) -> Vec<u8> {
    frame(&entry(1, &frame(patterns)))
}

fn redacted(name: &str, value: &impl Debug) {
    let expected = format!("{name} {{ .. }}");
    assert_eq!(format!("{value:?}"), expected);
    assert!(
        format!("{value:#?}")
            .split_whitespace()
            .eq(expected.split_whitespace())
    );
}

#[test]
fn mixed_lists_retain_all_opaque_data_and_redact_every_view() {
    let mut bytes = frame(
        &[
            entry(0, b"\x01"),
            entry(1, &frame(&[2, 0, 0x80])),
            entry(2, b"\xff\0"),
            entry(255, b""),
            entry(256, b"\x80"),
            entry(u16::MAX, b"opaque"),
        ]
        .concat(),
    );
    let properties = CertificateProperties::parse(&bytes).unwrap();
    let copy = properties.clone();
    assert_eq!(copy, properties);
    assert_eq!(properties.as_bytes(), bytes);
    assert!(
        properties
            .opaque_properties()
            .map(|p| (p.property_type(), p.data()))
            .eq([
                (2, &b"\xff\0"[..]),
                (255, b""),
                (256, b"\x80"),
                (u16::MAX, b"opaque"),
            ])
    );
    *bytes.last_mut().unwrap() = b'!';
    assert_ne!(properties, CertificateProperties::parse(&bytes).unwrap());
    assert_eq!(copy.as_bytes().last(), Some(&b'e'));

    let pattern = properties.trust_anchor_groups().next().unwrap();
    redacted("CertificateProperties", &properties);
    redacted("TrustAnchorId", &properties.trust_anchor_id().unwrap());
    redacted("TrustAnchorPattern", &pattern);
    redacted("TrustAnchorRange", &pattern.ranges().next().unwrap());
    redacted(
        "OpaqueProperty",
        &properties.opaque_properties().last().unwrap(),
    );
}

#[test]
fn nested_vectors_cannot_consume_the_next_field_or_pattern() {
    // All enclosing lengths are correct. A second entry or pattern cannot finish the first.
    reject(&frame(&[entry(0, &[0x81]), entry(2, &[1])].concat()));
    reject(&frame(&[entry(1, &[0, 3, 2, 0]), entry(2, &[])].concat()));
    reject(&groups(&[2, 0, 0x81, 2, 1, 1]));
    reject(&groups(&[2, 0, 0x80, 0]));
    reject(&groups(&[4, 0, 0x80, 0x80, 1]));
    reject(&groups(&[3, 0, 0x80, 0]));
    reject(&groups(&[3, 0x81, 0x80, 0x81]));
    reject(&groups(&[5, 0x81, 0x80, 0, 0xff, 0x7f]));
    reject(&groups(&[4, 0x81, 1, 0x81, 0]));
    let ordered = CertificateProperties::parse(&groups(&[5, 0xff, 0x7f, 0x81, 0x80, 0])).unwrap();
    check_pattern(
        ordered.trust_anchor_groups().next().unwrap(),
        &[(b"\xff\x7f", Some(b"\x81\x80\0"))],
    );
}

#[test]
fn property_and_pattern_counts_have_independent_ceilings() {
    // Design §4.3 and the generated boundary cases in docs/vectors/properties.mjs.
    let mut fields: Vec<u8> = (2..258).flat_map(|kind| entry(kind, &[])).collect();
    let parsed = CertificateProperties::parse(&frame(&fields)).unwrap();
    assert_eq!(parsed.opaque_properties().count(), 256);
    fields.extend(entry(258, &[]));
    reject(&frame(&fields));

    let mut patterns = [2, 1, 2].repeat(256);
    let parsed = CertificateProperties::parse(&groups(&patterns)).unwrap();
    assert_eq!(parsed.trust_anchor_groups().count(), 256);
    patterns.extend([2, 1, 2]);
    reject(&groups(&patterns));
}

#[test]
fn full_wire_widths_preserve_arbitrary_precision_and_exact_lengths() {
    // Trust Anchor IDs draft 08 §§4 and 7.2. Exercise one 32-byte ID component and
    // both a single large component and many pairs inside a 255-byte pattern.
    let mut component = [0xff; 32];
    component[31] = 0x7f;
    let id = CertificateProperties::parse(&frame(&entry(0, &component))).unwrap();
    assert!(id.trust_anchor_id().unwrap().components().eq([&component]));

    let mut patterns = vec![0xff; 256];
    patterns[254] = 0x7f;
    patterns[255] = 0x80;
    patterns.extend([255, 0x81, 0, 0x80]);
    patterns.extend([0, 0].repeat(126));
    let all = CertificateProperties::parse(&groups(&patterns)).unwrap();
    let mut groups = all.trust_anchor_groups();
    check_pattern(groups.next().unwrap(), &[(&patterns[1..255], None)]);
    assert_eq!(groups.next().unwrap().ranges().count(), 127);
    assert!(groups.next().is_none());

    // A single unknown entry can occupy the entire uint16-framed body.
    let value = vec![0xab; 65_531];
    let mut bytes = frame(&entry(2, &value));
    let parsed = CertificateProperties::parse(&bytes).unwrap();
    assert_eq!(parsed.opaque_properties().next().unwrap().data(), value);
    bytes.push(0);
    reject(&bytes);
}

#[test]
fn external_issuance_identity_checks_relative_oid_and_log_boundaries() {
    use certwright::{Digest, KeyFingerprint, MtcIdentity};
    // MTC draft 09 §§5.1–5.2. Include the separator and every log-number octet.
    let identity = |ca: &[u8], log, index| {
        MtcIdentity::new(
            ca,
            log,
            index,
            Digest::new([3; 32]),
            Digest::new([4; 32]),
            KeyFingerprint::from_v1([5; 32]),
        )
    };
    for malformed in [&[][..], &[0x80], &[0x80, 0], &[1, 0x81]] {
        assert!(identity(malformed, 1, 0).is_err());
    }
    assert!(identity(&[0], 0, 0).is_err());
    assert!(identity(&[0], 1, 0xffff_ffff_ffff).is_err());
    for (log, cap) in [
        (1, 30),
        (127, 30),
        (128, 29),
        (16_383, 29),
        (16_384, 28),
        (u16::MAX, 28),
    ] {
        let ca = vec![1; cap];
        let id = identity(&ca, log, 0xffff_ffff_fffe).unwrap();
        assert_eq!(id.ca_id(), ca);
        assert_eq!(id.log_number(), log);
        assert_eq!(id.entry_index(), 0xffff_ffff_fffe);
        assert_eq!(id.entry_hash(), Digest::new([3; 32]));
        assert_eq!(id.contents_digest(), Digest::new([4; 32]));
        assert_eq!(id.key(), KeyFingerprint::from_v1([5; 32]));
        assert!(identity(&vec![1; cap + 1], log, 0).is_err());
    }
}

#[test]
fn group_membership_needs_equal_arity_and_inclusive_arbitrary_precision_bounds() {
    use certwright::TrustAnchorId;
    // Trust Anchor IDs draft 08 §5.3.1. 32473.{123-456}.{789-}.
    let pattern = hex("81fd5981fd597b8348861580");
    let list = CertificateProperties::parse(&groups(
        &[&[u8::try_from(pattern.len()).unwrap()][..], &pattern].concat(),
    ))
    .unwrap();
    let pattern = list.trust_anchor_groups().next().unwrap();
    for (bytes, matches) in [
        ("81fd597b8615", true),
        ("81fd5983488615", true),
        ("81fd598348ffffffffffffffffff7f", true),
        ("81fd597b", false),
        ("81fd597b861500", false),
        ("81fd5a7b8615", false),
        ("81fd597a8615", false),
        ("81fd5983498615", false),
        ("81fd597b8614", false),
    ] {
        assert_eq!(
            pattern.contains(TrustAnchorId::parse(&hex(bytes)).unwrap()),
            matches
        );
    }
    for bytes in [&[][..], &[0x80], &[0, 0x80, 0], &[1, 0x81], &[1; 33]] {
        assert_eq!(TrustAnchorId::parse(bytes), Err(FailureKind::InvalidInput));
    }
}
