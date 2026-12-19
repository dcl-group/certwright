//! Independent byte construction for the RFC 2986 §4 grammar and X.690 §§8, 10 and 11.
//! Except for the separate signed vectors, these requests exercise syntax only.

use certwright::{CheckedCsr, CsrError};

use super::{Answers, Stage, checked, key_data, limits, order, rejected};

// RFC 5280 Appendix A.1, §4.2.1.6 and RFC 2985 §5.4.2.
pub(super) const CN: &[u8] = &[0x55, 4, 3];
pub(super) const ORG: &[u8] = &[0x55, 4, 10];
pub(super) const SAN: &[u8] = &[0x55, 29, 17];
pub(super) const EXTENSIONS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14];
// RFC 5758 §3.2 and RFC 3279 §2.2.3.
pub(super) const SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
pub(super) const PAIR: &[u8] = &[0x30, 6, 2, 1, 1, 2, 1, 2];

pub(super) fn tlv(tag: u8, value: impl AsRef<[u8]>) -> Vec<u8> {
    let value = value.as_ref();
    let mut der = vec![tag];
    if value.len() < 128 {
        der.push(u8::try_from(value.len()).unwrap());
    } else {
        let length = value.len().to_be_bytes();
        let start = length.iter().position(|byte| *byte != 0).unwrap();
        let bytes = &length[start..];
        der.push(0x80 | u8::try_from(bytes.len()).unwrap());
        der.extend_from_slice(bytes);
    }
    der.extend_from_slice(value);
    der
}

pub(super) fn sequence(parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    tlv(0x30, parts.into_iter().flatten().collect::<Vec<_>>())
}

pub(super) fn pair(oid: &[u8], value: Vec<u8>) -> Vec<u8> {
    sequence([tlv(6, oid), value])
}

pub(super) fn rdn(oid: &[u8], value: Vec<u8>) -> Vec<u8> {
    tlv(0x31, pair(oid, value))
}

pub(super) fn extensions(values: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    pair(EXTENSIONS, tlv(0x31, sequence(values)))
}

pub(super) fn san(names: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    pair(SAN, tlv(4, sequence(names)))
}

pub(super) fn bits(signature: &[u8]) -> Vec<u8> {
    tlv(3, [&[0], signature].concat())
}

pub(super) struct Parts {
    pub(super) version: Vec<u8>,
    pub(super) subject: Vec<u8>,
    pub(super) spki: Vec<u8>,
    pub(super) attributes: Vec<u8>,
    pub(super) algorithm: Vec<u8>,
    pub(super) signature: Vec<u8>,
}

impl Parts {
    pub(super) fn new() -> Self {
        Self {
            version: tlv(2, [0]),
            subject: sequence([rdn(CN, tlv(0x0c, "leaf.test"))]),
            spki: key_data("p256", "spki"),
            attributes: tlv(0xa0, []),
            algorithm: sequence([tlv(6, SHA256)]),
            signature: bits(PAIR),
        }
    }

    fn info(&self) -> Vec<u8> {
        sequence([
            self.version.clone(),
            self.subject.clone(),
            self.spki.clone(),
            self.attributes.clone(),
        ])
    }

    pub(super) fn der(&self) -> Vec<u8> {
        sequence([self.info(), self.algorithm.clone(), self.signature.clone()])
    }
}

#[test]
fn every_truncation_and_trailing_or_indefinite_der_fails_before_key_use() {
    let parts = Parts::new();
    let der = parts.der();
    let names = order(&["leaf.test"]);
    let mut guard = Answers::new(&[], &[]);
    guard.fail = Some(Stage::NoCalls);
    let refuse = |input: &[u8]| {
        assert_eq!(
            CheckedCsr::from_der(input, &names, &guard, &limits()).unwrap_err(),
            CsrError::InvalidRequest
        );
    };
    for cut in 0..der.len() {
        refuse(&der[..cut]);
    }
    let inner = [
        parts.info(),
        parts.algorithm.clone(),
        parts.signature.clone(),
    ]
    .concat();
    let len = u8::try_from(inner.len()).unwrap();
    for invalid in [
        [&der[..], &[0]].concat(),
        [der.clone(), der.clone()].concat(),
        [&[0x30, 0x82, 0, len], &inner[..]].concat(),
        [&[0x30, 0x80], &inner[..], &[0, 0]].concat(),
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        tlv(0x31, &inner),
        tlv(0x30, [inner, tlv(5, [])].concat()),
        sequence([parts.info(), parts.algorithm.clone()]),
        sequence([parts.algorithm.clone(), parts.signature.clone()]),
        sequence([parts.info(), parts.signature, parts.algorithm]),
    ] {
        refuse(&invalid);
    }
}

#[test]
fn version_required_attributes_and_exact_nested_consumption() {
    for version in [
        vec![],
        tlv(2, []),
        tlv(2, [1]),
        tlv(2, [0, 0]),
        tlv(2, [0xff]),
        tlv(1, [0]),
        vec![2, 0x81, 1, 0],
    ] {
        rejected(&Parts {
            version,
            ..Parts::new()
        });
    }
    for attributes in [
        vec![],
        tlv(0x31, []),
        tlv(0x80, []),
        tlv(0xa1, []),
        tlv(0xa0, tlv(0x31, [])),
        [tlv(0xa0, []), tlv(5, [])].concat(),
        tlv(0xa0, sequence([])),
        tlv(0xa0, pair(&[0x2a, 3], tlv(0x31, []))),
        tlv(0xa0, pair(&[0x2a, 3], tlv(0x30, tlv(5, [])))),
        tlv(
            0xa0,
            sequence([tlv(6, [0x2a, 3]), tlv(0x31, tlv(5, [])), tlv(5, [])]),
        ),
    ] {
        rejected(&Parts {
            attributes,
            ..Parts::new()
        });
    }
}

#[test]
fn canonical_sets_are_checked_before_any_sorting() {
    let a = pair(CN, tlv(0x0c, "leaf.test"));
    let b = pair(ORG, tlv(0x0c, "synthetic"));
    let first = pair(&[0x2a, 3], tlv(0x31, tlv(2, [1])));
    let second = pair(&[0x2a, 4], tlv(0x31, tlv(2, [2])));
    let mut parts = Parts {
        subject: sequence([tlv(0x31, [&a[..], &b[..]].concat())]),
        attributes: tlv(0xa0, [&first[..], &second[..]].concat()),
        ..Parts::new()
    };
    checked(&parts, &["leaf.test"]).unwrap();
    parts.attributes = tlv(0xa0, [second, first].concat());
    rejected(&parts);
    parts.attributes = tlv(0xa0, []);
    parts.subject = sequence([tlv(0x31, [b, a].concat())]);
    rejected(&parts);
    let unsorted = [tlv(2, [2]), tlv(2, [1])].concat();
    rejected(&Parts {
        attributes: tlv(0xa0, pair(&[0x2a, 3], tlv(0x31, unsorted))),
        ..Parts::new()
    });
}

#[test]
fn open_values_still_require_valid_bounded_der() {
    let with_value = |value| Parts {
        attributes: tlv(0xa0, pair(&[0x2a, 3], tlv(0x31, value))),
        ..Parts::new()
    };
    for invalid in [
        tlv(5, [0]),
        tlv(1, [1]),
        tlv(2, []),
        tlv(2, [0, 0]),
        tlv(3, [1, 1]),
        tlv(6, [0x2a, 0x80, 3]),
        tlv(6, [0x2a, 0x81]),
        tlv(0x0c, [0xff]),
        tlv(0x16, [0x80]),
        tlv(0x13, [0]),
        tlv(0x1e, [0xd8, 0]),
        tlv(0x1e, [0]),
        tlv(0x30, [0x05]),
        tlv(0xa7, [0x01, 2, 0xff]),
    ] {
        rejected(&with_value(invalid));
    }
    let mut value = tlv(5, []);
    for _ in 0..32 {
        value = sequence([value]);
    }
    checked(&with_value(value.clone()), &["leaf.test"]).unwrap();
    rejected(&with_value(sequence([value])));
}

#[test]
fn active_and_hard_byte_limits_cover_the_entire_original_request() {
    let names = order(&["leaf.test"]);
    let parts = Parts::new();
    let original = parts.der();
    let len = original.len();
    let lower = limits()
        .with_csr_bytes(len.checked_sub(1).unwrap())
        .unwrap();
    let mut no_calls = Answers::new(&[], &[]);
    no_calls.fail = Some(Stage::NoCalls);
    assert_eq!(
        CheckedCsr::from_der(&original, &names, &no_calls, &lower).unwrap_err(),
        CsrError::TooLarge
    );
    for cap in [len, len.checked_add(1).unwrap()] {
        let bounds = limits().with_csr_bytes(cap).unwrap();
        let provider = Answers::new(&parts.spki, &original);
        let csr = CheckedCsr::from_der(&original, &names, &provider, &bounds).unwrap();
        assert!(csr.der() == original);
    }

    let padded = |size| Parts {
        attributes: tlv(0xa0, pair(&[0x2a, 3], tlv(0x31, tlv(4, vec![0; size])))),
        ..Parts::new()
    };
    // These sizes all share the same long-form length widths.
    let cap = limits().csr_bytes();
    let overhead = padded(cap).der().len().checked_sub(cap).unwrap();
    for size in [524_287_usize, 524_288, 524_289] {
        let input = padded(size.checked_sub(overhead).unwrap());
        let der = input.der();
        assert_eq!(der.len(), size);
        let provider = Answers::new(&input.spki, &der);
        if size > cap {
            assert_eq!(
                CheckedCsr::from_der(&der, &names, &no_calls, &limits()).unwrap_err(),
                CsrError::TooLarge
            );
        } else {
            assert!(
                CheckedCsr::from_der(&der, &names, &provider, &limits())
                    .unwrap()
                    .der()
                    == der
            );
        }
    }
}
