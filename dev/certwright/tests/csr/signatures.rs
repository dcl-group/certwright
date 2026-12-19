//! Signature and public key encodings for RFC 3279 §2.2.3, RFC 5758 §3.2,
//! RFC 5480 §2, RFC 9881 §§2–4 and Appendix B, and design §5.4.

use certwright::{CheckedCsr, CsrError, KeyAlgorithm, KeyError};

use super::{
    Answers, Stage, checked,
    encoding::{PAIR, Parts, SHA256, bits, sequence, tlv},
    key_data, limits, order, rejected,
};

#[test]
fn parameter_free_ecdsa_sha2_only_and_zero_unused_bits() {
    for suffix in [1, 2, 3, 4] {
        let mut oid = SHA256.to_vec();
        *oid.last_mut().unwrap() = suffix;
        let parts = Parts {
            algorithm: sequence([tlv(6, oid)]),
            ..Parts::new()
        };
        checked(&parts, &["leaf.test"]).unwrap();
    }
    for algorithm in [
        sequence([]),
        sequence([tlv(6, SHA256), tlv(5, [])]),
        sequence([tlv(6, SHA256), tlv(6, SHA256)]),
        sequence([tlv(6, [0x2a, 3])]),
        sequence([tlv(6, [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1])]),
        sequence([tlv(6, [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 0x80, 2])]),
        tlv(6, SHA256),
    ] {
        rejected(&Parts {
            algorithm,
            ..Parts::new()
        });
    }
    for signature in [
        tlv(3, []),
        tlv(3, [0]),
        tlv(3, [&[1], PAIR].concat()),
        tlv(3, [&[8], PAIR].concat()),
        tlv(4, PAIR),
        bits(&[1; 64]),
        bits(&[1; 96]),
    ] {
        rejected(&Parts {
            signature,
            ..Parts::new()
        });
    }
}

#[test]
fn ecdsa_requires_two_positive_minimal_integers_of_the_curve_width() {
    let one = tlv(2, [1]);
    for invalid in [
        sequence([]),
        sequence([one.clone()]),
        sequence([one.clone(), one.clone(), one.clone()]),
        [PAIR, &[0]].concat(),
        tlv(0x31, [one.clone(), one.clone()].concat()),
        vec![0x30, 0x81, 6, 2, 1, 1, 2, 1, 2],
    ] {
        rejected(&Parts {
            signature: bits(&invalid),
            ..Parts::new()
        });
    }
    for value in [
        tlv(2, []),
        tlv(2, [0]),
        tlv(2, [0xff]),
        tlv(2, [0, 1]),
        tlv(4, [1]),
    ] {
        for pair in [[value.clone(), one.clone()], [one.clone(), value]] {
            let parts = Parts {
                signature: bits(&sequence(pair)),
                ..Parts::new()
            };
            assert_eq!(
                checked(&parts, &["leaf.test"]).unwrap_err(),
                CsrError::InvalidSignature
            );
        }
    }
    for (profile, width) in [("p256", 32_usize), ("p384", 48)] {
        let encoded = |n| tlv(2, [vec![0], vec![0x80; n]].concat());
        let mut parts = Parts {
            spki: key_data(profile, "spki"),
            signature: bits(&sequence([encoded(width), encoded(width)])),
            ..Parts::new()
        };
        checked(&parts, &["leaf.test"]).unwrap();
        parts.signature = bits(&sequence([
            encoded(width.checked_add(1).unwrap()),
            one.clone(),
        ]));
        rejected(&parts);
    }
}

#[test]
fn ml_dsa_signature_parameters_width_and_key_must_match() {
    // The three public keys are RFC 9881 Appendix C.2 vectors. The signature
    // octets here test only the Table 2 lengths and carry no proof of possession.
    for (profile, algorithm, suffix, width) in [
        ("mlDsa44", KeyAlgorithm::MlDsa44, 17, 2_420_usize),
        ("mlDsa65", KeyAlgorithm::MlDsa65, 18, 3_309),
        ("mlDsa87", KeyAlgorithm::MlDsa87, 19, 4_627),
    ] {
        let oid = |last| tlv(6, [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, last]);
        let mut parts = Parts {
            spki: key_data(profile, "spki"),
            algorithm: sequence([oid(suffix)]),
            signature: bits(&vec![0x55; width]),
            ..Parts::new()
        };
        let request = checked(&parts, &["leaf.test"]).unwrap();
        assert_eq!(request.public_key().algorithm(), algorithm);
        assert!(request.public_key().spki_der() == parts.spki);
        #[cfg(feature = "aws-lc-rs")]
        {
            let request = CheckedCsr::from_der(
                &parts.der(),
                &order(&["leaf.test"]),
                &certwright::AwsLcCrypto,
                &limits(),
            )
            .unwrap();
            assert!(
                request.fingerprint().as_bytes().as_slice() == key_data(profile, "fingerprint")
            );
        }
        for other in [17, 18, 19] {
            if other != suffix {
                parts.algorithm = sequence([oid(other)]);
                rejected(&parts);
            }
        }
        parts.algorithm = sequence([oid(suffix), tlv(5, [])]);
        rejected(&parts);
        parts.algorithm = sequence([tlv(6, SHA256)]);
        rejected(&parts);
        parts.algorithm = sequence([oid(suffix)]);
        for size in [width.checked_sub(1).unwrap(), width.checked_add(1).unwrap()] {
            parts.signature = bits(&vec![0x55; size]);
            rejected(&parts);
        }
        parts.signature = bits(&tlv(4, vec![0x55; width]));
        rejected(&parts);
        parts.signature = bits(&vec![0x55; width]);
        parts.spki = key_data("p256", "spki");
        rejected(&parts);
    }
}

#[test]
fn malformed_spkis_are_rejected_by_the_shared_importer_before_provider_validation() {
    let mut keys = vec![
        key_data("p256", "rejectedCompressedSpki"),
        key_data("p384", "rejectedCompressedSpki"),
    ];
    let ec = tlv(6, [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]);
    let curve = tlv(6, [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]);
    let point = bits(&[4; 65]);
    for algorithm in [
        sequence([ec.clone()]),
        sequence([ec.clone(), tlv(5, [])]),
        sequence([ec.clone(), sequence([])]),
        sequence([ec.clone(), curve.clone(), tlv(5, [])]),
        sequence([tlv(6, [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17]), tlv(5, [])]),
    ] {
        keys.push(sequence([algorithm, point.clone()]));
    }
    for key in [
        bits(&[6; 65]),
        bits(&[4; 64]),
        tlv(3, [&[1][..], &[4; 65]].concat()),
    ] {
        keys.push(sequence([sequence([ec.clone(), curve.clone()]), key]));
    }
    let mut guard = Answers::new(&[], &[]);
    guard.fail = Some(Stage::NoCalls);
    for spki in keys {
        let parts = Parts {
            spki,
            ..Parts::new()
        };
        let err = CheckedCsr::from_der(&parts.der(), &order(&["leaf.test"]), &guard, &limits())
            .unwrap_err();
        assert_eq!(err, CsrError::Key(KeyError::InvalidSpki));
    }
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn bundled_provider_rejects_an_invalid_point_of_the_right_width() {
    let mut parts = Parts::new();
    let start = parts.spki.len().checked_sub(64).unwrap();
    parts.spki[start..].fill(0);
    let result = CheckedCsr::from_der(
        &parts.der(),
        &order(&["leaf.test"]),
        &certwright::AwsLcCrypto,
        &limits(),
    );
    assert!(matches!(
        result,
        Err(CsrError::Key(KeyError::Validation(_)))
    ));
}
