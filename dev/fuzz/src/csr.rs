//! PKCS #10 syntax and exact DNS set checks against an independently encoded case.
//! No private key, request signature verification, nonce, admission or network operation.

use certwright::{
    AccountKey, AdapterError, AdapterResult, CheckedCsr, Crypto, CsrError, Digest, DnsNames,
    KeyAlgorithm, KeyFingerprint, Limits, PublicKey, Signature,
};

use crate::{limits, measured};

// Public test point from docs/vectors/keys.json, p384.spki. RFC 5480 §2.1.1.
const SPKI: &[u8] = &[
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x38, 0x93, 0xaf, 0x5a, 0xf5, 0x31, 0xff, 0xe1,
    0xa0, 0xe1, 0x14, 0x1a, 0x50, 0x38, 0x8c, 0x27, 0x3a, 0xca, 0x58, 0x2c, 0x13, 0x19, 0x72, 0x6c,
    0x81, 0x77, 0x07, 0x55, 0xa3, 0x92, 0xf3, 0xba, 0xf9, 0xea, 0x39, 0x13, 0x49, 0xb1, 0x35, 0x12,
    0x12, 0x8f, 0xcc, 0x9e, 0x6b, 0x2c, 0x73, 0xe8, 0x17, 0x79, 0x28, 0x2f, 0xc7, 0xce, 0xdb, 0xbb,
    0xa1, 0x55, 0xba, 0xdf, 0x8c, 0x27, 0x22, 0x43, 0xa1, 0xfa, 0xd6, 0xf7, 0xe9, 0xe1, 0xd2, 0x9c,
    0xa6, 0xdd, 0x27, 0x88, 0xe7, 0x7a, 0xcb, 0x50, 0x42, 0x07, 0x82, 0x60, 0x32, 0x1a, 0x92, 0xd8,
    0x48, 0xb6, 0x45, 0xd9, 0xcb, 0xd3, 0xf5, 0xa1,
];
// Design §4.3. Keep the runner's cap one byte above the configured DER maximum.
const CAP: usize = 524_288;

// This provider recognizes only the exact public fixture and distinguishes the two
// expected digest inputs with sentinels. It makes no claim about cryptographic validity.
struct Fixture<'a>(&'a [u8]);

impl Crypto for Fixture<'_> {
    fn sha256(&self, data: &[u8]) -> AdapterResult<Digest> {
        match data {
            SPKI => Ok(Digest::new([1; 32])),
            bytes if bytes == self.0 => Ok(Digest::new([2; 32])),
            _ => Err(AdapterError::Failed),
        }
    }

    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()> {
        if key.algorithm() == KeyAlgorithm::P384 && key.spki_der() == SPKI {
            Ok(())
        } else {
            Err(AdapterError::PolicyDenied)
        }
    }

    fn verify_es256(&self, _: &AccountKey, _: &[u8], _: &Signature) -> AdapterResult<()> {
        panic!("request preflight does not verify account signatures")
    }
}

// X.690 §§8.1.3 and 10.1. Encode minimal definite lengths independently of the reader.
pub(crate) fn tlv(tag: u8, contents: impl AsRef<[u8]>) -> Vec<u8> {
    let value = contents.as_ref();
    let mut der = vec![tag];
    if value.len() < 128 {
        der.push(u8::try_from(value.len()).unwrap());
    } else {
        let n = value.len().to_be_bytes();
        let start = n.iter().position(|byte| *byte != 0).unwrap();
        der.push(0x80 | u8::try_from(n.len() - start).unwrap());
        der.extend_from_slice(&n[start..]);
    }
    der.extend_from_slice(value);
    der
}

pub(crate) fn sequence<const N: usize>(values: [Vec<u8>; N]) -> Vec<u8> {
    tlv(0x30, values.into_iter().flatten().collect::<Vec<_>>())
}

// RFC 2986 §4, RFC 2985 §5.4.2, RFC 5280 §4.2.1.6. Use a second synthetic
// extension to exercise structural checks without changing the order identities.
fn request(open: &[u8], reverse: bool) -> Vec<u8> {
    let mut names = [tlv(0x82, "EXAMPLE.org"), tlv(0x82, "*.example.ORG")];
    if reverse {
        names.reverse();
    }
    let san = sequence([tlv(6, [0x55, 0x1d, 0x11]), tlv(4, sequence(names))]);
    let extra = sequence([tlv(6, [0x2a, 3]), tlv(4, open)]);
    let extension_request = sequence([
        tlv(6, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14]),
        tlv(0x31, sequence([san, extra])),
    ]);
    let info = sequence([
        tlv(2, [0]),
        tlv(0x30, []),
        SPKI.to_vec(),
        tlv(0xa0, extension_request),
    ]);
    // RFC 5758 §3.2 and RFC 3279 §2.2.3. Syntax-only ECDSA with SHA-384.
    let algorithm = sequence([tlv(6, [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3])]);
    let bits = tlv(3, [0, 0x30, 6, 2, 1, 1, 2, 1, 2]);
    sequence([info, algorithm, bits])
}

fn preflight(input: &[u8], names: &DnsNames, policy: &Limits) -> Result<(), CsrError> {
    let accepted = measured(|| CheckedCsr::from_der(input, names, &Fixture(input), policy))?;
    assert!(accepted.der().eq(input));
    assert!(accepted.public_key().spki_der().eq(SPKI));
    assert_eq!(accepted.public_key().algorithm(), KeyAlgorithm::P384);
    assert_eq!(accepted.fingerprint(), KeyFingerprint::from_v1([1; 32]));
    assert_eq!(accepted.digest(), Digest::new([2; 32]));
    assert_eq!(accepted.names(), names);
    Ok(())
}

// X.690 §8.19.2. The two bytes select one of 16,384 consecutive first subidentifiers.
// The following arc is always 1. X.690 §8.19.4 imposes no upper bound of 39 under 2.
fn example(first: u16) -> Vec<u8> {
    let upper = u8::try_from(first >> 7).unwrap();
    let low = u8::try_from(first & 127).unwrap();
    if upper == 0 {
        tlv(6, [low, 1])
    } else {
        tlv(6, [upper | 0x80, low, 1])
    }
}

/// Check an input under the public fixture policy and a fresh generated syntax case.
///
/// # Panics
///
/// Signals a mismatch in the accepted names, bytes, key, size or digest inputs.
pub fn csr(input: &[u8]) {
    if input.len() > CAP + 1 {
        return;
    }
    let policy = limits();
    assert_eq!(policy.csr_bytes(), CAP);
    let names = DnsNames::parse(["*.example.org", "example.org"], &policy).unwrap();
    let result = preflight(input, &names, &policy);
    if input.len() > CAP {
        assert_eq!(result, Err(CsrError::TooLarge));
    }
    let selector = match input {
        [a, b, ..] => u16::from_be_bytes([*a, *b]),
        [v] => u16::from(*v),
        [] => 120,
    };
    let original = request(&example(selector & 0x3fff), selector & 0x4000 != 0);
    preflight(&original, &names, &policy).unwrap();
    let too_small = policy.with_csr_bytes(original.len() - 1).unwrap();
    assert_eq!(
        preflight(&original, &names, &too_small),
        Err(CsrError::TooLarge)
    );
}

#[cfg(test)]
mod tests {
    use super::{CAP, CsrError, DnsNames, csr, example, limits, preflight, request, tlv};

    #[test]
    fn first_subidentifier_is_not_an_unrestricted_quotient_by_forty() {
        // X.690 (2021) §§8.19.3–8.19.5. 2.40.1 was independently encoded with
        // OpenSSL asn1parse -genstr OID:2.40.1. The standard's example is 2.999.3.
        let policy = limits();
        let names = DnsNames::parse(["example.org", "*.example.org"], &policy).unwrap();
        for (number, expected) in [
            (39, &[6, 2, 39, 1][..]),
            (40, &[6, 2, 40, 1]),
            (79, &[6, 2, 79, 1]),
            (80, &[6, 2, 80, 1]),
            (119, &[6, 2, 119, 1]),
            (120, &[6, 2, 0x78, 1]),
            (127, &[6, 2, 0x7f, 1]),
            (128, &[6, 3, 0x81, 0, 1]),
            (1079, &[6, 3, 0x88, 0x37, 1]),
        ] {
            assert_eq!(example(number), expected);
            for reverse in [false, true] {
                preflight(&request(expected, reverse), &names, &policy).unwrap();
            }
        }
        preflight(&request(&[6, 3, 0x88, 0x37, 3], false), &names, &policy).unwrap();
        for bytes in [&[][..], &[0x80, 0x78, 1], &[0x78, 0x80, 1], &[0x81]] {
            let der = request(&tlv(6, bytes), false);
            assert_eq!(
                preflight(&der, &names, &policy),
                Err(CsrError::InvalidRequest)
            );
        }
    }

    #[test]
    fn universal_string_support_is_scoped_to_the_directory_string_reader() {
        // X.690 §8.23 and design §7.4. The subject decoder has an explicit
        // UniversalString case. Unknown extension values use the closed tag profile.
        let policy = limits();
        let names = DnsNames::parse(["example.org", "*.example.org"], &policy).unwrap();
        let utf8 = request(&tlv(0x0c, b"A"), false);
        preflight(&utf8, &names, &policy).unwrap();
        let wide = request(&tlv(0x1c, [0, 0, 0, 65]), false);
        assert_eq!(
            preflight(&wide, &names, &policy),
            Err(CsrError::InvalidRequest)
        );
    }

    #[test]
    fn the_expected_dns_set_cannot_omit_the_wildcard() {
        let policy = limits();
        let der = request(&example(120), true);
        let names = DnsNames::parse(["example.org"], &policy).unwrap();
        assert_eq!(
            preflight(&der, &names, &policy),
            Err(CsrError::NamesMismatch)
        );
    }

    #[test]
    fn full_size_request_checks_apply_to_the_original_encoding() {
        // X.690 §§8.7 and 10.1. A primitive OCTET STRING can fill an open value.
        let policy = limits();
        let names = DnsNames::parse(["example.org", "*.example.org"], &policy).unwrap();
        let initial = request(&tlv(4, vec![0; CAP]), false);
        let overhead = initial.len() - CAP;
        for size in [CAP - 1, CAP, CAP + 1] {
            let bytes = request(&tlv(4, vec![0; size - overhead]), false);
            assert_eq!(bytes.len(), size);
            let result = preflight(&bytes, &names, &policy);
            if size > CAP {
                assert_eq!(result, Err(CsrError::TooLarge));
            } else {
                result.unwrap();
            }
            csr(&bytes);
        }
    }
}
