//! Synthetic P-256 requests and a two-certificate response, created independently of the client.
//! Verify the signatures at construction. No private bytes enter a peer script.

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey,
    },
};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};

pub(super) const NAMES: &[&str] = &["*.leaf.test", "leaf.test"];

pub(super) fn leaf() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

// X.690 §§8.1 and 10.1. Only the small, definite-length test fields below.
fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    let [high, low] = u16::try_from(value.len()).unwrap().to_be_bytes();
    let mut bytes = match value.len() {
        0..=127 => vec![tag, low],
        128..=255 => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    bytes.extend_from_slice(value);
    bytes
}

fn sequence(fields: &[Vec<u8>]) -> Vec<u8> {
    field(0x30, &fields.concat())
}

// RFC 5758 §3.2 and RFC 3279 §2.2.3. No algorithm parameters, zero unused bits.
fn algorithm() -> Vec<u8> {
    sequence(&[field(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2])])
}

fn envelope(key: &EcdsaKeyPair, info: Vec<u8>) -> Vec<u8> {
    let signature = key.sign(&SystemRandom::new(), &info).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.public_key().as_ref())
        .verify(&info, signature.as_ref())
        .unwrap();
    sequence(&[
        info,
        algorithm(),
        field(3, &[&[0], signature.as_ref()].concat()),
    ])
}

fn spki(key: &EcdsaKeyPair) -> Vec<u8> {
    let encoded: PublicKeyX509Der<'_> = key.public_key().as_der().unwrap();
    encoded.as_ref().to_vec()
}

// RFC 5280 §4.2.1.6. A SAN-only request can change its name order without changing its key.
fn san(names: &[&str]) -> Vec<u8> {
    let dns: Vec<_> = names
        .iter()
        .map(|name| field(0x82, name.as_bytes()))
        .collect();
    sequence(&[field(6, &[0x55, 29, 17]), field(4, &sequence(&dns))])
}

// RFC 2986 §4 and RFC 2985 §5.4.2. One extensionRequest attribute with one value.
pub(super) fn signed(key: &EcdsaKeyPair, names: &[&str]) -> Vec<u8> {
    let extensions = sequence(&[
        field(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14]),
        field(0x31, &sequence(&[san(names)])),
    ]);
    let info = sequence(&[
        field(2, &[0]),
        sequence(&[]),
        spki(key),
        field(0xa0, &extensions),
    ]);
    envelope(key, info)
}

// RFC 8555 §7.4 and RFC 7515 §2. Encode the original caller bytes independently of CheckedCsr.
pub(super) fn payload(der: &[u8]) -> String {
    let mut encoded = vec![0; Base64UrlUnpadded::encoded_len(der)];
    let text = Base64UrlUnpadded::encode(der, &mut encoded).unwrap();
    format!(r#"{{"csr":"{text}"}}"#)
}

// RFC 5280 §§4.1, 4.2.1.3, 4.2.1.9 and Appendix A.1. Keep the signer separate
// from the loopback TLS root. These two objects exercise syntax and byte preservation only.
pub(super) fn chain(key: &EcdsaKeyPair) -> [Vec<u8>; 2] {
    issued_chain(key, NAMES, &[2], None)
}

// RFC 5280 §§4.1.2.2 and 4.2.1.1. The serial already includes its DER sign octet.
pub(super) fn issued_chain(
    key: &EcdsaKeyPair,
    names: &[&str],
    serial: &[u8],
    aki: Option<&[u8]>,
) -> [Vec<u8>; 2] {
    fn name(common: &[u8]) -> Vec<u8> {
        let pair = sequence(&[field(6, &[0x55, 4, 3]), field(0x0c, common)]);
        sequence(&[field(0x31, &pair)])
    }
    let issuer = leaf();
    let certificate =
        |number: &[u8], subject: &[u8], public: &EcdsaKeyPair, extensions: &[Vec<u8>]| {
            let tbs = sequence(&[
                field(0xa0, &field(2, &[2])),
                field(2, number),
                algorithm(),
                name(b"private-test-issuer"),
                sequence(&[field(0x17, b"300101000000Z"), field(0x17, b"300201000000Z")]),
                name(subject),
                spki(public),
                field(0xa3, &sequence(extensions)),
            ]);
            envelope(&issuer, tbs)
        };
    let critical = field(1, &[0xff]);
    let constraints = sequence(&[
        field(6, &[0x55, 29, 19]),
        critical.clone(),
        field(4, &sequence(std::slice::from_ref(&critical))),
    ]);
    let signing = sequence(&[
        field(6, &[0x55, 29, 15]),
        critical,
        field(4, &field(3, &[2, 4])),
    ]);
    let mut extensions = vec![san(names)];
    if let Some(id) = aki {
        extensions.push(sequence(&[
            field(6, &[0x55, 29, 35]),
            field(4, &sequence(&[field(0x80, id)])),
        ]));
    }
    [
        certificate(serial, b"leaf.test", key, &extensions),
        certificate(
            &[1],
            b"private-test-issuer",
            &issuer,
            &[constraints, signing],
        ),
    ]
}

// RFC 7468 §§3 and 5.1 and RFC 8555 §9.1, erratum 5983. Retain the final CRLF.
pub(super) fn pem(der: &[u8]) -> String {
    let mut encoded = vec![0; Base64::encoded_len(der)];
    let mut result = String::from("-----BEGIN CERTIFICATE-----\r\n");
    for line in Base64::encode(der, &mut encoded)
        .unwrap()
        .as_bytes()
        .chunks(64)
    {
        result.push_str(str::from_utf8(line).unwrap());
        result.push_str("\r\n");
    }
    result.push_str("-----END CERTIFICATE-----\r\n");
    result
}
