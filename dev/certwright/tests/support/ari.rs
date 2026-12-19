//! Synthetic envelopes derived from RFC 9773 Appendix A. No signature or trust claim.

use std::sync::OnceLock;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;

// RFC 9773 §4.1. The serial starts with a required zero octet.
pub(crate) const EXAMPLE: &str = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE";
pub(crate) const AKI_OID: &[u8] = b"\x06\x03\x55\x1d\x23";

pub(crate) fn decode(encoded: &Value) -> Vec<u8> {
    let text = encoded.as_str().unwrap();
    let mut buffer = vec![0; text.len()];
    let len = Base64UrlUnpadded::decode(text, &mut buffer).unwrap().len();
    buffer.truncate(len);
    buffer
}

pub(crate) fn example() -> &'static [u8] {
    static DER: OnceLock<Vec<u8>> = OnceLock::new();
    DER.get_or_init(|| {
        let data: Value =
            serde_json::from_slice(include_bytes!("../../../../docs/vectors/classic.json"))
                .unwrap();
        assert!(data["ari"]["id"].eq(EXAMPLE));
        decode(&data["ari"]["certificateDer"])
    })
}

// X.690 §§8.1.3 and 10.1. Update every affected enclosing length so each
// negative test reaches the intended field. No production decoder is used here.
pub(crate) fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let value = parts.concat();
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(u8::try_from(value.len()).unwrap());
    } else {
        let length = value.len().to_be_bytes();
        let first = length.iter().position(|byte| *byte != 0).unwrap();
        let n = &length[first..];
        out.push(0x80 | u8::try_from(n.len()).unwrap());
        out.extend_from_slice(n);
    }
    out.extend(value);
    out
}

pub(crate) fn certificate(serial: &[u8], extra: &[u8]) -> Vec<u8> {
    // Fixed Appendix A offsets. Retain the v3 field, signature identifier, issuer,
    // validity, subject and SPKI plus the original outer algorithm and signature.
    let der = example();
    let tbs = tlv(
        0x30,
        &[&der[7..12], &tlv(2, &[serial]), &der[19..205], extra],
    );
    tlv(0x30, &[&tbs, &der[242..]])
}

pub(crate) fn extensions(entries: &[&[u8]]) -> Vec<u8> {
    tlv(0xa3, &[&tlv(0x30, entries)])
}

pub(crate) fn authority(fields: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &[AKI_OID, &tlv(4, &[&tlv(0x30, fields)])])
}

pub(crate) fn leaf(key: &[u8], serial: &[u8]) -> Vec<u8> {
    certificate(serial, &extensions(&[&authority(&[&tlv(0x80, &[key])])]))
}
