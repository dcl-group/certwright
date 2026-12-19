//! Synthetic envelopes under RFC 5280 §§4.1–4.2 and X.690 §§8, 10 and 11.
//! The key and signature bytes intentionally carry no cryptographic assurance.

use crate::FailureKind;

use super::check;

// RFC 4055 §5 (sha256WithRSAEncryption) and RFC 3279 §2.3.1 (rsaEncryption).
const SIGNING: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
const RSA: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
const SPKI: &[u8] = b"\x30\x1a\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\
    \x03\x09\x00\x30\x06\x02\x01\x65\x02\x01\x03";
const SIGNATURE: &[u8] = b"\x03\x02\x00\x01";

// RFC 5280 §§4.1.2.1–4.1.2.6 and Appendix A.1. Common name A and a sign-preserving serial.
const V2: &[u8] = b"\xa0\x03\x02\x01\x01";
const V3: &[u8] = b"\xa0\x03\x02\x01\x02";
const SERIAL: &[u8] = b"\x02\x02\x00\x80";
const NAME: &[u8] = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
const VALIDITY: &[u8] = b"\x30\x20\x17\x0d600229000000Z\x18\x0f99991231235959Z";
const BASIC: [&[u8]; 6] = [SERIAL, SIGNING, NAME, VALIDITY, NAME, SPKI];

// Tiny test encoder, independent of the production reader. Recompute lengths so the
// negative cases can exercise inner fields without first failing an outer length.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let data = parts.concat();
    let mut result = vec![tag];
    match data.len() {
        0..=127 => result.push(u8::try_from(data.len()).unwrap()),
        128..=255 => result.extend([0x81, u8::try_from(data.len()).unwrap()]),
        _ => {
            result.push(0x82);
            result.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        }
    }
    result.extend(data);
    result
}

fn envelope(fields: &[&[u8]], algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&tlv(0x30, fields), algorithm, signature])
}

fn replace(index: usize, replacement: &[u8]) -> Vec<u8> {
    let mut fields = BASIC;
    fields[index] = replacement;
    envelope(&fields, SIGNING, SIGNATURE)
}

fn versioned(version: &[u8], optional: &[u8]) -> Vec<u8> {
    envelope(&[version, &BASIC.concat(), optional], SIGNING, SIGNATURE)
}

fn reject(bytes: &[u8]) {
    assert_eq!(check(bytes), Err(FailureKind::InvalidResponse));
}

#[test]
fn consume_exactly_one_complete_certificate() {
    let valid = envelope(&BASIC, SIGNING, SIGNATURE);
    check(&valid).unwrap();
    for len in 0..valid.len() {
        reject(&valid[..len]);
    }
    reject(&valid.repeat(2));
    reject(&[valid.as_slice(), &[0]].concat());
    reject(&tlv(0x30, &BASIC));
    reject(&envelope(&[], SIGNING, SIGNATURE));
    reject(&tlv(
        0x30,
        &[&tlv(0x30, &BASIC), SIGNING, SIGNATURE, SIGNATURE],
    ));
    for index in 0..BASIC.len() {
        reject(&replace(index, b""));
        reject(&replace(index, b"\x05\x00"));
    }
    for malformed in [
        b"\x30\x00".as_slice(),
        b"\x30\x80\x00\x00",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x85\x01\x00\x00\x00\x00",
        b"\x30\x81\x00",
        b"\x30\x82\x00\x01\x00",
    ] {
        reject(malformed);
    }
    for serial in [
        b"\x02\x00".as_slice(),
        b"\x02\x02\x00\x7f",
        b"\x02\x02\xff\x80",
        b"\x02\x81\x01\x01",
    ] {
        reject(&replace(0, serial));
    }
}

#[test]
fn require_matching_structured_identifiers_and_nonempty_bit_strings() {
    // RFC 5280 §§4.1.1.2–4.1.1.3 and 4.1.2.7. Exercise both identifiers together, then
    // separately so an equality test alone cannot satisfy the syntax checks.
    for bad in [
        b"\x30\x00".as_slice(),
        b"\x30\x02\x06\x00",
        b"\x30\x04\x06\x02\x80\x01",
        b"\x30\x04\x06\x02\x2a\x80",
        b"\x30\x06\x06\x01\x2a\x05\x01\x00",
        b"\x30\x07\x06\x01\x2a\x05\x00\x05\x00",
        b"\x30\x06\x06\x01\x2a\x30\x01\x05",
    ] {
        let mut fields = BASIC;
        fields[1] = bad;
        reject(&envelope(&fields, bad, SIGNATURE));
        reject(&replace(5, &tlv(0x30, &[bad, SIGNATURE])));
    }
    reject(&envelope(&BASIC, RSA, SIGNATURE));
    reject(&envelope(&BASIC, &tlv(0x30, &[&SIGNING[2..13]]), SIGNATURE));
    for bits in [
        b"".as_slice(),
        b"\x03\x00",
        b"\x03\x01\x00",
        b"\x03\x02\x08\x00",
        b"\x03\x02\x01\x01",
        b"\x04\x01\x01",
        b"\x03\x02\x00\x01\x05\x00",
    ] {
        reject(&envelope(&BASIC, SIGNING, bits));
        reject(&replace(5, &tlv(0x30, &[RSA, bits])));
    }
}

#[test]
fn check_names_and_time_syntax_without_evaluating_identity_or_expiry() {
    // RFC 5280 §§4.1.2.4–4.1.2.6 and Appendix A.1. Empty subject, sorted multivalued
    // RDN, UniversalString, and the full two-digit year range.
    check(&replace(4, b"\x30\x00")).unwrap();
    reject(&replace(2, b"\x30\x00"));
    let a = &NAME[4..];
    let b = b"\x30\x08\x06\x03\x55\x04\x03\x0c\x01B";
    let rdn = |values: &[&[u8]]| tlv(0x30, &[&tlv(0x31, values)]);
    check(&replace(2, &rdn(&[a, b]))).unwrap();
    reject(&replace(2, &rdn(&[b, a])));
    reject(&replace(4, &rdn(&[])));
    reject(&replace(4, &rdn(&[b"\x30\x00"])));
    let attribute = |value: &[u8]| rdn(&[&tlv(0x30, &[b"\x06\x03\x55\x04\x03", value])]);
    check(&replace(4, &attribute(b"\x1c\x04\x00\x00\x00A"))).unwrap();
    for bad in [
        b"".as_slice(),
        b"\x0c\x01\xff",
        b"\x1e\x02\xd8\x00",
        b"\x1c\x01A",
        b"\x05\x00\x05\x00",
    ] {
        reject(&replace(4, &attribute(bad)));
    }
    let before = b"\x17\x0d500101000000Z";
    let after = b"\x17\x0d491231235959Z";
    check(&replace(3, &tlv(0x30, &[before, after]))).unwrap();
    for date in [
        b"".as_slice(),
        b"\x17\x0d590229000000Z",
        b"\x17\x0d900101000000z",
        b"\x17\x0d491231235960Z",
        b"\x17\x0b4912312359Z",
        b"\x17\x0d+00101000000Z",
        b"\x18\x0f21000229000000Z",
        b"\x18\x1121000101000000.1Z",
        b"\x16\x0d491231235959Z",
        &[before.as_slice(), after].concat(),
    ] {
        reject(&replace(3, &tlv(0x30, &[date, after])));
    }
}

// RFC 5280 §§4.1.2.8–4.1.2.9 and 4.2. This unrelated extension uses the synthetic OID 2.40.1.
fn extensions(entries: &[&[u8]]) -> Vec<u8> {
    tlv(0xa3, &[&tlv(0x30, entries)])
}

fn extension(critical: &[u8], inner: &[u8]) -> Vec<u8> {
    tlv(0x30, &[b"\x06\x02\x78\x01", critical, &tlv(4, &[inner])])
}

#[test]
fn optional_fields_require_the_right_version_tag_order_and_cardinality() {
    let issuer = b"\x81\x02\x03\xf8";
    let subject = b"\x82\x02\x00\x01";
    let both = [issuer.as_slice(), subject].concat();
    let ext = extensions(&[&extension(&[], b"\x30\x00")]);
    check(&versioned(V2, &both)).unwrap();
    check(&versioned(V2, subject)).unwrap();
    check(&versioned(V3, &[both.as_slice(), &ext].concat())).unwrap();
    for bad in [
        b"\xa0\x03\x02\x01\x00".as_slice(),
        b"\xa0\x03\x02\x01\x03",
        b"\x80\x01\x02",
        b"\xa0\x05\x02\x01\x02\x05\x00",
        &V3.repeat(2),
    ] {
        reject(&versioned(bad, &[]));
    }
    reject(&versioned(&[], issuer));
    reject(&versioned(V2, &ext));
    for bad in [
        b"\x81\x02\x03\xff".as_slice(),
        b"\xa1\x03\x03\x01\x00",
        b"\x83\x02\x30\x00",
        &extensions(&[]),
        &issuer.repeat(2),
        &subject.repeat(2),
        &ext.repeat(2),
        &[subject.as_slice(), issuer].concat(),
        &[ext.as_slice(), subject].concat(),
    ] {
        reject(&versioned(V3, bad));
    }
}

#[test]
fn extensions_are_unique_and_contain_one_bounded_der_value() {
    let plain = extension(&[], b"\x05\x00");
    let critical = extension(b"\x01\x01\xff", b"\x04\x01\x00");
    check(&versioned(V3, &extensions(&[&critical]))).unwrap();
    reject(&versioned(V3, &extensions(&[&plain, &critical])));
    for critical in [b"\x01\x01\x00", b"\x01\x01\x01"] {
        reject(&versioned(
            V3,
            &extensions(&[&extension(critical, b"\x05\x00")]),
        ));
    }
    for malformed in [
        b"".as_slice(),
        b"\x30\x01\x00",
        b"\x04\x01",
        b"\x05\x00\x05\x00",
        b"\x01\x01\x01",
        b"\x02\x02\x00\x01",
        b"\x06\x02\x80\x01",
        b"\x03\x02\x01\x01",
        b"\xa0\x02\x30\x80",
    ] {
        reject(&versioned(V3, &extensions(&[&extension(&[], malformed)])));
    }
    let mut nested = vec![5, 0];
    for depth in 1..=33 {
        nested = tlv(0x30, &[&nested]);
        let cert = versioned(V3, &extensions(&[&extension(&[], &nested)]));
        assert_eq!(check(&cert).is_ok(), depth <= 32);
    }
}

#[test]
fn open_times_follow_der_and_validity_requires_whole_seconds() {
    // X.690 §11.7 allows fractional seconds with no trailing zero outside the
    // narrower RFC 5280 §4.1.2.5.2 validity fields.
    let fraction = tlv(0x18, &[b"20500101000000.125Z"]);
    let open = |time: &[u8]| versioned(V3, &extensions(&[&extension(&[], time)]));
    check(&open(&fraction)).unwrap();
    reject(&replace(3, &tlv(0x30, &[&fraction, &fraction])));
    for bad in [
        "20500101000000.0Z",
        "20500101000000.10Z",
        "20500101000000.Z",
        "20500101000000.1.2Z",
    ] {
        reject(&open(&tlv(0x18, &[bad.as_bytes()])));
    }
}
