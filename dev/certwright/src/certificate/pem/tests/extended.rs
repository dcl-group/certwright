//! Trust Anchor IDs draft 08 §7.3, RFC 7468 §3 and design §§8.1 and 11.3.

use base64ct::{Base64, Encoding};

use crate::{FailureKind::InvalidResponse, certificate::pem::decode_extended};

use super::{DER, PEM, limits, reject as reject_ordinary};

// Both property lists are the published Trust Anchor IDs draft 08 §7.3 examples.
// The following certificates are local, synthetic DER envelopes.
const EMPTY: &str = concat!(
    "-----BEGIN CERTIFICATE PROPERTIES-----\n",
    "AAA=\n",
    "-----END CERTIFICATE PROPERTIES-----\n",
);
const GROUPS: &str = concat!(
    "-----BEGIN CERTIFICATE PROPERTIES-----\n",
    "ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==\n",
    "-----END CERTIFICATE PROPERTIES-----\n",
);

fn reject(bytes: impl AsRef<[u8]>) {
    assert!(matches!(
        decode_extended(bytes.as_ref(), &limits()),
        Err(InvalidResponse)
    ));
}

#[test]
fn one_leading_list_and_adjacent_certificates_in_wire_order() {
    // Both published lists, with and without another certificate (docs/vectors/http.json).
    let mut second = DER.to_vec();
    *second.last_mut().unwrap() = 0xfe;
    for eol in ["\n", "\r", "\r\n"] {
        let single = format!("{EMPTY}{PEM}").replace('\n', eol);
        let (empty, certs) = decode_extended(single.as_bytes(), &limits()).unwrap();
        assert_eq!(empty.as_bytes(), [0, 0]);
        assert!(empty.is_empty());
        assert!(certs.iter().map(Vec::as_slice).eq([DER]));
        reject_ordinary(single);

        let issuer = PEM.replace("AgD/", "AgD+");
        let pair = format!("{EMPTY}{PEM}{issuer}").replace('\n', eol);
        let (properties, certs) = decode_extended(pair.as_bytes(), &limits()).unwrap();
        assert_eq!(properties, empty);
        assert!(certs.iter().map(Vec::as_slice).eq([DER, second.as_slice()]));
        let single = format!("{GROUPS}{PEM}").replace('\n', eol);
        let (properties, certs) = decode_extended(single.as_bytes(), &limits()).unwrap();
        assert!(certs.iter().map(Vec::as_slice).eq([DER]));
        let body = format!("{GROUPS}{PEM}{issuer}").replace('\n', eol);
        let (groups, certs) = decode_extended(body.as_bytes(), &limits()).unwrap();
        assert_eq!(properties, groups);
        assert_eq!(
            groups.trust_anchor_id().unwrap().as_bytes(),
            [0x81, 0xfd, 0x59, 1]
        );
        assert_eq!(groups.trust_anchor_groups().count(), 2);
        assert!(certs.iter().map(Vec::as_slice).eq([DER, second.as_slice()]));
        for gap in ["\n", " \n", "\t\n", "\n\n"] {
            reject(format!("{EMPTY}{gap}{PEM}").replace('\n', eol));
            reject(format!("{EMPTY}{PEM}{gap}{PEM}").replace('\n', eol));
        }
    }
}

#[test]
fn missing_reordered_repeated_or_malformed_blocks_fail_the_entire_path() {
    for invalid in ["", EMPTY, PEM, GROUPS] {
        reject(invalid);
    }
    for invalid in [
        format!("{PEM}{EMPTY}"),
        format!("{EMPTY}{EMPTY}{PEM}"),
        format!("{EMPTY}{PEM}{GROUPS}{PEM}"),
        format!("\n{EMPTY}{PEM}"),
        format!("{EMPTY}{PEM}\n"),
        format!("comment\n{EMPTY}{PEM}"),
        format!("{EMPTY}comment\n{PEM}"),
        format!("{EMPTY}{PEM}comment\n"),
        format!("{EMPTY}{}", PEM.trim_end()),
        format!("{EMPTY}{PEM}{}", PEM.replace("MF4w", "MF8w")),
        format!("{EMPTY}{}", PEM.replace("CERTIFICATE", "PRIVATE KEY")),
        format!("{}{PEM}", EMPTY.replace("PROPERTIES", "Properties")),
        format!(
            "{}{PEM}",
            EMPTY.replace("END CERTIFICATE PROPERTIES", "END CERTIFICATE")
        ),
        format!("{}{PEM}", EMPTY.replace("AAA=\n", "AAA=")),
        format!("{}{PEM}", GROUPS.replace("ACYAAAAE", "ACYAAAAE\n")),
    ] {
        reject(invalid);
    }
    // AAE= is a truncated property list. AAB= has nonzero unused bits.
    for bad in [
        "",
        "AAE=",
        "AAB=",
        "AAA",
        "AAA==",
        "AA!=",
        "AAA= ",
        "AAA=\nAAA=",
        "AAA=\n",
    ] {
        reject(format!("{}{PEM}", EMPTY.replace("AAA=", bad)));
    }
}

#[test]
fn the_property_block_costs_body_bytes_and_no_certificate_slot() {
    let single = format!("{EMPTY}{PEM}");
    let cap = limits()
        .with_certificates(1)
        .unwrap()
        .with_body_bytes(single.len())
        .unwrap();
    assert!(decode_extended(single.as_bytes(), &cap).is_ok());
    let short = cap
        .with_body_bytes(single.len().checked_sub(1).unwrap())
        .unwrap();
    assert!(matches!(
        decode_extended(single.as_bytes(), &short),
        Err(InvalidResponse)
    ));
    let one = limits().with_certificates(1).unwrap();
    assert!(matches!(
        decode_extended(format!("{single}{PEM}").as_bytes(), &one),
        Err(InvalidResponse)
    ));
}

fn encode_properties(bytes: &[u8]) -> String {
    // RFC 7468 §3. Every nonfinal line encodes 48 octets in exactly 64 columns.
    let mut text = String::from("-----BEGIN CERTIFICATE PROPERTIES-----\n");
    for row in bytes.chunks(48) {
        text.push_str(Base64::encode(row, &mut [0; 64]).unwrap());
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE PROPERTIES-----\n");
    text.push_str(PEM);
    text
}

#[test]
fn current_local_policy_limits_metadata_separately_from_certificate_count() {
    // Design §4.3. Two opaque entries and two patterns exercise independent ceilings.
    let entries = encode_properties(&[0, 8, 0, 2, 0, 0, 0, 3, 0, 0]);
    let groups = encode_properties(&[0, 12, 0, 1, 0, 8, 0, 6, 2, 0, 1, 2, 1, 2]);
    let one = limits().with_certificate_properties(1).unwrap();
    assert!(decode_extended(entries.as_bytes(), &one).is_err());
    assert!(decode_extended(groups.as_bytes(), &one).is_ok());
    let one = limits().with_trust_anchor_patterns(1).unwrap();
    assert!(decode_extended(groups.as_bytes(), &one).is_err());
    assert!(decode_extended(entries.as_bytes(), &one).is_ok());
    assert!(one.clone().with_trust_anchor_patterns(2).is_err());
    assert!(one.with_certificate_properties(0).is_err());
}

#[test]
fn full_size_properties_are_bounded_independently_of_the_chain() {
    // Trust Anchor IDs draft 08 §7. One reserved property fills the uint16-sized vector.
    let mut bytes = vec![0xff, 0xff, 0, 2, 0xff, 0xfb];
    bytes.resize(65_537, 0x80);
    let full = encode_properties(&bytes);
    let (properties, _) = decode_extended(full.as_bytes(), &limits()).unwrap();
    assert_eq!(properties.as_bytes(), bytes);
    bytes.push(0);
    reject(encode_properties(&bytes));

    // The list is invalid even though a valid certificate immediately follows.
    reject(encode_properties(&[0, 5, 0, 0, 0, 1, 0x80]));
}
