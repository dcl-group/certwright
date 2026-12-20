//! RFC 9773 §4.1 and Appendix A, RFC 5280 §§4.1–4.2 and design §9.1.
//! Only the published inputs carry their original signatures. Mutations test syntax.
#![cfg(test)]

use std::error::Error;

use certwright::{AriIdentifier, AriInputError};
use serde_json::Value;

#[path = "support/ari.rs"]
mod envelope;
#[path = "ari_identifier/issuer.rs"]
mod issuer;

use envelope::{AKI_OID, EXAMPLE, authority, certificate, decode, example, extensions, leaf, tlv};

const SERIAL: &[u8] = b"\x00\x87\x65\x43\x21";

fn accepted(der: &[u8]) -> AriIdentifier {
    AriIdentifier::from_leaf_der(der).unwrap().unwrap()
}

fn reject(der: &[u8]) {
    assert!(AriIdentifier::from_leaf_der(der).is_err());
}

#[test]
fn match_the_published_example_and_the_independent_synthetic_predecessor() {
    // RFC 9773 §4.1, §5. Compare directly with both fixed sets of original bytes.
    let id = accepted(example());
    assert!(id.as_str().eq(EXAMPLE));
    let flow: Value =
        serde_json::from_slice(include_bytes!("../../../docs/vectors/flow.json")).unwrap();
    let predecessor = accepted(&decode(&flow["predecessorDer"]));
    let payload: Value =
        serde_json::from_slice(&decode(&flow["requests"]["newOrder"]["payload"])).unwrap();
    assert!(
        predecessor
            .as_str()
            .eq("6Shd3grhDe0nuGUQE22priOdG0s.AIdlQyE")
    );
    assert!(payload["replaces"].eq(predecessor.as_str()));
    assert_ne!(id, predecessor);
    assert_eq!(id, id.clone());
    assert_eq!(format!("{id:?}"), "AriIdentifier { .. }");
    assert!(!format!("{:#?}", Some(&id)).contains("aYhba4dG"));
}

#[test]
fn only_absence_yields_none_and_optional_fields_do_not_supply_either_component() {
    // RFC 5280 §§4.1.2.8, 4.2.1.1 and Appendix A.2. Include both unique IDs,
    // the issuer + serial pair, and an unrelated subject key identifier (§4.2.1.2).
    let issuer = tlv(
        0xa1,
        &[&tlv(0xa4, &[&example()[31..54]]), &tlv(0x82, &[b"ca.test"])],
    );
    let serial = b"\x82\x02\x00\xff";
    let ski = b"\x30\x0a\x06\x03\x55\x1d\x0e\x04\x03\x04\x01\x01";
    let ids = b"\x81\x02\x00\xaa\x82\x02\x00\x01";
    for extra in [
        Vec::new(),
        ids.to_vec(),
        extensions(&[ski]),
        extensions(&[&authority(&[])]),
        extensions(&[&authority(&[&issuer, serial])]),
    ] {
        assert_eq!(
            AriIdentifier::from_leaf_der(&certificate(SERIAL, &extra)),
            Ok(None)
        );
        assert_eq!(
            AriIdentifier::from_leaf_der(&certificate(&[0], &extra)),
            Err(AriInputError::InvalidSerial)
        );
    }

    // RFC 5280 §4.1.2.1. Omitted v1 and explicit v2 permit no extensions.
    for version in [b"".as_slice(), b"\xa0\x03\x02\x01\x01"] {
        let tbs = tlv(0x30, &[version, &example()[12..205]]);
        let bytes = tlv(0x30, &[&tbs, &example()[242..]]);
        assert_eq!(AriIdentifier::from_leaf_der(&bytes), Ok(None));
    }

    let aki = authority(&[b"\x80\x02\xfb\xff", &issuer, serial]);
    for ext in [extensions(&[ski, &aki]), extensions(&[&aki, ski])] {
        let extra = [ids.as_slice(), &ext].concat();
        assert!(
            accepted(&certificate(SERIAL, &extra))
                .as_str()
                .eq("-_8.AIdlQyE")
        );
    }
}

#[test]
fn original_octets_control_both_base64url_segments_and_their_limits() {
    // RFC 9773 §4.1, RFC 5280 §4.1.2.2, X.690 §8.3. Never drop or synthesize a sign octet.
    assert!(leaf(&example()[222..242], SERIAL) == example());
    for (serial, expected) in [
        (&[1][..], "AQ"),
        (&[127], "fw"),
        (&[0, 128], "AIA"),
        (&[0, 255], "AP8"),
        (&[1; 19], "AQEBAQEBAQEBAQEBAQEBAQEBAQ"),
        (&[1; 20], "AQEBAQEBAQEBAQEBAQEBAQEBAQE"),
        (
            &[&[0][..], &[128; 19]].concat(),
            "AICAgICAgICAgICAgICAgICAgIA",
        ),
    ] {
        for (size, width) in [(1, 2), (63, 84), (64, 86)] {
            let id = accepted(&leaf(&vec![0; size], serial));
            assert!(id.as_str().eq(&format!("{}.{expected}", "A".repeat(width))));
        }
    }
    for serial in [
        &[0][..],
        &[128],
        &[255],
        &[1; 21],
        &[&[0][..], &[128; 20]].concat(),
    ] {
        assert_eq!(
            AriIdentifier::from_leaf_der(&leaf(&[1], serial)),
            Err(AriInputError::InvalidSerial)
        );
    }
    for serial in [&[][..], &[0, 1], &[0, 127], &[0, 0, 128], &[255, 128]] {
        reject(&leaf(&[1], serial));
    }
    for key in [&[][..], &[1; 65]] {
        assert_eq!(
            AriIdentifier::from_leaf_der(&leaf(key, SERIAL)),
            Err(AriInputError::InvalidAuthorityKeyIdentifier)
        );
    }
}

#[test]
fn reject_duplicate_extensions_and_invalid_authority_shapes() {
    // RFC 5280 §§4.2, 4.2.1.1 and Appendix A.2. The issuer and serial appear
    // together or not at all. Never skip a malformed field after a usable key.
    let key = b"\x80\x01\x09";
    let issuer = b"\xa1\x03\x82\x01a";
    let serial = b"\x82\x01\x01";
    let aki = authority(&[key]);
    let other = b"\x30\x08\x06\x02\x78\x01\x04\x02\x05\x00";
    for entries in [
        extensions(&[&aki, &aki]),
        extensions(&[&aki, other, &authority(&[])]),
        extensions(&[other, &aki, other]),
        extensions(&[other, other]),
    ] {
        reject(&certificate(SERIAL, &entries));
    }
    for fields in [
        vec![key.as_slice(), key],
        vec![key, b"\x80\x01\x07"],
        vec![b"\xa0\x03\x04\x01\x09"],
        vec![b"\x04\x01\x09"],
        vec![b"\x83\x01\x01"],
        vec![issuer],
        vec![serial],
        vec![key, serial],
        vec![key, issuer],
        vec![issuer, serial, key],
        vec![key, issuer, issuer, serial],
        vec![key, issuer, serial, serial],
        vec![key, serial, issuer],
        vec![key, b"\xa1\x00", serial],
        vec![key, b"\x81\x01\x01", serial],
        vec![key, b"\xa1\x02\x05\x00", serial],
        vec![key, b"\xa1\x03\x89\x01x", serial],
        vec![key, b"\xa1\x03\x82\x01\xff", serial],
        vec![key, b"\xa1\x03\x87\x01x", serial],
        vec![key, b"\xa1\x04\xa4\x02\x05\x00", serial],
        vec![key, b"\xa1\x06\xa4\x04\x30\x02\x31\x00", serial],
        vec![key, issuer, b"\x82\x02\x00\x01"],
        vec![key, issuer, b"\xa2\x03\x02\x01\x01"],
    ] {
        assert_eq!(
            AriIdentifier::from_leaf_der(&certificate(SERIAL, &extensions(&[&authority(&fields)]))),
            Err(AriInputError::InvalidAuthorityKeyIdentifier)
        );
    }
    for malformed in [
        b"".as_slice(),
        b"\x04\x01\x01",
        b"\x30\x02\x80\x01",
        b"\x30\x00\x05\x00",
    ] {
        let ext = tlv(0x30, &[AKI_OID, &tlv(4, &[malformed])]);
        reject(&certificate(SERIAL, &extensions(&[&ext])));
    }
}

#[test]
fn require_exact_envelope_and_keep_input_out_of_errors() {
    let source = example();
    for len in 0..source.len() {
        reject(&source[..len]);
    }
    reject(&source.repeat(2));
    reject(&[source, &[0]].concat());
    // RFC 5280 §4.1. Alter the version, serial tag, outer algorithm or signature
    // without disturbing the AKI or the enclosing lengths.
    for (index, replacement) in [(11, 1), (12, 4), (13, 0x82), (253, 3), (256, 8)] {
        let mut bytes = source.to_vec();
        bytes[index] = replacement;
        reject(&bytes);
    }

    let marker = b"DER-MARKER";
    for bad in [
        marker.to_vec(),
        leaf(&marker.repeat(7), SERIAL),
        leaf(marker, &[0]),
    ] {
        let error = AriIdentifier::from_leaf_der(&bad).unwrap_err();
        assert!(error.source().is_none());
        assert!(!format!("{error} {error:#?}").contains("MARKER"));
    }
}

#[test]
fn exact_one_mib_envelope_limit_includes_signature_bytes() {
    // Design §§4.3 and 9.1. Expand only the opaque BIT STRING, accounting for
    // the two five-byte DER headers. The original signed portion remains intact.
    for n in [1_048_575usize, 1_048_576, 1_048_577] {
        let signed_and_algorithm = &example()[4..254];
        let size = n
            .checked_sub(signed_and_algorithm.len())
            .unwrap()
            .checked_sub(10)
            .unwrap();
        let signature = tlv(3, &[&vec![0; size]]);
        let bytes = tlv(0x30, &[signed_and_algorithm, &signature]);
        assert_eq!(bytes.len(), n);
        if n <= 1_048_576 {
            assert!(accepted(&bytes).as_str().eq(EXAMPLE));
        } else {
            assert_eq!(
                AriIdentifier::from_leaf_der(&bytes),
                Err(AriInputError::TooLarge)
            );
        }
    }
}
