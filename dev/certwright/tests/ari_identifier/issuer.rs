//! Synthetic authorityCertIssuer choices under RFC 5280 §§4.2.1.1 and 4.2.1.6.

use certwright::{AriIdentifier, AriInputError};

use super::{SERIAL, authority, certificate, example, extensions, tlv};

// RFC 5280 §§4.2.1.1, 4.2.1.6 and Appendix A.2. Include the required issuer
// serial with its own sign octet, both without a key and after a usable key.
fn issuer_results(names: &[u8]) -> [Result<Option<AriIdentifier>, AriInputError>; 2] {
    let issuer = tlv(0xa1, &[names]);
    [b"".as_slice(), b"\x80\x02\xfb\xff"].map(|key| {
        let aki = authority(&[key, &issuer, b"\x82\x02\x00\xff"]);
        AriIdentifier::from_leaf_der(&certificate(SERIAL, &extensions(&[&aki])))
    })
}

#[track_caller]
fn reject_issuer(names: &[u8]) {
    const INVALID: Result<Option<AriIdentifier>, AriInputError> =
        Err(AriInputError::InvalidAuthorityKeyIdentifier);
    assert_eq!(issuer_results(names), [INVALID; 2]);
}

#[track_caller]
fn accept_issuer(names: &[u8]) {
    let [absent, present] = issuer_results(names);
    assert_eq!(absent, Ok(None));
    assert!(present.unwrap().unwrap().as_str().eq("-_8.AIdlQyE"));
}

#[test]
fn registered_id_requires_minimal_subidentifiers() {
    // X.690 §8.19.2 applies to the combined first two arcs and every later arc.
    for oid in [b"\x80\x01".as_slice(), b"\x2a\x80\x00", b"\x81\x00\x80\x01"] {
        reject_issuer(&tlv(0x88, &[oid]));
    }
}

#[test]
fn registered_id_requires_complete_subidentifiers() {
    for oid in [b"\x81".as_slice(), b"\x2a\x81", b"\x2a\x81\x80", b""] {
        reject_issuer(&tlv(0x88, &[oid]));
    }
}

#[test]
fn other_name_requires_an_oid_and_exactly_one_explicit_value() {
    // RFC 5280 §4.2.1.6. The outer [0] replaces SEQUENCE, the inner [0] is explicit.
    let oid = b"\x06\x02\x78\x01";
    let null = b"\x05\x00";
    let wrapped = tlv(0xa0, &[null]);
    for fields in [
        vec![null.as_slice()],
        vec![&wrapped],
        vec![oid],
        vec![&tlv(0x30, &[oid, &wrapped])],
        vec![null, &wrapped],
        vec![b"\x0d\x01\x2a", &wrapped],
        vec![oid, null],
        vec![oid, &tlv(0x80, &[null])],
        vec![oid, &tlv(0xa1, &[null])],
        vec![oid, &tlv(0xa0, &[])],
        vec![oid, &tlv(0xa0, &[null, null])],
        vec![oid, &wrapped, null],
    ] {
        reject_issuer(&tlv(0xa0, &fields));
    }
}

#[test]
fn issuer_oids_and_open_values_do_not_change_either_identifier_component() {
    // X.690 §8.19. The first combined subidentifier can span octets, and
    // unfamiliar arcs need not fit a machine word. Preserve embedded zero groups.
    let long = [&[0x81; 128][..], &[0]].concat();
    for oid in [
        b"\x00".as_slice(),
        b"\x78\x01",
        b"\x81\x00",
        b"\x2a\x81\x80\x00",
        &long,
    ] {
        let registered = tlv(0x88, &[oid]);
        let id = tlv(0x06, &[oid]);
        accept_issuer(&registered);
        for value in [
            b"\x05\x00".as_slice(),
            b"\x30\x02\x05\x00",
            b"\x1c\x04\0\0\0A",
            b"\x80\x01\xff",
        ] {
            let other = tlv(0xa0, &[&id, &tlv(0xa0, &[value])]);
            accept_issuer(&other);
            accept_issuer(&[registered.as_slice(), &other].concat());
        }
    }
}

#[test]
fn other_name_preserves_envelope_errors_and_the_nesting_limit() {
    // The certificate envelope sees universal OIDs before the AKI schema.
    const INVALID: Result<Option<AriIdentifier>, AriInputError> =
        Err(AriInputError::InvalidCertificate);
    for oid in [b"".as_slice(), b"\x80\x00", b"\x2a\x81"] {
        let other = tlv(0xa0, &[&tlv(6, &[oid]), b"\xa0\x02\x05\x00"]);
        assert_eq!(issuer_results(&other), [INVALID; 2]);
    }

    // Design §7.4. The AKI, issuer, otherName and explicit value consume
    // four of the 32 constructed levels in the extension's open value.
    let other = |inner: &[u8]| tlv(0xa0, &[b"\x06\x02\x78\x01", &tlv(0xa0, &[inner])]);
    let mut inner = vec![5, 0];
    for _ in 0..28 {
        inner = tlv(0x30, &[&inner]);
    }
    accept_issuer(&other(&inner));
    assert_eq!(issuer_results(&other(&tlv(0x30, &[&inner]))), [INVALID; 2]);
}

#[test]
fn check_every_issuer_name_after_a_well_formed_one() {
    // RFC 5280 §4.2.1.6. IA5, Name, IPv4 and IPv6 variants stay available.
    let good = [
        tlv(0x81, &[b"a@ca.test"]),
        tlv(0x82, &[b"ca.test"]),
        tlv(0xa4, &[&example()[31..54]]),
        tlv(0x86, &[b"https://ca.test/"]),
        tlv(0x87, &[&[192, 0, 2, 1]]),
        tlv(0x87, &[&[0; 16]]),
    ]
    .concat();
    accept_issuer(&good);
    for bad in [
        b"\x88\x01\x81".as_slice(),
        b"\xa0\x02\x05\x00",
        b"\xa8\x02\x05\x00",
        b"\x80\x01x",
        b"\x81\x01\xff",
        b"\x82\x00",
        b"\x86\x01\x80",
        b"\x87\x02\x00\x00",
        b"\xa4\x04\x30\x00\x05\x00",
    ] {
        reject_issuer(&[good.as_slice(), bad].concat());
    }
}

#[test]
fn edi_party_name_requires_one_party_and_an_optional_leading_assigner() {
    // RFC 5280 Appendices A.1 and A.2. A DirectoryString CHOICE keeps its tag.
    let assigner = b"\xa0\x03\x0c\x01A";
    let party = b"\xa1\x03\x13\x01B";
    for fields in [
        b"\x05\x00".as_slice(),
        assigner,
        &[party.as_slice(), assigner].concat(),
        &party.repeat(2),
        b"\xa1\x02\x05\x00",
        b"\xa1\x02\x0c\x00",
        b"\xa1\x06\x0c\x01A\x0c\x01B",
    ] {
        reject_issuer(&tlv(0xa5, &[fields]));
    }
    for text in [
        b"\x0c\x01A".as_slice(),
        b"\x13\x01A",
        b"\x14\x01A",
        b"\x1c\x04\0\0\0A",
        b"\x1e\x02\0A",
    ] {
        let name = tlv(0xa1, &[text]);
        accept_issuer(&tlv(0xa5, &[&name]));
        accept_issuer(&tlv(0xa5, &[assigner, &name]));
    }
}

#[test]
fn x400_address_requires_the_or_address_sequence_fields_in_order() {
    // RFC 5280 Appendix A.1. Standard attributes are required but can be empty.
    let standard = b"\x30\x00";
    let domains = b"\x30\x08\x30\x06\x13\x01T\x13\x01V";
    let extra = b"\x31\x0a\x30\x08\x80\x01\x01\xa1\x03\x13\x01A";
    for fields in [
        vec![b"\x05\x00".as_slice()],
        vec![extra],
        vec![standard, standard],
        vec![standard, b"\x31\x00"],
        vec![standard, b"\x30\x02\x05\x00"],
        vec![standard, b"\x31\x02\x30\x00"],
        vec![standard, extra, domains],
        vec![standard, domains, domains],
        vec![standard, extra, extra],
    ] {
        reject_issuer(&tlv(0xa3, &fields));
    }
    for fields in [
        vec![standard.as_slice()],
        vec![b"\x30\x03\x83\x01A"],
        vec![standard, domains],
        vec![standard, extra],
        vec![standard, domains, extra],
    ] {
        accept_issuer(&tlv(0xa3, &fields));
    }
}

#[test]
fn x400_standard_fields_are_typed_and_ordered() {
    // RFC 5280 Appendix A.1, BuiltInStandardAttributes. All fields are optional.
    let standard = |fields: &[u8]| tlv(0xa3, &[&tlv(0x30, &[fields])]);
    let all = [
        b"\x61\x04\x13\x02US".as_slice(),
        b"\x62\x02\x12\x00",
        b"\x80\x011",
        b"\x81\x01T",
        b"\xa2\x03\x13\x01D",
        b"\x83\x01O",
        b"\x84\x012",
        b"\xa5\x06\x80\x01S\x82\x01I",
        b"\xa6\x03\x13\x01U",
    ];
    accept_issuer(&standard(&all.concat()));
    accept_issuer(&standard(b"\x61\x05\x12\x03123"));
    for fields in [
        b"\x05\x00".as_slice(),
        b"\x61\x03\x13\x01U",
        b"\x62\x03\x0c\x01X",
        b"\x80\x01X",
        b"\x81\x01@",
        b"\xa2\x02\x12\x00",
        b"\x83\x00",
        b"\x84\x01!",
        b"\xa5\x03\x81\x01G",
        b"\xa6\x00",
        b"\x87\x01X",
        &[all[1], all[0]].concat(),
        &all[3].repeat(2),
        &tlv(0xa6, &[&b"\x13\x01U".repeat(5)]),
        &tlv(0x83, &[&[b'A'; 65]]),
    ] {
        reject_issuer(&standard(fields));
    }
}

#[test]
fn x400_checks_each_domain_pair_and_ordered_extension_envelope() {
    // RFC 5280 Appendix A.1, BuiltInDomainDefinedAttributes and ExtensionAttributes.
    let address = |tag, entries: &[u8]| tlv(0xa3, &[b"\x30\x00", &tlv(tag, &[entries])]);
    let pair = b"\x30\x06\x13\x01T\x13\x01V";
    accept_issuer(&address(0x30, &pair.repeat(4)));
    for entries in [
        b"\x30\x02\x05\x00".as_slice(),
        b"\x30\x03\x13\x01T",
        b"\x30\x06\x13\x01T\x0c\x01V",
        b"\x30\x05\x13\x00\x13\x01V",
        &pair.repeat(5),
    ] {
        reject_issuer(&address(0x30, entries));
    }

    // X.690 §11.6. Compare the complete DER of each SET OF member.
    let first = b"\x30\x08\x80\x01\x01\xa1\x03\x13\x01A";
    let last = b"\x30\x08\x80\x02\x01\x00\xa1\x02\x05\x00";
    accept_issuer(&address(0x31, &[first.as_slice(), last].concat()));
    accept_issuer(&address(0x31, &last.repeat(256)));
    for entries in [
        b"\x30\x02\x05\x00".as_slice(),
        b"\x30\x03\x80\x01\x01",
        b"\x30\x07\x80\x01\x80\xa1\x02\x05\x00",
        b"\x30\x08\x80\x02\x00\x01\xa1\x02\x05\x00",
        b"\x30\x08\x80\x02\x01\x01\xa1\x02\x05\x00",
        b"\x30\x09\x80\x01\x01\xa1\x04\x05\x00\x05\x00",
        &[last.as_slice(), first].concat(),
        &last.repeat(257),
    ] {
        reject_issuer(&address(0x31, entries));
    }
}
