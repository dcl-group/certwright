//! RFC 5280 §§4.2.1.1 and 4.2.1.6. A paired issuer and serial cannot replace
//! either octet string used for renewal. Check syntax even in the absence of a key.

use super::{AriIdentifier, certificate, identify, tlv};

pub(super) fn check(serial: &[u8], key: &[u8], id: &AriIdentifier, mode: u8) {
    // X.690 §8.19. Append one or two octets for each generated arc of 1.2.*.
    let mut oid = vec![0x2a];
    for &byte in key {
        if byte >= 128 {
            oid.push(0x81);
        }
        oid.push(byte & 0x7f);
    }
    let registered = tlv(0x88, &oid);
    let kind = tlv(6, &oid);
    let value = tlv(0xa0, tlv(4, key));
    let other = tlv(0xa0, [&kind[..], &value].concat());
    let with_key = mode & 8 == 0;
    let probe = |second: &[u8]| {
        let mut fields = if with_key { tlv(0x80, key) } else { Vec::new() };
        fields.extend(tlv(0xa1, [&registered[..], second].concat()));
        fields.extend(tlv(0x82, [1]));
        identify(&certificate(serial, &fields))
    };
    assert_eq!(probe(&other).unwrap().as_ref(), with_key.then_some(id));

    // Keep the entire enclosing certificate well framed and change only the
    // final name. This catches readers that stop after a valid first name.
    let malformed = match mode & 7 {
        0 => tlv(0x88, [&oid[..], &[0x81]].concat()),
        1 => tlv(0x88, [&oid[..], &[0x80, 1]].concat()),
        2 => tlv(0x88, []),
        3 => tlv(0xa0, [5, 0]),
        4 => tlv(0xa0, kind),
        5 => tlv(0xa0, [kind, tlv(0xa0, [])].concat()),
        6 => tlv(0xa0, [kind, value, vec![5, 0]].concat()),
        _ => tlv(0xa0, [kind, tlv(0xa0, [5, 0, 5, 0])].concat()),
    };
    assert!(probe(&malformed).is_err());
}

#[test]
fn check_each_name_with_and_without_a_key() {
    for mode in 0..16 {
        super::generated_der(&[63, mode, 0, 127, 128, 255]);
    }
}
