//! Draft-ietf-tls-trust-anchor-ids-08 §§4, 5.3.1 and 7–7.2 and design §§4.3 and 11.3.

use serde_json::Value;

use super::*;

#[test]
fn binary_vectors_also_reach_the_extended_download() {
    let source: Value =
        serde_json::from_slice(include_bytes!("../../../../docs/vectors/properties.json")).unwrap();
    let cases = source["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    for case in cases {
        let (hex, rest) = case["hex"].as_str().unwrap().as_bytes().as_chunks::<2>();
        assert_eq!(rest, b"");
        let bytes: Vec<_> = hex
            .iter()
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let valid = !case["result"].as_str().unwrap().starts_with("reject-");
        assert_eq!(parse(&bytes).is_some(), valid);
        properties(&bytes);
        crate::extended(&bytes);
    }
    assert!(parse(&[]).is_none());
    properties(&[]);
}

#[test]
fn nested_counts_and_byte_limits_are_independent() {
    for count in [255_u16, 256, 257] {
        let mut fields = Vec::new();
        for kind in 2..count + 2 {
            field(&mut fields, kind, &[]);
        }
        let mut groups = Vec::new();
        field(&mut groups, 1, &vector(&[2, 0, 0x80].repeat(count.into())));
        for entries in [fields, groups] {
            let bytes = vector(&entries);
            assert_eq!(parse(&bytes).is_some(), count <= 256);
            properties(&bytes);
        }
    }

    // 256 patterns with 127 complete pairs each. Stay inside the outer uint16 framing.
    let mut groups = Vec::new();
    field(&mut groups, 1, &vector(&short(&[0; 254]).repeat(256)));
    let full = vector(&groups);
    let parsed = parse(&full).unwrap();
    assert_eq!(parsed.trust_anchor_groups().count(), 256);
    for size in [MAX_LIST - 1, MAX_LIST, MAX_LIST + 1] {
        let mut opaque = Vec::new();
        field(&mut opaque, 2, &vec![0xff; size.min(MAX_LIST) - 6]);
        let mut input = vector(&opaque);
        input.resize(size, 0);
        assert_eq!(parse(&input).is_some(), size <= MAX_LIST);
        properties(&input);
    }
}
