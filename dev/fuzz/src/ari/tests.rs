//! RFC 9773 §§4.1–4.2 and Appendix A and design §9.1. Reuse the production
//! input handler and compare fixed examples independently of the generated cases.

use super::*;

#[test]
fn original_template_and_independent_octets() {
    let source = template();
    let id = identify(source).unwrap().unwrap();
    assert!(id.as_str().eq("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"));
    assert!(certificate(&source[14..19], &source[220..242]).eq(source));
    assert!(identify(&source[..source.len() - 1]).is_err());
    assert!(identify(&source.repeat(2)).is_err());
    assert!(identify(&certificate(&[1], &[])).unwrap().is_none());
    for key in [vec![], vec![0; 65]] {
        assert!(identify(&certificate(&[1], &tlv(0x80, key))).is_err());
    }
    for serial in [vec![], vec![0], vec![128], vec![0, 1], vec![1; 21]] {
        assert!(identify(&certificate(&serial, &tlv(0x80, [1]))).is_err());
    }
    for input in [
        b"".as_slice(),
        source,
        &[0],
        &[63, 139, 255],
        &[191, 139, 255],
    ] {
        ari(input);
    }
    for n in [DER_CAP - 1, DER_CAP, DER_CAP + 1] {
        let mut bytes = source.to_vec();
        bytes.resize(n, 0);
        ari(&bytes);
    }
}

#[test]
fn ordered_windows_and_boundaries_include_unknown_values() {
    let policy = limits().with_body_bytes(BODY_CAP).unwrap();
    let valid = br#"{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"},"explanationURL":"https://acme.example.com/docs/ari"}"#;
    let value = body(valid, &policy).unwrap();
    assert_eq!(
        value.end().duration_since(value.start()).unwrap(),
        Duration::from_hours(24)
    );
    for prefix in [
        br#"{"x":[{"a":1,"\u0061":true}],"#.as_slice(),
        br#"{"explanation\u0055RL":"https://ca.example/","#,
        br#"{"suggested\u0057indow":{},"#,
        b"{\"ext\":\"\xff\",",
    ] {
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(&valid[1..]);
        assert!(body(&bytes, &policy).is_err());
        ari(&bytes);
    }
    for n in [BODY_CAP - 1, BODY_CAP, BODY_CAP + 1] {
        let mut bytes = valid.to_vec();
        bytes.resize(n, b' ');
        assert_eq!(body(&bytes, &policy).is_ok(), n <= BODY_CAP);
        ari(&bytes);
    }
}
