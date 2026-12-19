//! Negative encoding cases for design §5.4. A malformed envelope must not reach the provider.

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountKey, AdapterError, AdapterResult, Crypto, Digest, KeyError, PublicKey, Signature,
};

use super::{Answers, PROFILES, bytes, keys};

struct Refuse;

impl Crypto for Refuse {
    fn sha256(&self, _: &[u8]) -> AdapterResult<Digest> {
        panic!("hash called before key validation")
    }

    fn validate_key(&self, _: &PublicKey) -> AdapterResult<()> {
        Err(AdapterError::Cancelled)
    }

    fn verify_es256(&self, _: &AccountKey, _: &[u8], _: &Signature) -> AdapterResult<()> {
        panic!("signature verification called during key import")
    }
}

fn invalid_der(input: &[u8]) {
    assert_eq!(
        PublicKey::from_spki_der(input, &Refuse),
        Err(KeyError::InvalidSpki)
    );
    assert_eq!(
        AccountKey::from_spki_der(input, &Refuse),
        Err(KeyError::InvalidSpki)
    );
}

#[test]
fn all_der_prefix_bits_and_lengths_are_significant() {
    // RFC 5280 §4.1.2.7, RFC 5480 §2, RFC 9881 §§2 and 4. Exercise every prefix
    // octet, including the algorithm OID, parameters, BIT STRING tag and unused bits.
    let vectors = keys();
    for (name, _, width) in PROFILES {
        let mut spki = bytes(&vectors[name]["spki"]);
        let offset = spki.len().checked_sub(width).unwrap();
        assert_eq!(
            PublicKey::from_spki_der(&spki, &Refuse),
            Err(KeyError::Validation(AdapterError::Cancelled))
        );
        for i in 0..offset {
            for bit in 0..8 {
                spki[i] ^= 1 << bit;
                invalid_der(&spki);
                spki[i] ^= 1 << bit;
            }
        }
        for n in 0..spki.len() {
            invalid_der(&spki[..n]);
        }
        invalid_der(&spki[offset..]);
        spki.push(0);
        invalid_der(&spki);
    }
    invalid_der(&[0x30; 8_192]);
}

#[test]
fn alternate_der_encodings_and_compressed_or_hybrid_points_fail() {
    // RFC 5480 §2.2 and design §5.4. The compressed fixture points are mathematically equivalent.
    let vectors = keys();
    for name in ["p256", "p384"] {
        let case = &vectors[name];
        invalid_der(&bytes(&case["rejectedCompressedSpki"]));
        let mut spki = bytes(&case["spki"]);
        let offset = if name == "p256" { 26 } else { 23 };
        for prefix in [0x00, 0x02, 0x03, 0x06, 0x07, 0xff] {
            spki[offset] = prefix;
            invalid_der(&spki);
        }
        spki[offset] = 4;
        // A nonminimal length spelling of the same outer SEQUENCE.
        spki.insert(1, 0x81);
        invalid_der(&spki);
    }
    // RFC 9881 §2. NULL is different from absent, even with both SEQUENCE lengths adjusted.
    for name in ["mlDsa44", "mlDsa65", "mlDsa87"] {
        let mut spki = bytes(&vectors[name]["spki"]);
        spki[3] = spki[3].checked_add(2).unwrap();
        spki[5] = spki[5].checked_add(2).unwrap();
        spki.splice(17..17, [0x05, 0]);
        invalid_der(&spki);
    }
}

#[test]
fn jwk_import_observes_original_members_and_the_entire_document() {
    // RFC 7517 §4 and RFC 8259 §8.3. Duplicate detection uses decoded member names.
    let fields = &keys()["p256"]["jwk"];
    let canonical = fields.to_string();
    let x = &fields["x"];
    let y = &fields["y"];
    let reordered = format!(r#" {{ "y": {y}, "k\u0074y": "E\u0043", "x": {x}, "crv": "P-256" }} "#);
    let key = AccountKey::from_jwk(&reordered, &Answers).unwrap();
    assert!(key.jwk().eq(&canonical));
    assert_eq!(
        AccountKey::from_jwk(&canonical, &Refuse),
        Err(KeyError::Validation(AdapterError::Cancelled))
    );
    let start = canonical.strip_suffix('}').unwrap();
    for extra in [
        r#""crv":"P-256""#,
        r#""k\u0074y":"EC""#,
        &format!(r#""x":{x}"#),
        &format!(r#""\u0079":{y}"#),
        r#""d":"private-MARKER""#,
        r#""\u0064":"private-MARKER""#,
        r#""alg":"ES256""#,
        r#""kid":"external-MARKER""#,
        r#""use":"sig""#,
        r#""other":{"unsupported":true}"#,
    ] {
        invalid_jwk(&format!("{start},{extra}}}"));
    }
    for doc in [
        "",
        "{}",
        "[]",
        "true",
        "null",
        "0",
        "1e9999",
        start,
        &format!("[{canonical}]"),
        &format!("{canonical} {{}}"),
        &format!("{canonical}\0"),
        &canonical.replace("P-256", "P-384"),
        &canonical.replace("EC", "ec"),
        &canonical.replace("crv", "CRV"),
    ] {
        invalid_jwk(doc);
    }
    for name in ["crv", "kty", "x", "y"] {
        let mut missing = fields.clone();
        missing.as_object_mut().unwrap().remove(name);
        invalid_jwk(&missing.to_string());
        for substitute in ["null", "false", "42", "{}", "[]", r#""""#] {
            invalid_jwk(&canonical.replace(&fields[name].to_string(), substitute));
        }
    }
    // Local import budget applies before parsing, including JSON whitespace.
    for size in [1_023, 1_024] {
        let input = format!("{canonical:size$}");
        assert_eq!(AccountKey::from_jwk(&input, &Answers).unwrap(), key);
    }
    assert_eq!(
        AccountKey::from_jwk(&format!("{canonical:1025}"), &Refuse),
        Err(KeyError::LimitExceeded)
    );
}

fn invalid_jwk(input: &str) {
    assert_eq!(
        AccountKey::from_jwk(input, &Refuse),
        Err(KeyError::InvalidJwk)
    );
}

#[test]
fn coordinate_width_alphabet_and_trailing_bits_are_canonical() {
    // RFC 4648 §§3.5 and 5, RFC 7518 §§6.2.1.2–3, RFC 8555 erratum 7565.
    let fields = &keys()["p256"]["jwk"];
    let canonical = fields.to_string();
    for name in ["x", "y"] {
        let value = fields[name].as_str().unwrap();
        for wrong in [
            value[1..].to_owned(),
            format!("{value}="),
            format!("{value}A"),
            format!("+{}", &value[1..]),
            format!("/{}", &value[1..]),
            format!("{}B", &value[..42]),
        ] {
            invalid_jwk(&canonical.replace(value, &wrong));
        }
    }
    // Drop the actual leading zero octet, then canonically encode the remaining 31 bytes.
    let y = bytes(&fields["y"]);
    let mut buffer = [0; 42];
    let short = Base64UrlUnpadded::encode(&y[1..], &mut buffer).unwrap();
    invalid_jwk(&canonical.replace(fields["y"].as_str().unwrap(), short));
}
