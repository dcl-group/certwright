//! RFC 8555 §7.4. Compare the entire payload before JOSE encoding.

#[cfg(feature = "aws-lc-rs")]
use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::json;

#[cfg(feature = "aws-lc-rs")]
use crate::{AwsLcCrypto, CheckedCsr, order::wire::finalize};
use crate::{DnsNames, FailureKind, order::wire::creation};

use super::limits;

#[test]
fn create_in_caller_order_with_only_explicit_extensions() {
    // RFC 8555 §§7.1.3 and 7.4, Profiles draft 03 §4, RFC 9773 §5 and RFC 8259 §7.
    let caps = limits();
    let names = DnsNames::parse(["Z.Example", "*.Example", "example"], &caps).unwrap();
    for profile in [None, Some(" A\\\"é/\u{2028} "), Some("e\u{301}")] {
        for replaces in [None, Some("AQ.Ag")] {
            let mut reference = json!({"identifiers":[
                {"type":"dns","value":"z.example"},
                {"type":"dns","value":"*.example"},
                {"type":"dns","value":"example"}
            ]});
            if let Some(value) = profile {
                reference["profile"] = json!(value);
            }
            if let Some(value) = replaces {
                reference["replaces"] = json!(value);
            }
            let expected = serde_json::to_vec(&reference).unwrap();
            let exact = caps
                .clone()
                .with_request_body_bytes(expected.len())
                .unwrap();
            let body = creation(&names, profile, replaces, &exact).unwrap();
            assert!(body.as_slice().eq(&expected));
            let short = exact.with_request_body_bytes(expected.len() - 1).unwrap();
            assert!(matches!(
                creation(&names, profile, replaces, &short),
                Err(FailureKind::InvalidInput)
            ));
        }
    }
}

#[test]
fn recheck_the_current_name_and_text_limits() {
    // Design §§4.3, 6.1 and 10.1. Neither textual field can introduce a control or
    // bypass its decoded byte budget using shorter Unicode character counts.
    let caps = limits();
    let names = DnsNames::parse(["leaf.test", "*.leaf.test"], &caps).unwrap();
    for value in [
        "",
        "a\0",
        "\n",
        "\u{0085}",
        &"a".repeat(257),
        &"é".repeat(129),
    ] {
        for (profile, replaces) in [(Some(value), None), (None, Some(value))] {
            assert!(matches!(
                creation(&names, profile, replaces, &caps),
                Err(FailureKind::InvalidInput)
            ));
        }
    }
    for len in [255, 256, 257] {
        let value = "\"".repeat(len);
        assert_eq!(
            creation(&names, Some(&value), None, &caps).is_ok(),
            len <= 256
        );
    }
    let profile = "é".repeat(8);
    let exact = caps
        .with_profile_name_bytes(16)
        .unwrap()
        .with_json_key_bytes(16)
        .unwrap();
    assert!(creation(&names, Some(&profile), None, &exact).is_ok());
    for lowered in [
        exact.clone().with_identifiers(1).unwrap(),
        exact.clone().with_profile_name_bytes(15).unwrap(),
        exact.with_json_key_bytes(15).unwrap(),
    ] {
        assert!(matches!(
            creation(&names, Some(&profile), None, &lowered),
            Err(FailureKind::InvalidInput)
        ));
    }
}

#[test]
fn maximum_names_and_escaped_profile_have_an_exact_payload_budget() {
    // RFC 8555 §§7.1.3 and 7.4 and design §§4.3 and 7.1.
    let caps = limits();
    let suffix = format!("{}.{}.{}", "b".repeat(63), "c".repeat(63), "d".repeat(45));
    let names = (0..128)
        .map(|i| format!("*.{i:a<63}.{suffix}"))
        .collect::<Vec<_>>();
    let checked = DnsNames::parse(&names, &caps).unwrap();
    let ids = names
        .iter()
        .map(|name| json!({"type":"dns","value":name}))
        .collect::<Vec<_>>();
    let profile = "\\".repeat(256);
    let expected = serde_json::to_vec(&json!({"identifiers":ids,"profile":profile})).unwrap();
    let exact = caps.with_request_body_bytes(expected.len()).unwrap();
    let actual = creation(&checked, Some(&profile), None, &exact).unwrap();
    assert!(actual.as_slice().eq(&expected));
    let lowered = exact.with_request_body_bytes(expected.len() - 1).unwrap();
    assert!(matches!(
        creation(&checked, Some(&profile), None, &lowered),
        Err(FailureKind::InvalidInput)
    ));
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn finalize_uses_the_original_checked_der_under_current_limits() {
    // RFC 2986 §4, RFC 8555 §7.4 and RFC 7515 §2. OpenSSL 4.1.1 created and verified
    // this synthetic P-384 request offline. Python encoded the input without padding.
    let encoded = concat!(
        "MIIBVzCB3wIBADAsMRYwFAYDVQQKDA1Mb2NhbCBGaXh0dXJlMRIwEAYDVQQDDAlsZWFmLnRlc3QwdjAQ",
        "BgcqhkjOPQIBBgUrgQQAIgNiAAR3USbigJQ5WC5VJfsUyf3jNWbAOiiFYxc2X9oiY5YIcpSZJNpZnUV3",
        "ft2I9hRR3n7DmSx6zqRcwSWpaweaRF4W4kC4xBWe-jnw2yKixVyXETGHHlwZr8cvSJ3ZQn59_6GgNDAy",
        "BgkqhkiG9w0BCQ4xJTAjMCEGA1UdEQQaMBiCCWxlYWYudGVzdIILKi5sZWFmLnRlc3QwCgYIKoZIzj0E",
        "AwMDZwAwZAIwO06KnWgh-9gA2iGFwY38geKWszdOxnifH9HfDjBsy6g8Eu8tat0uHNoRgNFe8gT0AjAJ",
        "qdxA_LkVNb8yfpmDFdtXj1cK_TC_xv3r8tyHty6WmkoGaKPTNYZq-KdtGjAtfvA",
    );
    let caps = limits();
    let names = DnsNames::parse(["*.leaf.test", "leaf.test"], &caps).unwrap();
    let mut der = vec![0; encoded.len()];
    let original = Base64UrlUnpadded::decode(encoded, &mut der).unwrap();
    let csr = CheckedCsr::from_der(original, &names, &AwsLcCrypto, &caps).unwrap();
    let expected = format!(r#"{{"csr":"{encoded}"}}"#);
    let exact = caps
        .with_csr_bytes(original.len())
        .unwrap()
        .with_request_body_bytes(expected.len())
        .unwrap();
    der.fill(0);
    let body = finalize(&csr, &exact).unwrap();
    assert!(body.as_slice().eq(expected.as_bytes()));
    for lowered in [
        exact.clone().with_identifiers(1).unwrap(),
        exact.clone().with_csr_bytes(csr.der().len() - 1).unwrap(),
        exact.with_request_body_bytes(expected.len() - 1).unwrap(),
    ] {
        assert!(matches!(
            finalize(&csr, &lowered),
            Err(FailureKind::InvalidInput)
        ));
    }
}
