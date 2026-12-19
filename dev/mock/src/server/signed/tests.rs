//! Ephemeral caller-side vectors for RFC 8555 §§6.2 and 7.3.4. Use the
//! provider directly, with no account, encoder or private key from a client.

use aws_lc_rs::{
    hmac,
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    },
};
use base64ct::{Base64UrlUnpadded, Encoding};

use crate::{MockError, Outcome, Step};

use super::{Nonces, nonce};

const URL: &str = "https://localhost/new?";
const NONCE: &str = "c3ludGhldGlj";
const EXTERNAL: &str = " id\"\\ ";
const INNER: &str = r#"{"url":"https:\/\/localhost/new?","kid":" id\"\\ ","alg":"HS256"}"#;

fn encode(data: &[u8]) -> String {
    let mut storage = vec![0; Base64UrlUnpadded::encoded_len(data)];
    Base64UrlUnpadded::encode(data, &mut storage)
        .unwrap()
        .to_owned()
}

fn envelope(protected: &str, payload: &str, sign: impl FnOnce(&[u8]) -> String) -> String {
    let header = encode(protected.as_bytes());
    let data = encode(payload.as_bytes());
    let signature = sign(format!("{header}.{data}").as_bytes());
    format!(r#"{{"payload":"{data}","signature":"{signature}","protected":"{header}"}}"#)
}

fn binding(key: &hmac::Key, header: &str, jwk: &str) -> String {
    envelope(header, jwk, |input| {
        let mut tag = [0; 32];
        encode(hmac::sign_to_buffer(key, input, &mut tag).unwrap())
    })
}

fn registration(inner: &str) -> String {
    format!(
        r#"{{"contact":["mailto:test@example.invalid"],"externalAccountBinding":{inner},"termsOfServiceAgreed":true}}"#
    )
}

fn fresh_key() -> hmac::Key {
    hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).unwrap()
}

fn point(pair: &EcdsaKeyPair) -> &[u8] {
    pair.public_key().as_ref()
}

fn jwk(pair: &EcdsaKeyPair) -> String {
    let x = encode(&point(pair)[1..33]);
    let y = encode(&point(pair)[33..]);
    format!(r#"{{"kty":"EC","x":"{x}","y":"{y}","crv":"P-256"}}"#)
}

fn outer(jwk: &str) -> String {
    format!(r#"{{"jwk":{jwk}, "url":"{URL}", "nonce":"{NONCE}","alg":"ES256"}}"#)
}

fn step() -> Step {
    Step::new("POST", "localhost", "/new?", b"", b"").unwrap()
}

fn verify(
    pair: &EcdsaKeyPair,
    header: &str,
    payload: &str,
    key: Option<hmac::Key>,
) -> Result<(), Outcome> {
    let body = envelope(header, payload, |input| {
        encode(pair.sign(&SystemRandom::new(), input).unwrap().as_ref())
    });
    let mut step = step()
        .expect_jwk(URL, point(pair), NONCE, payload.as_bytes())
        .unwrap();
    if let Some(key) = key {
        step = step.expect_eab(EXTERNAL, key, 32).unwrap();
    }
    let mut nonces = Nonces::default();
    nonces.issue(nonce::checked(NONCE).unwrap()).unwrap();
    step.signed.unwrap().verify(body.as_bytes(), &mut nonces)
}

#[test]
fn the_nested_mac_authenticates_the_external_identity_url_and_public_key() {
    // Each outer signature is valid for exactly the declared payload, even
    // when the nested JWS or its own correctly authenticated input is wrong.
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let public = jwk(&pair);
    let header = outer(&public);
    let key = fresh_key();
    let inner = binding(&key, INNER, &public);
    let check = |payload: &str| verify(&pair, &header, payload, Some(key.clone()));
    assert_eq!(check(&registration(&inner)), Ok(()));
    let alternate = INNER.replace(" id", " ID");
    for invalid in [
        alternate,
        INNER.replace("new?", "new"),
        INNER.replace("HS256", "ES256"),
        INNER.replace('{', r#"{"nonce":"AQ","#),
        INNER.replace('{', r#"{"crit":[],"#),
        INNER.replace('{', r#"{"k\u0069d":" id\"\\ ","#),
        INNER.replace('{', &format!(r#"{{"jwk":{public},"#)),
    ] {
        let signed = binding(&key, &invalid, &public);
        assert_eq!(check(&registration(&signed)), Err(Outcome::Mismatch));
    }
    for invalid in [
        binding(&fresh_key(), INNER, &public),
        binding(&key, INNER, &jwk(&other)),
        binding(&key, INNER, &public.replace('{', r#"{"d":"AA","#)),
        binding(&key, INNER, &public.replace('{', r#"{"\u006bty":"EC","#)),
        inner.replace('{', r#"{"header":{},"#),
        inner.replace('{', r#"{"s\u0069gnature":"AA","#),
        "null".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
    ] {
        assert_eq!(check(&registration(&invalid)), Err(Outcome::Mismatch));
    }
    let duplicate =
        format!(r#"{{"externalAccountBinding":{inner},"externalAccountB\u0069nding":{inner}}}"#);
    for invalid in ["{}", &duplicate, &format!("{}{{}}", registration(&inner))] {
        assert_eq!(check(invalid), Err(Outcome::Mismatch));
    }
}

#[test]
fn valid_signatures_cannot_authorize_foreign_or_ambiguous_protected_members() {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let public = jwk(&pair);
    let header = outer(&public);
    let check = |value: &str| verify(&pair, value, "{}", None);
    assert_eq!(check(&header), Ok(()));
    assert_eq!(check(&header.replace("nonce", r"n\u006fnce")), Ok(()));
    for invalid in [
        header.replace("ES256", "none"),
        header.replace("ES256", "HS256"),
        header.replace("ES256", "ES384"),
        header.replace("P-256", "P-384"),
        header.replace("https:", "HTTPS:"),
        header.replace("nonce", "missing"),
        header.replace("jwk", "kid"),
        header.replace('{', r#"{"alg":"ES256","#),
        header.replacen('{', &format!(r#"{{"kid":"{URL}","#), 1),
        header.replacen('{', r#"{"crit":[],"#, 1),
        header.replacen('{', r#"{"b64":false,"#, 1),
        outer(&public.replace('{', r#"{"d":"AA","#)),
        outer(&public.replace('{', r#"{"k\u0074y":"EC","#)),
        outer(&public.replace(r#""x":""#, r#""x":"A"#)),
        outer(&public.replace(r#""y":""#, r#""y":"="#)),
        outer("null"),
        outer("[]"),
        outer("{}"),
        format!("{header}{{}}"),
    ] {
        assert_eq!(check(&invalid), Err(Outcome::Mismatch));
    }
    // RFC 7518 §3.4. Even an otherwise valid DER signature has the wrong encoding.
    let der = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    assert_eq!(
        verify(&der, &outer(&jwk(&der)), "{}", None),
        Err(Outcome::Mismatch)
    );
}

#[test]
fn the_caller_must_provision_an_eligible_single_step_handle() {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let signed = || step().expect_jwk(URL, point(&pair), NONCE, b"{}").unwrap();
    let wrong = hmac::Key::generate(hmac::HMAC_SHA384, &SystemRandom::new()).unwrap();
    assert_eq!(
        signed().expect_eab(EXTERNAL, wrong, 48).unwrap_err(),
        MockError::Invalid
    );
    assert!(signed().expect_eab(EXTERNAL, fresh_key(), 31).is_err());
    assert!(step().expect_eab(EXTERNAL, fresh_key(), 32).is_err());
    let account = step()
        .expect_kid(URL, point(&pair), URL, NONCE, b"")
        .unwrap();
    assert!(account.expect_eab(EXTERNAL, fresh_key(), 32).is_err());
    for id in ["", "tab\t", "line\n", "é", "\u{7f}", &"a".repeat(1_025)] {
        assert!(signed().expect_eab(id, fresh_key(), 32).is_err());
    }
    let max = signed()
        .expect_eab(&" ".repeat(1_024), fresh_key(), 32)
        .unwrap();
    assert!(max.expect_eab(EXTERNAL, fresh_key(), 32).is_err());
    let bound = signed().expect_eab(EXTERNAL, fresh_key(), 32).unwrap();
    let text = format!("{bound:#?}");
    for value in [EXTERNAL, URL, NONCE, &jwk(&pair)] {
        assert!(!text.contains(value));
    }
}

#[test]
fn canonical_unpadded_base64url_and_exact_widths_are_required() {
    // RFC 4648 §§3.5 and 5, RFC 7518 §§3.2 and 3.4. In particular,
    // TR and TQ would produce the same byte under a permissive decoder.
    for encoded in [b"TR".as_slice(), b"TQ==", b"A", b"AA/", b"AA+", b"TQ "] {
        assert!(super::decode(encoded).is_err());
    }
    assert!(super::fixed::<1>(b"TQ").is_ok());
    for size in [31, 32, 33, 63, 64, 65] {
        let encoded = encode(&vec![0; size]);
        assert_eq!(super::fixed::<32>(encoded.as_bytes()).is_ok(), size == 32);
        assert_eq!(super::fixed::<64>(encoded.as_bytes()).is_ok(), size == 64);
    }
}

#[tokio::test]
async fn every_split_of_a_complete_signed_message_spends_one_grant_before_surplus_refusal() {
    // RFC 8555 §6.5, RFC 9112 §6.3 and design §14.3. Keep the same declared
    // envelope across all segmentations, including coalesced head and body.
    use crate::server::{Control, request::read};
    use tokio::io::AsyncReadExt as _;

    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let body = envelope(&outer(&jwk(&pair)), "{}", |input| {
        encode(pair.sign(&SystemRandom::new(), input).unwrap().as_ref())
    });
    let head = format!(
        "POST /new? HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let signed = || step().expect_jwk(URL, point(&pair), NONCE, b"{}").unwrap();
    let grant = || {
        let mut grants = Nonces::default();
        grants.issue(nonce::checked(NONCE).unwrap()).unwrap();
        grants
    };
    let control = Control::new().unwrap();
    let exact = format!("{head}{body}");
    let surplus = format!("{exact}x");
    for split in 0..=surplus.len() {
        let mut grants = grant();
        let (first, last) = surplus.as_bytes().split_at(split);
        let mut stream = first.chain(last);
        assert_eq!(
            read(&mut stream, &control, Some(&mut signed()), &mut grants).await,
            Err(Outcome::InvalidRequest)
        );
        assert_eq!(
            read(
                &mut exact.as_bytes(),
                &control,
                Some(&mut signed()),
                &mut grants
            )
            .await,
            Ok(false),
            "split {split}"
        );
    }

    // An incomplete envelope has no complete declared representation to verify.
    let mut grants = grant();
    let mut truncated = &exact.as_bytes()[..exact.len() - 1];
    assert_eq!(
        read(&mut truncated, &control, Some(&mut signed()), &mut grants).await,
        Err(Outcome::Disconnected)
    );
    assert_eq!(
        read(
            &mut exact.as_bytes(),
            &control,
            Some(&mut signed()),
            &mut grants
        )
        .await,
        Ok(true)
    );
}
