//! Portable signing boundary and independent public test vectors (design §§5.1, 5.4 and 15.1).
#![cfg(test)]

use std::{
    fmt::Debug,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountKey, AdapterError, AdapterResult, Crypto, Digest, DirectoryUrl, EabHandle, KeyAlgorithm,
    KeyFingerprint, Limits, ProviderId, PublicKey, Scope, Signature, Target,
};
use serde_json::Value;

#[cfg(feature = "aws-lc-rs")]
#[path = "crypto/aws_lc.rs"]
mod aws_lc;
#[path = "crypto/credentials.rs"]
mod credentials;
#[path = "crypto/encoding.rs"]
mod encoding;

// RFC 5480 §2, RFC 9881 §4 and Appendix C.2 (erratum 8699). The EC vectors come from
// draft-le-comparing-derived-identifiers-02 B.2 and the independent P-384 flow fixture.
const PROFILES: [(&str, KeyAlgorithm, usize); 5] = [
    ("p256", KeyAlgorithm::P256, 65),
    ("p384", KeyAlgorithm::P384, 97),
    ("mlDsa44", KeyAlgorithm::MlDsa44, 1_312),
    ("mlDsa65", KeyAlgorithm::MlDsa65, 1_952),
    ("mlDsa87", KeyAlgorithm::MlDsa87, 2_592),
];

fn keys() -> Value {
    serde_json::from_slice(include_bytes!("../../../docs/vectors/keys.json")).unwrap()
}

// RFC 7515 Appendix A.3. Preserve the published segments verbatim, including the CRLFs
// encoded in the second segment. The fixture retains only the public portion of the JWK.
const INPUT: &[u8] = concat!(
    "eyJhbGciOiJFUzI1NiJ9.",
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
).as_bytes();
const SIGNATURE: &str =
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

fn classic() -> Value {
    serde_json::from_slice(include_bytes!("../../../docs/vectors/classic.json")).unwrap()
}

fn decode(value: &str) -> Vec<u8> {
    let mut buffer = vec![0; value.len()];
    let n = Base64UrlUnpadded::decode(value, &mut buffer).unwrap().len();
    buffer.truncate(n);
    buffer
}

fn bytes(value: &Value) -> Vec<u8> {
    decode(value.as_str().unwrap())
}

fn digest(value: &Value) -> [u8; 32] {
    bytes(value).try_into().unwrap()
}

fn ready_result<T>(work: impl Future<Output = T> + Send) -> T {
    let Poll::Ready(result) = pin!(work).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("local adapter unexpectedly suspended");
    };
    result
}

fn redacted(name: &str, value: &impl Debug) {
    let expected = format!("{name} {{ .. }}");
    assert!(format!("{value:?}").eq(&expected));
    assert!(
        format!("{value:#?}")
            .split_whitespace()
            .eq(expected.split_whitespace())
    );
    assert!(format!("{:?}", Some(value)).eq(&format!("Some({expected})")));
}

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn scope() -> Scope {
    Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        7,
        DirectoryUrl::new("https://ca.example/directory", &limits()).unwrap(),
    )
}

fn target() -> Target {
    Target::parse("https://ca.example/register?use=%2F&use=%2f", &limits()).unwrap()
}

fn pending() -> KeyFingerprint {
    KeyFingerprint::from_v1(digest(&keys()["p256"]["fingerprint"]))
}

struct Provisioned;

fn handle() -> EabHandle {
    EabHandle::new(
        scope(),
        target(),
        pending(),
        " id-MARKER ",
        Arc::new(Provisioned),
        32,
        &limits(),
    )
    .unwrap()
}

// Exact-match answers only. These external implementations exercise the no-feature contract
// without supplying a second cryptographic implementation or accepting arbitrary material.
struct Answers;

impl Crypto for Answers {
    fn sha256(&self, input: &[u8]) -> AdapterResult<Digest> {
        let vectors = keys();
        for (name, _, _) in PROFILES {
            let case = &vectors[name];
            if input == bytes(&case["spki"]) {
                return Ok(Digest::new(digest(&case["fingerprint"])));
            }
        }
        let key = &vectors["p256"];
        if input == key["jwk"].to_string().as_bytes() {
            return Ok(Digest::new(digest(&key["thumbprint"])));
        }
        Err(AdapterError::PolicyDenied)
    }

    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()> {
        let vectors = keys();
        for (name, algorithm, width) in PROFILES {
            if key.algorithm() == algorithm
                && key.spki_der() == bytes(&vectors[name]["spki"])
                && key.key_bytes().len() == width
                && key.spki_der().ends_with(key.key_bytes())
            {
                return Ok(());
            }
        }
        let jwk = &classic()["canonicalJwk"];
        let point = [&[4][..], &bytes(&jwk["x"]), &bytes(&jwk["y"])].concat();
        if key.algorithm() == KeyAlgorithm::P256 && key.key_bytes() == point {
            return Ok(());
        }
        Err(AdapterError::PolicyDenied)
    }

    fn verify_es256(
        &self,
        key: &AccountKey,
        input: &[u8],
        signature: &Signature,
    ) -> AdapterResult<()> {
        let canonical = classic()["canonicalJwk"].to_string();
        if input == INPUT
            && key.jwk() == canonical
            && signature.as_bytes().as_slice() == decode(SIGNATURE)
        {
            Ok(())
        } else {
            Err(AdapterError::Failed)
        }
    }
}

fn check_identities(crypto: &impl Crypto) {
    let vectors = keys();
    for (name, algorithm, width) in PROFILES {
        let case = &vectors[name];
        let spki = bytes(&case["spki"]);
        let public = PublicKey::from_spki_der(&spki, crypto).unwrap();
        assert_eq!(public.algorithm(), algorithm);
        assert!(public.spki_der() == spki);
        let offset = spki.len().checked_sub(width).unwrap();
        assert!(public.key_bytes() == &spki[offset..]);
        let fingerprint = public.fingerprint(crypto).unwrap();
        assert_eq!(fingerprint.version(), 1);
        assert_eq!(
            fingerprint,
            KeyFingerprint::from_v1(digest(&case["fingerprint"]))
        );
        redacted("PublicKey", &public);
        redacted("KeyFingerprint", &fingerprint);
        if algorithm != KeyAlgorithm::P256 {
            assert!(AccountKey::from_spki_der(&spki, crypto).is_err());
            continue;
        }
        let canonical = case["jwk"].to_string();
        let account = AccountKey::from_jwk(&canonical, crypto).unwrap();
        assert_eq!(account, AccountKey::from_spki_der(&spki, crypto).unwrap());
        assert_eq!(account.public_key(), &public);
        assert!(account.jwk().eq(&canonical));
        assert_eq!(account.fingerprint(crypto).unwrap(), fingerprint);
        // RFC 7518 §6.2.1.3 and RFC 8555 erratum 7565. Retain the leading zero of Y.
        assert_eq!(public.key_bytes()[33], 0);
        let thumbprint = account.thumbprint(crypto).unwrap();
        assert!(thumbprint.as_bytes().eq(&digest(&case["thumbprint"])));
        assert!(thumbprint.as_bytes().ne(fingerprint.as_bytes()));
        redacted("AccountKey", &account);
        redacted("JwkThumbprint", &thumbprint);
    }
}

#[test]
fn custom_provider_gets_only_the_canonical_digest_inputs() {
    check_identities(&Answers);
    let key = AccountKey::from_jwk(&classic()["canonicalJwk"].to_string(), &Answers).unwrap();
    assert_eq!(key.thumbprint(&Answers), Err(AdapterError::PolicyDenied));
    assert_eq!(key.fingerprint(&Answers), Err(AdapterError::PolicyDenied));
    let digest = Digest::new([0xab; 32]);
    redacted("Digest", &digest);
    assert!(digest.as_bytes().eq(&[0xab; 32]));
}
