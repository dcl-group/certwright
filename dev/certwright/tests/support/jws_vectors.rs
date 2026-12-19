//! Byte comparisons against the original ACME examples. Loaded by the signed test runner only.
//! RFC 7515 sections 5.1 and 7.2.2, RFC 7518 sections 3.2 and 3.4, RFC 8555 sections 6.2–6.5 and 7.3.4.

use std::{
    array, future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};

use aws_lc_rs::hmac::{HMAC_SHA256, Key};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    AccountKey, AdapterError, AdapterResult, AwsLcCrypto, EabHandle, Signature, Signer, Target,
};

use super::{Authorization, Input, eab, limits, ready, scope};

fn decode(segment: &Value) -> Zeroizing<Vec<u8>> {
    let value = segment.as_str().unwrap();
    let mut bytes = Zeroizing::new(vec![0; value.len()]);
    let size = Base64UrlUnpadded::decode(value, &mut bytes).unwrap().len();
    bytes.truncate(size);
    bytes
}

fn public(jwk: &Value) -> AccountKey {
    AccountKey::from_jwk(&jwk.to_string(), &AwsLcCrypto).unwrap()
}

// A fixed signature is valid only for the corresponding input. The provider verifies it
// independently of this check, so these examples need no private signing key.
struct Recorded<'a> {
    key: &'a AccountKey,
    input: &'a [u8],
    signature: &'a [u8],
    calls: AtomicUsize,
}

impl Signer for Recorded<'_> {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(self.key)
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        assert!(input == self.input);
        self.calls.fetch_add(1, SeqCst);
        future::ready(Signature::try_from(self.signature).map_err(|_| AdapterError::Failed))
    }
}

fn check_request(key: &AccountKey, wire: &Value) {
    let header: Value = serde_json::from_slice(&decode(&wire["protected"])).unwrap();
    let target = Target::parse(header["url"].as_str().unwrap(), &limits()).unwrap();
    let kid = header["kid"]
        .as_str()
        .map(|value| Target::parse(value, &limits()).unwrap());
    let payload = decode(&wire["payload"]);
    let input = Input {
        key,
        target: &target,
        authorization: kid.as_ref().map_or(Authorization::Jwk, Authorization::Kid),
        payload: &payload,
    };
    let expected = Zeroizing::new(format!(
        "{}.{}",
        wire["protected"].as_str().unwrap(),
        wire["payload"].as_str().unwrap()
    ));
    let signature = decode(&wire["signature"]);
    let signer = Recorded {
        key,
        input: expected.as_bytes(),
        signature: &signature,
        calls: AtomicUsize::new(0),
    };
    let nonce = header["nonce"].as_str().unwrap().as_bytes();
    input.preflight(&limits()).unwrap();
    let actual = ready(input.sign(&AwsLcCrypto, &signer, nonce, &limits())).unwrap();
    assert_eq!(signer.calls.load(SeqCst), 1);
    // Outer member order has no protocol meaning. These vectors use a fixed local spelling.
    assert!(actual.as_slice() == serde_json::to_vec(wire).unwrap());
}

#[test]
fn the_original_seven_requests_match_before_and_after_signing() {
    // RFC 8555 sections 6.3, 7.3, 7.4, 7.5.1 and 7.6. Operation-specific payloads are opaque here.
    let pair: Value = serde_json::from_slice(include_bytes!("requests.json")).unwrap();
    let key = public(&pair["publicKey"]);
    for kind in ["postAsGet", "acknowledge"] {
        check_request(&key, &pair[kind]);
    }
    let flow: Value = serde_json::from_slice(include_bytes!("flow.json")).unwrap();
    let key = public(&flow["jwk"]);
    let operations = &flow["requests"];
    assert_eq!(operations.as_object().unwrap().len(), 5);
    for kind in ["lookup", "register", "newOrder", "finalize", "revokeCert"] {
        check_request(&key, &operations[kind]);
    }
}

#[test]
fn both_hs256_bindings_match_the_original_segments() {
    // RFC 8555 §7.3.4. The independent vectors use synthetic octets 00 through 1f.
    let classic: Value = serde_json::from_slice(include_bytes!("classic.json")).unwrap();
    let flow: Value = serde_json::from_slice(include_bytes!("flow.json")).unwrap();
    let payload = decode(&flow["requests"]["register"]["payload"]);
    let enrollment: Value = serde_json::from_slice(&payload).unwrap();
    let header = &classic["eab"]["header"];
    let target = Target::parse(header["url"].as_str().unwrap(), &limits()).unwrap();
    let id = header["kid"].as_str().unwrap();
    let bytes = Zeroizing::new(array::from_fn::<_, 32, _>(|i| u8::try_from(i).unwrap()));
    let credential = Arc::new(Key::new(HMAC_SHA256, &*bytes));
    for (jwk, binding) in [
        (&classic["canonicalJwk"], &classic["eab"]),
        (&flow["jwk"], &enrollment["externalAccountBinding"]),
    ] {
        let key = public(jwk);
        let handle = EabHandle::new(
            scope(),
            target.clone(),
            key.fingerprint(&AwsLcCrypto).unwrap(),
            id,
            credential.clone(),
            bytes.len(),
            &limits(),
        )
        .unwrap();
        let body = ready(eab(
            &AwsLcCrypto,
            &handle,
            &scope(),
            &target,
            &key,
            &limits(),
        ))
        .unwrap();
        let actual: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(actual.as_object().unwrap().len(), 3);
        for field in ["protected", "payload", "signature"] {
            assert!(actual[field].is_string() && actual[field] == binding[field]);
        }
    }
}
