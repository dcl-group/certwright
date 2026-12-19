//! Downstream PKCS #10 syntax and identity preflight (design §§5.3–5.4, 7.4 and 15.2).
#![cfg(test)]

use std::{error::Error, time::Duration};

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    AccountKey, AdapterError, AdapterResult, CheckedCsr, Crypto, CsrError, Digest, DnsNames,
    KeyError, Limits, PublicKey, Signature,
};
use serde_json::Value;

#[path = "csr/encoding.rs"]
mod encoding;
#[path = "csr/identifiers.rs"]
mod identifiers;
#[path = "csr/signatures.rs"]
mod signatures;
#[path = "csr/signed.rs"]
mod signed;

use encoding::{Parts, sequence, tlv};

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap()
}

fn order(names: &[&str]) -> DnsNames {
    DnsNames::parse(names, &limits()).unwrap()
}

fn decode(text: &str) -> Vec<u8> {
    let mut buffer = vec![0; text.len()];
    let len = Base64UrlUnpadded::decode(text, &mut buffer).unwrap().len();
    buffer.truncate(len);
    buffer
}

fn bytes(value: &Value) -> Vec<u8> {
    decode(value.as_str().unwrap())
}

fn key_data(key: &str, field: &str) -> Vec<u8> {
    // RFC 5480 §2, draft-le-comparing-derived-identifiers-02 B.2 and RFC 9881 C.2.
    let keys: Value =
        serde_json::from_slice(include_bytes!("../../../docs/vectors/keys.json")).unwrap();
    bytes(&keys[key][field])
}

// An external provider that recognizes only the exact public test key and two hash
// inputs for this case. Syntax-only mutations use distinct sentinel digests.
struct Answers<'a> {
    spki: &'a [u8],
    der: &'a [u8],
    key_digest: [u8; 32],
    csr_digest: [u8; 32],
    fail: Option<Stage>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    NoCalls,
    Validate,
    Fingerprint,
    Digest,
}

impl<'a> Answers<'a> {
    fn new(spki: &'a [u8], der: &'a [u8]) -> Self {
        Self {
            spki,
            der,
            key_digest: [1; 32],
            csr_digest: [2; 32],
            fail: None,
        }
    }
}

impl Crypto for Answers<'_> {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest> {
        assert!(self.fail != Some(Stage::NoCalls));
        if bytes == self.spki && self.fail != Some(Stage::Fingerprint) {
            Ok(Digest::new(self.key_digest))
        } else if bytes == self.der && self.fail != Some(Stage::Digest) {
            Ok(Digest::new(self.csr_digest))
        } else {
            Err(AdapterError::Failed)
        }
    }

    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()> {
        assert!(self.fail != Some(Stage::NoCalls));
        if key.spki_der() == self.spki && self.fail != Some(Stage::Validate) {
            Ok(())
        } else {
            Err(AdapterError::PolicyDenied)
        }
    }

    fn verify_es256(&self, _: &AccountKey, _: &[u8], _: &Signature) -> AdapterResult<()> {
        panic!("CSR syntax must not invoke account verification")
    }
}

fn checked(parts: &Parts, expected: &[&str]) -> Result<CheckedCsr, CsrError> {
    let der = parts.der();
    CheckedCsr::from_der(
        &der,
        &order(expected),
        &Answers::new(&parts.spki, &der),
        &limits(),
    )
}

fn rejected(parts: &Parts) {
    assert!(checked(parts, &["leaf.test"]).is_err());
}

#[test]
fn provider_denial_and_each_hash_failure_stop_preflight() {
    let parts = Parts::new();
    let der = parts.der();
    let mut provider = Answers::new(&parts.spki, &der);
    for (stage, expected) in [
        (
            Stage::Validate,
            CsrError::Key(KeyError::Validation(AdapterError::PolicyDenied)),
        ),
        (Stage::Fingerprint, CsrError::Crypto(AdapterError::Failed)),
        (Stage::Digest, CsrError::Crypto(AdapterError::Failed)),
    ] {
        provider.fail = Some(stage);
        let err =
            CheckedCsr::from_der(&der, &order(&["leaf.test"]), &provider, &limits()).unwrap_err();
        assert_eq!(err, expected);
        assert!(err.source().is_none());
    }
}

#[test]
fn private_key_containers_and_errors_have_no_diagnostic_payload() {
    // RFC 5208 §5 and RFC 5915 §3. Only a synthetic marker goes in the key slot.
    let marker = "sensitive-MARKER";
    let key = tlv(4, marker);
    let pkcs8 = sequence([tlv(2, [0]), sequence([tlv(6, [0x2a, 3])]), key.clone()]);
    let bare = sequence([tlv(2, [1]), key]);
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----");
    let mut provider = Answers::new(&[], &[]);
    provider.fail = Some(Stage::NoCalls);
    for data in [pkcs8, bare, pem.into_bytes(), vec![]] {
        let result = CheckedCsr::from_der(&data, &order(&["leaf.test"]), &provider, &limits());
        let err = result.as_ref().unwrap_err();
        assert!(err.source().is_none());
        assert_eq!(*err, CsrError::InvalidRequest);
        assert!(!format!("{result:#?} {err} {err:?}").contains(marker));
    }
}

#[test]
fn checked_request_and_nested_values_are_redacted() {
    let request = checked(&Parts::new(), &["leaf.test"]).unwrap();
    assert_eq!(format!("{request:?}"), "CheckedCsr { .. }");
    let out = format!(
        "{:#?}",
        (
            &request,
            request.names(),
            request.public_key(),
            request.digest(),
            request.fingerprint()
        )
    );
    assert!(!out.contains("leaf.test"));
    assert!(!out.contains('[')); // No DER, coordinate or digest arrays.
    assert!(!out.contains("P256"));
}
