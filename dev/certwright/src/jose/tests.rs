//! Scripted adapter boundaries and exact ACME encodings (design §§5.1, 6.3 and 12.4).

use std::{
    future::pending,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    AccountKey, AdapterError, AdapterResult, Crypto, Digest, DirectoryUrl, EabHandle, FailureKind,
    KeyAlgorithm, KeyFingerprint, Limits, ProviderId, PublicKey, Scope, Signature, Signer, Target,
};

use super::{Authorization, Input, eab};

// draft-le-comparing-derived-identifiers-02 Appendix B.2. The leading zero in Y matters
// (RFC 7518 §6.2.1.3 and RFC 8555 erratum 7565).
const JWK: &str = concat!(
    r#"{"crv":"P-256","kty":"EC","x":"mGriUG8f8QTQQjCGHY9LSY9LxMbQCbMPdUTcEpuC0o0","#,
    r#""y":"ADzMwKZGDgrjKKTZfTx7YdhvxiicGJ8lJREMRBuwfpc"}"#,
);
// RFC 7515 Appendix A.3, public members only.
const OTHER: &str = concat!(
    r#"{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","#,
    r#""y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
);

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn scope() -> Scope {
    Scope::new(
        ProviderId::new([1; 16]).unwrap(),
        3,
        DirectoryUrl::new("https://ca.example/directory", &limits()).unwrap(),
    )
}

fn target() -> Target {
    Target::parse("https://CA.example:443?x=%2F&x=%2f", &limits()).unwrap()
}

fn key(jwk: &str) -> AccountKey {
    AccountKey::from_jwk(jwk, &Script::default()).unwrap()
}

fn ready<T>(work: impl Future<Output = T> + Send) -> T {
    let Poll::Ready(value) = pin!(work).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("synchronous adapter suspended");
    };
    value
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Public,
    Validate,
    Sign,
    Verify,
    Hash,
    Support,
    Mac,
}

struct Provisioned;

// Record adapter calls and deliver fixed test answers. No private key or cryptographic code.
#[derive(Default)]
struct Script<'a> {
    key: Option<&'a AccountKey>,
    changed: Option<&'a AccountKey>,
    refuse: Option<Call>,
    pause: Option<Call>,
    calls: Mutex<Vec<Call>>,
    input: Mutex<Zeroizing<Vec<u8>>>,
}

impl<'a> Script<'a> {
    fn for_key(key: &'a AccountKey) -> Self {
        Self {
            key: Some(key),
            ..Self::default()
        }
    }

    fn record(&self, call: Call) -> AdapterResult<()> {
        self.calls.lock().unwrap().push(call);
        if self.refuse == Some(call) {
            return Err(AdapterError::PolicyDenied);
        }
        Ok(())
    }

    async fn start(&self, call: Call, input: &[u8]) -> AdapterResult<()> {
        self.record(call)?;
        self.input.lock().unwrap().extend_from_slice(input);
        if self.pause == Some(call) {
            pending::<()>().await;
        }
        Ok(())
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl Signer for Script<'_> {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.record(Call::Public)?;
        if self.calls().contains(&Call::Sign)
            && let Some(other) = self.changed
        {
            return Ok(other);
        }
        self.key.ok_or(AdapterError::PolicyDenied)
    }

    async fn sign(&self, input: &[u8]) -> AdapterResult<Signature> {
        self.start(Call::Sign, input).await?;
        Ok(Signature::new([0xab; 64]))
    }
}

impl Crypto for Script<'_> {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest> {
        self.record(Call::Hash)?;
        assert!(bytes == self.key.unwrap().public_key().spki_der());
        Ok(Digest::new([7; 32]))
    }

    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()> {
        self.record(Call::Validate)?;
        assert_eq!(key.algorithm(), KeyAlgorithm::P256);
        if let Some(pinned) = self.key {
            assert_eq!(key, pinned.public_key());
        }
        Ok(())
    }

    fn verify_es256(
        &self,
        key: &AccountKey,
        input: &[u8],
        signature: &Signature,
    ) -> AdapterResult<()> {
        self.record(Call::Verify)?;
        assert_eq!(Some(key), self.key);
        assert!(self.input.lock().unwrap().as_slice() == input);
        assert!(signature.as_bytes().eq(&[0xab; 64]));
        Ok(())
    }

    fn supports_eab(&self, handle: &EabHandle) -> bool {
        self.record(Call::Support).is_ok() && handle.key::<Provisioned>().is_some()
    }

    async fn hs256(&self, handle: &EabHandle, input: &[u8]) -> AdapterResult<[u8; 32]> {
        assert!(handle.key::<Provisioned>().is_some());
        self.start(Call::Mac, input).await?;
        Ok([0xcd; 32])
    }
}

fn check_body(script: &Script<'_>, body: &[u8], header: &str, payload: &[u8], signature: &[u8]) {
    // RFC 7515 §§2, 5.1 and 7.2.2. Reparse and compare the compact output to exclude
    // extra or duplicate members, whitespace and unprotected fields.
    let value: Value = serde_json::from_slice(body).unwrap();
    assert!(body == serde_json::to_vec(&value).unwrap());
    assert_eq!(value.as_object().unwrap().len(), 3);
    for (field, expected) in [
        ("protected", header.as_bytes()),
        ("payload", payload),
        ("signature", signature),
    ] {
        let encoded = value[field].as_str().unwrap();
        let mut bytes = Zeroizing::new(vec![0; expected.len()]);
        assert!(Base64UrlUnpadded::decode(encoded, &mut bytes).unwrap() == expected);
    }
    let protected = value["protected"].as_str().unwrap();
    let payload = value["payload"].as_str().unwrap();
    let input = script.input.lock().unwrap();
    assert!(input.as_slice() == format!("{protected}.{payload}").as_bytes());
}

#[test]
fn exact_account_url_and_target_distinguish_reads_from_acknowledgments() {
    // RFC 8555 §§6.2–6.5 and 7.5.1. Neither URL may be rewritten or decoded.
    let key = key(JWK);
    let kid = Target::parse("https://ca.example:443/A%42?", &limits()).unwrap();
    for (nonce, payload) in [("AQ", b"".as_slice()), ("Ag", b"{}")] {
        let script = Script::for_key(&key);
        let request = Input {
            target: &target(),
            key: &key,
            authorization: Authorization::Kid(&kid),
            payload,
        };
        request.preflight(&limits()).unwrap();
        let body = ready(request.sign(&script, &script, nonce.as_bytes(), &limits())).unwrap();
        let header = format!(
            r#"{{"alg":"ES256","kid":"https://ca.example:443/A%42?","nonce":"{nonce}","url":"https://CA.example:443?x=%2F&x=%2f"}}"#
        );
        check_body(&script, &body, &header, payload, &[0xab; 64]);
        assert_eq!(
            script.calls(),
            [
                Call::Public,
                Call::Validate,
                Call::Sign,
                Call::Public,
                Call::Verify
            ]
        );
    }
}

#[test]
fn new_account_embeds_the_canonical_object_and_preserves_every_payload_octet() {
    fn wiping<T: ZeroizeOnDrop>(_: &T) {}
    // RFC 8555 §§6.2 and 7.3.1. The operation supplied these bytes, including whitespace.
    let key = key(JWK);
    let script = Script::for_key(&key);
    let request = Input {
        target: &target(),
        key: &key,
        authorization: Authorization::Jwk,
        payload: b"{ \"onlyReturnExisting\":true }\r\n",
    };
    let body = ready(request.sign(&script, &script, b"Aw", &limits())).unwrap();
    let header = format!(
        r#"{{"alg":"ES256","jwk":{JWK},"nonce":"Aw","url":"https://CA.example:443?x=%2F&x=%2f"}}"#
    );
    check_body(&script, &body, &header, request.payload, &[0xab; 64]);
    wiping(&body);
    assert!(format!("{body:?}").eq("Zeroizing { .. }"));
}

#[test]
fn preflight_uses_the_nonce_ceiling_and_sign_checks_the_actual_size_before_adapters() {
    // Design §§4.3 and 12.4. Exercise each base64 length residue and the maximum nonce.
    let key = key(JWK);
    let request = Input {
        target: &target(),
        key: &key,
        authorization: Authorization::Jwk,
        payload: b"{}",
    };
    assert_eq!(
        request.preflight(&limits().with_nonce_bytes(1).unwrap()),
        Err(FailureKind::InvalidInput)
    );
    for size in [2, 3, 4, 512] {
        let nonce = vec![b'A'; size];
        let active = limits().with_nonce_bytes(size).unwrap();
        let script = Script::for_key(&key);
        let len = ready(request.sign(&script, &script, &nonce, &active))
            .unwrap()
            .len();
        let short = active
            .clone()
            .with_request_body_bytes(len.checked_sub(1).unwrap())
            .unwrap();
        let exact = active.clone().with_request_body_bytes(len).unwrap();
        request.preflight(&exact).unwrap();
        request
            .preflight(
                &active
                    .with_request_body_bytes(len.checked_add(1).unwrap())
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(request.preflight(&short), Err(FailureKind::InvalidInput));
        if size < 512 {
            let larger_nonce = limits().with_request_body_bytes(len).unwrap();
            assert_eq!(
                request.preflight(&larger_nonce),
                Err(FailureKind::InvalidInput)
            );
        }
        let script = Script::for_key(&key);
        assert_eq!(
            ready(request.sign(&script, &script, &nonce, &short)),
            Err(FailureKind::InvalidInput)
        );
        assert_eq!(script.calls(), []);
        assert_eq!(
            ready(request.sign(&script, &script, &nonce, &exact))
                .unwrap()
                .len(),
            len
        );
    }
}

#[test]
fn complete_envelope_stops_at_one_mibibyte() {
    // Design §4.3. This exact JWK, URL and 511-symbol nonce take 1,081 bytes including
    // the encoded signature and framing. The three payloads straddle the cap by one byte.
    let active = limits().with_nonce_bytes(511).unwrap();
    let key = key(JWK);
    for (len, expected) in [
        (785_620, Some(1_048_575)),
        (785_621, Some(1_048_576)),
        (785_622, None),
    ] {
        let payload = vec![b' '; len];
        let request = Input {
            target: &target(),
            key: &key,
            authorization: Authorization::Jwk,
            payload: &payload,
        };
        let script = Script::for_key(&key);
        let preflight = request.preflight(&active);
        let body = ready(request.sign(&script, &script, &[b'A'; 511], &active));
        if let Some(size) = expected {
            preflight.unwrap();
            assert_eq!(body.unwrap().len(), size);
        } else {
            assert_eq!(preflight, Err(FailureKind::InvalidInput));
            assert_eq!(body, Err(FailureKind::InvalidInput));
            assert_eq!(script.calls(), []);
        }
    }
}

#[test]
fn unsafe_nonce_or_lowered_url_limit_never_reaches_a_signer() {
    // RFC 8555 §§6.4 and 6.5.2, RFC 4648 §3.5. No padding, controls or noncanonical bits.
    let key = key(JWK);
    let kid = Target::parse(
        "https://ca.example/account/longer-than-the-request",
        &limits(),
    )
    .unwrap();
    let request = Input {
        target: &target(),
        key: &key,
        authorization: Authorization::Kid(&kid),
        payload: &[],
    };
    let script = Script::for_key(&key);
    let small = limits().with_nonce_bytes(3).unwrap();
    for nonce in [
        b"".as_slice(),
        b"A",
        b"AB",
        b"AAB",
        b"AA=",
        b"AA\"",
        b"A\n",
        b"AAAA",
    ] {
        assert_eq!(
            ready(request.sign(&script, &script, nonce, &small)),
            Err(FailureKind::InvalidInput)
        );
    }
    for cap in [1, request.target.as_str().len()] {
        let active = limits().with_url_bytes(cap).unwrap();
        assert_eq!(request.preflight(&active), Err(FailureKind::InvalidInput));
        assert_eq!(
            ready(request.sign(&script, &script, b"AQ", &active)),
            Err(FailureKind::InvalidInput)
        );
    }
    assert_eq!(script.calls(), []);
}

#[test]
fn changed_identity_or_adapter_refusal_cannot_yield_an_envelope() {
    // Design §§5.1 and 5.4. Recheck even a successful signer after it returns.
    let pinned = key(JWK);
    let other = key(OTHER);
    let request = Input {
        target: &target(),
        key: &pinned,
        authorization: Authorization::Jwk,
        payload: &[],
    };
    let sign = |script: &Script<'_>| ready(request.sign(script, script, b"AQ", &limits()));
    let wrong = Script::for_key(&other);
    assert_eq!(sign(&wrong), Err(FailureKind::Signer));
    assert_eq!(wrong.calls(), [Call::Public]);
    let changed = Script {
        changed: Some(&other),
        ..Script::for_key(&pinned)
    };
    assert_eq!(sign(&changed), Err(FailureKind::Signer));
    assert_eq!(
        changed.calls(),
        [Call::Public, Call::Validate, Call::Sign, Call::Public]
    );
    for (call, expected) in [
        (Call::Public, FailureKind::Signer),
        (Call::Validate, FailureKind::Crypto),
        (Call::Sign, FailureKind::Signer),
        (Call::Verify, FailureKind::Crypto),
    ] {
        let script = Script {
            refuse: Some(call),
            ..Script::for_key(&pinned)
        };
        assert_eq!(sign(&script), Err(expected));
        assert_eq!(script.calls().last(), Some(&call));
    }
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn selected_provider_rechecks_a_foreign_key_and_the_returned_signature() {
    use crate::AwsLcCrypto;

    // Design §5.1 and RFC 7518 §3.4. The script accepts the P-256 shape alone. The real
    // provider must reject the off-curve point before signing and the fixed test candidate
    // for a valid key after exactly one call.
    let invalid = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{0}","y":"{0}"}}"#,
        "A".repeat(43)
    );
    for (jwk, calls) in [
        (invalid.as_str(), &[Call::Public][..]),
        (JWK, &[Call::Public, Call::Sign, Call::Public]),
    ] {
        let account = key(jwk);
        let signer = Script::for_key(&account);
        let request = Input {
            target: &target(),
            key: &account,
            authorization: Authorization::Jwk,
            payload: b"{}",
        };
        assert_eq!(
            ready(request.sign(&AwsLcCrypto, &signer, b"AA", &limits())),
            Err(FailureKind::Crypto)
        );
        assert_eq!(signer.calls(), calls);
    }
}

fn binding(id: &str, fingerprint: u8) -> EabHandle {
    EabHandle::new(
        scope(),
        target(),
        KeyFingerprint::from_v1([fingerprint; 32]),
        id,
        Arc::new(Provisioned),
        32,
        &limits(),
    )
    .unwrap()
}

#[test]
fn eab_escapes_only_required_characters_and_authenticates_the_identical_jwk() {
    // RFC 8555 §7.3.4 and RFC 8259 §7. Preserve spaces, case and slash. No inner nonce.
    let key = key(JWK);
    let script = Script::for_key(&key);
    let handle = binding(r#" I"d\/ "#, 7);
    let body = ready(eab(&script, &handle, &scope(), &target(), &key, &limits())).unwrap();
    let header = r#"{"alg":"HS256","kid":" I\"d\\/ ","url":"https://CA.example:443?x=%2F&x=%2f"}"#;
    check_body(&script, &body, header, JWK.as_bytes(), &[0xcd; 32]);
    assert_eq!(
        script.calls(),
        [Call::Validate, Call::Hash, Call::Support, Call::Mac]
    );

    let script = Script::for_key(&key);
    let short = limits()
        .with_request_body_bytes(body.len().checked_sub(1).unwrap())
        .unwrap();
    assert_eq!(
        ready(eab(&script, &handle, &scope(), &target(), &key, &short)),
        Err(FailureKind::InvalidInput)
    );
    assert!(!script.calls().contains(&Call::Support));
    let exact = limits().with_request_body_bytes(body.len()).unwrap();
    assert_eq!(
        ready(eab(&script, &handle, &scope(), &target(), &key, &exact)).unwrap(),
        body
    );
}

#[test]
fn eab_preserves_every_printable_byte_and_maximum_escape_expansion() {
    // RFC 8555 §7.3.4 and design §5.1. The cap applies before JSON escaping.
    let key = key(JWK);
    for id in [
        (0x20..=0x7e).map(char::from).collect::<String>(),
        "\"\\".repeat(512),
    ] {
        let script = Script::for_key(&key);
        let handle = binding(&id, 7);
        let body = ready(eab(&script, &handle, &scope(), &target(), &key, &limits())).unwrap();
        let header = format!(
            r#"{{"alg":"HS256","kid":{},"url":"https://CA.example:443?x=%2F&x=%2f"}}"#,
            serde_json::to_string(&id).unwrap()
        );
        check_body(&script, &body, &header, JWK.as_bytes(), &[0xcd; 32]);
    }
}

#[test]
fn eab_rechecks_binding_and_limits_before_any_handle_access() {
    // Design §§5.1 and 6.3. Even a capability probe can consult the key.
    let key = key(JWK);
    let handle = binding("test", 7);
    let other_scope = Scope::new(scope().provider(), 4, scope().directory().clone());
    let changed = Target::parse("https://CA.example:443?x=%2f&x=%2f", &limits()).unwrap();
    let script = Script::for_key(&key);
    for (credential, current, url) in [
        (&handle, &other_scope, &target()),
        (&handle, &scope(), &changed),
        (&binding("test", 8), &scope(), &target()),
    ] {
        assert_eq!(
            ready(eab(&script, credential, current, url, &key, &limits())),
            Err(FailureKind::BindingMismatch)
        );
    }
    for active in [
        limits().with_eab_id_bytes(3).unwrap(),
        limits().with_directory_url_bytes(1).unwrap(),
        limits().with_url_bytes(1).unwrap(),
    ] {
        assert_eq!(
            ready(eab(&script, &handle, &scope(), &target(), &key, &active)),
            Err(FailureKind::InvalidInput)
        );
    }
    assert!(!script.calls().contains(&Call::Support));
    assert!(!script.calls().contains(&Call::Mac));
    for (call, expected) in [
        (Call::Validate, FailureKind::Crypto),
        (Call::Hash, FailureKind::Crypto),
        (Call::Support, FailureKind::Unsupported),
        (Call::Mac, FailureKind::Crypto),
    ] {
        let script = Script {
            refuse: Some(call),
            ..Script::for_key(&key)
        };
        assert_eq!(
            ready(eab(&script, &handle, &scope(), &target(), &key, &limits())),
            Err(expected)
        );
        assert_eq!(script.calls().last(), Some(&call));
    }
}

#[test]
fn dropping_pending_work_starts_neither_verification_nor_a_second_call() {
    // Design §§4.1 and 5.1. No adapter work before polling. No detached tasks.
    fn cancel(work: impl Future + Send) {
        let mut work = pin!(work);
        assert!(
            work.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    let key = key(JWK);
    let request = Input {
        target: &target(),
        key: &key,
        authorization: Authorization::Jwk,
        payload: &[],
    };
    let script = Script {
        pause: Some(Call::Sign),
        ..Script::for_key(&key)
    };
    drop(request.sign(&script, &script, b"AA", &limits()));
    assert_eq!(script.calls(), []);
    cancel(request.sign(&script, &script, b"AA", &limits()));
    assert_eq!(script.calls(), [Call::Public, Call::Validate, Call::Sign]);
    let script = Script {
        pause: Some(Call::Mac),
        ..Script::for_key(&key)
    };
    cancel(eab(
        &script,
        &binding("test", 7),
        &scope(),
        &target(),
        &key,
        &limits(),
    ));
    assert_eq!(
        script.calls(),
        [Call::Validate, Call::Hash, Call::Support, Call::Mac]
    );
}
