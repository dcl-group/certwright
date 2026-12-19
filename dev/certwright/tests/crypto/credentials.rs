//! External consumers, provisioning, scope and redaction (design §§5.1, 5.5, 6.3 and 12.3).

use std::{error::Error, future::ready, sync::Arc};

use certwright::{
    AccountKey, AdapterError, AdapterResult, Crypto, DirectoryUrl, EabHandle, KeyError, Limits,
    ProviderId, PublicKey, Scope, Signature, Signer, Target,
};

use super::{
    Answers, INPUT, Provisioned, SIGNATURE, classic, decode, handle, keys, limits, pending,
    ready_result, redacted, scope, target,
};

// An external signer can serve the original RFC 7515 Appendix A.3 answer with no dependency
// on a provider type. It refuses to sign anything outside that one published vector.
struct PublishedSigner(AccountKey);

impl Signer for PublishedSigner {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.0)
    }

    fn sign(&self, input: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(if input == INPUT {
            Signature::try_from(decode(SIGNATURE).as_slice()).map_err(|_| AdapterError::Failed)
        } else {
            Err(AdapterError::PolicyDenied)
        })
    }
}

#[test]
fn an_external_signer_can_return_only_a_fixed_width_candidate() {
    let account = AccountKey::from_jwk(&classic()["canonicalJwk"].to_string(), &Answers).unwrap();
    let signer = PublishedSigner(account);
    let pinned = signer.public().unwrap();
    let candidate = ready_result(signer.sign(INPUT)).unwrap();
    Answers.verify_es256(pinned, INPUT, &candidate).unwrap();
    redacted("Signature", &candidate);
    assert_eq!(
        ready_result(signer.sign(b"changed")).unwrap_err(),
        AdapterError::PolicyDenied
    );
    assert!(
        Answers
            .verify_es256(pinned, b"changed", &candidate)
            .is_err()
    );
    let other = AccountKey::from_jwk(&keys()["p256"]["jwk"].to_string(), &Answers).unwrap();
    assert!(Answers.verify_es256(&other, INPUT, &candidate).is_err());
    let invalid = Signature::new([0xab; 64]);
    assert!(Answers.verify_es256(pinned, INPUT, &invalid).is_err());
    for len in [0, 1, 63, 65, 70, 71, 72, 96] {
        assert_eq!(
            Signature::try_from(vec![0; len].as_slice()).unwrap_err(),
            KeyError::SignatureLength
        );
    }
}

fn bind(id: &str, count: usize, limits: &Limits) -> Result<EabHandle, KeyError> {
    EabHandle::new(
        scope(),
        target(),
        pending(),
        id,
        Arc::new(Provisioned),
        count,
        limits,
    )
}

#[test]
fn opaque_references_and_explicit_key_length_attestation() {
    // RFC 7518 §3.2 and design §5.5. The provisioner supplies the decoded byte count.
    for n in [0, 1, 31] {
        assert_eq!(bind("id", n, &limits()).unwrap_err(), KeyError::ShortMacKey);
    }
    for n in [32, 33, 64, 65, 131] {
        let binding = bind("id", n, &limits()).unwrap();
        assert!(binding.key::<Provisioned>().is_some());
        assert!(binding.key::<String>().is_none());
        assert!(!Answers.supports_eab(&binding));
        assert_eq!(
            ready_result(Answers.hs256(&binding, b"unused")).unwrap_err(),
            AdapterError::PolicyDenied
        );
    }
}

#[test]
fn every_external_identifier_byte_and_length_is_checked_without_normalizing() {
    // RFC 8555 §7.3.4 and design §§4.3 and 5.1.
    for byte in 0..=u8::MAX {
        let value = char::from(byte).to_string();
        assert_eq!(
            bind(&value, 32, &limits()).is_ok(),
            (0x20..=0x7e).contains(&byte)
        );
    }
    for value in ["", "é", "x\r\n", "a\0b", &"x".repeat(1_025)] {
        assert_eq!(
            bind(value, 32, &limits()).unwrap_err(),
            KeyError::ExternalId
        );
    }
    for id in [" ", " A\\\"b ", &"x".repeat(1_023), &"x".repeat(1_024)] {
        assert!(bind(id, 32, &limits()).unwrap().external_id().eq(id));
    }
    let small = limits().with_eab_id_bytes(4).unwrap();
    assert!(bind("abc", 32, &small).is_ok());
    assert!(bind("abcd", 32, &small).is_ok());
    assert_eq!(bind("abcde", 32, &small).unwrap_err(), KeyError::ExternalId);
}

#[test]
fn a_binding_is_exact_and_subject_to_current_limits() {
    let bound = handle();
    assert_eq!(bound.scope(), &scope());
    assert_eq!(bound.registration(), &target());
    assert_eq!(bound.pending_key(), pending());
    assert!(bound.external_id().eq(" id-MARKER "));
    bound
        .check_binding(&scope(), &target(), pending(), &limits())
        .unwrap();
    let original = scope();
    for changed in [
        Scope::new(
            ProviderId::new([2; 16]).unwrap(),
            7,
            original.directory().clone(),
        ),
        Scope::new(original.provider(), 8, original.directory().clone()),
        Scope::new(
            original.provider(),
            7,
            DirectoryUrl::new("https://ca.example/directory?", &limits()).unwrap(),
        ),
    ] {
        assert_eq!(
            bound.check_binding(&changed, &target(), pending(), &limits()),
            Err(KeyError::BindingMismatch)
        );
    }
    let changed = Target::parse("https://ca.example/register?use=%2f&use=%2F", &limits()).unwrap();
    assert_eq!(
        bound.check_binding(&scope(), &changed, pending(), &limits()),
        Err(KeyError::BindingMismatch)
    );
    let different = certwright::KeyFingerprint::from_v1([0; 32]);
    assert_eq!(
        bound.check_binding(&scope(), &target(), different, &limits()),
        Err(KeyError::BindingMismatch)
    );
    for lower in [
        limits().with_directory_url_bytes(12).unwrap(),
        limits().with_url_bytes(19).unwrap(),
        limits().with_eab_id_bytes(3).unwrap(),
    ] {
        assert!(
            bound
                .check_binding(&scope(), &target(), pending(), &lower)
                .is_err()
        );
        assert!(bind(bound.external_id(), 32, &lower).is_err());
    }
}

#[test]
fn errors_and_handles_never_format_the_original_material() {
    redacted("EabHandle", &handle());
    let private = "-----BEGIN PRIVATE KEY-----private-MARKER";
    let errors = [
        AccountKey::from_jwk(r#"{"d":"private-MARKER"}"#, &Answers).unwrap_err(),
        PublicKey::from_spki_der(private.as_bytes(), &Answers).unwrap_err(),
        bind("id-MARKER\r", 32, &limits()).unwrap_err(),
        bind("id-MARKER", 31, &limits()).unwrap_err(),
        KeyError::Validation(AdapterError::Failed),
    ];
    for error in errors {
        let rendered = format!("{error} {error:?} {error:#?}");
        assert!(!rendered.contains("MARKER"));
        assert!(!rendered.contains("PRIVATE KEY"));
        assert!(error.source().is_none());
    }
}
