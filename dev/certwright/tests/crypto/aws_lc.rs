//! Real provider checks. Provision ephemeral keys here on the caller's side of the API.

use std::sync::Arc;

use aws_lc_rs::{
    digest::SHA384,
    hmac::{self, HMAC_SHA256, HMAC_SHA384},
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED,
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaCurve, EcdsaKeyPair,
        EcdsaSignatureFormat, EcdsaSigningAlgorithm, KeyPair, UnparsedPublicKey,
    },
};
use certwright::{
    AccountKey, AdapterError, AwsLcCrypto, AwsLcSigner, Crypto, EabHandle, KeyError, PublicKey,
    Signature, Signer, Target,
};
use zeroize::Zeroizing;

use super::{
    INPUT, SIGNATURE, bytes, check_identities, classic, decode, digest, handle, keys, limits,
    pending, ready_result, redacted, scope, target,
};

#[test]
fn all_five_public_key_profiles_match_independent_fingerprints() {
    check_identities(&AwsLcCrypto);
}

#[test]
fn a_well_formed_container_is_insufficient_for_an_ec_point() {
    // RFC 5480 §2.2. Keep the uncompressed marker, OIDs and exact widths, but invalidate
    // the coordinates. The provider must reject the point even if DER validation succeeds.
    let vectors = keys();
    for (name, offset) in [("p256", 27), ("p384", 24)] {
        let mut der = bytes(&vectors[name]["spki"]);
        for octet in [0x00, 0xff] {
            der[offset..].fill(octet);
            assert!(matches!(
                PublicKey::from_spki_der(&der, &AwsLcCrypto),
                Err(KeyError::Validation(_))
            ));
        }
    }
    let invalid = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{0}","y":"{0}"}}"#,
        "A".repeat(43)
    );
    assert!(matches!(
        AccountKey::from_jwk(&invalid, &AwsLcCrypto),
        Err(KeyError::Validation(_))
    ));
}

#[test]
fn published_es256_segments_thumbprint_and_tampering() {
    // RFC 7515 Appendix A.3 and RFC 7638 §3. Only the exact original bytes verify.
    let vector = classic();
    let key = AccountKey::from_jwk(&vector["canonicalJwk"].to_string(), &AwsLcCrypto).unwrap();
    let thumbprint = key.thumbprint(&AwsLcCrypto).unwrap();
    assert!(thumbprint.as_bytes().eq(&digest(&vector["thumbprint"])));
    assert!(
        key.fingerprint(&AwsLcCrypto)
            .unwrap()
            .as_bytes()
            .ne(thumbprint.as_bytes())
    );
    let signature = Signature::try_from(decode(SIGNATURE).as_slice()).unwrap();
    AwsLcCrypto.verify_es256(&key, INPUT, &signature).unwrap();
    let other = AccountKey::from_spki_der(&bytes(&keys()["p256"]["spki"]), &AwsLcCrypto).unwrap();
    assert!(AwsLcCrypto.verify_es256(&other, INPUT, &signature).is_err());
    let mut changed = INPUT.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert!(
        AwsLcCrypto
            .verify_es256(&key, &changed, &signature)
            .is_err()
    );
    for position in [0, 31, 32, 63] {
        let mut wrong = *signature.as_bytes();
        wrong[position] ^= 1;
        assert!(
            AwsLcCrypto
                .verify_es256(&key, INPUT, &Signature::new(wrong))
                .is_err()
        );
    }
    for invalid in [[0; 64], [0xff; 64]] {
        assert!(
            AwsLcCrypto
                .verify_es256(&key, INPUT, &Signature::new(invalid))
                .is_err()
        );
    }
}

#[test]
fn a_valid_der_signature_is_not_a_jose_candidate() {
    // RFC 7515 Appendix A.3 and RFC 3279 §2.2.3. Re-encode this published signature
    // as two DER INTEGERs. Only its S needs a sign octet. Verify the alternate encoding
    // independently, then enforce the RFC 7518 §3.4 width at the portable boundary.
    let key = AccountKey::from_jwk(&classic()["canonicalJwk"].to_string(), &AwsLcCrypto).unwrap();
    let fixed = decode(SIGNATURE);
    let der = [
        &[0x30, 0x45, 0x02, 0x20][..],
        &fixed[..32],
        &[0x02, 0x21, 0x00],
        &fixed[32..],
    ]
    .concat();
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.public_key().key_bytes());
    verifier.verify(INPUT, &der).unwrap();
    assert_eq!(
        Signature::try_from(der.as_slice()).unwrap_err(),
        KeyError::SignatureLength
    );
    let truncated = Signature::try_from(&der[..64]).unwrap();
    assert!(AwsLcCrypto.verify_es256(&key, INPUT, &truncated).is_err());
}

#[test]
fn provisioned_signer_pins_the_point_and_signs_the_exact_input() {
    // RFC 7518 §3.4 and RFC 8555 §§6.3 and 7.5.1. Distinguish an empty payload from braces.
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let raw = key.public_key().as_ref().to_vec();
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &raw);
    let signer = AwsLcSigner::new(key).unwrap();
    redacted("AwsLcSigner", &signer);
    let pinned = signer.public().unwrap();
    assert!(pinned.public_key().key_bytes() == raw);
    assert_eq!(
        AccountKey::from_jwk(pinned.jwk(), &AwsLcCrypto).unwrap(),
        *pinned
    );
    for (input, other) in [
        (b"e30.".as_slice(), b"e30.e30".as_slice()),
        (b"e30.e30", b"e30."),
    ] {
        let result = ready_result(signer.sign(input)).unwrap();
        assert_eq!(result.as_bytes().len(), 64);
        assert!(std::ptr::eq(pinned, signer.public().unwrap()));
        verifier.verify(input, result.as_bytes()).unwrap();
        assert!(verifier.verify(other, result.as_bytes()).is_err());
        AwsLcCrypto.verify_es256(pinned, input, &result).unwrap();
        redacted("Signature", &result);
    }
}

#[test]
fn a_wrong_curve_digest_or_der_signature_format_cannot_be_rebound() {
    // RFC 7518 §3.4. A P-256 key alone does not establish ES256 with fixed-width output.
    let wrong_digest =
        EcdsaSigningAlgorithm::get(EcdsaCurve::P256, &SHA384, EcdsaSignatureFormat::Fixed).unwrap();
    for alg in [
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        wrong_digest,
    ] {
        let key = EcdsaKeyPair::generate(alg).unwrap();
        assert_eq!(AwsLcSigner::new(key).unwrap_err(), KeyError::WrongAlgorithm);
    }
}

#[test]
fn provisioned_hs256_matches_the_independent_eab_vector() {
    // RFC 8555 §7.3.4 and RFC 7518 §3.2. The reference uses synthetic bytes 00 through 1f.
    let vector = classic();
    let eab = &vector["eab"];
    let account = AccountKey::from_jwk(&vector["canonicalJwk"].to_string(), &AwsLcCrypto).unwrap();
    let target = Target::parse(eab["header"]["url"].as_str().unwrap(), &limits()).unwrap();
    let fingerprint = account.fingerprint(&AwsLcCrypto).unwrap();
    let material = Zeroizing::new(std::array::from_fn::<_, 32, _>(|i| {
        u8::try_from(i).unwrap()
    }));
    let key = Arc::new(hmac::Key::new(HMAC_SHA256, &*material));
    let bound = EabHandle::new(
        scope(),
        target.clone(),
        fingerprint,
        eab["header"]["kid"].as_str().unwrap(),
        key,
        material.len(),
        &limits(),
    )
    .unwrap();
    drop(material);
    bound
        .check_binding(&scope(), &target, fingerprint, &limits())
        .unwrap();
    assert!(AwsLcCrypto.supports_eab(&bound));
    redacted("EabHandle", &bound);
    let input = format!(
        "{}.{}",
        eab["protected"].as_str().unwrap(),
        eab["payload"].as_str().unwrap()
    );
    let tag = Zeroizing::new(ready_result(AwsLcCrypto.hs256(&bound, input.as_bytes())).unwrap());
    assert!(tag.as_slice().eq(&digest(&eab["signature"])));
    let changed = Zeroizing::new(ready_result(AwsLcCrypto.hs256(&bound, b"changed")).unwrap());
    assert!(changed.as_slice().ne(tag.as_slice()));
}

#[test]
fn long_keys_and_incompatible_or_unavailable_handles() {
    // RFC 4231 §4.7, test case 6. The original key is longer than the HMAC block size.
    let material = Zeroizing::new([0xaa; 131]);
    let key = Arc::new(hmac::Key::new(HMAC_SHA256, &*material));
    let bound = EabHandle::new(
        scope(),
        target(),
        pending(),
        "id",
        key,
        material.len(),
        &limits(),
    )
    .unwrap();
    let input = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let expected = b"\x60\xe4\x31\x59\x1e\xe0\xb6\x7f\x0d\x8a\x26\xaa\xcb\xf5\xb7\x7f\
                     \x8e\x0b\xc6\x21\x37\x28\xc5\x14\x05\x46\x04\x0f\x0e\xe3\x7f\x54";
    let tag = Zeroizing::new(ready_result(AwsLcCrypto.hs256(&bound, input)).unwrap());
    assert!(tag.as_slice().eq(expected));
    let wrong = Arc::new(hmac::Key::new(HMAC_SHA384, &*material));
    assert_eq!(
        EabHandle::new(
            scope(),
            target(),
            pending(),
            "id",
            wrong,
            material.len(),
            &limits()
        )
        .unwrap_err(),
        KeyError::WrongAlgorithm
    );
    let short = Arc::new(hmac::Key::new(HMAC_SHA256, &[0; 31]));
    assert_eq!(
        EabHandle::new(scope(), target(), pending(), "id", short, 31, &limits()).unwrap_err(),
        KeyError::ShortMacKey
    );
    let foreign = handle();
    assert!(!AwsLcCrypto.supports_eab(&foreign));
    assert!(matches!(
        ready_result(AwsLcCrypto.hs256(&foreign, input)),
        Err(AdapterError::PolicyDenied)
    ));
}

#[test]
fn provider_rejects_work_beyond_the_serialized_request_ceiling() {
    // Design §4.3. A signing input is always smaller than the complete envelope.
    let signer =
        AwsLcSigner::new(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
            .unwrap();
    let key = Arc::new(hmac::Key::new(HMAC_SHA256, &[0; 32]));
    let bound = EabHandle::new(scope(), target(), pending(), "id", key, 32, &limits()).unwrap();
    let mut input = vec![0; limits().request_body_bytes()];
    let signature = ready_result(signer.sign(&input)).unwrap();
    let _tag = Zeroizing::new(ready_result(AwsLcCrypto.hs256(&bound, &input)).unwrap());
    input.push(0);
    assert_eq!(
        ready_result(signer.sign(&input)).unwrap_err(),
        AdapterError::BudgetExhausted
    );
    assert!(matches!(
        ready_result(AwsLcCrypto.hs256(&bound, &input)),
        Err(AdapterError::BudgetExhausted)
    ));
    assert_eq!(
        AwsLcCrypto.verify_es256(signer.public().unwrap(), &input, &signature),
        Err(AdapterError::BudgetExhausted)
    );
}
