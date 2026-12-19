//! Offline AWS-LC application. Only its test links the independent packaged mock.

#![forbid(unsafe_code)]

use std::{
    error::Error,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use aws_lc_rs::{
    hmac,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use certwright::{
    AwsLcCrypto, AwsLcSigner, Crypto, DirectoryUrl, EabHandle, Limits, ProviderId, Scope, Signer,
    Target,
};

#[path = "provider_consumer/account.rs"]
mod account;

// RFC 7518 §3.2. Key::generate provisions a digest-length key, 32 bytes for SHA-256.
const DECODED_BYTES: usize = 32;

fn main() -> Result<(), Box<dyn Error>> {
    // All adapters are local. A suspended operation would need an executor.
    let Poll::Ready(result) = pin!(exercise()).poll(&mut Context::from_waker(Waker::noop())) else {
        return Err("offline provider consumer suspended".into());
    };
    result
}

fn provision() -> Result<(AwsLcSigner, EabHandle, Limits), Box<dyn Error>> {
    // RFC 7515 §5.1 and RFC 7518 §3.4.
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| "P-256 key generation failed")?;
    let point = key.public_key().as_ref().to_vec();
    let signer = AwsLcSigner::new(key)?;
    let account = signer.public()?;
    assert!(account.public_key().key_bytes() == point);
    // RFC 8555 §7.3.4. Bind the provisioned handle to this account and registration.
    let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(2))?;
    let directory = DirectoryUrl::new("https://127.0.0.1/directory", &limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
    let target = Target::parse("https://127.0.0.1/register", &limits)?;
    let fingerprint = account.fingerprint(&AwsLcCrypto)?;
    let mac = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
        .map_err(|_| "HS256 key generation failed")?;
    let credential = EabHandle::new(
        scope.clone(),
        target.clone(),
        fingerprint,
        "synthetic",
        Arc::new(mac),
        DECODED_BYTES,
        &limits,
    )?;
    credential.check_binding(&scope, &target, fingerprint, &limits)?;
    assert!(AwsLcCrypto.supports_eab(&credential));
    Ok((signer, credential, limits))
}

async fn exercise() -> Result<(), Box<dyn Error>> {
    let (signer, credential, limits) = provision()?;
    // RFC 7515 §5.1 and RFC 7518 §3.4.
    let input = b"eyJhbGciOiJFUzI1NiJ9.e30";
    let signature = signer.sign(input).await?;
    AwsLcCrypto.verify_es256(signer.public()?, input, &signature)?;
    account::exercise(
        credential.scope(),
        credential.pending_key(),
        &signer,
        &credential,
        limits,
    )
    .await
}

#[test]
fn signed_mock_step_accepts_provider_handles() -> Result<(), Box<dyn Error>> {
    use certwright_mock::Step;

    // RFC 8555 §§6.2, 6.5 and 7.3.4. Only construct the step. No server matches the payload.
    let (signer, credential, _) = provision()?;
    let target = credential.registration();
    let point = signer.public()?.public_key().key_bytes();
    let mac = credential
        .key::<hmac::Key>()
        .ok_or("missing provider key")?;
    let _step = Step::new("POST", target.authority(), target.origin_form(), b"", b"")?
        .expect_jwk(target.as_str(), point, "AQ", b"{}")?
        .expect_eab(credential.external_id(), mac.clone(), DECODED_BYTES)?;
    Ok(())
}
