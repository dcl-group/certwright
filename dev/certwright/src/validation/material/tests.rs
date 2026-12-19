//! DNS-01 key binding, transcript checks and independent answers (design §§7.3 and 15.2).

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::ZeroizeOnDrop;

use crate::{
    AccountKey, AdapterError, AdapterResult, Crypto, Digest, FailureKind, KeyFingerprint, Limits,
    PublicKey, Signature,
};

use super::{key_authorization, storage, txt};

// RFC 8555 §§8.1, 8.4, erratum 7565. Public leading-zero coordinate from
// draft-le-comparing-derived-identifiers-02 Appendix B.2 (docs/vectors/keys.json).
const JWK: &str = concat!(
    r#"{"crv":"P-256","kty":"EC","x":"mGriUG8f8QTQQjCGHY9LSY9LxMbQCbMPdUTcEpuC0o0","#,
    r#""y":"ADzMwKZGDgrjKKTZfTx7YdhvxiicGJ8lJREMRBuwfpc"}"#,
);
const SPKI: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmGriUG8f8QTQQjCGHY9LSY9LxMbQCbMPdUTcEpuC0o0APMzApkYOCuMopNl9PHth2G_GKJwYnyUlEQxEG7B-lw";
const FINGERPRINT: &str = "6AzDqd_7nl93UJv4oXJxkwgdRG8mXMK8lIIemYojR8E";
const THUMBPRINT: &str = "WZsjbh58q8kl1WsGShqtiycImZtCgGbukDn4RAacMig";
// docs/vectors/classic.json and check.mjs, using this same token with the key above.
const TOKEN: &str = "AAECAwQFBgcICQoLDA0ODw";
const EXPECTED: &str = "rhGGkR7SmEsr_5FQFRD0sP3nl3yZjCIH-3i-Qpid5uM";

fn limits() -> Limits {
    Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap()
}

fn decode<const N: usize>(value: &str) -> [u8; N] {
    let mut bytes = [0; N];
    assert_eq!(
        Base64UrlUnpadded::decode(value, &mut bytes).unwrap().len(),
        N
    );
    bytes
}

fn expected() -> KeyFingerprint {
    KeyFingerprint::from_v1(decode(FINGERPRINT))
}

fn key() -> AccountKey {
    AccountKey::from_jwk(JWK, &Script::new(TOKEN)).unwrap()
}

// Check every hash input, including both sides of each identity comparison. The script
// supplies fixed digests for the published vector. The provider test also computes real hashes.
struct Script<'a> {
    token: &'a str,
    calls: AtomicUsize,
    fail_at: Option<usize>,
}

impl<'a> Script<'a> {
    fn new(token: &'a str) -> Self {
        Self {
            token,
            calls: AtomicUsize::new(0),
            fail_at: None,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Crypto for Script<'_> {
    fn sha256(&self, input: &[u8]) -> AdapterResult<Digest> {
        let step = self.calls.fetch_add(1, Ordering::Relaxed);
        let answer = match step {
            0 => {
                assert!(input == decode::<91>(SPKI));
                FINGERPRINT
            }
            1 => {
                assert!(input == JWK.as_bytes());
                THUMBPRINT
            }
            2 => {
                assert!(input == format!("{}.{THUMBPRINT}", self.token).as_bytes());
                EXPECTED
            }
            _ => panic!("unexpected extra digest"),
        };
        if self.fail_at == Some(step) {
            return Err(AdapterError::Failed);
        }
        Ok(Digest::new(decode(answer)))
    }

    fn validate_key(&self, public: &PublicKey) -> AdapterResult<()> {
        // RFC 5480 §2.2. The SPKI in this vector has an uncompressed P-256 point.
        assert!(public.spki_der() == decode::<91>(SPKI));
        Ok(())
    }

    fn verify_es256(&self, _: &AccountKey, _: &[u8], _: &Signature) -> AdapterResult<()> {
        panic!("unexpected signature verification")
    }
}

#[test]
fn literal_token_and_full_width_jwk_are_hashed_after_matching_spki() {
    // RFC 8555 §§8.1 and 8.4 and erratum 7565. Include every token byte and no scratch tail.
    fn wiping<T: ZeroizeOnDrop>(_: &T) {}

    let key = key();
    for token in [TOKEN, &"a".repeat(25), &"_".repeat(255), &"-".repeat(256)] {
        let script = Script::new(token);
        let result = txt(&key, expected(), token, &script, &limits()).unwrap();
        wiping(&result);
        assert!(result.as_str().eq(EXPECTED));
        assert_eq!(script.calls(), 3);
    }
}

#[test]
fn failed_digests_and_wrong_fingerprint_stop_before_the_next_step() {
    // Design §§7.3 and 15.2. A thumbprint supplied in the SPKI slot cannot identify this key.
    let key = key();
    for (step, calls) in [(0, 1), (1, 2), (2, 3)] {
        let mut script = Script::new(TOKEN);
        script.fail_at = Some(step);
        assert_eq!(
            txt(&key, expected(), TOKEN, &script, &limits()).err(),
            Some(FailureKind::Crypto)
        );
        assert_eq!(script.calls(), calls);
    }
    let script = Script::new(TOKEN);
    let incompatible = KeyFingerprint::from_v1(decode(THUMBPRINT));
    assert_eq!(
        txt(&key, incompatible, TOKEN, &script, &limits()).err(),
        Some(FailureKind::BindingMismatch)
    );
    assert_eq!(script.calls(), 1);
}

#[test]
fn recheck_the_literal_token_under_current_limits_before_hashing() {
    // RFC 8555 §8.4 and design §7.3. Never trim, decode or repair invalid characters.
    let key = key();
    for token in [
        "",
        &"a".repeat(21),
        &"a".repeat(257),
        &format!("{TOKEN}="),
        &format!(" {TOKEN}"),
    ] {
        let script = Script::new(token);
        assert_eq!(
            txt(&key, expected(), token, &script, &limits()).err(),
            Some(FailureKind::InvalidInput)
        );
        assert_eq!(script.calls(), 0);
    }
    for (cap, calls) in [(21, 0), (22, 3), (23, 3)] {
        let script = Script::new(TOKEN);
        let limits = limits().with_token_bytes(cap).unwrap();
        let result = txt(&key, expected(), TOKEN, &script, &limits);
        assert_eq!(result.is_ok(), cap >= 22);
        assert_eq!(script.calls(), calls);
    }
}

#[test]
fn storage_refusal_and_one_byte_short_writer_are_bounded_errors() {
    // Design §12.4. Simulate allocation refusal without exhausting memory.
    assert_eq!(
        storage(usize::MAX).err(),
        Some(FailureKind::BudgetExhausted)
    );
    let script = Script::new(TOKEN);
    let key = key();
    assert_eq!(key.fingerprint(&script).unwrap(), expected());
    let thumbprint = key.thumbprint(&script).unwrap();
    // RFC 8555 §8.1. The input here has 22 literal bytes, one period and 43 characters.
    let mut short = [0; 65];
    assert_eq!(
        key_authorization(TOKEN, &thumbprint, &mut short).err(),
        Some(FailureKind::BudgetExhausted)
    );
    assert_eq!(short, [0; 65]);
    let mut exact = [0; 66];
    let full = key_authorization(TOKEN, &thumbprint, &mut exact).unwrap();
    assert!(full == format!("{TOKEN}.{THUMBPRINT}").as_bytes());
}

#[cfg(feature = "aws-lc-rs")]
#[test]
fn independent_dns_vectors_and_a_swapped_public_key() {
    use crate::AwsLcCrypto;

    // RFC 7515 Appendix A.3 and RFC 8555 §8.4. Public point from docs/vectors/classic.json.
    const CLASSIC: &str = concat!(
        r#"{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","#,
        r#""y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
    );
    const CLASSIC_FINGERPRINT: &str = "K9G7DESol8MKeqCZHN442AYv5EHeUNoPRoJTRPYC6Cc";
    // RFC 8555 §8.4 and design §7.3. Literal spellings from classic.json and tokens.json.
    const CASES: [(&str, &str); 3] = [
        (TOKEN, "HKLFXLNxBbHrZSV4mhofV4CA_h_cgsdRJ-DjzBHMXdU"),
        (
            "AAECAwQFBgcICQoLDA0ODx",
            "ZXcUlS9zmVAMEUTrQKZQg16pPl5HQgBMIJQFObCXcs4",
        ),
        (
            "AAECAwQFBgcICQoLDA0ODw-Ab",
            "ql1lRwE_BB284J2G1cZy_CnOLBz0sOhCksl8BfSP3wM",
        ),
    ];
    // RFC 7518 §6.2.1.3. This deliberately shortened coordinate is invalid.
    const SHORTENED: &str = concat!(
        r#"{"crv":"P-256","kty":"EC","x":"mGriUG8f8QTQQjCGHY9LSY9LxMbQCbMPdUTcEpuC0o0","#,
        r#""y":"PMzApkYOCuMopNl9PHth2G_GKJwYnyUlEQxEG7B-lw"}"#,
    );

    let crypto = AwsLcCrypto;
    let zero = AccountKey::from_jwk(JWK, &crypto).unwrap();
    let result = txt(&zero, expected(), TOKEN, &crypto, &limits()).unwrap();
    assert!(result.as_str().eq(EXPECTED));
    assert!(AccountKey::from_jwk(SHORTENED, &crypto).is_err());

    let classic = AccountKey::from_jwk(CLASSIC, &crypto).unwrap();
    let identity = KeyFingerprint::from_v1(decode(CLASSIC_FINGERPRINT));
    for (token, answer) in CASES {
        let result = txt(&classic, identity, token, &crypto, &limits()).unwrap();
        assert!(result.as_str().eq(answer));
    }
    assert_eq!(
        txt(&classic, expected(), TOKEN, &crypto, &limits()).err(),
        Some(FailureKind::BindingMismatch)
    );
}
