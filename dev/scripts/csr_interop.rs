//! Public consumer of freshly signed PKCS #10 requests. See `test_csr_interop.py`.

#![forbid(unsafe_code)]

use std::{error::Error, fs, time::Duration};

use certwright::{AwsLcCrypto, CheckedCsr, CsrError, DnsNames, KeyAlgorithm, Limits};

// RFC 8555 §7.4 and design §5.4. Compare the union, with wildcard distinct from its base.
// The issuer of each input also verifies its self-signature, outside this consumer.
#[test]
fn fresh_requests_have_the_expected_names_key_and_byte_identity() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(3))?;
    let wrong = DnsNames::parse(["other.test"], &limits)?;
    for (profile, algorithm) in [
        ("p256", KeyAlgorithm::P256),
        ("p384", KeyAlgorithm::P384),
        ("ml44", KeyAlgorithm::MlDsa44),
        ("ml65", KeyAlgorithm::MlDsa65),
        ("ml87", KeyAlgorithm::MlDsa87),
    ] {
        for (case, expected) in [
            ("ordinary", &["LEAF.test"][..]),
            ("wildcard", &["*.leaf.test"][..]),
            ("combined", &["*.LEAF.test", "leaf.test"][..]),
        ] {
            let input = |suffix| fs::read(format!("cases/{profile}-{case}.{suffix}"));
            let der = input("der")?;
            let spki = input("spki")?;
            let names = DnsNames::parse(expected.iter().copied(), &limits)?;
            let csr = CheckedCsr::from_der(&der, &names, &AwsLcCrypto, &limits)?;
            assert_eq!(csr.public_key().algorithm(), algorithm);
            assert_eq!(csr.names(), &names);
            assert!(csr.der() == der);
            assert!(csr.public_key().spki_der() == spki);
            assert!(*csr.digest().as_bytes() == input("digest")?.as_slice());
            assert_eq!(csr.fingerprint().version(), 1);
            assert!(*csr.fingerprint().as_bytes() == input("key")?.as_slice());
            assert!(matches!(
                CheckedCsr::from_der(&der, &wrong, &AwsLcCrypto, &limits),
                Err(CsrError::NamesMismatch)
            ));
        }
    }
    Ok(())
}
