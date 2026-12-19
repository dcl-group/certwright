//! Independent signed requests for RFC 2986 §4, RFC 8555 §7.4 and design §15.2.
//! The caller checked the original signatures offline. The client checks their encoding.

use certwright::{CheckedCsr, Crypto, Digest, KeyAlgorithm, KeyFingerprint};
use serde_json::Value;

use super::{Answers, bytes, decode, key_data, limits, order};

struct Signed {
    der: Vec<u8>,
    spki: Vec<u8>,
    key_digest: [u8; 32],
    csr_digest: [u8; 32],
    algorithm: KeyAlgorithm,
}

impl Signed {
    fn check(&self, names: &[&str]) {
        let answers = Answers {
            spki: &self.spki,
            der: &self.der,
            key_digest: self.key_digest,
            csr_digest: self.csr_digest,
            fail: None,
        };
        self.check_with(names, &answers);
        #[cfg(feature = "aws-lc-rs")]
        self.check_with(names, &certwright::AwsLcCrypto);
    }

    fn check_with(&self, names: &[&str], crypto: &impl Crypto) {
        let expected = order(names);
        let mut input = self.der.clone();
        let request = CheckedCsr::from_der(&input, &expected, crypto, &limits()).unwrap();
        input.fill(0);
        assert!(request.der() == self.der);
        assert_eq!(request.names(), &expected);
        assert!(request.public_key().spki_der() == self.spki);
        assert_eq!(request.public_key().algorithm(), self.algorithm);
        assert_eq!(request.digest(), Digest::new(self.csr_digest));
        assert_eq!(
            request.fingerprint(),
            KeyFingerprint::from_v1(self.key_digest)
        );
    }
}

#[test]
fn original_p384_finalize_vector_preserves_exact_der_key_and_digests() {
    // docs/vectors/der.mjs checks this detached fixture independently with Node.
    let flow: Value =
        serde_json::from_slice(include_bytes!("../../../../docs/vectors/flow.json")).unwrap();
    let payload: Value =
        serde_json::from_slice(&bytes(&flow["requests"]["finalize"]["payload"])).unwrap();
    let signed = Signed {
        der: bytes(&payload["csr"]),
        spki: key_data("p384", "spki"),
        key_digest: bytes(&flow["spkiDigest"]).try_into().unwrap(),
        csr_digest: bytes(&flow["csrDigest"]).try_into().unwrap(),
        algorithm: KeyAlgorithm::P384,
    };
    signed.check(&["*.EXAMPLE.ORG", "example.org"]);
}

// OpenSSL 4.1.1 req generated and verified these synthetic P-256/SHA-256 CSRs
// offline. No key was retained. Python hashlib computed the independent SHA-256
// values over the DER and exported SPKI. All four fields use unpadded base64url.

#[test]
fn two_distinct_common_names_without_a_san() {
    let signed = Signed {
        der: decode(concat!(
            "MIIBBzCBrgIBADBMMR8wHQYDVQQKDBZTeW50aGV0aWMgT3JnYW5pemF0aW9uMRMwEQYDVQQDDApmaXJz",
            "dC50ZXN0MRQwEgYDVQQDDAtTRUNPTkQuVEVTVDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL5lCnbm",
            "qKv_OL5g_pKBtmEjy013dQdOt-U7i67iPlbXq4Nv_2aYyQjAQ4A5_gBQr_i6nrGjuoufidPRG5BFl8yg",
            "ADAKBggqhkjOPQQDAgNIADBFAiEAzgRDN_x9Uz7VmmK4ead2R0Sj0pcQswqRpl0U-OwKTlYCICb-zgMc",
            "HzQzZdBj6mMtvwJpxLBl4Ch_84RuA68ipLd4",
        )),
        spki: decode(concat!(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvmUKduaoq_84vmD-koG2YSPLTXd1B0635TuLruI-Vter",
            "g2__ZpjJCMBDgDn-AFCv-LqesaO6i5-J09EbkEWXzA",
        )),
        key_digest: decode("2jt2P1rXJvH7DrPUR2zzBNd9ChTzCgJ3V2P8X9nTHqk")
            .try_into()
            .unwrap(),
        csr_digest: decode("ljNlhTBlVmgKp7A_Z8bdsAtNUb5cWxqMy_inanAPCHM")
            .try_into()
            .unwrap(),
        algorithm: KeyAlgorithm::P256,
    };
    signed.check(&["second.test", "FIRST.TEST"]);
}

#[test]
fn organization_and_overlapping_common_name_and_san() {
    let signed = Signed {
        der: decode(concat!(
            "MIIBNTCB2wIBADA1MR8wHQYDVQQKDBZTeW50aGV0aWMgT3JnYW5pemF0aW9uMRIwEAYDVQQDDAlMRUFG",
            "LnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATSTxKFaiUgkXNVlpzxJltGF9CoSIAUTtvlGJnq",
            "OHmZ73NuTkMotSnhiw25hTB2Y6rp-5OR7YASpHbFkwrWjieroEQwQgYJKoZIhvcNAQkOMTUwMzAhBgNV",
            "HREEGjAYgglsZWFmLnRlc3SCCyoubGVhZi50ZXN0MA4GA1UdDwEB_wQEAwIHgDAKBggqhkjOPQQDAgNJ",
            "ADBGAiEA5IU5CDrL8zTzO5OHqszxXMxC1CFsONFmUPpjiZXTqYMCIQCdjB_npeGi2cxFVfQcfGNFCNaL",
            "vlgr8oxZBpVs4-cizQ",
        )),
        spki: decode(concat!(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0k8ShWolIJFzVZac8SZbRhfQqEiAFE7b5RiZ6jh5me9z",
            "bk5DKLUp4YsNuYUwdmOq6fuTke2AEqR2xZMK1o4nqw",
        )),
        key_digest: decode("H-tdlMNfb76Wu1wWtRYxz3_9tbW8C82H3HwvL6t1pn0")
            .try_into()
            .unwrap(),
        csr_digest: decode("Je3Xho01GE-l5BODt3kVw013izFPx_MZi4HzjI2HS2M")
            .try_into()
            .unwrap(),
        algorithm: KeyAlgorithm::P256,
    };
    signed.check(&["*.leaf.test", "leaf.test"]);
}
