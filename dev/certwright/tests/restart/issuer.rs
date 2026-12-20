//! An independent test issuer and application trust decision. The ACME TLS root is unrelated.

use std::{sync::Arc, time::Duration};

use aws_lc_rs::signature::KeyPair;
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{AwsLcCrypto, CheckedCsr, Crypto, Digest, DnsNames};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use super::{NOW, pki, session};

pub(super) struct Issued {
    leaf: Vec<u8>,
    issuer: Vec<u8>,
    pub pem: String,
}

fn trusted(der: &[u8], roots: &[&[u8]], name: &str) -> bool {
    let mut anchors = RootCertStore::empty();
    for &root in roots {
        anchors.add(CertificateDer::from(root)).unwrap();
    }
    let Ok(verifier) = WebPkiServerVerifier::builder_with_provider(
        Arc::new(anchors),
        Arc::new(default_provider()),
    )
    .build() else {
        return false;
    };
    let time = UnixTime::since_unix_epoch(Duration::from_secs(NOW));
    verifier
        .verify_server_cert(
            &CertificateDer::from(der),
            &[],
            &ServerName::try_from(name).unwrap(),
            &[],
            time,
        )
        .is_ok()
}

impl Issued {
    pub fn new() -> Self {
        // RFC 8555 §7.4 and RFC 5280 §§4.1 and 4.2.1.6. Create the original signed request
        // and a private issuer independently of the ACME application and worker process.
        let key = pki::leaf();
        let names = &["example.org", "*.example.org"];
        let csr = pki::signed(&key, names);
        let caps = session::limits().unwrap();
        let checked = CheckedCsr::from_der(
            &csr,
            &DnsNames::parse(*names, &caps).unwrap(),
            &AwsLcCrypto,
            &caps,
        )
        .unwrap();
        assert!(checked.public_key().key_bytes() == key.public_key().as_ref());
        assert!(pki::payload(&csr).contains("csr"));
        let [leaf, issuer] = pki::issued_chain(&key, names, &[0, 0x80], Some(&[1, 2, 3]));
        let expected = checked.public_key().spki_der();
        assert!(leaf.windows(expected.len()).any(|part| part == expected));
        let pem = pki::pem(&leaf) + &pki::pem(&issuer);
        Self { leaf, issuer, pem }
    }

    pub fn approve(&self, original: &str) -> Digest {
        // Validate the actual restored representation against the independently provisioned
        // exact bytes, identity, public key and issuer. No trust store augmentation.
        assert!(original.as_bytes() == self.pem.as_bytes());
        assert!(trusted(&self.leaf, &[&self.issuer], "example.org"));
        assert!(trusted(&self.leaf, &[&self.issuer], "host.example.org"));
        assert!(!trusted(&self.leaf, &[], "example.org"));
        let [_, foreign] = pki::chain(&pki::leaf());
        assert!(!trusted(&self.leaf, &[&foreign], "example.org"));
        assert!(!trusted(&self.leaf, &[&self.issuer], "another.invalid"));
        AwsLcCrypto.sha256(&self.leaf).unwrap()
    }

    pub fn decision(&self, approved: Digest, fetch: u64) -> serde_json::Value {
        serde_json::json!({"fetch":fetch, "leaf":approved.as_bytes(),
            "issuer":AwsLcCrypto.sha256(&self.issuer).unwrap().as_bytes(),
            "representation":AwsLcCrypto.sha256(self.pem.as_bytes()).unwrap().as_bytes()})
    }

    pub fn alternate(&self) -> String {
        // RFC 8555 §7.4.2. Omit the issuer while preserving the original leaf exactly.
        pki::pem(&self.leaf)
    }

    pub fn payload(&self) -> String {
        // RFC 8555 §7.6, RFC 5280 §5.3.1. Revoke the original, with reason superseded.
        let mut output = vec![0; Base64UrlUnpadded::encoded_len(&self.leaf)];
        let encoded = Base64UrlUnpadded::encode(&self.leaf, &mut output).unwrap();
        format!(r#"{{"certificate":"{encoded}","reason":4}}"#)
    }
}
