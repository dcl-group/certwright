use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::{
    ProtocolVersion, ServerConfig, SupportedProtocolVersion,
    crypto::aws_lc_rs,
    pki_types::PrivatePkcs8KeyDer,
    server::NoServerSessionStorage,
    sign::{CertifiedKey, SingleCertAndKey},
    version::{TLS12, TLS13},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use super::MockError;

/// Versions enabled on the mock. A journal entry records only the negotiated version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.2 only (RFC 5246).
    Tls12,
    /// TLS 1.3 only (RFC 8446).
    Tls13,
    /// Both versions, preferring TLS 1.3.
    Both,
}

pub(super) fn negotiated(version: Option<ProtocolVersion>) -> Option<TlsVersion> {
    match version? {
        ProtocolVersion::TLSv1_2 => Some(TlsVersion::Tls12),
        ProtocolVersion::TLSv1_3 => Some(TlsVersion::Tls13),
        _ => None,
    }
}

fn key_pair() -> Result<Zeroizing<KeyPair>, MockError> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map(Zeroizing::new)
        .map_err(|_| MockError::Identity)
}

pub(super) fn generate(version: TlsVersion) -> Result<(TlsAcceptor, Vec<u8>), MockError> {
    // RFC 5280 §§4.2.1.3, 4.2.1.9. Only the ephemeral root may sign a leaf.
    let mut ca = CertificateParams::default();
    ca.distinguished_name.push(DnType::CommonName, "Mock root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = key_pair()?;
    let issuer = CertifiedIssuer::self_signed(ca, &*ca_key).map_err(|_| MockError::Identity)?;

    // RFC 5280 §§4.2.1.6, 4.2.1.12. Trust is scoped to an individual test.
    let mut leaf = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
        .map_err(|_| MockError::Identity)?;
    leaf.distinguished_name
        .push(DnType::CommonName, "Mock server");
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    let leaf_key = key_pair()?;
    let cert = leaf
        .signed_by(&*leaf_key, &issuer)
        .map_err(|_| MockError::Identity)?;

    // Borrow rcgen's guarded PKCS #8 buffer instead of cloning private DER.
    // Both guards wipe their serialized keys on every exit. The provider owns
    // the live TLS signing key until the worker drops the acceptor.
    let key = PrivatePkcs8KeyDer::from(leaf_key.serialized_der());
    let signer = aws_lc_rs::sign::any_ecdsa_type(&key.into()).map_err(|_| MockError::Identity)?;
    let certified = CertifiedKey::new(vec![cert.into()], signer);
    certified.keys_match().map_err(|_| MockError::Identity)?;
    let versions: &[&SupportedProtocolVersion] = match version {
        TlsVersion::Tls12 => &[&TLS12],
        TlsVersion::Tls13 => &[&TLS13],
        TlsVersion::Both => &[&TLS13, &TLS12],
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .map_err(|_| MockError::Identity)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    // ALPN (RFC 7301 §3.1). Never offer HTTP/2 or resume a previous test exchange.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok((TlsAcceptor::from(Arc::new(config)), issuer.der().to_vec()))
}
