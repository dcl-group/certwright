use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::{
    NamedGroup, ProtocolVersion, ServerConfig, SupportedProtocolVersion,
    crypto::aws_lc_rs,
    pki_types::PrivatePkcs8KeyDer,
    server::{NoServerSessionStorage, ServerSessionMemoryCache},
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

/// TLS key exchange group, independent of the certificate's signing key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsGroup {
    /// Hybrid X25519 and ML-KEM-768 (RFC 10024 §7.1).
    X25519MlKem768,
    /// X25519 alone (RFC 8446 §4.2.7).
    X25519,
    /// Another observed group, such as secp256r1 or secp384r1.
    #[non_exhaustive]
    Other {
        /// The exact TLS Supported Groups registry value.
        iana_id: u16,
    },
}

impl TlsGroup {
    /// The IANA TLS Supported Groups identifier (RFC 8446 §4.2.7 and RFC 10024 §7.1).
    #[must_use]
    pub const fn iana_id(self) -> u16 {
        match self {
            Self::X25519MlKem768 => 0x11ec,
            Self::X25519 => 0x001d,
            Self::Other { iana_id } => iana_id,
        }
    }

    pub(super) fn observed(name: NamedGroup) -> Self {
        match name {
            NamedGroup::X25519MLKEM768 => Self::X25519MlKem768,
            NamedGroup::X25519 => Self::X25519,
            other => Self::Other {
                iana_id: other.into(),
            },
        }
    }
}

/// ALPN profile of one loopback peer (RFC 7301 §3.1–3.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Alpn {
    /// Negotiate HTTP/1.1 with supporting clients.
    Http11,
    /// Omit the server ALPN extension to exercise clients requiring an explicit selection.
    Absent,
    /// Offer only HTTP/2. Close after negotiation without implementing the protocol.
    Http2Only,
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

#[derive(Clone, Copy)]
pub(super) enum TlsProfile {
    Standard,
    Group(TlsGroup),
    LargeChain,
    Ipv6,
    Resumable,
}

fn authority(name: &str, path_len: u8) -> CertificateParams {
    // RFC 5280 §§4.2.1.3, 4.2.1.9. Limit each issuer to the exact test path.
    let mut ca = CertificateParams::default();
    ca.distinguished_name.push(DnType::CommonName, name);
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca
}

pub(super) fn generate(
    version: TlsVersion,
    profile: TlsProfile,
    alpn: Alpn,
) -> Result<(TlsAcceptor, Vec<u8>), MockError> {
    let ca = authority(
        "Mock root",
        u8::from(matches!(profile, TlsProfile::LargeChain)),
    );
    let ca_key = key_pair()?;
    let issuer = CertifiedIssuer::self_signed(ca, &*ca_key).map_err(|_| MockError::Identity)?;

    // RFC 5280 §§4.2.1.6, 4.2.1.12. Trust is scoped to an individual test.
    let literal = if matches!(profile, TlsProfile::Ipv6) {
        "::1"
    } else {
        "127.0.0.1"
    };
    let mut leaf = CertificateParams::new(vec!["localhost".into(), literal.into()])
        .map_err(|_| MockError::Identity)?;
    leaf.distinguished_name
        .push(DnType::CommonName, "Mock server");
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    let leaf_key = key_pair()?;
    let certificates = match profile {
        TlsProfile::Standard | TlsProfile::Group(_) | TlsProfile::Ipv6 | TlsProfile::Resumable => {
            let cert = leaf
                .signed_by(&*leaf_key, &issuer)
                .map_err(|_| MockError::Identity)?;
            vec![cert.into()]
        }
        TlsProfile::LargeChain => {
            let mut intermediate = authority("Mock intermediate", 0);
            // RFC 5280 §4.2 and RFC 5612 §2. Use the example enterprise number
            // and a DER OCTET STRING containing exactly 32 KiB of zero octets.
            let mut value = vec![0x04, 0x82, 0x80, 0x00];
            value.resize(32_772, 0);
            intermediate
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 32473, 1],
                    value,
                ));
            let key = key_pair()?;
            let signer = CertifiedIssuer::signed_by(intermediate, &*key, &issuer)
                .map_err(|_| MockError::Identity)?;
            let cert = leaf
                .signed_by(&*leaf_key, &signer)
                .map_err(|_| MockError::Identity)?;
            vec![cert.into(), signer.der().clone()]
        }
    };

    // Borrow rcgen's guarded PKCS #8 buffer instead of cloning private DER.
    // Key guards wipe their serialized copies on every exit. The provider owns
    // the live TLS signing key until the worker drops the acceptor.
    let key = PrivatePkcs8KeyDer::from(leaf_key.serialized_der());
    let signer = aws_lc_rs::sign::any_ecdsa_type(&key.into()).map_err(|_| MockError::Identity)?;
    let certified = CertifiedKey::new(certificates, signer);
    certified.keys_match().map_err(|_| MockError::Identity)?;
    let versions: &[&SupportedProtocolVersion] = match version {
        TlsVersion::Tls12 => &[&TLS12],
        TlsVersion::Tls13 => &[&TLS13],
        TlsVersion::Both => &[&TLS13, &TLS12],
    };
    let mut provider = aws_lc_rs::default_provider();
    if let TlsProfile::Group(group) = profile {
        // Restrict this instance only. Never fall back to another provider group.
        provider
            .kx_groups
            .retain(|candidate| TlsGroup::observed(candidate.name()) == group);
        if provider.kx_groups.len() != 1 {
            return Err(MockError::Identity);
        }
    }
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|_| MockError::Identity)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    // RFC 7301 §3.1. Only the negotiation fixture offers HTTP/2.
    config.alpn_protocols = match alpn {
        Alpn::Http11 => vec![b"http/1.1".to_vec()],
        Alpn::Absent => Vec::new(),
        Alpn::Http2Only => vec![b"h2".to_vec()],
    };
    // RFC 5246 §7.3 and RFC 8446 §4.6.1. Only the positive control stores sessions.
    // Bound the in-memory cache to this one disposable server and keep early data disabled.
    if matches!(profile, TlsProfile::Resumable) {
        config.session_storage = ServerSessionMemoryCache::new(8);
        config.send_tls13_tickets = 2;
    } else {
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    }
    config.max_early_data_size = 0;
    Ok((TlsAcceptor::from(Arc::new(config)), issuer.der().to_vec()))
}
