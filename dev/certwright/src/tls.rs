//! Transport policy and per-connection evidence, independent of any TLS implementation.

/// Key exchange policy for **every** HTTPS connection in a [route](crate::RoutingPolicy).
/// This concerns the connection to the ACME server, independently of account and leaf keys.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsPolicy {
    /// `prefer_hybrid` (default). Prefer X25519MLKEM768 when available. Allow other
    /// provider groups and retain TLS 1.2 compatibility in the same handshake.
    #[default]
    PreferHybrid,
    /// `require_hybrid`. Offer and accept only TLS 1.3 with X25519MLKEM768.
    /// An incompatible peer ends the attempt without an HTTP request or a weaker retry.
    RequireHybrid,
}

impl TlsPolicy {
    /// Exact configuration name. Parse it with [`str::parse`] and reject unknown settings.
    ///
    /// ```
    /// use certwright::TlsPolicy;
    /// let policy = "require_hybrid".parse::<TlsPolicy>()?;
    /// assert_eq!(policy, TlsPolicy::RequireHybrid);
    /// assert_eq!(TlsPolicy::default().as_str(), "prefer_hybrid");
    /// assert!("require-hybrid".parse::<TlsPolicy>().is_err());
    /// # Ok::<(), certwright::FailureKind>(())
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreferHybrid => "prefer_hybrid",
            Self::RequireHybrid => "require_hybrid",
        }
    }

    pub(crate) fn check(self, tls: Option<NegotiatedTls>) -> crate::AdapterResult<()> {
        const REQUIRED: NegotiatedTls =
            NegotiatedTls::new(TlsVersion::Tls13, TlsGroup::X25519MLKEM768);
        if self == Self::RequireHybrid && tls != Some(REQUIRED) {
            return Err(crate::AdapterError::PolicyDenied);
        }
        Ok(())
    }
}

impl std::str::FromStr for TlsPolicy {
    type Err = crate::FailureKind;

    /// Parses an explicit policy name without applying a default.
    ///
    /// # Errors
    ///
    /// Returns [`crate::FailureKind::InvalidInput`] for unknown or empty values.
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "prefer_hybrid" => Ok(Self::PreferHybrid),
            "require_hybrid" => Ok(Self::RequireHybrid),
            _ => Err(crate::FailureKind::InvalidInput),
        }
    }
}

/// The protocol version selected by a completed TLS handshake (RFC 8446 §4.2.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

/// Negotiated group in the IANA TLS Supported Groups registry (RFC 8446 §4.2.7).
/// Unknown identifiers retain their exact numeric value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TlsGroup(u16);

impl TlsGroup {
    /// X25519MLKEM768 (RFC 10024 §7.1).
    pub const X25519MLKEM768: Self = Self(0x11ec);
    /// X25519 (RFC 8446 §4.2.7).
    pub const X25519: Self = Self(29);
    /// secp256r1 (RFC 8446 §4.2.7).
    pub const SECP256R1: Self = Self(23);
    /// secp384r1 (RFC 8446 §4.2.7).
    pub const SECP384R1: Self = Self(24);

    /// Preserves the group code reported by a TLS implementation.
    #[must_use]
    pub const fn from_iana_id(id: u16) -> Self {
        Self(id)
    }

    /// Returns the group code, including for groups without a named constant.
    #[must_use]
    pub const fn iana_id(self) -> u16 {
        self.0
    }
}

/// The authenticated connection's actual selection for one dispatch.
/// A configured preference or a client offer alone cannot establish this evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedTls {
    version: TlsVersion,
    group: TlsGroup,
}

impl NegotiatedTls {
    /// Combines the two facts reported by the same completed handshake.
    #[must_use]
    pub const fn new(version: TlsVersion, group: TlsGroup) -> Self {
        Self { version, group }
    }

    /// The negotiated TLS protocol version.
    #[must_use]
    pub const fn version(self) -> TlsVersion {
        self.version
    }

    /// The negotiated key exchange group, independent of the server certificate's key.
    #[must_use]
    pub const fn group(self) -> TlsGroup {
        self.group
    }
}
