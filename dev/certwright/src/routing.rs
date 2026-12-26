//! Exact HTTPS targets and provider-scoped routing decisions, independent of the connector.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    net::IpAddr,
};

use crate::{FramingPolicy, Limits, ProviderId, Purpose, TlsPolicy};

use self::target::Origin;

mod address;
mod resolve;
mod target;

pub use resolve::{ApprovedAddresses, ResolvedAddresses, Resolver};
pub use target::{DirectoryUrl, Target};

/// A local target or routing refusal. No variant retains the supplied URL or address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RouteError {
    /// A URL, reference or expanded reference exceeded its byte limit.
    TooLong,
    /// The input failed the HTTPS URI or URI-reference grammar.
    InvalidUrl,
    /// The authority lacks an unambiguous DNS name or IP literal.
    InvalidHost,
    /// The explicit port is empty, zero or outside the TCP port range.
    InvalidPort,
    /// The path contains a forbidden segment or escaped delimiter.
    UnsafePath,
    /// This purpose cannot use the supplied origin or directory spelling.
    OriginDenied,
    /// The configured address or literal violates the policy for this purpose.
    AddressDenied,
}

impl fmt::Display for RouteError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::TooLong => "target exceeds the URL limit",
            Self::InvalidUrl => "invalid HTTPS target or reference",
            Self::InvalidHost => "invalid target host",
            Self::InvalidPort => "invalid target port",
            Self::UnsafePath => "unsafe target path",
            Self::OriginDenied => "unauthorized origin or directory",
            Self::AddressDenied => "unauthorized destination address",
        })
    }
}

impl Error for RouteError {}

/// One provider configuration, including its exact directory spelling (design §3.1).
///
/// Change the generation and fence earlier work when changing trust or routing rules.
#[derive(Clone, Eq, PartialEq)]
pub struct Scope {
    provider: ProviderId,
    generation: u64,
    directory: DirectoryUrl,
}

impl Scope {
    /// Binds a caller-assigned provider and generation to the checked directory.
    #[must_use]
    pub fn new(provider: ProviderId, generation: u64, directory: DirectoryUrl) -> Self {
        Self {
            provider,
            generation,
            directory,
        }
    }

    /// The provider identity, independent of its DNS name.
    #[must_use]
    pub const fn provider(&self) -> ProviderId {
        self.provider
    }

    /// The caller's configuration generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The only permitted directory for this scope.
    #[must_use]
    pub fn directory(&self) -> &DirectoryUrl {
        &self.directory
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Scope").finish_non_exhaustive()
    }
}

/// Immutable origin, address, TLS and framing rules for one [`Scope`].
///
/// A connector must bind its resolver and trust roots to this entire policy and check equality
/// before admission. Origin approval grants no authority to send, sign or follow a reference.
/// The caller must also exclude local routes and network-specific translation prefixes invisible
/// to the client.
#[derive(Clone, Eq, PartialEq)]
pub struct RoutingPolicy {
    scope: Scope,
    tls: TlsPolicy,
    framing: FramingPolicy,
    // An entry authorizes a secondary origin. A nonempty set restricts it to those exact IPs.
    rules: BTreeMap<(Purpose, Origin), BTreeSet<IpAddr>>,
}

impl RoutingPolicy {
    /// Starts with the directory origin, public addresses under design §4.2 and normalized HTTP/1.
    /// The directory itself always requires an exact URL match.
    #[must_use]
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            tls: TlsPolicy::default(),
            framing: FramingPolicy::NormalizedHttp1,
            rules: BTreeMap::new(),
        }
    }

    /// The provider configuration to which every rule belongs.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Selects one policy for all origins, nonce requests, retries and requests to
    /// explicitly approved links. The default is [`TlsPolicy::PreferHybrid`].
    /// Use the same policy for the client and connector. Advance the scope generation
    /// when changing policy.
    ///
    /// ```
    /// # use certwright::{RoutingPolicy, Scope, TlsPolicy};
    /// # fn configure(scope: Scope) {
    /// let routes = RoutingPolicy::new(scope).with_tls_policy(TlsPolicy::RequireHybrid);
    /// assert_eq!(routes.tls_policy(), TlsPolicy::RequireHybrid);
    /// # }
    /// ```
    #[must_use]
    pub fn with_tls_policy(mut self, tls: TlsPolicy) -> Self {
        self.tls = tls;
        self
    }

    /// The TLS policy required before admission and throughout each exchange.
    #[must_use]
    pub const fn tls_policy(&self) -> TlsPolicy {
        self.tls
    }

    /// Sets the minimum required HTTP decoder guarantees.
    #[must_use]
    pub fn with_required_framing(mut self, framing: FramingPolicy) -> Self {
        self.framing = framing;
        self
    }

    /// The decoder guarantees to check before admission.
    #[must_use]
    pub const fn required_framing(&self) -> FramingPolicy {
        self.framing
    }

    /// Allows the target's HTTPS origin for one resource class. Existing address pins remain.
    ///
    /// # Errors
    ///
    /// Rejects any attempt to replace the configured directory.
    pub fn with_origin(mut self, purpose: Purpose, target: &Target) -> Result<Self, RouteError> {
        let directory = self.scope.directory().target();
        if purpose == Purpose::Directory && target != directory {
            return Err(RouteError::OriginDenied);
        }
        if !target.same_origin(directory) {
            self.rules
                .entry((purpose, target.origin().clone()))
                .or_default();
        }
        Ok(self)
    }

    /// Pins an already allowed origin and purpose to one address. Repeat to add more pins.
    ///
    /// An explicit set replaces the default public address range for this rule. Private and
    /// loopback deployments require exact pins. For example, an isolated peer on `localhost`
    /// needs an explicit loopback pin for the directory and for each allowed endpoint purpose.
    ///
    /// # Errors
    ///
    /// Rejects an unapproved origin, a different literal, a non-loopback pin for `localhost`
    /// or a reserved address outside the supported private and loopback ranges.
    pub fn with_address(
        mut self,
        purpose: Purpose,
        target: &Target,
        ip: IpAddr,
    ) -> Result<Self, RouteError> {
        self.pins(purpose, target)?;
        let ip = ip.to_canonical();
        if !address::can_pin(ip)
            || target
                .literal()
                .is_some_and(|literal| literal.to_canonical() != ip)
            || (target.is_loopback_name() && !ip.is_loopback())
        {
            return Err(RouteError::AddressDenied);
        }
        self.rules
            .entry((purpose, target.origin().clone()))
            .or_default()
            .insert(ip);
        Ok(self)
    }

    /// Rechecks the current URL ceiling, origin and literal address without any lookup.
    ///
    /// A successful preflight still requires checking every answer and the connected peer
    /// after dispatch. Use [`Self::resolve`] and [`ApprovedAddresses::verify_peer`].
    ///
    /// # Errors
    ///
    /// Rejects a changed directory, excess length, forbidden origin, disallowed literal or
    /// a renewal information URL with a query, including an empty one.
    /// Reserved localhost names require explicit loopback pins before admission.
    pub fn authorize(
        &self,
        purpose: Purpose,
        target: &Target,
        limits: &Limits,
    ) -> Result<(), RouteError> {
        self.checked_pins(purpose, target, limits).map(|_| ())
    }

    // Design §15.3. The out-of-band terms fixture grants no exception for an arbitrary
    // provider. Its entire registration path, including any nonce request, stays on loopback.
    pub(crate) fn check_fixture(
        &self,
        directory: &crate::DirectorySnapshot,
        limits: &Limits,
    ) -> Result<(), crate::FailureKind> {
        for (purpose, target) in [
            (Purpose::Directory, self.scope.directory().target()),
            (Purpose::NewNonce, directory.data().new_nonce()),
            (Purpose::NewAccount, directory.data().new_account()),
        ] {
            if !target.is_loopback_name()
                || !matches!(self.checked_pins(purpose, target, limits), Ok(Some(pins))
                    if pins.iter().all(IpAddr::is_loopback))
            {
                return Err(crate::FailureKind::PolicyDenied);
            }
        }
        Ok(())
    }

    // The test-only media exception in design §8.1 needs the pinned fixture identity
    // and a same-origin download with only explicitly approved loopback addresses.
    pub(crate) fn check_fixture_download(
        &self,
        directory: &crate::DirectorySnapshot,
        target: &Target,
        limits: &Limits,
    ) -> Result<(), crate::FailureKind> {
        self.check_fixture(directory, limits)?;
        if directory.scope() != self.scope()
            || directory
                .data()
                .terms_of_service()
                .map(crate::DisplayReference::as_str)
                != Some(crate::approval::FIXTURE_REFERENCE)
            || !target.same_origin(self.scope.directory().target())
            || !target.is_loopback_name()
            || !matches!(self.checked_pins(Purpose::Download, target, limits), Ok(Some(pins))
                if pins.iter().all(IpAddr::is_loopback))
        {
            return Err(crate::FailureKind::PolicyDenied);
        }
        Ok(())
    }

    fn checked_pins(
        &self,
        purpose: Purpose,
        target: &Target,
        limits: &Limits,
    ) -> Result<Option<&BTreeSet<IpAddr>>, RouteError> {
        let limit = if purpose == Purpose::Directory {
            limits.directory_url_bytes()
        } else {
            limits.url_bytes()
        };
        if target.as_str().len() > limit {
            return Err(RouteError::TooLong);
        }
        // RFC 9773 §§3 and 4.1. The certificate ID is a path component.
        // Apply the same rule to a caller-supplied base on a TLS-only check.
        if purpose == Purpose::RenewalInfo && !crate::protocol::valid_renewal_target(target) {
            return Err(RouteError::InvalidUrl);
        }
        let pins = self.pins(purpose, target)?;
        if (target.is_localhost() && pins.is_none())
            || target
                .literal()
                .is_some_and(|ip| !address::allowed(ip, pins))
        {
            return Err(RouteError::AddressDenied);
        }
        Ok(pins)
    }

    fn pins(
        &self,
        purpose: Purpose,
        target: &Target,
    ) -> Result<Option<&BTreeSet<IpAddr>>, RouteError> {
        let directory = self.scope.directory().target();
        let rule = self.rules.get(&(purpose, target.origin().clone()));
        if (purpose == Purpose::Directory && target != directory)
            || (!target.same_origin(directory) && rule.is_none())
        {
            return Err(RouteError::OriginDenied);
        }
        Ok(rule.filter(|pins| !pins.is_empty()))
    }
}

impl fmt::Debug for RoutingPolicy {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("RoutingPolicy")
            .field("tls", &self.tls)
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}
