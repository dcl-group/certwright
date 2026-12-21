//! One bounded resolution and one sequence of pre-TLS TCP connection candidates.

use std::{
    fmt,
    future::Future,
    mem,
    net::{IpAddr, SocketAddr},
    vec,
};

use crate::{AdapterError, AdapterResult, Limits, Purpose};

use super::{RoutingPolicy, Target, address};

/// Caller-supplied, bounded name resolution for a trusted connector.
///
/// Resolve the exact name without search suffixes. A complete answer covers both A and AAAA
/// candidates supplied by this resolver. Do not silently truncate or rely on an API that can
/// return an unclassified subset. Bound input, storage, queries, aliases and work at the source.
/// Handle special-use names locally (RFC 6761 §6.3). No system resolver is installed by default.
///
/// ```
/// use std::{future::{Future, ready}, net::{IpAddr, Ipv4Addr}};
/// use certwright::{AdapterError, AdapterResult, Limits, ResolvedAddresses, Resolver};
///
/// struct LocalPeer;
///
/// impl Resolver for LocalPeer {
///     fn resolve(&self, host: &str, limits: &Limits)
///         -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send
///     {
///         if !host.eq_ignore_ascii_case("localhost") {
///             return ready(Err(AdapterError::PolicyDenied));
///         }
///         ready(ResolvedAddresses::complete([IpAddr::V4(Ipv4Addr::LOCALHOST)], limits))
///     }
/// }
/// ```
///
/// This isolated resolver still requires an explicit per-purpose loopback pin.
pub trait Resolver: Send + Sync {
    /// Performs one complete lookup for the original DNS host under the connector's deadline.
    ///
    /// # Cancellation
    ///
    /// The future must be nonblocking and own all pending work. Dropping it must stop the
    /// lookup immediately, including any network activity. Do not detach tasks.
    ///
    /// # Errors
    ///
    /// Return a bounded adapter error on any failure. A partial response, failed address
    /// family or exceeded limit must never yield a successful result. Report TLS
    /// failure at the resolver itself as [`AdapterError::Failed`].
    fn resolve(
        &self,
        host: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send;
}

/// A resolver's complete, nonempty answer in preference order, pending policy checks.
pub struct ResolvedAddresses(Vec<IpAddr>);

impl ResolvedAddresses {
    /// Attests completeness and bounds all candidate occurrences before deduplication.
    ///
    /// Call only after a complete lookup. Use a finite, nonblocking iterator. The constructor
    /// inspects at most one answer beyond the limit and ignores untrusted size hints.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::PolicyDenied`] on empty or excessive input.
    pub fn complete(
        answers: impl IntoIterator<Item = IpAddr>,
        limits: &Limits,
    ) -> AdapterResult<Self> {
        let mut bounded = Vec::with_capacity(limits.addresses());
        for answer in answers {
            if bounded.len() == limits.addresses() {
                return Err(AdapterError::PolicyDenied);
            }
            bounded.push(answer);
        }
        if bounded.is_empty() {
            return Err(AdapterError::PolicyDenied);
        }
        Ok(Self(bounded))
    }
}

impl fmt::Debug for ResolvedAddresses {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ResolvedAddresses")
            .finish_non_exhaustive()
    }
}

impl RoutingPolicy {
    /// Rechecks local authorization, resolves a DNS name once and checks **all** candidates.
    /// A literal supplies its own single candidate and bypasses the resolver.
    ///
    /// Call once inside the connector after recorded dispatch. Use one finite connection
    /// deadline for this lookup, all TCP attempts and TLS. Check cancellation and the deadline
    /// again before each new I/O step. Keep the original target host for TLS verification.
    ///
    /// # Cancellation
    ///
    /// Dropping the future drops any in-progress resolver future. No work is spawned here.
    ///
    /// # Errors
    ///
    /// Propagates bounded resolver failures, except that a certificate error here
    /// becomes [`AdapterError::Failed`]. The connector has not reached the ACME peer.
    /// Returns [`AdapterError::PolicyDenied`] on a
    /// local refusal, excess answers or any forbidden candidate, even beyond the TCP limit.
    pub async fn resolve<R: Resolver>(
        &self,
        purpose: Purpose,
        target: &Target,
        limits: &Limits,
        resolver: &R,
    ) -> AdapterResult<ApprovedAddresses> {
        let pins = self
            .checked_pins(purpose, target, limits)
            .map_err(|_| AdapterError::PolicyDenied)?;
        let answers = match target.literal() {
            Some(ip) => ResolvedAddresses::complete([ip], limits)?,
            None => match resolver.resolve(target.host(), limits).await {
                Err(AdapterError::TlsCertificate) => return Err(AdapterError::Failed),
                result => result?,
            },
        };
        // A caller can construct answers with wider limits than those on the current dispatch.
        if answers.0.len() > limits.addresses()
            || !answers.0.iter().all(|&ip| address::allowed(ip, pins))
        {
            return Err(AdapterError::PolicyDenied);
        }
        Ok(ApprovedAddresses::new(
            answers,
            target.port(),
            limits.connect_attempts(),
        ))
    }
}

/// Pinned TCP destinations for one dispatched exchange. Never reuse across attempts.
///
/// The first family follows the resolver's preference. Subsequent choices alternate families
/// while preserving the order within each. The connector must dial the socket address directly.
pub struct ApprovedAddresses {
    candidates: vec::IntoIter<SocketAddr>,
    selected: Option<SocketAddr>,
}

impl ApprovedAddresses {
    fn new(answers: ResolvedAddresses, port: u16, attempts: usize) -> Self {
        // RFC 8305 §4 interleaving with one address from the first family. Local policy uses
        // serial TCP attempts on a complete answer set and never races connection attempts.
        let first_is_v6 = answers
            .0
            .first()
            .is_some_and(|ip| ip.to_canonical().is_ipv6());
        let (mut first, mut other) = (Vec::new(), Vec::new());
        for answer in answers.0 {
            let ip = answer.to_canonical();
            let family = if ip.is_ipv6() == first_is_v6 {
                &mut first
            } else {
                &mut other
            };
            if !family.contains(&ip) {
                family.push(ip);
            }
        }
        let (mut first, mut other) = (first.into_iter(), other.into_iter());
        let mut candidates = Vec::with_capacity(attempts);
        for _ in 0..attempts {
            let Some(ip) = first.next().or_else(|| other.next()) else {
                break;
            };
            candidates.push(SocketAddr::new(ip, port));
            mem::swap(&mut first, &mut other);
        }
        Self {
            candidates: candidates.into_iter(),
            selected: None,
        }
    }

    /// Selects one distinct destination within the TCP attempt limit.
    ///
    /// Advance only after a failed TCP connect before TLS or a possible write. Exhaustion,
    /// cancellation and timeout are terminal. Never substitute a second lookup.
    pub fn next_address(&mut self) -> Option<SocketAddr> {
        self.selected = self.candidates.next();
        self.selected
    }

    /// Consumes the plan on the first successful connect. Check the socket's actual peer
    /// before TLS. A mismatch or TLS failure ends the exchange.
    ///
    /// # Errors
    ///
    /// Rejects a missing selection, scoped address, different IP or port. Membership elsewhere
    /// in the approved set is insufficient. Mapped IPv4 shares the IPv4 address check.
    pub fn verify_peer(self, actual: SocketAddr) -> AdapterResult<()> {
        let peer = SocketAddr::new(actual.ip().to_canonical(), actual.port());
        if matches!(actual, SocketAddr::V6(v6) if v6.scope_id() != 0) || self.selected != Some(peer)
        {
            return Err(AdapterError::PolicyDenied);
        }
        Ok(())
    }
}

impl fmt::Debug for ApprovedAddresses {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ApprovedAddresses")
            .finish_non_exhaustive()
    }
}
