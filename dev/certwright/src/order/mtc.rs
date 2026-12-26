//! An operator decision about one issuer profile, independent of the wire profile selector.

use std::sync::Arc;

use crate::{
    Client, Clock, FailureKind, Formats, KeyAlgorithm, Limits, Observer, Scope, Transport,
    protocol::valid_profile_name,
};

/// An explicit operator assertion about one issuer and one tested order profile.
///
/// Pin the reviewed MTC draft 09 and Trust Anchor IDs draft 08 together. Check the
/// issuer's support independently before constructing this value. A directory
/// advertisement, a key algorithm or a successful download alone cannot establish
/// that support. This value confers no authority to send, install or trust a path.
///
/// Persist the exact scope, profile, algorithm and formats with the protected order
/// intent. A changed provider or generation requires a new decision.
#[derive(Clone, Eq, PartialEq)]
pub struct MtcCapability(Arc<Capability>);

#[derive(Eq, PartialEq)]
struct Capability {
    scope: Scope,
    profile: String,
    algorithm: KeyAlgorithm,
    formats: Formats,
}

redacted!(MtcCapability);

impl MtcCapability {
    /// Record the reviewed combination for one configuration generation.
    ///
    /// The caller attests that the exact profile accepts this leaf key algorithm.
    /// Use a separate capability for each different combination.
    ///
    /// # Errors
    ///
    /// Rejects an invalid profile name or a format outside the MTC dialect.
    pub fn new(
        scope: &Scope,
        profile: &str,
        algorithm: KeyAlgorithm,
        formats: Formats,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        if !valid_profile_name(profile, limits) || !formats.is_mtc() {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self(Arc::new(Capability {
            scope: scope.clone(),
            profile: profile.to_owned(),
            algorithm,
            formats,
        })))
    }

    /// The provider, generation and directory reviewed together.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.0.scope
    }

    /// The exact profile to request and to require in the order echo.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.0.profile
    }

    /// The required subject public key algorithm of the caller-signed CSR.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.0.algorithm
    }

    /// Immutable negotiation policy for the primary and every additional path.
    #[must_use]
    pub fn formats(&self) -> Formats {
        self.0.formats
    }

    // Design §§10.1 and 11.1. Stable local names, never algorithm identifiers on the wire.
    pub(crate) fn algorithm_name(&self) -> &'static str {
        match self.algorithm() {
            KeyAlgorithm::P256 => "P-256",
            KeyAlgorithm::P384 => "P-384",
            KeyAlgorithm::MlDsa44 => "ML-DSA-44",
            KeyAlgorithm::MlDsa65 => "ML-DSA-65",
            KeyAlgorithm::MlDsa87 => "ML-DSA-87",
        }
    }
}

impl<T: Transport, O: Observer, C: Clock, K> Client<T, O, C, K> {
    /// Enable new MTC orders for one reviewed capability. Disabled by default.
    ///
    /// Each creation also needs an explicit [order selection](crate::OrderInput::with_mtc)
    /// on the current directory and a matching client scope. This does not reinterpret
    /// existing orders or opt a conventional order into MTC.
    #[must_use]
    pub fn with_mtc(mut self, capability: MtcCapability) -> Self {
        self.mtc = Some(capability);
        self
    }

    /// Stop creating MTC orders while retaining the pinned decoder for existing work.
    ///
    /// Continue to enforce the original generation, formats and algorithm. The caller
    /// must separately fence any outstanding operations in other workers.
    #[must_use]
    pub fn without_mtc(mut self) -> Self {
        self.mtc = None;
        self
    }
}
