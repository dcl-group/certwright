//! Bounded interpretation of one response. No parser grants authority to act on an observation.

use std::fmt;

use crate::{FailureKind, Limits, Target};

// Design §12.3. Never delegate formatting to a remote string, parser error or container.
macro_rules! redacted {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

// RFC 8555 §§7.4.2 and 9.1. Only this representation is offered by the classic client.
pub(crate) const PEM_CHAIN: &str = "application/pem-certificate-chain";

// MTC draft 09 §9.2, Trust Anchor IDs draft 08 §§7.3–7.4 and RFC 9110 §12.5.1.
#[cfg(feature = "mtc")]
pub(crate) const PEM_CHAIN_WITH_PROPERTIES: &str =
    "application/pem-certificate-chain-with-properties";
#[cfg(feature = "mtc")]
pub(crate) const FLEXIBLE: &str =
    "application/pem-certificate-chain-with-properties, application/pem-certificate-chain";

mod directory;
mod fields;
pub(crate) mod json;
mod link;
mod problem;
mod retry;
mod syntax;
mod timestamp;
pub(crate) use timestamp::timestamp;

pub use directory::{DirectoryData, Profile};
pub use fields::{ContentCoding, LocationStatus, MediaType, ResponseInfo};
pub use link::{IndexStatus, Link, LinkStatus, Relation};
pub use problem::{Problem, ProblemIdentifier, Subproblem, ValidationProblemKind};
pub use retry::{DateStatus, RetryAdvice, RetrySource, RetryStatus};

pub(crate) use directory::{directory, valid_profile_name, valid_renewal_target};
pub(crate) use fields::inspect;
pub(crate) use problem::problem;
pub(crate) use retry::date::{civil, system_time};
pub(crate) use retry::retry;
pub(crate) use syntax::{ows, tchar};

/// Bounded, untrusted metadata. Never grants authority to fetch, sign or accept terms.
#[derive(Clone)]
pub struct DisplayReference {
    value: String,
    displayable: bool,
}

impl DisplayReference {
    pub(crate) fn new(value: String, limits: &Limits) -> Result<Self, FailureKind> {
        if value.len() > limits.url_bytes() {
            return Err(FailureKind::InvalidResponse);
        }
        let displayable = Target::parse(&value, limits).is_ok();
        Ok(Self { value, displayable })
    }

    /// The exact decoded text for protected storage or comparison. It can contain hostile data.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// A syntactically checked absolute HTTPS URL for display, if available.
    ///
    /// The destination is still untrusted. Do not fetch it automatically.
    #[must_use]
    pub fn display_url(&self) -> Option<&str> {
        self.displayable.then_some(self.as_str())
    }
}

impl fmt::Debug for DisplayReference {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DisplayReference")
            .field("displayable", &self.displayable)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
