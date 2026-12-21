//! ACME problems (RFC 8555 §§6.6–6.7.1) and problem details (RFC 7807 §3.1).

use iri_string::types::UriReferenceStr;
use serde::de::{Error, IgnoredAny, MapAccess};

use crate::{FailureKind, Limits};

use super::{
    DisplayReference,
    json::{self, Array, Object, Text},
};

// RFC 8555 §6.6. Compare the entire decoded type, including case.
const RATE_LIMITED: &str = "urn:ietf:params:acme:error:rateLimited";

/// A bounded classification of an issuer's identifier or validation problem (RFC 8555 §6.7).
///
/// Inspect the enclosing resource and status separately. A processing challenge can report
/// an earlier failure. No category proves a terminal outcome, a failed name or permission to retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ValidationProblemKind {
    /// Certification Authority Authorization policy prevented issuance.
    Caa,
    /// The issuer could not connect to a validation target.
    Connection,
    /// The issuer reported a DNS query problem.
    Dns,
    /// The validation response differed from the expected value.
    IncorrectResponse,
    /// The issuer refused an identifier.
    RejectedIdentifier,
    /// The issuer reported a TLS error during validation.
    Tls,
    /// The issuer reported insufficient authorization.
    Unauthorized,
    /// Any other type, including an unknown extension.
    Other,
}

impl ValidationProblemKind {
    // RFC 8555 §6.7. Match the entire decoded type. Never infer a cause from the detail.
    fn classify(kind: &str) -> Self {
        match kind {
            "urn:ietf:params:acme:error:caa" => Self::Caa,
            "urn:ietf:params:acme:error:connection" => Self::Connection,
            "urn:ietf:params:acme:error:dns" => Self::Dns,
            "urn:ietf:params:acme:error:incorrectResponse" => Self::IncorrectResponse,
            "urn:ietf:params:acme:error:rejectedIdentifier" => Self::RejectedIdentifier,
            "urn:ietf:params:acme:error:tls" => Self::Tls,
            "urn:ietf:params:acme:error:unauthorized" => Self::Unauthorized,
            _ => Self::Other,
        }
    }
}

/// A complete, bounded ACME problem. All text is untrusted, even unknown type identifiers.
///
/// Only the top-level type can drive a decision. A directory read never triggers a signed
/// operation, an account absence decision, a revocation result or a replay.
pub struct Problem {
    fields: Details,
    subproblems: Vec<Subproblem>,
}

/// One nested problem, possibly attributed to an identifier (RFC 8555 §6.7.1).
pub struct Subproblem {
    fields: Details,
    identifier: Option<ProblemIdentifier>,
}

/// An affected identifier reported by the server, without any validation of ownership.
pub struct ProblemIdentifier {
    kind: String,
    value: String,
}

redacted!(Problem);
redacted!(Subproblem);
redacted!(ProblemIdentifier);

#[derive(Default)]
struct Details {
    kind: String,
    status: Option<u16>,
    title: Option<String>,
    detail: Option<String>,
    instance: Option<DisplayReference>,
}

macro_rules! detail_accessors {
    () => {
        /// Exact decoded problem type, potentially unknown or sensitive.
        #[must_use]
        pub fn problem_type(&self) -> &str {
            &self.fields.kind
        }

        /// Classifies only this problem's exact type, independently of any nested problems.
        /// Use [the original type](Self::problem_type) for protected inspection of other cases.
        #[must_use]
        pub fn validation_kind(&self) -> ValidationProblemKind {
            ValidationProblemKind::classify(self.problem_type())
        }

        /// The optional advisory status from the document, independent of the HTTP status.
        #[must_use]
        pub const fn status(&self) -> Option<u16> {
            self.fields.status
        }

        /// Untrusted title for explicit inspection only.
        #[must_use]
        pub fn title(&self) -> Option<&str> {
            self.fields.title.as_deref()
        }

        /// Untrusted detail. Never use as a log message or to select an operation.
        #[must_use]
        pub fn detail(&self) -> Option<&str> {
            self.fields.detail.as_deref()
        }

        /// The untrusted occurrence reference, which can be inert.
        #[must_use]
        pub fn instance(&self) -> Option<&DisplayReference> {
            self.fields.instance.as_ref()
        }
    };
}

impl Problem {
    detail_accessors!();

    /// Subproblems in the order received. None can trigger an action.
    #[must_use]
    pub fn subproblems(&self) -> &[Subproblem] {
        &self.subproblems
    }

    /// Whether this HTTP error status agrees with the optional problem status.
    #[must_use]
    pub fn status_matches(&self, status: u16) -> bool {
        (400..=599).contains(&status) && self.status().is_none_or(|value| value == status)
    }

    /// Whether the top-level type and HTTP status establish a rate limit (RFC 8555 §6.6).
    ///
    /// Independently observed 429 or 503 holds survive even when this returns false.
    #[must_use]
    pub fn is_rate_limited(&self, status: u16) -> bool {
        self.status_matches(status) && self.problem_type() == RATE_LIMITED
    }
}

impl Subproblem {
    detail_accessors!();

    /// The affected identifier, if supplied. Its value may itself be malformed.
    #[must_use]
    pub fn identifier(&self) -> Option<&ProblemIdentifier> {
        self.identifier.as_ref()
    }
}

impl ProblemIdentifier {
    /// Exact, untrusted identifier type.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Exact, untrusted identifier text. It confers no resource binding.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

pub(crate) fn problem(bytes: &[u8], limits: &Limits) -> Result<Problem, FailureKind> {
    json::decode(bytes, limits.body_bytes(), limits)
}

impl Details {
    // RFC 7807 §3.1. Unknown extensions may be skipped only after full structural validation.
    fn member<'de, M: MapAccess<'de>>(
        &mut self,
        key: &str,
        map: &mut M,
        limits: &Limits,
    ) -> Result<(), M::Error> {
        match key {
            "type" => {
                self.kind = map.next_value_seed(Text(limits.problem_type_bytes()))?;
                if UriReferenceStr::new(&self.kind).is_err() {
                    return Err(M::Error::custom("invalid problem type"));
                }
            }
            "status" => {
                // RFC 9110 §15. Keep a conflicting status as evidence, never as authority.
                let status: u16 = map.next_value()?;
                if !(100..=599).contains(&status) {
                    return Err(M::Error::custom("invalid problem status"));
                }
                self.status = Some(status);
            }
            "title" => self.title = Some(map.next_value_seed(Text(limits.problem_title_bytes()))?),
            "detail" => {
                self.detail = Some(map.next_value_seed(Text(limits.problem_detail_bytes()))?);
            }
            "instance" => {
                let value = map.next_value_seed(Text(
                    limits.problem_instance_bytes().min(limits.url_bytes()),
                ))?;
                self.instance = Some(
                    DisplayReference::new(value, limits)
                        .map_err(|_| M::Error::custom("oversized problem reference"))?,
                );
            }
            _ => {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }

    fn checked<E: Error>(self) -> Result<Self, E> {
        if self.kind.is_empty() {
            return Err(E::custom("missing problem type"));
        }
        Ok(self)
    }
}

impl Object for Problem {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut fields = Details::default();
        let mut subproblems = Vec::new();
        // RFC 8555 §6.7.1 prohibits an identifier on the top-level problem.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "identifier" => return Err(M::Error::custom("top-level problem identifier")),
                "subproblems" => {
                    subproblems =
                        map.next_value_seed(Array(limits.subproblems(), || json::object(limits)))?;
                }
                _ => fields.member(&key, &mut map, limits)?,
            }
        }
        Ok(Self {
            fields: fields.checked()?,
            subproblems,
        })
    }
}

impl Object for Subproblem {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut fields = Details::default();
        let mut identifier = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "identifier" => identifier = Some(map.next_value_seed(json::object(limits))?),
                // The local profile permits only a single subproblem level (design §3.2).
                "subproblems" => return Err(M::Error::custom("nested subproblems")),
                _ => fields.member(&key, &mut map, limits)?,
            }
        }
        Ok(Self {
            fields: fields.checked()?,
            identifier,
        })
    }
}

impl Object for ProblemIdentifier {
    fn read<'de, M: MapAccess<'de>>(mut map: M, _: &Limits) -> Result<Self, M::Error> {
        let (mut kind, mut value) = (None, None);
        // RFC 8555 §§6.7.1 and 9.7.7. An error may identify an invalid DNS name.
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "type" => kind = Some(map.next_value::<String>()?),
                "value" => value = Some(map.next_value::<String>()?),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(kind), Some(value)) = (kind, value) else {
            return Err(M::Error::custom("incomplete problem identifier"));
        };
        if kind.is_empty() || value.is_empty() {
            return Err(M::Error::custom("empty problem identifier"));
        }
        Ok(Self { kind, value })
    }
}
