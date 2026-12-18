//! Permitted evidence after transient header values have been discarded.

use std::{fmt, time::SystemTime};

use crate::{FramingPolicy, ResponseInfo, RetryAdvice, Scope, Target};

#[derive(Clone)]
struct Facts {
    framing: FramingPolicy,
    status: u16,
    observed_at: SystemTime,
    advice: RetryAdvice,
}

macro_rules! common_evidence {
    ($name:ident) => {
        impl $name {
            /// The transport policy applied to this final head.
            #[must_use]
            pub fn framing(&self) -> FramingPolicy {
                self.facts().framing
            }

            /// The reliable final HTTP status.
            #[must_use]
            pub fn status(&self) -> u16 {
                self.facts().status
            }

            /// UTC sampled once on receipt, before the observer callback.
            #[must_use]
            pub fn observed_at(&self) -> SystemTime {
                self.facts().observed_at
            }

            /// Retry advice resolved against the same receipt time.
            #[must_use]
            pub fn advice(&self) -> &RetryAdvice {
                &self.facts().advice
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.debug_struct(stringify!($name))
                    .field("status", &self.status())
                    .field("framing", &self.framing())
                    .finish_non_exhaustive()
            }
        }
    };
}

/// Evidence from a well-framed final head. It does not imply a complete or valid body.
#[derive(Clone)]
pub struct ReceiptMetadata {
    facts: Facts,
    scope: Scope,
    target: Target,
    info: Box<ResponseInfo>,
}

impl ReceiptMetadata {
    pub(super) fn new(
        framing: FramingPolicy,
        status: u16,
        observed_at: SystemTime,
        advice: RetryAdvice,
        scope: Scope,
        target: Target,
        info: ResponseInfo,
    ) -> Self {
        Self {
            facts: Facts {
                framing,
                status,
                observed_at,
                advice,
            },
            scope,
            target,
            info: Box::new(info),
        }
    }

    fn facts(&self) -> &Facts {
        &self.facts
    }

    /// Exact provider, generation and directory at receipt, including on later body failure.
    /// Keep this sensitive binding with its operation and attempt identifiers.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The checked effective URL. Keep it out of ordinary logs.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Independent media and link diagnostics.
    #[must_use]
    pub fn info(&self) -> &ResponseInfo {
        &self.info
    }
}

common_evidence!(ReceiptMetadata);

/// A reliable status from a framing refusal. It carries no URL, link or arbitrary field data.
#[derive(Clone)]
pub struct RefusalReceipt(Facts);

impl RefusalReceipt {
    pub(super) fn new(
        framing: FramingPolicy,
        status: u16,
        observed_at: SystemTime,
        advice: RetryAdvice,
    ) -> Self {
        Self(Facts {
            framing,
            status,
            observed_at,
            advice,
        })
    }

    fn facts(&self) -> &Facts {
        &self.0
    }
}

common_evidence!(RefusalReceipt);

/// Final head evidence retained with the original attempt.
#[derive(Clone)]
#[non_exhaustive]
pub enum Receipt {
    /// An accepted head. Invalid optional fields cannot waive independent holds.
    Headers(ReceiptMetadata),
    /// A framing refusal with no body access or executable references.
    FramingRefused(RefusalReceipt),
}

impl Receipt {
    fn facts(&self) -> &Facts {
        match self {
            Self::Headers(head) => head.facts(),
            Self::FramingRefused(head) => head.facts(),
        }
    }
}

common_evidence!(Receipt);
