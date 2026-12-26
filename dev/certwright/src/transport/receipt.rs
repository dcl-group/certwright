//! Permitted evidence after transient header values have been discarded.

use std::{fmt, time::SystemTime};

use crate::{FramingPolicy, NegotiatedTls, NonceStatus, ResponseInfo, RetryAdvice, Scope, Target};

#[derive(Clone)]
struct Facts {
    framing: FramingPolicy,
    tls: Option<NegotiatedTls>,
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

            /// TLS evidence for this head. Restored download metadata and custom
            /// adapters without a handshake report have no such evidence.
            #[must_use]
            pub fn tls(&self) -> Option<NegotiatedTls> {
                self.facts().tls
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
    nonce: NonceStatus,
    no_store: bool,
}

impl ReceiptMetadata {
    // Only the completed download recovery path uses this projection, after validating
    // all stored field limits. A past receipt cannot replay advice or supply a nonce.
    pub(crate) fn recovered(head: &crate::DownloadHead<'_>) -> Self {
        Self::new(
            head.framing,
            head.status,
            head.observed_at,
            crate::protocol::retry(&super::RetryEvidence::Unavailable, head.observed_at),
            head.scope.clone(),
            head.target.clone(),
            ResponseInfo::recovered(
                head.media_type,
                head.coding,
                head.link_status,
                head.link_count,
                head.index,
                head.links,
            ),
        )
        .with_nonce(head.nonce, head.no_store)
    }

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
                tls: None,
                status,
                observed_at,
                advice,
            },
            scope,
            target,
            info: Box::new(info),
            nonce: NonceStatus::Missing,
            no_store: false,
        }
    }

    fn facts(&self) -> &Facts {
        &self.facts
    }

    pub(super) fn with_tls(mut self, tls: Option<NegotiatedTls>) -> Self {
        self.facts.tls = tls;
        self
    }

    pub(super) fn with_nonce(mut self, nonce: NonceStatus, no_store: bool) -> Self {
        self.nonce = nonce;
        self.no_store = no_store;
        self
    }

    /// Final Replay-Nonce field syntax only. A valid field may still be stale or duplicated.
    /// No response value or permission to replay is included (RFC 8555 §6.5.1).
    #[must_use]
    pub fn nonce_status(&self) -> NonceStatus {
        self.nonce
    }

    /// Whether Cache-Control included an unparameterized no-store directive.
    /// Its absence is diagnostic on nonce acquisition (RFC 8555 §7.2).
    #[must_use]
    pub fn no_store(&self) -> bool {
        self.no_store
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
        tls: Option<NegotiatedTls>,
        status: u16,
        observed_at: SystemTime,
        advice: RetryAdvice,
    ) -> Self {
        Self(Facts {
            framing,
            tls,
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
