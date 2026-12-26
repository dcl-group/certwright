//! Observed order data is durable evidence only after caller commitment. Live handles are local.

use std::{sync::Arc, time::SystemTime};

use crate::{DnsNames, Problem, Target};

use super::{ObservationId, OrderDetails, OrderReference, OrderStatus, book::Guard};

/// How the order representation was obtained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OrderOrigin {
    /// An HTTP 201 reply to the original creation attempt.
    Created,
    /// An authenticated POST-as-GET to the saved order.
    Read,
    /// The issuer replied to a checked CSR submission.
    Finalized,
}

/// A checked order observation for the authoritative journal. No live permissions are stored.
#[derive(Clone)]
pub struct OrderObservation {
    pub(crate) reference: OrderReference,
    pub(crate) details: Arc<OrderDetails>,
    pub(crate) revision: u64,
    pub(crate) observed_by: ObservationId,
    pub(crate) observed_at: SystemTime,
    pub(crate) origin: OrderOrigin,
}

redacted!(OrderObservation);

impl OrderObservation {
    /// The exact located order with its immutable comparison fields.
    #[must_use]
    pub const fn reference(&self) -> &OrderReference {
        &self.reference
    }

    /// The complete validated order fields.
    #[must_use]
    pub fn details(&self) -> &OrderDetails {
        &self.details
    }

    /// Nonzero revision in this client. Compare the full [observation ID](Self::observed_by)
    /// and resource identity across restarts. A local revision alone is insufficient.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Journal and attempt of this response, independent of the creation attempt.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.observed_by
    }

    /// Time of the accepted response head.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// The operation that supplied this representation.
    #[must_use]
    pub const fn origin(&self) -> OrderOrigin {
        self.origin
    }

    /// The issuer reported processing or issuance before this intent supplied a CSR.
    /// Investigate the original association before a separate reconciliation read.
    #[must_use]
    pub fn requires_reconciliation(&self) -> bool {
        self.origin == OrderOrigin::Created
            && matches!(
                self.details.status(),
                OrderStatus::Processing | OrderStatus::Valid
            )
    }
}

/// A checked result of creation, reconciliation or finalization (RFC 8555 §§7.1.3 and 7.4).
/// Later observations may withdraw permissions without changing this evidence.
pub struct OrderSnapshot {
    pub(crate) view: OrderView,
    authorizations: Vec<AuthorizationRef>,
    certificate: Option<CertificateRef>,
    error: Option<Arc<Problem>>,
}

redacted!(OrderSnapshot);

impl OrderSnapshot {
    pub(super) fn observed(view: OrderView, error: Option<Arc<Problem>>) -> Self {
        let details = view.observation.details();
        let authorizations = details
            .authorizations()
            .iter()
            .map(|url| AuthorizationRef {
                view: view.clone(),
                url: url.clone(),
            })
            .collect();
        let certificate = details
            .certificate()
            .filter(|_| {
                details.status() == &OrderStatus::Valid
                    && !view.observation.requires_reconciliation()
            })
            .map(|url| CertificateRef {
                view: view.clone(),
                url: url.clone(),
            });
        Self {
            view,
            authorizations,
            certificate,
            error,
        }
    }

    /// Checked evidence suitable for a separate, authenticated caller commit.
    #[must_use]
    pub fn observation(&self) -> &OrderObservation {
        &self.view.observation
    }

    /// The located comparison reference to use for a later order read.
    #[must_use]
    pub fn reference(&self) -> &OrderReference {
        self.observation().reference()
    }

    /// Exact status, independent of expiry and eligibility.
    #[must_use]
    pub fn status(&self) -> &OrderStatus {
        self.observation().details().status()
    }

    /// Verified set, in the original request order.
    #[must_use]
    pub fn identifiers(&self) -> &DnsNames {
        self.reference().intent().names()
    }

    /// All bound authorization references. Inspect each authorization independently.
    #[must_use]
    pub fn authorizations(&self) -> &[AuthorizationRef] {
        &self.authorizations
    }

    /// Embedded problem, inert even if the type is a retryable protocol error.
    #[must_use]
    pub fn error(&self) -> Option<&Problem> {
        self.error.as_deref()
    }

    /// Obtain the ready view while the observation is current. The client must still recheck
    /// expiry, the authoritative fence and key exclusion before it can submit a request.
    #[must_use]
    pub fn ready(&self) -> Option<ReadyOrder> {
        (self.status() == &OrderStatus::Ready
            && self.observation().origin() != OrderOrigin::Finalized
            && self.view.guard.live())
        .then(|| ReadyOrder(self.view.clone()))
    }

    /// The primary read reference on a current, valid, reconciled order.
    #[must_use]
    pub fn certificate(&self) -> Option<&CertificateRef> {
        self.certificate.as_ref().filter(|_| self.view.guard.live())
    }
}

#[derive(Clone)]
pub(crate) struct OrderView {
    pub(crate) observation: Arc<OrderObservation>,
    pub(crate) guard: Guard,
}

/// One current ready observation. It is not a reservation or proof of leaf key ownership.
#[derive(Clone)]
pub struct ReadyOrder(pub(crate) OrderView);

redacted!(ReadyOrder);

impl ReadyOrder {
    /// Original resource and revision the observer must compare on admission and dispatch.
    #[must_use]
    pub fn observation(&self) -> &OrderObservation {
        &self.0.observation
    }
}

/// The exact authorization member of one observed order (RFC 8555 §7.1.4).
#[derive(Clone)]
pub struct AuthorizationRef {
    pub(crate) view: OrderView,
    url: Target,
}

redacted!(AuthorizationRef);

impl AuthorizationRef {
    /// Checked absolute URL from this order's authorization list.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// The parent observation, even if another order uses the same authorization.
    #[must_use]
    pub fn order(&self) -> &OrderObservation {
        &self.view.observation
    }
}

/// The exact certificate URL from a valid order (RFC 8555 §7.4.2).
#[derive(Clone)]
pub struct CertificateRef {
    pub(crate) view: OrderView,
    url: Target,
}

redacted!(CertificateRef);

impl CertificateRef {
    #[cfg(feature = "mtc")]
    pub(crate) fn with_path_epoch(&self, epoch: std::sync::Weak<()>) -> Self {
        let mut result = self.clone();
        result.view.guard = self
            .view
            .guard
            .restricted(vec![super::Dependency::Epoch(epoch)]);
        result
    }

    /// Bound primary URL. Never follow a redirect from this resource.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// The valid observation that supplied this certificate URL.
    #[must_use]
    pub fn order(&self) -> &OrderObservation {
        &self.view.observation
    }
}
