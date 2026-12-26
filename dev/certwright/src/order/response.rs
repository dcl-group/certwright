//! Compare complete identities independently from optional echo failures and effect certainty.

use std::sync::Arc;

use crate::{
    Client, Clock, Crypto, FailureKind, Observer, OperationId, ReceiptMetadata, Transport,
    certificate::DownloadEvidence,
    exchange::{Decoded, signed::Representation},
};

use super::{
    BindingConflict, Issuance, IssuePlan, ObservationId, OrderIntent, OrderObservation,
    OrderOrigin, OrderReference, OrderSnapshot, book::Change, state::OrderView, wire,
};

/// Additional facts about a resource response. Never use these as an admission or approval.
#[derive(Clone, Default)]
pub struct IssuanceEvidence {
    pub(crate) conflict: Option<BindingConflict>,
    pub(crate) creation: Option<ObservationId>,
    pub(crate) order: Option<Arc<OrderObservation>>,
    superseded: Option<Arc<super::OrderDetails>>,
    order_error: Option<Arc<crate::Problem>>,
    pub(crate) authorization: Option<Arc<crate::AuthorizationObservation>>,
    pub(crate) challenge: Option<Arc<crate::ChallengeObservation>>,
    pub(crate) download: Option<DownloadEvidence>,
    pub(crate) page: Option<Arc<crate::OrderPage>>,
    pub(crate) candidate: Option<Arc<crate::CandidateEvidence>>,
}

redacted!(IssuanceEvidence);

impl IssuanceEvidence {
    /// Complete page to commit together with all distinct candidate charges.
    #[must_use]
    pub fn page(&self) -> Option<&crate::OrderPage> {
        self.page.as_deref()
    }

    /// Read-only listed order evidence. This never updates the original order record.
    #[must_use]
    pub fn candidate(&self) -> Option<&crate::CandidateEvidence> {
        self.candidate.as_deref()
    }

    /// A complete unverified primary. Commit its protected artifact and the reverse
    /// fetch association before marking a path complete (design §10.1).
    #[must_use]
    pub const fn primary(&self) -> Option<&crate::Primary> {
        match &self.download {
            Some(DownloadEvidence::Primary(value)) => Some(value),
            _ => None,
        }
    }

    /// A complete unverified alternate. Join its advertising and fetch attempts
    /// separately. Only the successful operation result can supply further path references.
    #[must_use]
    pub const fn alternate(&self) -> Option<&crate::Alternate> {
        match &self.download {
            Some(DownloadEvidence::Alternate(value)) => Some(value),
            _ => None,
        }
    }

    /// A complete optional 202 for a separately scheduled path. Authenticate the
    /// target and the applicable incoming constraints before committing the timer.
    #[cfg(feature = "mtc")]
    #[must_use]
    pub const fn pending_download(&self) -> Option<&crate::PendingDownload> {
        match &self.download {
            Some(DownloadEvidence::Pending(value)) => Some(value),
            _ => None,
        }
    }

    /// Token-free authorization facts on a checked read. Check [the signed
    /// action](crate::Plan::issuance) and the enclosing attempt before using them.
    /// Retain the identity and restrictive expiry even if a pending member has no
    /// unique DNS-01 choice or the challenge route is denied. Require a current,
    /// resolved active read at [`Stage::Validated`](crate::Stage::Validated) before
    /// lifting a suspension or accepting a later deadline. An inspection, refused
    /// or superseded read cannot grant permission to answer a challenge.
    #[must_use]
    pub fn authorization(&self) -> Option<&crate::AuthorizationObservation> {
        self.authorization.as_deref()
    }

    /// Token-free challenge facts on a checked direct response.
    #[must_use]
    pub fn challenge(&self) -> Option<&crate::ChallengeObservation> {
        self.challenge.as_deref()
    }

    /// A disagreement observed on this attempt, independent of settlement errors.
    #[must_use]
    pub const fn binding_conflict(&self) -> Option<BindingConflict> {
        self.conflict
    }

    /// Original creation for an order observation, including one made by a different attempt.
    #[must_use]
    pub const fn creation(&self) -> Option<ObservationId> {
        self.creation
    }

    /// Untrusted diagnostic embedded in an order representation (RFC 8555 §7.1.3).
    ///
    /// The problem belongs to this attempt even if the snapshot could not be published
    /// or delivered. It proves neither a resource binding nor rejection of a request.
    /// Never use it to authorize a retry or display its text in routine diagnostics.
    #[must_use]
    pub fn order_error(&self) -> Option<&crate::Problem> {
        self.order_error
            .as_deref()
            .or_else(|| self.candidate()?.error())
    }

    /// Checked fields that could not become a live revision because a competing
    /// observation won publication or routing policy denied a required target.
    ///
    /// Commit these facts with the attempt, without installing a new snapshot. A
    /// processing or terminal result still blocks submission (design §§7.2 and 10.1).
    /// These fields never supply a live certificate or validation permission.
    /// Differing concurrent profile selections also carry a provisional conflict.
    /// Suspend use until a separate read reconciles the recorded selection.
    #[must_use]
    pub fn superseded_order(&self) -> Option<&super::OrderDetails> {
        self.superseded.as_deref()
    }

    /// Checked response data for the current snapshot transaction, without live authority.
    #[must_use]
    pub fn order(&self) -> Option<&OrderObservation> {
        self.order.as_deref()
    }
}

impl IssuePlan {
    // Design §§3.2 and 7.1. A definitive difference in either authenticated
    // source outweighs a missing echo or a routing refusal in the same response.
    fn prior_conflict(
        &self,
        supplied: &OrderReference,
        details: &super::OrderDetails,
    ) -> Option<BindingConflict> {
        let mut result = None;
        for known in [self.order_basis.as_ref(), Some(supplied)]
            .into_iter()
            .flatten()
        {
            if let Some(prior) = known.details()
                && let Err(conflict) = prior.compare(details)
            {
                if conflict == BindingConflict::Confirmed {
                    return Some(conflict);
                }
                result = Some(conflict);
            }
        }
        result
    }

    pub(crate) fn created_location(
        &self,
        operation: OperationId,
        id: ObservationId,
        head: &ReceiptMetadata,
        routing: &crate::RoutingPolicy,
        limits: &crate::Limits,
    ) -> Option<OrderReference> {
        // RFC 8555 §7.4. No other status, purpose or reply can yield a provisional URL.
        let Issuance::Create(input) = &self.action else {
            return None;
        };
        if head.status() != 201 || head.scope() != self.account.scope() {
            return None;
        }
        let intent = OrderIntent::from_trusted(
            &self.account,
            operation,
            id,
            input.names().clone(),
            input.profile().map(crate::ProfileSelection::name),
            limits,
        )
        .ok()?;
        let intent = match input.predecessor() {
            Some(prior) => intent.with_replacement(prior.certificate()).ok()?,
            None => intent,
        };
        #[cfg(feature = "mtc")]
        let intent = match input.mtc() {
            Some(capability) => intent.with_mtc(capability).ok()?,
            None => intent,
        };
        OrderReference::from_trusted(intent, head.info().location_target()?, routing, limits).ok()
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    pub(super) fn order_response(
        &self,
        plan: &IssuePlan,
        reply: Representation<'_>,
    ) -> Result<Decoded<OrderSnapshot>, FailureKind> {
        let (origin, prior) = match &plan.action {
            Issuance::Create(_) if reply.head.status() == 201 => (OrderOrigin::Created, None),
            Issuance::ReadOrder(reference) if reply.head.status() == 200 => {
                (OrderOrigin::Read, Some(reference))
            }
            Issuance::Finalize { order, .. } if reply.head.status() == 200 => (
                OrderOrigin::Finalized,
                Some(order.observation().reference()),
            ),
            _ => return Err(FailureKind::InvalidResponse),
        };
        let observed = reply.id;
        let creation = prior.map_or(observed, |reference| reference.intent().creation());
        let facts = reply.facts;
        facts.creation = Some(creation);
        let (identifiers, details, replaces, problem) =
            wire::decode(reply.body, &self.limits)?.into_parts();
        // Keep the embedded diagnosis separate from top-level HTTP problem decisions.
        facts.order_error = problem.map(Arc::new);
        let names = match &plan.action {
            Issuance::Create(input) => input.names(),
            _ => prior.ok_or(FailureKind::BindingMismatch)?.intent().names(),
        };
        let refuse = |facts: &mut IssuanceEvidence, conflict| {
            facts.conflict = Some(conflict);
            self.orders
                .withdraw(creation, conflict)
                .err()
                .unwrap_or(FailureKind::BindingMismatch)
        };
        // A complete mismatch takes precedence over a missing echo or Location. The
        // original reference must remain quarantined even if committing that fact fails.
        // A provisional Location discrepancy was recorded before body access.
        if &identifiers != names || facts.conflict == Some(BindingConflict::Provisional) {
            return Err(refuse(facts, BindingConflict::Confirmed));
        }
        let known = match prior {
            Some(reference) => reference.clone(),
            None => plan
                .created_location(
                    reply.operation,
                    observed,
                    reply.head,
                    &self.routing,
                    &self.limits,
                )
                .ok_or(FailureKind::InvalidResponse)?,
        };
        // RFC 9773 §5. Verify the exact request on creation and every later representation.
        // An unsolicited echo can never establish predecessor authority.
        let expected = known
            .intent()
            .predecessor()
            .map(|p| p.identifier().as_str());
        // A missing echo or a newly forbidden routing target must not conceal a
        // complete, contradictory immutable binding (design §§7.1 and 10.3).
        let checked = if let Some(conflict) = plan.prior_conflict(&known, &details) {
            Err(Change::Conflict(conflict))
        } else if replaces.as_deref() != expected {
            Err(Change::Conflict(BindingConflict::Provisional))
        } else {
            details
                .check(known.intent(), &self.routing, &self.limits)
                .map_err(|kind| match kind {
                    FailureKind::BindingMismatch => Change::Conflict(BindingConflict::Provisional),
                    _ => Change::Local(kind),
                })
        };
        let details = Arc::new(details);
        let (revision, guard, reference) = self
            .orders
            .publish(&known, plan.guard.as_ref(), &plan.active, &details, checked)
            .map_err(|change| match change {
                Change::Conflict(conflict) => refuse(facts, conflict),
                Change::Unpublished {
                    profile_changed,
                    reason,
                } => {
                    facts.superseded = Some(Arc::clone(&details));
                    if profile_changed {
                        facts.conflict = Some(BindingConflict::Provisional);
                    }
                    reason
                }
                Change::Local(error) => error,
            })?;
        let observation = Arc::new(OrderObservation {
            reference,
            observed_by: observed,
            observed_at: reply.head.observed_at(),
            revision,
            details,
            origin,
        });
        facts.order = Some(Arc::clone(&observation));
        let view = OrderView { observation, guard };
        Ok(Decoded::confirmed(OrderSnapshot::observed(
            view,
            facts.order_error.clone(),
        )))
    }
}
