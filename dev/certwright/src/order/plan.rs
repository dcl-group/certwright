//! Bind operation-specific inputs before allocating a signed attempt (design §§4.1 and 10.1).

use std::{sync::Arc, time::SystemTime};

use crate::{
    Account, AccountReference, Certainty, CheckedCsr, Client, Clock, Crypto, DirectorySnapshot,
    FailureKind, Observer, OperationContext, Outcome, Purpose, Registry, Signer, Target, Transport,
    account::AccountGuard,
    exchange::{
        Decoded,
        signed::{self, Access, Representation, Request},
    },
};

use super::{Guard, OrderInput, OrderReference, ReadyOrder, same_account};

/// Typed inputs for the issuance journal. Inspect these through [the plan](crate::Plan::issuance).
/// They contain confidential coordinates. Persist only the fields needed for recovery.
#[derive(Clone)]
#[non_exhaustive]
pub enum Issuance {
    /// A separately approved creation. Keep the requested set and profile with the intent.
    Create(OrderInput),
    /// One page in a separately authorized investigation.
    ListOrders(crate::PageRequest),
    /// Read-only candidate inspection. Never create an order lineage from a search hit.
    InspectOrder(crate::ListedCandidate),
    /// Reconcile this exact order. Check that the creation has not been quarantined.
    ReadOrder(OrderReference),
    /// One listed authorization on a pending or ready order.
    ReadAuthorization(crate::AuthorizationRef),
    /// One diagnostic read on a current invalid order. Never approve a challenge or
    /// finalization from its result, even if another order shares the authorization.
    InspectAuthorization(crate::AuthorizationRef),
    /// One DNS-01 challenge read, without any validation trigger.
    ReadChallenge(Arc<crate::ChallengeRef>),
    /// Serialize this trigger on the account and challenge across orders.
    Acknowledge(crate::Acknowledgment),
    /// One explicitly selected primary or alternate target in a bounded collection.
    Download(crate::Download),
    /// Claim the order revision and check ownership through dispatch (design §7.4).
    Finalize {
        /// The observed order and its authoritative comparison coordinates.
        order: ReadyOrder,
        /// Original immutable DER, key and digest. Preserve under protected storage.
        csr: Arc<CheckedCsr>,
    },
}

redacted!(Issuance);

impl Issuance {
    pub(crate) fn purpose(&self) -> Purpose {
        match self {
            Self::Create(_) => Purpose::NewOrder,
            Self::ListOrders(_) => Purpose::ListOrders,
            Self::ReadOrder(_) | Self::InspectOrder(_) => Purpose::ReadOrder,
            Self::ReadAuthorization(_) | Self::InspectAuthorization(_) => {
                Purpose::ReadAuthorization
            }
            Self::ReadChallenge(_) => Purpose::ReadChallenge,
            Self::Acknowledge(_) => Purpose::Acknowledge,
            Self::Download(_) => Purpose::Download,
            Self::Finalize { .. } => Purpose::Finalize,
        }
    }

    fn effect(&self) -> Certainty {
        match self {
            Self::Create(_) | Self::Finalize { .. } | Self::Acknowledge(_) => Certainty::Unsent,
            Self::ReadOrder(_)
            | Self::ListOrders(_)
            | Self::InspectOrder(_)
            | Self::ReadAuthorization(_)
            | Self::InspectAuthorization(_)
            | Self::ReadChallenge(_)
            | Self::Download(_) => Certainty::NotApplicable,
        }
    }

    pub(crate) fn target<'a>(&'a self, directory: &'a DirectorySnapshot) -> &'a Target {
        match self {
            Self::Create(_) => directory.data().new_order(),
            Self::ReadOrder(reference) => reference.url(),
            Self::ListOrders(page) => page.url(),
            Self::InspectOrder(candidate) => candidate.url(),
            Self::ReadAuthorization(reference) | Self::InspectAuthorization(reference) => {
                reference.url()
            }
            Self::ReadChallenge(reference) => reference.url(),
            Self::Acknowledge(approval) => approval.challenge().url(),
            Self::Download(request) => request.target(),
            Self::Finalize { order, .. } => order.observation().details().finalize(),
        }
    }

    pub(crate) fn strict_directory(&self) -> bool {
        matches!(self, Self::Create(input) if input.profile().is_some() || input.predecessor().is_some())
            || matches!(self, Self::Download(request) if request.formats() == crate::Formats::LocalPebble)
    }

    pub(crate) fn predecessor(&self) -> Option<&crate::EligiblePredecessor> {
        match self {
            Self::Create(input) => input.predecessor(),
            _ => None,
        }
    }
}

/// Shared context of the signed parent and its one-use nonce exchanges.
pub(crate) struct IssuePlan {
    pub(crate) action: Issuance,
    pub(crate) account: AccountReference,
    pub(crate) active: AccountGuard,
    pub(crate) guard: Option<Guard>,
    pub(super) order_basis: Option<OrderReference>,
    pub(crate) expires: Option<SystemTime>,
}

impl IssuePlan {
    pub(crate) fn check(&self, now: SystemTime) -> Result<(), FailureKind> {
        if let Some(predecessor) = self.action.predecessor() {
            predecessor.check(now)?;
        }
        if self.expires.is_some_and(|end| now >= end) {
            return Err(FailureKind::Deadline);
        }
        #[cfg(feature = "mtc")]
        if let Issuance::Download(download) = &self.action
            && let Some(poll) = download.poll()
        {
            poll.check_time(now)?;
        }
        if self.guard.as_ref().is_some_and(|guard| !guard.live()) || !self.active.live() {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    pub(crate) fn issue_plan<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        action: Issuance,
    ) -> Result<Arc<IssuePlan>, FailureKind> {
        self.check_context(op)?;
        if !self.observer.supports_issuance() {
            return Err(FailureKind::Unsupported);
        }
        let active = self.confirmed_guard(op, account)?;
        let parent = account.state.as_unconfirmed().reference();
        let directory = account.identity.directory;
        let mut order_basis = None;
        let (guard, expires) = match &action {
            Issuance::Create(input) => (None, self.creation_window(parent, directory, input)?),
            Issuance::ListOrders(page) => {
                page.before().check(account.state, &self.limits)?;
                (None, Some(page.before().budget().expires()))
            }
            Issuance::InspectOrder(candidate) => {
                candidate.source().check(account.state, &self.limits)?;
                (None, Some(candidate.source().budget().expires()))
            }
            Issuance::ReadOrder(reference) => {
                self.check_order(parent, reference)?;
                let (guard, previous) = self.orders.begin(reference, &active)?;
                order_basis = Some(previous);
                (Some(guard), None)
            }
            Issuance::ReadAuthorization(reference) | Issuance::InspectAuthorization(reference) => {
                self.check_order(parent, reference.order().reference())?;
                self.orders.current(&reference.view.guard)?;
                let (guard, expires) = self.validations.begin(&action)?;
                (Some(guard), expires)
            }
            Issuance::ReadChallenge(reference) => {
                self.check_order(parent, reference.authorization().order().reference())?;
                self.orders.current(&reference.authorization().view.guard)?;
                let (guard, expires) =
                    reference.window(&self.validations, Purpose::ReadChallenge)?;
                self.orders.current(&guard)?;
                (Some(guard), expires)
            }
            Issuance::Acknowledge(approval) => {
                let reference = approval.challenge();
                self.check_order(parent, reference.authorization().order().reference())?;
                self.orders.current(&reference.authorization().view.guard)?;
                let (guard, expires) = reference.window(&self.validations, Purpose::Acknowledge)?;
                self.orders.current(&guard)?;
                (Some(guard), expires)
            }
            Issuance::Download(request) => {
                let (guard, cutoff) = self.download_window(parent, directory, request)?;
                (Some(guard), Some(cutoff))
            }
            Issuance::Finalize { order, csr } => {
                let observation = order.observation();
                self.check_order(parent, observation.reference())?;
                self.orders.current(&order.0.guard)?;
                // A late read may have added comparison fields since the ready
                // observation without publishing another usable revision.
                let (_, previous) = self.orders.begin(observation.reference(), &active)?;
                order_basis = Some(previous);
                if csr.names() != observation.reference().intent().names() {
                    return Err(FailureKind::InvalidInput);
                }
                #[cfg(feature = "mtc")]
                if let Some(selected) = observation.reference().intent().mtc()
                    && selected.algorithm() != csr.public_key().algorithm()
                {
                    return Err(FailureKind::BindingMismatch);
                }
                if csr.fingerprint() == parent.claim().fingerprint() {
                    return Err(FailureKind::KeyConflict);
                }
                let (guard, expires) = self.validations.ready(order)?;
                (Some(guard), expires)
            }
        };
        self.routing
            .authorize(action.purpose(), action.target(directory), &self.limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        let plan = Arc::new(IssuePlan {
            action,
            account: parent.clone(),
            active,
            guard,
            order_basis,
            expires,
        });
        plan.check(self.time.clock().utc())?;
        Ok(plan)
    }

    fn creation_window(
        &self,
        parent: &AccountReference,
        directory: &DirectorySnapshot,
        input: &OrderInput,
    ) -> Result<Option<SystemTime>, FailureKind> {
        if input.names().len() > self.limits.identifiers() {
            return Err(FailureKind::InvalidInput);
        }
        if let Some(selected) = input.profile() {
            selected.check(directory, &self.limits)?;
        }
        // MTC draft 09 §9.2 and design §11.1. Authorize the exact combination
        // again after any builder calls. Existing orders keep their own dialect.
        #[cfg(feature = "mtc")]
        if let Some(selected) = input.mtc() {
            if self.mtc.as_ref() != Some(selected) {
                return Err(FailureKind::Unsupported);
            }
            if selected.scope() != self.scope()
                || input.profile().map(crate::ProfileSelection::name) != Some(selected.profile())
                || input.predecessor().is_some()
            {
                return Err(FailureKind::BindingMismatch);
            }
        }
        // RFC 9773 §5. A replacement needs the original issuer account, an
        // advertised ARI endpoint and at least one exact shared identifier.
        let expiry = if let Some(approval) = input.predecessor() {
            if directory.data().renewal_info().is_none() {
                return Err(FailureKind::Unsupported);
            }
            let predecessor = approval.certificate();
            if !predecessor.matches(parent, input.names()) {
                return Err(FailureKind::BindingMismatch);
            }
            Some(predecessor.expires())
        } else {
            None
        };
        Ok(expiry)
    }

    fn download_window(
        &self,
        parent: &AccountReference,
        directory: &DirectorySnapshot,
        request: &crate::Download,
    ) -> Result<(Guard, SystemTime), FailureKind> {
        let certificate = request.certificate();
        let order = certificate.order();
        self.check_order(parent, order.reference())?;
        self.orders.current(&certificate.view.guard)?;
        request.budget().check(&self.limits)?;
        let expected = order.reference().intent().formats();
        if request.formats() != expected
            && !(expected == crate::Formats::PemChain
                && request.formats() == crate::Formats::LocalPebble)
        {
            return Err(FailureKind::BindingMismatch);
        }
        let mut guard = certificate.view.guard.clone();
        if let Some(path) = request.path()
            && let Some(live) = path.check(request, &self.routing, &self.limits)?
        {
            guard = guard.restricted(vec![super::Dependency::Epoch(live)]);
        }
        // Design §§4.1 and 8.2. The signed POST and all of its nonce children
        // carry this guard through dispatch, handoff and every transport check.
        // The copied UTC floor alone cannot detect an intervening extension.
        #[cfg(feature = "mtc")]
        if let Some(poll) = request.poll() {
            guard = guard.restricted(vec![super::Dependency::Epoch(poll.guard())]);
        }
        if request.formats() == crate::Formats::LocalPebble {
            self.routing
                .check_fixture_download(directory, certificate.url(), &self.limits)?;
        }
        if order.details().status() != &crate::OrderStatus::Valid
            || order.requires_reconciliation()
            || order.details().certificate() != Some(certificate.url())
        {
            return Err(FailureKind::BindingMismatch);
        }
        let end = order
            .details()
            .expires()
            .ok_or(FailureKind::BindingMismatch)?;
        Ok((guard, request.budget().expires().min(end)))
    }

    pub(super) fn check_order(
        &self,
        parent: &AccountReference,
        reference: &OrderReference,
    ) -> Result<(), FailureKind> {
        let intent = reference.intent();
        if intent.creation().journal() != self.observer.namespace()
            || !same_account(parent, intent.account())
        {
            return Err(FailureKind::BindingMismatch);
        }
        OrderReference::from_trusted(intent.clone(), reference.url(), &self.routing, &self.limits)?;
        if let Some(details) = reference.details() {
            details.check(intent, &self.routing, &self.limits)?;
        }
        Ok(())
    }

    pub(crate) async fn issue<S: Signer, G: Registry, R: Send>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        plan: &Arc<IssuePlan>,
        payload: &[u8],
        decode: impl Fn(Representation<'_>) -> Result<Decoded<R>, FailureKind> + Sync,
    ) -> Outcome<R> {
        let identity = account.identity;
        let action = &plan.action;
        let request = Request {
            directory: identity.directory,
            signer: identity.signer,
            registry: identity.registry,
            claim: identity.claim,
            access: Access::Account {
                kid: plan.account.url(),
                payload,
            },
            target: action.target(identity.directory),
            account_guard: Some(&plan.active),
            consent: None,
            issuance: Some(Arc::clone(plan)),
            purpose: action.purpose(),
            effect: action.effect(),
            body_limit: self.limits.body_bytes(),
        };
        // Cap the whole operation, including nonce acquisition. Sample monotonic time
        // before UTC so time spent inside the clock callback cannot extend the grant.
        let bounded;
        let op = if let Some(end) = plan.expires {
            let time = &self.time;
            let tick = time.clock().now();
            let remaining = end
                .duration_since(time.clock().utc())
                .map_err(|_| op.local_failure(FailureKind::Deadline, request.effect))?;
            bounded = OperationContext {
                scope: op.scope,
                operation: op.operation,
                correlation: op.correlation,
                deadline: op.deadline.capped_at(tick.saturating_add(remaining)),
                cancellation: op.cancellation,
                attempt_limit: op.attempt_limit,
                commit_timeout: op.commit_timeout,
            };
            &bounded
        } else {
            op
        };
        signed::execute(self, op, request, decode).await
    }
}
