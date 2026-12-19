//! One page or one read-only inspection per call (RFC 8555 §7.1.2.1 and design §10.4).

use std::{collections::BTreeSet, sync::Arc};

use serde::de::{Error, IgnoredAny, MapAccess};

use crate::{
    Account, Certainty, Client, Clock, Confirmed, Crypto, FailureKind, Issuance, Limits,
    LinkStatus, ListingCapability, Observer, OperationContext, Outcome, Purpose, Registry,
    Relation, Signer, Target, Transport,
    exchange::{Decoded, signed::Representation},
    order::{same_account, wire},
    protocol::json::{self, Array, Object},
};

use super::{
    CandidateEvidence, History, ListCursor, ListedCandidate, ListingBudget, OrderPage, PageRequest,
    digest,
};

struct Entries(Vec<Target>);

impl Object for Entries {
    fn read<'de, M: MapAccess<'de>>(mut map: M, limits: &Limits) -> Result<Self, M::Error> {
        let mut entries = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "orders" {
                entries = Some(
                    map.next_value_seed(Array(limits.orders_per_page(), || wire::Url(limits)))?,
                );
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        entries
            .map(Self)
            .ok_or_else(|| M::Error::custom("missing orders list"))
    }
}

fn root(account: &Confirmed) -> Result<&Target, FailureKind> {
    match account.listing() {
        ListingCapability::Available(target) => Ok(target),
        ListingCapability::Missing => Err(FailureKind::Unsupported),
        ListingCapability::Malformed => Err(FailureKind::InvalidResponse),
    }
}

impl ListCursor {
    fn initial(account: &Confirmed, budget: ListingBudget) -> Result<Self, FailureKind> {
        let target = root(account)?;
        Ok(Self(Arc::new(History {
            account: account.as_unconfirmed().reference().clone(),
            root: target.clone(),
            budget,
            pages: Vec::new(),
            candidates: Vec::new(),
            next: Some(target.clone()),
            incomplete: true,
        })))
    }

    pub(crate) fn check(&self, account: &Confirmed, limits: &Limits) -> Result<(), FailureKind> {
        self.budget().check(limits)?;
        if !same_account(self.account(), account.as_unconfirmed().reference())
            || self.root() != root(account)?
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Read one orders page. Start with `None` and retain the same authenticated
    /// search grant for subsequent pages and inspections. An empty list or even a
    /// complete traversal cannot exclude a missing creation.
    ///
    /// # Cancellation
    ///
    /// Preserve the debit and last committed cursor. Resolve any missing acknowledgment
    /// in the observer before continuing. This method never fetches a second page.
    ///
    /// # Errors
    ///
    /// Returns `Unsupported` for a missing account capability, `InvalidResponse` for a
    /// malformed page or endpoint, and an error for a different cursor binding, cycle,
    /// denied URL, exhausted allowance or exchange failure.
    pub async fn list_orders<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        cursor: Option<&ListCursor>,
        budget: &ListingBudget,
    ) -> Outcome<OrderPage> {
        let local = |kind| op.local_failure(kind, Certainty::NotApplicable);
        self.confirmed_guard(op, account).map_err(local)?;
        let before = match cursor {
            Some(current) if current.budget() == budget => current.clone(),
            Some(_) => return Err(local(FailureKind::BindingMismatch)),
            None => ListCursor::initial(account.state, *budget).map_err(local)?,
        };
        let url = before
            .next()
            .ok_or_else(|| local(FailureKind::InvalidInput))?
            .clone();
        if before.pages_left() == 0 {
            return Err(local(FailureKind::BudgetExhausted));
        }
        let request = PageRequest { before, url };
        let plan = self
            .issue_plan(op, account, Issuance::ListOrders(request.clone()))
            .map_err(local)?;
        let page = digest(self.crypto(), request.url()).map_err(local)?;
        if request.before.pages().contains(&page) {
            return Err(local(FailureKind::BindingMismatch));
        }
        self.issue(op, account, &plan, &[], |reply| {
            self.page_response(&request, page, reply)
        })
        .await
    }

    fn page_response(
        &self,
        request: &PageRequest,
        current: crate::Digest,
        reply: Representation<'_>,
    ) -> Result<Decoded<OrderPage>, FailureKind> {
        let info = reply.head.info();
        if reply.head.status() != 200
            || matches!(
                info.link_status(),
                LinkStatus::Invalid | LinkStatus::TooMany
            )
        {
            return Err(FailureKind::InvalidResponse);
        }
        let active = request.before();
        let mut pages = active.pages().to_vec();
        pages.push(current);
        let mut next = None;
        for link in info
            .links()
            .iter()
            .filter(|link| link.relations().contains(&Relation::Next))
        {
            if next.is_some() {
                return Err(FailureKind::InvalidResponse);
            }
            let target = Target::parse(link.target(), &self.limits)
                .map_err(|_| FailureKind::InvalidResponse)?;
            self.routing
                .authorize(Purpose::ListOrders, &target, &self.limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
            if pages.contains(&digest(self.crypto(), &target)?) {
                return Err(FailureKind::InvalidResponse);
            }
            next = Some(target);
        }

        let Entries(entries) = json::decode(reply.body, self.limits.body_bytes(), &self.limits)?;
        let mut seen = BTreeSet::new();
        let mut candidates = active.candidates().to_vec();
        let mut new = Vec::new();
        for url in &entries {
            self.routing
                .authorize(Purpose::ReadOrder, url, &self.limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
            if !seen.insert(url.as_str()) {
                continue;
            }
            let hash = digest(self.crypto(), url)?;
            if !candidates.contains(&hash) {
                if candidates.len() >= active.budget().candidate_limit() {
                    return Err(FailureKind::BudgetExhausted);
                }
                candidates.push(hash);
            }
            new.push((url.clone(), hash));
        }
        let cursor = ListCursor(Arc::new(History {
            account: active.account().clone(),
            root: active.root().clone(),
            budget: *active.budget(),
            pages,
            candidates,
            incomplete: next.is_some(),
            next,
        }));
        let candidates = new
            .into_iter()
            .map(|(url, digest)| ListedCandidate {
                source: cursor.clone(),
                url,
                digest,
            })
            .collect();
        let page = OrderPage {
            cursor,
            candidates,
            observed_by: reply.id,
            observed_at: reply.head.observed_at(),
        };
        let journal = reply.facts;
        journal.page = Some(Arc::new(page.clone()));
        Ok(Decoded::confirmed(page))
    }

    /// Inspect a single URL listed by this account under the same search grant.
    /// Returned observations never authorize order adoption, validation or issuance.
    ///
    /// # Cancellation
    ///
    /// Keep a potentially dispatched attempt for reconciliation. Never treat a missing
    /// response as evidence that the order was not created.
    ///
    /// # Errors
    ///
    /// Returns an error for different account or budget coordinates, invalid order
    /// fields, a conflicting Location, insufficient credit or an interrupted read.
    pub async fn inspect_order<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        candidate: &ListedCandidate,
        budget: &ListingBudget,
    ) -> Outcome<CandidateEvidence> {
        let local = |kind| op.local_failure(kind, Certainty::NotApplicable);
        if candidate.source().budget() != budget {
            return Err(local(FailureKind::BindingMismatch));
        }
        let plan = self
            .issue_plan(op, account, Issuance::InspectOrder(candidate.clone()))
            .map_err(local)?;
        if candidate.digest() != digest(self.crypto(), candidate.url()).map_err(local)?
            || !candidate
                .source()
                .candidates()
                .contains(&candidate.digest())
        {
            return Err(local(FailureKind::BindingMismatch));
        }
        self.issue(op, account, &plan, &[], |reply| {
            if reply.head.status() != 200
                || reply
                    .head
                    .info()
                    .location_target()
                    .is_some_and(|url| url != candidate.url())
            {
                return Err(FailureKind::InvalidResponse);
            }
            let (identifiers, details, replaces, error) =
                wire::decode(reply.body, &self.limits)?.into_parts();
            details.check_fields(None, &self.routing, &self.limits)?;
            let evidence = CandidateEvidence {
                candidate: candidate.clone(),
                observed_by: reply.id,
                observed_at: reply.head.observed_at(),
                identifiers,
                details: Arc::new(details),
                replaces,
                error: error.map(Arc::new),
            };
            let journal = reply.facts;
            journal.candidate = Some(Arc::new(evidence.clone()));
            Ok(Decoded::confirmed(evidence))
        })
        .await
    }
}
