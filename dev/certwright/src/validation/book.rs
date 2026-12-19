//! In-process authorization freshness. One authorization can occur on multiple orders.
//! The observer checks cross-process state separately (design §§7.2, 7.4 and 10.1).

use std::{
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::SystemTime,
};

use crate::{
    AccountClaim, AuthorizationRef, DnsName, FailureKind, OrderObservation, OrderStatus,
    ReadyOrder, Target, order::Guard,
};

use super::{
    AuthorizationObservation, AuthorizationStatus, ChallengeDetails, ChallengeRef, ChallengeStatus,
};

// Local policy. Never forget a failed authorization to reclaim space. Use a new client
// with verified stored records for another bounded session.
const CAPACITY: usize = 4_096;

type Window = (Guard, Option<SystemTime>);

#[derive(Default)]
pub(crate) struct ValidationBook {
    entries: Mutex<Vec<Entry>>,
}

struct Entry {
    claim: AccountClaim,
    url: Target,
    name: Option<DnsName>,
    authorization: Arc<()>,
    challenge: Arc<()>,
    state: State,
    terminal: bool,
}

enum State {
    // An order may arrive ready before any local authorization read.
    Unseen,
    Ineligible,
    Valid(SystemTime),
}

fn entry<'a>(
    rows: &'a mut Vec<Entry>,
    order: &OrderObservation,
    url: &Target,
) -> Result<&'a mut Entry, FailureKind> {
    let claim = order.reference().intent().account().claim();
    if let Some(at) = rows
        .iter()
        .position(|row| row.claim == *claim && row.url == *url)
    {
        return rows.get_mut(at).ok_or(FailureKind::Observer);
    }
    if rows.len() == CAPACITY {
        return Err(FailureKind::BudgetExhausted);
    }
    rows.try_reserve(1)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    rows.push(Entry {
        claim: claim.clone(),
        url: url.clone(),
        name: None,
        authorization: Arc::new(()),
        challenge: Arc::new(()),
        state: State::Unseen,
        terminal: false,
    });
    rows.last_mut().ok_or(FailureKind::Observer)
}

fn earlier(a: Option<SystemTime>, b: Option<SystemTime>) -> Option<SystemTime> {
    a.into_iter().chain(b).min()
}

impl ValidationBook {
    fn entries(&self) -> Result<MutexGuard<'_, Vec<Entry>>, FailureKind> {
        self.entries.lock().map_err(|_| FailureKind::Observer)
    }

    pub(crate) fn ready(&self, order: &ReadyOrder) -> Result<Window, FailureKind> {
        let observed = order.observation();
        let details = observed.details();
        let mut expires = details.expires();
        let mut epochs = Vec::new();
        epochs
            .try_reserve_exact(details.authorizations().len())
            .map_err(|_| FailureKind::BudgetExhausted)?;
        let mut rows = self.entries()?;
        for url in details.authorizations() {
            let row = entry(&mut rows, observed, url)?;
            if row.terminal
                || row
                    .name
                    .as_ref()
                    .is_some_and(|name| !observed.reference().intent().names().contains(name))
            {
                return Err(FailureKind::BindingMismatch);
            }
            match row.state {
                State::Unseen => {}
                State::Ineligible => return Err(FailureKind::PolicyDenied),
                State::Valid(end) => expires = earlier(expires, Some(end)),
            }
            epochs.push(Arc::downgrade(&row.authorization));
        }
        Ok((order.0.guard.restricted(epochs), expires))
    }

    // Starting a refresh conservatively withdraws prior permission even if the request
    // never finishes. A newer refresh cannot be rolled back by an older reply.
    pub(crate) fn begin(&self, reference: &AuthorizationRef) -> Result<Window, FailureKind> {
        let order = reference.order();
        if !matches!(
            order.details().status(),
            OrderStatus::Pending | OrderStatus::Ready
        ) || !order.details().authorizations().contains(reference.url())
            || !reference.view.guard.live()
        {
            return Err(FailureKind::BindingMismatch);
        }
        let mut rows = self.entries()?;
        let row = entry(&mut rows, order, reference.url())?;
        row.state = State::Ineligible;
        row.authorization = Arc::new(());
        row.challenge = Arc::new(());
        let guard = reference
            .view
            .guard
            .restricted(vec![Arc::downgrade(&row.authorization)]);
        Ok((guard, order.details().expires()))
    }

    pub(super) fn publish(
        &self,
        guard: &Guard,
        reference: &AuthorizationRef,
        facts: &AuthorizationObservation,
        selected: Option<&ChallengeDetails>,
    ) -> Result<(Weak<()>, Weak<()>), FailureKind> {
        let mut rows = self.entries()?;
        let row = entry(&mut rows, reference.order(), reference.url())?;
        if !guard.live() {
            return Err(FailureKind::BindingMismatch);
        }
        if row.name.as_ref().is_some_and(|known| known != facts.name()) {
            row.terminal = true;
            return Err(FailureKind::BindingMismatch);
        }
        row.name = Some(facts.name().clone());
        row.terminal |= matches!(
            facts.status(),
            AuthorizationStatus::Invalid
                | AuthorizationStatus::Expired
                | AuthorizationStatus::Deactivated
                | AuthorizationStatus::Revoked
        ) || selected
            .is_some_and(|selection| selection.status() == &ChallengeStatus::Invalid);
        if facts.status() == &AuthorizationStatus::Valid {
            row.state = State::Valid(facts.expires().ok_or(FailureKind::InvalidResponse)?);
        }
        if row.terminal {
            // Retain the observation for diagnosis, with no live permission.
            return Ok((Weak::new(), Weak::new()));
        }
        Ok((
            Arc::downgrade(&row.authorization),
            Arc::downgrade(&row.challenge),
        ))
    }

    pub(super) fn direct(
        &self,
        reference: &ChallengeRef,
        details: Option<&ChallengeDetails>,
    ) -> Result<Weak<()>, FailureKind> {
        let parent = reference.authorization();
        let mut rows = self.entries()?;
        let row = entry(&mut rows, parent.order(), parent.url())?;
        if !reference.live() {
            return Err(FailureKind::BindingMismatch);
        }
        row.challenge = Arc::new(());
        row.terminal |=
            details.is_some_and(|details| details.status() == &ChallengeStatus::Invalid);
        if row.terminal {
            row.authorization = Arc::new(());
            return Ok(Weak::new());
        }
        Ok(Arc::downgrade(&row.challenge))
    }
}

impl ChallengeRef {
    pub(super) fn live(&self) -> bool {
        self.parent.view.guard.live()
            && self.authorization_epoch.strong_count() != 0
            && self.challenge_epoch.strong_count() != 0
    }

    pub(crate) fn window(&self, submit: bool) -> Result<Window, FailureKind> {
        if !self.live()
            || self.parent.order().details().status() != &OrderStatus::Pending
            || self.facts.status() != &AuthorizationStatus::Pending
            || (submit && self.details.status() != &ChallengeStatus::Pending)
            || matches!(
                self.details.status(),
                ChallengeStatus::Invalid | ChallengeStatus::Unknown(_)
            )
        {
            return Err(FailureKind::BindingMismatch);
        }
        let guard = self.parent.view.guard.restricted(vec![
            self.authorization_epoch.clone(),
            self.challenge_epoch.clone(),
        ]);
        Ok((
            guard,
            earlier(
                self.parent.order().details().expires(),
                self.facts.expires(),
            ),
        ))
    }
}
