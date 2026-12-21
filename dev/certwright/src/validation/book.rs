//! In-process authorization freshness. One authorization can occur on multiple orders.
//! The observer checks cross-process state separately (design §§7.2, 7.4 and 10.1).

use std::{
    sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
    time::SystemTime,
};

use crate::{
    AccountClaim, AuthorizationRef, DnsName, FailureKind, Issuance, OrderObservation, OrderStatus,
    Purpose, ReadyOrder, Target,
    order::{Dependency, Guard},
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
    name: Arc<OnceLock<DnsName>>,
    authorization: Arc<()>,
    challenge: Arc<()>,
    state: State,
    // None is terminal. A temporary stop may be lifted by an independent read.
    eligible: Option<ValidationWindow>,
    expiry: AuthorizationExpiry,
}

// Keep independent copies in the client and the isolated journal. An
// omitted field never extends the current window (design §7.2).
#[derive(Default)]
pub(crate) struct AuthorizationExpiry {
    known: Option<SystemTime>,
    overlapping: Option<SystemTime>,
}

impl AuthorizationExpiry {
    pub(crate) fn begin(&mut self) {
        self.overlapping = None;
    }

    pub(crate) const fn known(&self) -> Option<SystemTime> {
        self.known
    }

    pub(crate) fn observe(&mut self, current: bool, reported: SystemTime) -> SystemTime {
        let end = if current {
            self.overlapping.map_or(reported, |late| late.min(reported))
        } else {
            // Constrain the current refresh even if its own response is still pending.
            self.overlapping = earlier(self.overlapping, Some(reported));
            self.known.map_or(reported, |known| known.min(reported))
        };
        self.known = Some(end);
        end
    }
}

// All live decisions for this member share one marker. Keep only the latest
// cutoff they might use. A shorter observation invalidates the whole group.
#[derive(Default)]
struct ValidationWindow {
    marker: Arc<()>,
    through: Option<SystemTime>,
}

impl ValidationWindow {
    fn protect(&mut self, until: SystemTime) -> Weak<()> {
        self.through = Some(if Arc::weak_count(&self.marker) == 0 {
            until
        } else {
            self.through.map_or(until, |prior| prior.max(until))
        });
        Arc::downgrade(&self.marker)
    }

    fn restrict(&mut self, end: SystemTime) {
        if self.through.is_some_and(|prior| end < prior) {
            *self = Self::default();
        }
    }
}

enum State {
    // An order may arrive ready before any local authorization read.
    Unseen,
    Ineligible,
    Suspended,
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
        name: Arc::default(),
        authorization: Arc::new(()),
        challenge: Arc::new(()),
        state: State::Unseen,
        eligible: Some(ValidationWindow::default()),
        expiry: AuthorizationExpiry::default(),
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
        let mut expires = observed.reference().known_expiry;
        let mut epochs = Vec::new();
        epochs
            .try_reserve_exact(details.authorizations().len())
            .map_err(|_| FailureKind::BudgetExhausted)?;
        let mut rows = self.entries()?;
        for url in details.authorizations() {
            let row = entry(&mut rows, observed, url)?;
            if row.eligible.is_none() || !row.matches(observed) {
                return Err(FailureKind::BindingMismatch);
            }
            match row.state {
                State::Unseen => {}
                State::Ineligible | State::Suspended => return Err(FailureKind::PolicyDenied),
                State::Valid(end) => expires = earlier(expires, Some(end)),
            }
            epochs.push(Dependency::Epoch(Arc::downgrade(&row.authorization)));
        }
        Ok((order.0.guard.restricted(epochs), expires))
    }

    // Starting a refresh conservatively withdraws prior permission even if the request
    // never finishes. A newer refresh cannot be rolled back by an older reply.
    pub(crate) fn begin(&self, action: &Issuance) -> Result<Window, FailureKind> {
        // RFC 8555 §§7.1.3 and 7.1.6. Expiry can cause the very failure being
        // investigated. Only the diagnostic read may outlive that issuance window.
        let (reference, expires) = match action {
            Issuance::ReadAuthorization(member)
                if matches!(
                    member.order().details().status(),
                    OrderStatus::Pending | OrderStatus::Ready
                ) =>
            {
                (member, member.order().reference().known_expiry)
            }
            Issuance::InspectAuthorization(member)
                if member.order().details().status() == &OrderStatus::Invalid =>
            {
                (member, None)
            }
            _ => return Err(FailureKind::BindingMismatch),
        };
        let order = reference.order();
        if !order.details().authorizations().contains(reference.url()) {
            return Err(FailureKind::BindingMismatch);
        }
        let mut rows = self.entries()?;
        // A newer refresh on a shared member may have completed while we
        // waited for the table. Check before inserting or replacing anything.
        if !reference.view.guard.live() {
            return Err(FailureKind::BindingMismatch);
        }
        let row = entry(&mut rows, order, reference.url())?;
        if !matches!(row.state, State::Suspended) {
            row.state = State::Ineligible;
        }
        row.expiry.begin();
        row.authorization = Arc::new(());
        row.challenge = Arc::new(());
        let guard = reference
            .view
            .guard
            .restricted(vec![Dependency::Epoch(Arc::downgrade(&row.authorization))]);
        Ok((guard, expires))
    }

    pub(super) fn publish(
        &self,
        guard: &Guard,
        reference: &AuthorizationRef,
        facts: &Arc<AuthorizationObservation>,
        selection_ok: bool,
        journal: &mut Option<Arc<AuthorizationObservation>>,
    ) -> Result<(Weak<()>, Weak<()>), FailureKind> {
        let mut rows = self.entries()?;
        let row = entry(&mut rows, reference.order(), reference.url())?;
        let live = guard.live();
        let mismatch = row.name.get_or_init(|| facts.name().clone()) != facts.name();
        if mismatch || facts.stops_issuance() {
            row.stop();
        }
        if mismatch {
            return Err(FailureKind::BindingMismatch);
        }
        // A changed identity cannot establish which name failed at this URL.
        // Keep matching adverse observations even if another read overtook this one.
        *journal = Some(Arc::clone(facts));
        // A refused selection or route can restrict an existing window. Only
        // a resolved active read may replace it or clear a previous suspension.
        let suspended = facts.suspends_issuance();
        let refresh = selection_ok
            && !suspended
            && reference.order().details().status() != &OrderStatus::Invalid;
        let expiry = facts
            .expires()
            .map(|end| row.expiry.observe(live && refresh, end));
        if let Some(end) = expiry {
            row.restrict(end);
        }
        if !live {
            // A superseded response can restrict other operations, but
            // cannot publish a handle or restore permission (design §7.2).
            if suspended {
                row.suspend();
            }
            return Err(FailureKind::BindingMismatch);
        }
        if suspended {
            row.suspend();
        } else if refresh && facts.status() == &AuthorizationStatus::Valid {
            row.state = State::Valid(expiry.ok_or(FailureKind::InvalidResponse)?);
        } else if refresh {
            row.state = State::Ineligible;
        }
        if !refresh || row.eligible.is_none() {
            // Only a regular refresh on a live order may supply new permissions.
            return Ok((Weak::new(), Weak::new()));
        }
        Ok((
            Arc::downgrade(&row.authorization),
            Arc::downgrade(&row.challenge),
        ))
    }

    // A built-in journal commit can arrive later than the body that
    // produced it. Apply only restrictive facts to the existing member.
    // The ledger may take this lock. The book never calls an observer,
    // a clock or application code while holding it.
    pub(crate) fn constrain(
        &self,
        reference: &AuthorizationRef,
        cutoff: Option<SystemTime>,
        suspended: bool,
    ) -> Result<(), FailureKind> {
        let mut rows = self.entries()?;
        let row = entry(&mut rows, reference.order(), reference.url())?;
        if let Some(end) = cutoff {
            let effective = row.expiry.observe(false, end);
            row.restrict(effective);
        }
        if suspended {
            row.suspend();
        }
        Ok(())
    }

    pub(super) fn suspend(&self, reference: &AuthorizationRef) -> Result<(), FailureKind> {
        self.constrain(reference, None, true)
    }

    pub(crate) fn direct(
        &self,
        reference: &ChallengeRef,
        details: Option<&ChallengeDetails>,
    ) -> Result<Weak<()>, FailureKind> {
        let parent = reference.authorization();
        let mut rows = self.entries()?;
        let row = entry(&mut rows, parent.order(), parent.url())?;
        let live = reference.live();
        if details.is_some_and(|details| details.status() == &ChallengeStatus::Invalid) {
            row.stop();
        }
        if details.is_some_and(|item| matches!(item.status(), ChallengeStatus::Unknown(_))) {
            row.suspend();
        }
        if !live {
            return Err(FailureKind::BindingMismatch);
        }
        row.challenge = Arc::new(());
        if row.eligible.is_none() {
            return Ok(Weak::new());
        }
        Ok(Arc::downgrade(&row.challenge))
    }
}

impl Entry {
    fn matches(&self, order: &OrderObservation) -> bool {
        self.name
            .get()
            .is_none_or(|name| order.reference().intent().names().contains(name))
    }

    fn suspend(&mut self) {
        // A read already in flight cannot reconcile the new observation.
        // Withdraw any outstanding finalization plan as well as DNS approvals.
        self.authorization = Arc::new(());
        self.state = State::Suspended;
        if let Some(window) = &mut self.eligible {
            *window = ValidationWindow::default();
        }
    }

    fn restrict(&mut self, end: SystemTime) {
        if let State::Valid(known) = &mut self.state
            && end < *known
        {
            *known = end;
            self.authorization = Arc::new(());
        }
        if let Some(window) = &mut self.eligible {
            window.restrict(end);
        }
    }

    fn stop(&mut self) {
        self.eligible = None;
        self.authorization = Arc::new(());
    }
}

impl ChallengeRef {
    pub(super) fn live(&self) -> bool {
        self.parent.view.guard.live()
            && self.authorization_epoch.strong_count() != 0
            && self.challenge_epoch.strong_count() != 0
    }

    // Reconciliation depends on the selected member's retained expiry.
    // A trigger also requires all siblings to remain eligible (design §7.2).
    pub(crate) fn window(
        &self,
        book: &ValidationBook,
        purpose: Purpose,
    ) -> Result<Window, FailureKind> {
        if !self.live()
            || self.parent.order().details().status() != &OrderStatus::Pending
            || self.facts.status() != &AuthorizationStatus::Pending
            || matches!(
                self.details.status(),
                ChallengeStatus::Invalid | ChallengeStatus::Unknown(_)
            )
        {
            return Err(FailureKind::BindingMismatch);
        }
        let order = self.parent.order();
        let members = match purpose {
            Purpose::ReadChallenge => std::slice::from_ref(self.parent.url()),
            Purpose::Acknowledge if self.details.status() == &ChallengeStatus::Pending => {
                order.details().authorizations()
            }
            _ => return Err(FailureKind::BindingMismatch),
        };
        let mut cutoff = earlier(order.reference().known_expiry, self.facts.expires());
        let mut dependencies = vec![
            Dependency::Epoch(self.authorization_epoch.clone()),
            Dependency::Epoch(self.challenge_epoch.clone()),
        ];
        dependencies
            .try_reserve_exact(members.len().saturating_mul(2))
            .map_err(|_| FailureKind::BudgetExhausted)?;
        let mut rows = book.entries()?;
        for url in members {
            let row = entry(&mut rows, order, url)?;
            if row.eligible.is_none()
                || matches!(row.state, State::Suspended)
                || !row.matches(order)
            {
                return Err(FailureKind::BindingMismatch);
            }
            if row.name.get().is_none() {
                dependencies.push(Dependency::Member(
                    Arc::clone(&row.name),
                    order.reference().intent().names().clone(),
                ));
            }
            cutoff = earlier(cutoff, row.expiry.known());
        }
        // RFC 8555 §7.1.3 requires expires on pending orders. Enroll each
        // member for exactly the common cutoff under the same lock.
        let until = cutoff.ok_or(FailureKind::BindingMismatch)?;
        for url in members {
            let row = entry(&mut rows, order, url)?;
            let window = row.eligible.as_mut().ok_or(FailureKind::BindingMismatch)?;
            dependencies.push(Dependency::Epoch(window.protect(until)));
        }
        Ok((self.parent.view.guard.restricted(dependencies), cutoff))
    }
}
