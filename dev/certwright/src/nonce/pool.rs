//! One mutex serializes publication, checkout, reservation and insertion across partitions.
//! Its guard never escapes to the caller, including through the borrow returned by current.

use std::{
    collections::{HashMap, VecDeque},
    mem,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use crate::{AccountClaim, FailureKind, KeyFingerprint, Limits};

use super::Nonce;

// Design §§4.3, 5.2. Match the slot wait queue's bound independently of actual HTTP slot
// ownership. Each signed attempt can hold one value. A nonce child grants its parent's value.
const MAX_ACTIVE: usize = 1_024;
const MAX_SIGNED: usize = 6;

#[derive(Clone, Eq, PartialEq)]
pub(crate) enum Partition {
    Pending(KeyFingerprint),
    Account(AccountClaim),
}

pub(crate) struct Pool {
    lifetime: Duration,
    nonce_bytes: usize,
    partition_limit: usize,
    client_limit: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    revision: u64,
    latest: Duration,
    cached: VecDeque<Cached>,
    // Every held value remains excluded, including earlier attempts and superseded revisions.
    active: HashMap<Arc<Nonce>, Reservation>,
}

struct Cached {
    partition: Partition,
    value: Arc<Nonce>,
    received: Duration,
}

struct Reservation {
    received: Duration,
    checked: Option<Duration>,
}

/// Local time bounds only. No nonce or pool reference crosses the observer boundary.
#[derive(Clone, Copy)]
pub(crate) struct Freshness {
    checked: Duration,
    remaining: Duration,
}

impl Freshness {
    pub(crate) fn check(self, now: Duration) -> Result<(), FailureKind> {
        match now.checked_sub(self.checked) {
            Some(elapsed) if elapsed < self.remaining => Ok(()),
            _ => Err(FailureKind::InvalidResponse),
        }
    }
}

impl Pool {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            lifetime: limits.nonce_lifetime(),
            nonce_bytes: limits.nonce_bytes(),
            partition_limit: limits.partition_nonces(),
            client_limit: limits.cached_nonces(),
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, FailureKind> {
        self.state.lock().map_err(|_| FailureKind::Observer)
    }

    /// Called only by directory publication, never by a retained snapshot.
    pub(crate) fn publish(&self, revision: u64) -> Result<(), FailureKind> {
        let mut state = self.lock()?;
        if revision == 0 || revision < state.revision {
            return Err(FailureKind::BindingMismatch);
        }
        if revision > state.revision {
            state.cached.clear();
            state.revision = revision;
        }
        Ok(())
    }

    pub(crate) fn begin(
        &self,
        revision: u64,
        partition: Partition,
    ) -> Result<Session<'_>, FailureKind> {
        let state = self.lock()?;
        state.check(revision)?;
        Ok(Session {
            pool: self,
            revision,
            partition,
            // Even the first sample in this operation must follow all earlier observations.
            phase: Phase::Initial(state.latest),
            held: Vec::new(),
        })
    }

    fn fresh(&self, received: Duration, now: Duration) -> bool {
        now.checked_sub(received)
            .is_some_and(|age| age < self.lifetime)
    }
}

impl State {
    fn check(&self, revision: u64) -> Result<(), FailureKind> {
        if revision == 0 || self.revision != revision {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }

    // Samples taken outside the lock can arrive out of order across operations. Never extend
    // a lifetime because of that ordering. Each reservation also checks its own sample order.
    fn observe(&mut self, now: Duration, pool: &Pool) {
        self.latest = self.latest.max(now);
        self.cached
            .retain(|entry| pool.fresh(entry.received, self.latest));
    }

    fn insert(&mut self, entry: Cached, pool: &Pool) -> Result<(), FailureKind> {
        // Rank by the original receipt, not the order of body completion or settlement.
        // On a tie the earlier insertion is the first eviction candidate.
        let full = self
            .cached
            .iter()
            .filter(|c| c.partition == entry.partition)
            .count()
            >= pool.partition_limit;
        if full || self.cached.len() >= pool.client_limit {
            let (index, oldest) = self
                .cached
                .iter()
                .enumerate()
                .filter(|(_, c)| !full || c.partition == entry.partition)
                .min_by_key(|(_, c)| c.received)
                .ok_or(FailureKind::Observer)?;
            if entry.received < oldest.received {
                return Ok(());
            }
            self.cached.remove(index).ok_or(FailureKind::Observer)?;
        } else {
            self.cached
                .try_reserve(1)
                .map_err(|_| FailureKind::BudgetExhausted)?;
        }
        self.cached.push_back(entry);
        Ok(())
    }
}

/// One operation, including every reserved badNonce replacement (RFC 8555 §6.5).
pub(crate) struct Session<'a> {
    pool: &'a Pool,
    revision: u64,
    partition: Partition,
    phase: Phase,
    held: Vec<Arc<Nonce>>,
}

enum Phase {
    Initial(Duration),
    Miss(Duration),
    Reserved,
    Stopped,
}

impl Session<'_> {
    /// A miss allows an initial direct acquisition. A replacement can never use this path.
    pub(crate) fn checkout(&mut self, now: Duration) -> Result<bool, FailureKind> {
        let Phase::Initial(since) = mem::replace(&mut self.phase, Phase::Stopped) else {
            return Err(FailureKind::InvalidInput);
        };
        if now < since {
            return Err(FailureKind::InvalidInput);
        }
        let mut state = self.pool.lock()?;
        state.check(self.revision)?;
        state.observe(now, self.pool);
        let Some((index, _)) = state
            .cached
            .iter()
            .enumerate()
            .filter(|(_, c)| c.partition == self.partition)
            .max_by_key(|(_, c)| c.received)
        else {
            self.phase = Phase::Miss(now);
            return Ok(false);
        };
        // A later sample can reach this lock first and publish a newer grant. Select
        // and age at the pool's latest observed tick without resetting the receipt time.
        // The operation's own lower bound above still rejects a regressing clock.
        let checkout = state.latest;
        let entry = state.cached.remove(index).ok_or(FailureKind::Observer)?;
        self.hold(&mut state, entry.value, entry.received, checkout, true)?;
        Ok(true)
    }

    /// Bind exactly the acquired value or rejection replacement. A failed transition leaves
    /// the previous value excluded but unusable, even if the caller retains this session.
    pub(crate) fn reserve(
        &mut self,
        value: Nonce,
        received: Duration,
        now: Duration,
    ) -> Result<(), FailureKind> {
        self.reserve_for_post(value, received, now, true)
    }

    /// Check replacement eligibility even when this operation has no HTTP credit left.
    /// A valid but unfunded grant never enters the active or reusable pools (design §5.2).
    pub(crate) fn reserve_for_post(
        &mut self,
        value: Nonce,
        received: Duration,
        now: Duration,
        has_credit: bool,
    ) -> Result<(), FailureKind> {
        let previous = mem::replace(&mut self.phase, Phase::Stopped);
        let value = Arc::new(value);
        let mut state = self.pool.lock()?;
        state.check(self.revision)?;
        let since = match previous {
            Phase::Initial(at) | Phase::Miss(at) => at,
            Phase::Reserved => self
                .last(&mut state)?
                .checked
                .ok_or(FailureKind::InvalidResponse)?,
            Phase::Stopped => return Err(FailureKind::InvalidInput),
        };
        state.observe(now, self.pool);
        if received < since
            || received > now
            || !self.pool.fresh(received, state.latest)
            || value.0.len() > self.pool.nonce_bytes
        {
            return Err(FailureKind::InvalidResponse);
        }
        if let Some(index) = state.cached.iter().position(|c| c.value == value) {
            // A supposedly fresh grant is already known. Discard both copies.
            state.cached.remove(index);
            return Err(FailureKind::InvalidResponse);
        }
        self.hold(&mut state, value, received, now, has_credit)
    }

    fn hold(
        &mut self,
        state: &mut State,
        value: Arc<Nonce>,
        received: Duration,
        now: Duration,
        has_credit: bool,
    ) -> Result<(), FailureKind> {
        if state.active.contains_key(&value) {
            return Err(FailureKind::InvalidResponse);
        }
        if !has_credit || self.held.len() >= MAX_SIGNED || state.active.len() >= MAX_ACTIVE {
            return Err(FailureKind::BudgetExhausted);
        }
        state
            .active
            .try_reserve(1)
            .map_err(|_| FailureKind::BudgetExhausted)?;
        self.held
            .try_reserve(1)
            .map_err(|_| FailureKind::BudgetExhausted)?;
        state.active.insert(
            Arc::clone(&value),
            Reservation {
                received,
                checked: Some(now),
            },
        );
        self.held.push(value);
        self.phase = Phase::Reserved;
        Ok(())
    }

    fn last<'a>(&self, state: &'a mut State) -> Result<&'a mut Reservation, FailureKind> {
        let latest = self.held.last().ok_or(FailureKind::Observer)?;
        state.active.get_mut(latest).ok_or(FailureKind::Observer)
    }

    /// Recheck before signing and again before dispatch. Neither operation holds the mutex.
    pub(crate) fn current(&self, now: Duration) -> Result<&[u8], FailureKind> {
        self.freshness(now)?;
        let value = self.held.last().ok_or(FailureKind::Observer)?;
        Ok(&value.0)
    }

    /// Retain the remaining lifetime, relative to this check to avoid clock addition overflow.
    pub(crate) fn freshness(&self, now: Duration) -> Result<Freshness, FailureKind> {
        let mut state = self.pool.lock()?;
        state.check(self.revision)?;
        if !matches!(self.phase, Phase::Reserved) {
            return Err(FailureKind::InvalidInput);
        }
        state.observe(now, self.pool);
        let latest = state.latest;
        let active = self.last(&mut state)?;
        let previous = active.checked.take().ok_or(FailureKind::InvalidResponse)?;
        if now < previous || !self.pool.fresh(active.received, latest) {
            return Err(FailureKind::InvalidResponse);
        }
        let age = now
            .checked_sub(active.received)
            .ok_or(FailureKind::InvalidResponse)?;
        active.checked = Some(now);
        Ok(Freshness {
            checked: now,
            remaining: self.pool.lifetime.saturating_sub(age),
        })
    }

    /// Called only after a fully validated, successful response. An obsolete or repeated
    /// response nonce cannot change the confirmed result or refresh an existing entry.
    pub(crate) fn cache(
        &self,
        value: Nonce,
        received: Duration,
        now: Duration,
    ) -> Result<(), FailureKind> {
        let mut state = self.pool.lock()?;
        if state.revision != self.revision {
            return Ok(());
        }
        // A successful POST's head cannot predate the final check on its input nonce.
        // That input may itself have expired since dispatch.
        let ordered = match self.phase {
            Phase::Initial(at) => now >= at,
            Phase::Miss(at) => received >= at,
            Phase::Reserved => self
                .last(&mut state)?
                .checked
                .is_some_and(|at| received >= at),
            Phase::Stopped => false,
        };
        state.observe(now, self.pool);
        if !ordered
            || received > now
            || !self.pool.fresh(received, state.latest)
            || value.0.len() > self.pool.nonce_bytes
            || state.active.contains_key(&value)
            || state.cached.iter().any(|entry| *entry.value == value)
        {
            return Ok(());
        }
        state.insert(
            Cached {
                partition: self.partition.clone(),
                value: Arc::new(value),
                received,
            },
            self.pool,
        )
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if self.held.is_empty() {
            return;
        }
        // Cleanup is the only access allowed after poisoning. Never clear the poison flag.
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for value in &self.held {
            state.active.remove(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{panic::catch_unwind, time::Duration};

    use crate::{FailureKind, KeyFingerprint, Limits, nonce::parse};

    use super::{Partition, Pool};

    #[test]
    fn poison_allows_cleanup_only() {
        let now = Duration::ZERO;
        let caps = Limits::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let value = || parse([b"AA".as_slice()].into_iter(), &caps).1.unwrap();
        let partition = || Partition::Pending(KeyFingerprint::from_v1([1; 32]));
        let store = Pool::new(&caps);
        store.publish(1).unwrap();
        let mut live = store.begin(1, partition()).unwrap();
        let mut waiting = store.begin(1, partition()).unwrap();
        live.reserve(value(), now, now).unwrap();
        let interrupted = catch_unwind(|| {
            let _guard = store.state.lock().unwrap();
            panic!("simulated interruption during publication");
        });
        assert!(interrupted.is_err());
        assert_eq!(store.publish(2), Err(FailureKind::Observer));
        assert!(matches!(
            store.begin(1, partition()),
            Err(FailureKind::Observer)
        ));
        assert_eq!(waiting.checkout(now), Err(FailureKind::Observer));
        assert!(matches!(live.current(now), Err(FailureKind::Observer)));
        assert_eq!(live.cache(value(), now, now), Err(FailureKind::Observer));
        assert_eq!(live.reserve(value(), now, now), Err(FailureKind::Observer));
        drop(live);
        assert!(
            store
                .state
                .lock()
                .err()
                .unwrap()
                .into_inner()
                .active
                .is_empty()
        );
    }
}
