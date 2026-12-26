//! Reconcile the original dispatch ledger, authenticated publication sequence and
//! current target state before adopting any pending poll (design §§8.2, 10.1 and 11.2).

use std::{
    collections::{BTreeMap, BTreeSet},
    time::SystemTime,
};

use crate::{
    CertificateRecord, Crypto, Digest, Limits, Method, ObservationId, RecordVersion, Relation,
    ResumeError, RoutingPolicy, Target, resume::utc,
};

use super::{CollectionCharge, CollectionRecord, History, Input, PathSnapshot};

/// Authenticated state transition of an alternate POST, independent of the current
/// timer table. Never reconstruct this history from the portable record.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum MtcVisitOutcome {
    /// A complete optional 202 settlement (MTC-09 §9.1). Discard the body after charging it.
    Pending {
        /// UTC receipt time used to interpret Retry-After.
        observed_at: SystemTime,
        /// Original [earliest instant](crate::RetryAdvice::earliest), without clamping.
        /// Missing or invalid advice requires a separate caller decision.
        next_poll: Option<SystemTime>,
        /// Proven bytes consumed on this attempt, including a possible zero-length body.
        size: usize,
    },
    /// A committed 200 with a reverse artifact reference.
    Completed,
    /// A settled terminal failure, including a 202 under an ordinary constraint.
    /// Retire the prior poll in the same transaction. Keep the attempt and its charge.
    Failed,
    /// No committed target change. Includes open or uncertain work, holds, and retries.
    Unchanged,
}

redacted!(MtcVisitOutcome);

/// One alternate POST in protected publication order, independent of attempt ID order.
#[derive(Clone, Copy)]
pub struct MtcVisit {
    /// The original dispatched exchange, including its journal.
    pub attempt: ObservationId,
    /// Count of completed sources (including the primary) published immediately before
    /// this transition. A later ordinary advertisement must not erase a prior 202 timer.
    pub sources: usize,
    /// The original target transition, including any superseded 202.
    pub outcome: MtcVisitOutcome,
}

redacted!(MtcVisit);

/// Independent active target row for the latest committed optional 202.
#[derive(Clone, Copy)]
pub struct PendingSnapshot<'a> {
    /// Exact resolved URL, in the same scope as the collection.
    pub target: &'a Target,
    /// Original 202 attempt and journal.
    pub attempt: ObservationId,
    /// Receipt time of that attempt.
    pub observed_at: SystemTime,
    /// The earliest instant from that response, absent if advice could not be resolved.
    pub next_poll: Option<SystemTime>,
}

redacted!(PendingSnapshot<'_>);

/// Complete caller-authenticated MTC collection, including pending and failed work.
/// Authenticate the transaction order, authorizations, fencing, holds, scheduling
/// decisions and original advice before calling. The codec cannot detect evidence
/// omitted from all protected tables. A pending poll grants no authority to send.
#[derive(Clone, Copy)]
pub struct MtcSnapshot<'a> {
    /// All original grants, dispatches, artifacts and edges as in [the graph](PathSnapshot).
    pub paths: PathSnapshot<'a>,
    /// Every alternate POST in publication order, including retries. Put open dispatches
    /// last with the current source count. Exclude primary and auxiliary nonce exchanges.
    pub visits: &'a [MtcVisit],
    /// Exactly one row per active poll, in the order stored in the portable array.
    pub pending: &'a [PendingSnapshot<'a>],
}

redacted!(MtcSnapshot<'_>);

/// An inert, checked timer for one exact target. All incoming paths share the same
/// timer and existing slot. Recheck expiry, current constraints, holds and grants at dispatch.
#[derive(Clone)]
pub struct PendingPoll {
    target: Target,
    digest: Digest,
    attempt: ObservationId,
    observed_at: SystemTime,
    next_poll: Option<SystemTime>,
}

redacted!(PendingPoll);

impl PendingPoll {
    /// Exact resolved, confidential destination.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// The last committed 202 exchange.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.attempt
    }

    /// Time of the original response head.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Original advice, even when it extends past expiry. Absence requires a separate
    /// caller decision and never means an immediate poll.
    #[must_use]
    pub const fn next_poll(&self) -> Option<SystemTime> {
        self.next_poll
    }

    pub(in crate::resume::issuance) const fn digest(&self) -> Digest {
        self.digest
    }
}

impl CollectionRecord {
    /// Project a complete, independently authenticated MTC snapshot. Keep the original
    /// evidence on error. Use [the classic entry point](Self::new_with_paths) for classic PEM.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent bindings, policy, attempts, grants, charges, artifacts, links,
    /// timers or visit history and any failure of the local graph checks.
    pub fn new_mtc(
        version: RecordVersion,
        parent: &CertificateRecord,
        snapshot: &MtcSnapshot<'_>,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
        crypto: &impl Crypto,
    ) -> Result<Self, ResumeError> {
        snapshot
            .input(parent)
            .project(version, observed_at, routing, limits, crypto)
    }

    /// Check decrypted, authenticated v1 bytes against the complete protected MTC snapshot.
    /// Verify the store revision and freshness separately. Never reset a budget on error.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, changed references, targets or polls, and
    /// any failure of [projection](Self::new_mtc).
    pub fn decode_mtc(
        bytes: &[u8],
        version: RecordVersion,
        parent: &CertificateRecord,
        snapshot: &MtcSnapshot<'_>,
        routing: &RoutingPolicy,
        limits: &Limits,
        crypto: &impl Crypto,
    ) -> Result<Self, ResumeError> {
        snapshot
            .input(parent)
            .decode(bytes, version, routing, limits, crypto)
    }

    /// Active optional timers in authenticated snapshot order. A later ordinary link
    /// preserves a timer but requires ordinary status and leaf checks on the next visit.
    #[must_use]
    pub fn pending(&self) -> &[PendingPoll] {
        self.restored
            .as_ref()
            .map_or(&[], |data| data.pending.as_slice())
    }
}

impl<'a> MtcSnapshot<'a> {
    fn input(&'a self, parent: &'a CertificateRecord) -> Input<'a> {
        Input {
            parent,
            snapshot: &self.paths.collection,
            history: Some(History::Mtc(self)),
        }
    }
}

pub(super) fn check(input: &Input<'_>) -> Result<Vec<PendingPoll>, ResumeError> {
    let Some(History::Mtc(snapshot)) = input.history else {
        return Ok(Vec::new());
    };
    let paths = &snapshot.paths;
    if snapshot.pending.len() > paths.collection.budget.path_limit() {
        return Err(ResumeError::LimitExceeded);
    }
    let count = paths
        .collection
        .attempts
        .iter()
        .filter(|row| row.method == Method::Post && row.target != input.parent.url())
        .count();
    if snapshot.visits.len() != count {
        return Err(ResumeError::BindingMismatch);
    }
    let mut state = State::default();
    if let Some(primary) = paths.primary {
        state.publish(paths, primary.original.fetch);
    }
    // Both tables were bounded by the authenticated dispatch count in the ledger.
    let mut seen = flags(paths.attempts.len())?;
    let mut closed = flags(paths.operations.len())?;
    for visit in snapshot.visits {
        state.apply(paths, visit, &mut seen, &mut closed)?;
    }
    state.reconcile(snapshot.pending)
}

fn flags(len: usize) -> Result<Vec<bool>, ResumeError> {
    let mut flags = Vec::new();
    flags
        .try_reserve_exact(len)
        .map_err(|_| ResumeError::Capacity)?;
    flags.resize(len, false);
    Ok(flags)
}

// A visit owns its target from before nonce acquisition through publication. An
// unresolved child blocks every route to that target even before the first POST
// spends a slot. The preceding replay already checked the complete selection.
pub(super) fn nonce_leases(
    input: &Input<'_>,
    totals: &super::ledger::Totals,
) -> Result<Vec<Target>, ResumeError> {
    let Some(History::Mtc(snapshot)) = input.history else {
        return Ok(Vec::new());
    };
    let mut leases = Vec::new();
    for (row, attempt) in input.snapshot.attempts.iter().zip(snapshot.paths.attempts) {
        if row.charge == CollectionCharge::Reserved
            && row.purpose == crate::Purpose::NewNonce
            && let Some(via) = attempt.selection
        {
            if leases.contains(via.url)
                || totals
                    .visits
                    .iter()
                    .any(|slot| slot.outstanding && &slot.url == via.url)
                || totals.alternates.iter().any(|fetch| &fetch.url == via.url)
            {
                return Err(ResumeError::BindingMismatch);
            }
            leases.push(via.url.clone());
        }
    }
    Ok(leases)
}

#[derive(Default)]
struct State<'a> {
    published: Vec<ObservationId>,
    ordinary: BTreeSet<&'a str>,
    pending: BTreeMap<&'a str, PendingPoll>,
    open: bool,
}

impl<'a> State<'a> {
    fn publish(&mut self, paths: &'a PathSnapshot<'_>, source: ObservationId) {
        self.published.push(source);
        for edge in paths.paths {
            if edge.source_attempt() == source && edge.relations().contains(&Relation::Alternate) {
                self.ordinary.insert(edge.url().as_str());
            }
        }
    }

    fn apply(
        &mut self,
        paths: &'a PathSnapshot<'_>,
        visit: &MtcVisit,
        seen: &mut [bool],
        closed: &mut [bool],
    ) -> Result<(), ResumeError> {
        let mismatch = ResumeError::BindingMismatch;
        let index = paths
            .collection
            .attempts
            .binary_search_by_key(&visit.attempt, |row| row.id)
            .map_err(|_| mismatch)?;
        let dispatch = paths.collection.attempts.get(index).ok_or(mismatch)?;
        let attempt = paths.attempts.get(index).ok_or(mismatch)?;
        let selected = attempt.selection.ok_or(mismatch)?;
        if dispatch.method != Method::Post
            || visit.sources != self.published.len()
            || !self.published.contains(&selected.source)
            || std::mem::replace(seen.get_mut(index).ok_or(mismatch)?, true)
        {
            return Err(mismatch);
        }
        let operation = paths
            .operations
            .binary_search_by_key(&dispatch.operation, |row| row.binding.operation)
            .map_err(|_| mismatch)?;
        let ended = closed.get_mut(operation).ok_or(mismatch)?;
        let reserved = dispatch.charge == CollectionCharge::Reserved;
        if *ended || (self.open && !reserved) {
            return Err(mismatch);
        }
        self.open = reserved;
        *ended = reserved || !matches!(visit.outcome, MtcVisitOutcome::Unchanged);
        let url = dispatch.target;
        let prior = visit.sources.checked_sub(1).ok_or(mismatch)?;
        if attempt.alternate.is_some() != matches!(visit.outcome, MtcVisitOutcome::Completed)
            || paths
                .alternates
                .iter()
                .take(prior)
                .any(|row| row.receipt.head.target == url)
        {
            return Err(mismatch);
        }
        match visit.outcome {
            MtcVisitOutcome::Completed => {
                let row = paths.alternates.get(prior).ok_or(mismatch)?;
                if row.artifact.fetch != visit.attempt {
                    return Err(mismatch);
                }
                self.due(url, row.artifact.observed_at)?;
                self.publish(paths, visit.attempt);
            }
            MtcVisitOutcome::Pending {
                observed_at,
                next_poll,
                size,
            } => {
                let binding = paths.operations.get(operation).ok_or(mismatch)?;
                let expires = binding
                    .binding
                    .certificate
                    .order
                    .details()?
                    .expires()
                    .ok_or(mismatch)?;
                if dispatch.charge != CollectionCharge::Settled(size)
                    || self.ordinary.contains(url.as_str())
                    || !selected.relations.contains(&Relation::OptionalAlternate)
                    || observed_at >= binding.budget.expires().min(expires)
                    || next_poll.is_some_and(|time| time < observed_at)
                {
                    return Err(mismatch);
                }
                utc::observation(observed_at)?;
                if let Some(time) = next_poll {
                    utc::observation(time)?;
                }
                self.due(url, observed_at)?;
                let digest = paths.collection.debits.get(index).ok_or(mismatch)?.target;
                self.pending.insert(
                    url.as_str(),
                    PendingPoll {
                        target: url.clone(),
                        digest,
                        attempt: visit.attempt,
                        observed_at,
                        next_poll,
                    },
                );
                return Ok(());
            }
            MtcVisitOutcome::Failed if matches!(dispatch.charge, CollectionCharge::Settled(_)) => {}
            MtcVisitOutcome::Failed => return Err(mismatch),
            MtcVisitOutcome::Unchanged => return Ok(()),
        }
        self.pending.remove(url.as_str());
        Ok(())
    }

    fn due(&self, url: &Target, time: SystemTime) -> Result<(), ResumeError> {
        if self.pending.get(url.as_str()).is_some_and(|prior| {
            prior
                .next_poll
                .map_or(time <= prior.observed_at, |earliest| time < earliest)
        }) {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }

    fn reconcile(
        mut self,
        current: &[PendingSnapshot<'_>],
    ) -> Result<Vec<PendingPoll>, ResumeError> {
        if current.len() != self.pending.len() {
            return Err(ResumeError::BindingMismatch);
        }
        let mut matched = Vec::new();
        for row in current {
            let poll = self
                .pending
                .remove(row.target.as_str())
                .filter(|poll| {
                    poll.attempt == row.attempt
                        && poll.observed_at == row.observed_at
                        && poll.next_poll == row.next_poll
                })
                .ok_or(ResumeError::BindingMismatch)?;
            matched.push(poll);
        }
        Ok(matched)
    }
}
