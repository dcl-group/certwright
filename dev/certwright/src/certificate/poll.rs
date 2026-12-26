//! Polling is an explicit caller decision. An optional 202 never starts a timer or a request.

use std::{
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime},
};

use crate::{CollectionBudget, FailureKind, ObservationId, PendingPoll, Target};

// Each order lineage belongs to one client clock domain. Retain the first mapping for
// a 202 across account and order refreshes, even if the caller decodes the record again.
// The collection has at most one current 202 per destination (design §§8.2–8.3).
pub(crate) type PollOrigin = (SystemTime, Duration);

pub(crate) struct PollClock {
    attempt: ObservationId,
    sample: PollOrigin,
    // An approval is an explicit decision. Retain the latest UTC floor and
    // always map it through the same monotonic sample in this client.
    approved: Mutex<Option<Decision>>,
}

// Only the current scheduling decision owns the strong reference. A permit,
// a queued nonce child or a dispatched transport can never prolong it.
struct Decision {
    not_before: SystemTime,
    live: Arc<()>,
}

// Keep at most one committed response and one observed successor per target.
// The observer may need either sample to reconcile a lost settlement.
#[derive(Clone)]
struct Destination {
    target: Target,
    committed: Option<Arc<PollClock>>,
    observed: Option<Arc<PollClock>>,
}

#[derive(Clone, Default)]
pub(crate) struct PollOrigins(Vec<Destination>);

impl PollOrigins {
    pub(crate) fn observe(
        &mut self,
        target: &Target,
        attempt: ObservationId,
        sample: PollOrigin,
        budget: CollectionBudget,
    ) -> Result<Arc<PollClock>, FailureKind> {
        let row = if let Some(row) = self.0.iter_mut().find(|row| row.target == *target) {
            row
        } else {
            if self.0.len() >= budget.path_limit() {
                return Err(FailureKind::BudgetExhausted);
            }
            self.0
                .try_reserve(1)
                .map_err(|_| FailureKind::BudgetExhausted)?;
            self.0.push(Destination {
                target: target.clone(),
                committed: None,
                observed: None,
            });
            self.0.last_mut().ok_or(FailureKind::BindingMismatch)?
        };
        if let Some(clock) = row
            .committed
            .iter()
            .chain(&row.observed)
            .find(|clock| clock.attempt == attempt)
        {
            return Ok(Arc::clone(clock));
        }
        let clock = Arc::new(PollClock {
            attempt,
            sample,
            approved: Mutex::default(),
        });
        row.observed = Some(Arc::clone(&clock));
        Ok(clock)
    }

    pub(crate) fn confirm(&mut self, schedule: &PollSchedule) -> Result<(), FailureKind> {
        let row = self
            .0
            .iter_mut()
            .find(|row| row.target == schedule.target)
            .ok_or(FailureKind::BindingMismatch)?;
        let clock = &schedule.origin.clock;
        if !row
            .committed
            .iter()
            .chain(&row.observed)
            .any(|saved| Arc::ptr_eq(saved, clock))
        {
            return Err(FailureKind::BindingMismatch);
        }
        row.committed = Some(Arc::clone(clock));
        row.observed = None;
        Ok(())
    }
}

// Equality describes the historical timing facts. Applying an approval also
// requires the exact live origin, independently of equality.
struct LiveOrigin {
    clock: Arc<PollClock>,
    guard: crate::order::Guard,
}

impl PartialEq for LiveOrigin {
    fn eq(&self, other: &Self) -> bool {
        self.clock.sample == other.clock.sample
    }
}

impl Eq for LiveOrigin {}

/// Shared timing evidence for one optional destination (MTC draft 09 §9.1).
/// All references to the same URL in this collection observe the same schedule.
#[derive(Clone, Eq, PartialEq)]
pub struct PollSchedule {
    pub(super) target: Target,
    pub(super) budget: CollectionBudget,
    pub(super) attempt: ObservationId,
    pub(super) observed_at: SystemTime,
    pub(super) next_poll: Option<SystemTime>,
    // Samples can have the same numeric values across independent rebinds. Only clones
    // of this live timer share its origin. Never serialize that authority.
    origin: Arc<LiveOrigin>,
}

redacted!(PollSchedule);

impl PollSchedule {
    pub(super) fn restored(
        poll: &PendingPoll,
        budget: CollectionBudget,
        sample: PollOrigin,
        origins: &mut PollOrigins,
        guard: &crate::order::Guard,
    ) -> Result<Self, FailureKind> {
        let clock = origins.observe(poll.target(), poll.observed_by(), sample, budget)?;
        let schedule = Self {
            target: poll.target().clone(),
            budget,
            attempt: poll.observed_by(),
            observed_at: poll.observed_at(),
            next_poll: poll.next_poll(),
            origin: Arc::new(LiveOrigin {
                clock,
                guard: guard.clone(),
            }),
        };
        origins.confirm(&schedule)?;
        Ok(schedule)
    }

    /// The exact pending destination. Keep it in protected storage.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Original collection grant and deadline, shared across every poll.
    #[must_use]
    pub const fn budget(&self) -> &CollectionBudget {
        &self.budget
    }

    /// Journal and signed attempt that returned the latest optional 202.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.attempt
    }

    /// UTC receipt time of that attempt.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Earliest time from the original response. An absent value needs caller policy.
    #[must_use]
    pub const fn next_poll(&self) -> Option<SystemTime> {
        self.next_poll
    }

    /// Apply a caller scheduling decision without performing any I/O.
    ///
    /// A successful approval commits a minimum wait for this response in this
    /// client. A later choice may extend the wait and supersedes earlier approvals.
    /// Rebinding the same response does not release that wait. Persist the
    /// decision and enforce any additional holds in the observer.
    /// Without usable advice choose a positive wait after receipt. A valid zero
    /// Retry-After can authorize the receipt instant itself (RFC 9110 §10.2.3).
    ///
    /// # Errors
    ///
    /// Rejects a time before the required delay, a missing fallback delay, or a time
    /// at or beyond the collection expiry. Rejects an unrepresentable monotonic wait,
    /// a retired path generation or a decision earlier than an existing approval.
    pub fn approve(&self, not_before: SystemTime) -> Result<PollApproval, FailureKind> {
        if not_before >= self.budget.expires() {
            return Err(FailureKind::Deadline);
        }
        if self
            .next_poll
            .map_or(not_before <= self.observed_at, |earliest| {
                not_before < earliest
            })
        {
            return Err(FailureKind::PolicyDenied);
        }
        let (utc, tick) = self.origin.clock.sample;
        // Design §4.4. Rebase elapsed advice on trusted UTC at restart. Once a
        // clock domain is established, wall-clock jumps cannot shorten the wait.
        let delay = not_before.duration_since(utc).unwrap_or_default();
        let due = tick.checked_add(delay).ok_or(FailureKind::PolicyDenied)?;
        let mut approved = self
            .origin
            .clock
            .approved
            .lock()
            .map_err(|_| FailureKind::Observer)?;
        if !self.origin.guard.live() {
            return Err(FailureKind::BindingMismatch);
        }
        let decision = approved.get_or_insert_with(|| Decision {
            not_before,
            live: Arc::new(()),
        });
        if not_before < decision.not_before {
            return Err(FailureKind::PolicyDenied);
        }
        if not_before > decision.not_before {
            decision.not_before = not_before;
            decision.live = Arc::new(());
        }
        let live = Arc::downgrade(&decision.live);
        drop(approved);
        Ok(PollApproval {
            schedule: self.clone(),
            not_before,
            due,
            live,
        })
    }
}

/// One explicit scheduling decision for a particular pending response.
/// A later 202, completion, rebind or a different collection invalidates this decision.
/// This value cannot authorize dispatch or replenish any credit.
#[derive(Clone)]
pub struct PollApproval {
    schedule: PollSchedule,
    not_before: SystemTime,
    due: Duration,
    live: Weak<()>,
}

redacted!(PollApproval);

impl PollApproval {
    pub(crate) fn guard(&self) -> Weak<()> {
        self.live.clone()
    }

    pub(super) fn applies_to(&self, timer: &PollSchedule) -> bool {
        Arc::ptr_eq(&self.schedule.origin, &timer.origin)
    }

    pub(super) fn check_elapsed(&self, now: Duration) -> Result<(), FailureKind> {
        self.check_decision()?;
        if self.due > now {
            let delay = self.due.saturating_sub(now);
            return Err(crate::Deferral::new(delay)
                .map_or(FailureKind::PolicyDenied, FailureKind::Deferred));
        }
        Ok(())
    }

    pub(super) fn check_decision(&self) -> Result<(), FailureKind> {
        if self.live.strong_count() != 0 {
            Ok(())
        } else {
            Err(FailureKind::BindingMismatch)
        }
    }

    /// Original timer and exact target approved by the caller.
    #[must_use]
    pub const fn schedule(&self) -> &PollSchedule {
        &self.schedule
    }

    /// The caller's additional UTC floor, including the original Retry-After.
    #[must_use]
    pub const fn not_before(&self) -> SystemTime {
        self.not_before
    }
}

/// An additional MTC path read (MTC draft 09 §9.1).
/// No outcome implies trust or identifies the proof type.
#[derive(Clone)]
#[non_exhaustive]
pub enum MtcPath {
    /// An unverified 200 candidate. The consumer must check the same issuance
    /// independently before associating it with the accepted primary.
    Complete(super::Alternate),
    /// A complete optional 202. Preserve the primary and schedule separately.
    Pending(PendingDownload),
}

redacted!(MtcPath);

/// Receipt of a fully consumed optional 202. Its body has been discarded.
/// This evidence supplies no certificate and grants no outgoing path.
#[derive(Clone)]
pub struct PendingDownload(Arc<PendingResponse>);

redacted!(PendingDownload);

struct PendingResponse {
    schedule: PollSchedule,
    advertised_by: ObservationId,
    metadata: crate::ReceiptMetadata,
    bytes: usize,
}

impl PendingDownload {
    pub(super) fn new(
        orders: &crate::order::OrderBook,
        path: &super::PathRef,
        attempt: ObservationId,
        head: &crate::ReceiptMetadata,
        received: Duration,
        bytes: usize,
    ) -> Result<Self, FailureKind> {
        // MTC draft 09 §9.1 and design §11.2. Only a scoped, exclusively optional
        // destination can be pending. Metadata on this body never supplies a new path.
        if head.status() != 202
            || head.target() != path.url()
            || head.scope() != path.source_metadata().scope()
            || attempt.journal() != path.primary_attempt().journal()
            || bytes > path.budget().byte_limit()
        {
            return Err(FailureKind::BindingMismatch);
        }
        let schedule = PollSchedule {
            target: head.target().clone(),
            budget: *path.budget(),
            attempt,
            observed_at: head.observed_at(),
            next_poll: head.advice().earliest(),
            origin: Arc::new(LiveOrigin {
                clock: orders.poll_origin(
                    &path.primary().certificate.view.guard,
                    path.url(),
                    attempt,
                    (head.observed_at(), received),
                    *path.budget(),
                )?,
                guard: path.primary().certificate.view.guard.clone(),
            }),
        };
        path.remember_poll(&schedule)?;
        Ok(Self(Arc::new(PendingResponse {
            schedule,
            advertised_by: path.source_attempt(),
            metadata: head.clone(),
            bytes,
        })))
    }

    /// The latest scheduling facts for this target. Save them with its ledger entry.
    #[must_use]
    pub fn schedule(&self) -> &PollSchedule {
        &self.0.schedule
    }

    /// The source that advertised this destination, distinct from the pending attempt.
    #[must_use]
    pub fn advertised_by(&self) -> ObservationId {
        self.0.advertised_by
    }

    /// Checked response head, including the original Retry-After classification.
    #[must_use]
    pub fn metadata(&self) -> &crate::ReceiptMetadata {
        &self.0.metadata
    }

    /// Measured body size to settle under the original collection.
    #[must_use]
    pub fn body_bytes(&self) -> usize {
        self.0.bytes
    }
}
