//! Polling is an explicit caller decision. An optional 202 never starts a timer or a request.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::{CollectionBudget, FailureKind, ObservationId, PendingPoll, Target};

// Each order lineage belongs to one client clock domain. Retain the first mapping for
// a 202 across account and order refreshes, even if the caller decodes the record again.
// The collection has at most one current 202 per destination (design §§8.2–8.3).
pub(crate) type PollOrigin = (SystemTime, Duration);

#[derive(Default)]
pub(crate) struct PollOrigins(Vec<(Target, ObservationId, PollOrigin)>);

impl PollOrigins {
    pub(crate) fn bind(
        &mut self,
        target: &Target,
        attempt: ObservationId,
        sample: PollOrigin,
        budget: CollectionBudget,
    ) -> Result<Arc<PollOrigin>, FailureKind> {
        let rows = &mut self.0;
        if let Some((_, id, origin)) = rows.iter_mut().find(|(url, ..)| url == target) {
            if *id != attempt {
                // A new 202 supersedes the old one. The observer authenticates that order.
                *id = attempt;
                *origin = sample;
            }
            // Same numeric floor, fresh authority for this particular rebind.
            return Ok(Arc::new(*origin));
        }
        if rows.len() >= budget.path_limit() {
            return Err(FailureKind::BudgetExhausted);
        }
        rows.try_reserve(1)
            .map_err(|_| FailureKind::BudgetExhausted)?;
        rows.push((target.clone(), attempt, sample));
        Ok(Arc::new(sample))
    }
}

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
    origin: Arc<PollOrigin>,
}

redacted!(PollSchedule);

impl PollSchedule {
    pub(super) fn restored(
        poll: &PendingPoll,
        budget: CollectionBudget,
        sample: PollOrigin,
        orders: &crate::order::OrderBook,
        guard: &crate::order::Guard,
    ) -> Result<Self, FailureKind> {
        Ok(Self {
            target: poll.target().clone(),
            budget,
            attempt: poll.observed_by(),
            observed_at: poll.observed_at(),
            next_poll: poll.next_poll(),
            origin: orders.poll_origin(guard, poll.target(), poll.observed_by(), sample, budget)?,
        })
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
    /// Persist the decision and enforce any additional holds in the observer.
    /// Without usable advice choose a positive wait after receipt. A valid zero
    /// Retry-After can authorize the receipt instant itself (RFC 9110 §10.2.3).
    ///
    /// # Errors
    ///
    /// Rejects a time before the required delay, a missing fallback delay, or a time
    /// at or beyond the collection expiry. Rejects an unrepresentable monotonic wait.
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
        let (utc, tick) = *self.origin;
        // Design §4.4. Rebase elapsed advice on trusted UTC at restart. Once a
        // clock domain is established, wall-clock jumps cannot shorten the wait.
        let delay = not_before.duration_since(utc).unwrap_or_default();
        let due = tick.checked_add(delay).ok_or(FailureKind::PolicyDenied)?;
        Ok(PollApproval {
            schedule: self.clone(),
            not_before,
            due,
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
}

redacted!(PollApproval);

impl PollApproval {
    pub(super) fn applies_to(&self, timer: &PollSchedule) -> bool {
        Arc::ptr_eq(&self.schedule.origin, &timer.origin)
    }

    pub(super) fn check_elapsed(&self, now: Duration) -> Result<(), FailureKind> {
        if self.due > now {
            let delay = self.due.saturating_sub(now);
            return Err(crate::Deferral::new(delay)
                .map_or(FailureKind::PolicyDenied, FailureKind::Deferred));
        }
        Ok(())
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
            origin: orders.poll_origin(
                &path.primary().certificate.view.guard,
                path.url(),
                attempt,
                (head.observed_at(), received),
                *path.budget(),
            )?,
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
