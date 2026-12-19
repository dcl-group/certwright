//! One fixed clock domain per client. The application cannot forge or extend a deadline.

use std::{
    fmt,
    future::{Future, poll_fn},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use super::{CancelSignal, Clock, DeadlineError};
use crate::core_types::{FailureKind, MAX_INTERVAL};

/// Opaque monotonic deadline issued by one client.
///
/// Clones retain the original domain. A replacement client must issue a new deadline, even
/// if its clock reports identical readings. Never persist monotonic ticks across restarts.
#[derive(Clone)]
pub struct Deadline {
    domain: Arc<()>,
    at: Duration,
}

impl Deadline {
    // Never extend a caller's deadline to fit a resource's remaining wall-clock lifetime.
    pub(crate) fn capped_at(&self, at: Duration) -> Self {
        Self {
            domain: Arc::clone(&self.domain),
            at: self.at.min(at),
        }
    }

    /// Compare a previously validated sample in this domain without calling the host.
    pub(crate) fn reached(&self, now: Duration) -> bool {
        now >= self.at
    }
}

impl fmt::Debug for Deadline {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("Deadline { .. }")
    }
}

/// Owns the client clock together with its unique domain. Share the client across operations.
pub(crate) struct Time<C> {
    clock: C,
    domain: Arc<()>,
}

impl<C: Clock> Time<C> {
    pub(crate) fn new(clock: C) -> Self {
        Self {
            clock,
            domain: Arc::new(()),
        }
    }

    pub(crate) const fn clock(&self) -> &C {
        &self.clock
    }

    pub(crate) fn deadline_after(&self, timeout: Duration) -> Result<Deadline, DeadlineError> {
        if timeout.is_zero() {
            return Err(DeadlineError::ZeroInterval);
        }
        let at = self
            .clock
            .now()
            .checked_add(timeout)
            .ok_or(DeadlineError::Overflow)?;
        Ok(Deadline {
            domain: Arc::clone(&self.domain),
            at,
        })
    }

    fn validate_domain(&self, deadline: &Deadline) -> Result<(), DeadlineError> {
        if Arc::ptr_eq(&self.domain, &deadline.domain) {
            Ok(())
        } else {
            Err(DeadlineError::ForeignDomain)
        }
    }

    pub(crate) fn sample_in(&self, domain: &Deadline) -> Result<Duration, DeadlineError> {
        self.validate_domain(domain)?;
        Ok(self.clock.now())
    }

    pub(crate) fn remaining(&self, deadline: &Deadline) -> Result<Duration, DeadlineError> {
        deadline
            .at
            .checked_sub(self.sample_in(deadline)?)
            .filter(|left| !left.is_zero())
            .ok_or(DeadlineError::Expired)
    }

    /// Bound a phase while preserving the original absolute operation deadline.
    pub(crate) fn cap(
        &self,
        deadline: &Deadline,
        timeout: Duration,
    ) -> Result<Deadline, DeadlineError> {
        self.validate_domain(deadline)?;
        if timeout.is_zero() {
            return Err(DeadlineError::ZeroInterval);
        }
        let now = self.clock.now();
        if now >= deadline.at {
            return Err(DeadlineError::Expired);
        }
        // An unrepresentable phase end is necessarily later than the valid outer deadline.
        Ok(Deadline {
            domain: Arc::clone(&self.domain),
            at: now.saturating_add(timeout).min(deadline.at),
        })
    }

    /// Check for a stop before initiating work, including immediately after each commit.
    pub(crate) fn check(
        &self,
        deadline: &Deadline,
        cancel: &dyn CancelSignal,
    ) -> Result<(), FailureKind> {
        self.checked_now(deadline, cancel).map(drop)
    }

    /// Share the final authorized tick with other time-sensitive handoff checks.
    pub(crate) fn checked_now(
        &self,
        deadline: &Deadline,
        cancel: &dyn CancelSignal,
    ) -> Result<Duration, FailureKind> {
        self.validate_domain(deadline)
            .map_err(|error| error.failure_kind())?;
        if cancel.is_cancelled() {
            return Err(FailureKind::Cancelled);
        }
        let now = self.clock.now();
        if deadline.reached(now) {
            return Err(FailureKind::Deadline);
        }
        Ok(now)
    }

    /// Poll the operation only while authorized. Put any side-effecting construction inside
    /// the work future. A result returned by an in-progress poll can be evidence that must
    /// survive a concurrent stop. Acknowledge it before checking for further work.
    pub(crate) async fn wait<F: Future + Send>(
        &self,
        deadline: &Deadline,
        cancel: &dyn CancelSignal,
        work: F,
    ) -> Result<F::Output, FailureKind> {
        self.check(deadline, cancel)?;
        let mut work = pin!(work);
        let cancellable = poll_fn(|cx| {
            if cancel.poll_cancelled(cx).is_ready() {
                return Poll::Ready(Err(FailureKind::Cancelled));
            }
            // Both the signal and the deadline may change during waker registration.
            self.check(deadline, cancel)?;
            work.as_mut().poll(cx).map(Ok)
        });
        self.before(deadline.at, cancellable)
            .await
            .map_err(|error| error.failure_kind())?
    }

    /// A commit gets its own timer, independent of the operation deadline and cancellation.
    /// Timeout or hard drop can lose an acknowledgment. Recover by attempt ID before proceeding.
    pub(crate) async fn commit<F: Future + Send>(
        &self,
        timeout: Duration,
        work: F,
    ) -> Result<F::Output, DeadlineError> {
        if timeout > MAX_INTERVAL {
            return Err(DeadlineError::Overflow);
        }
        let deadline = self.deadline_after(timeout)?;
        self.before(deadline.at, work).await
    }

    async fn before<F: Future + Send>(
        &self,
        at: Duration,
        work: F,
    ) -> Result<F::Output, DeadlineError> {
        let mut timer = pin!(self.clock.sleep_until(at));
        let mut work = pin!(work);
        poll_fn(|cx| {
            // Check the reading too. A delayed wakeup must never give work one extra poll.
            if timer.as_mut().poll(cx).is_ready() || self.clock.now() >= at {
                return Poll::Ready(Err(DeadlineError::Expired));
            }
            work.as_mut().poll(cx).map(Ok)
        })
        .await
    }
}
