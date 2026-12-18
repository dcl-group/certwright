//! Clock domains and cooperative waits (design §§2.5 and 4.1).

use std::{
    error::Error,
    fmt,
    future::Future,
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use crate::core_types::FailureKind;

mod domain;

pub use domain::Deadline;
pub(crate) use domain::Time;

/// Caller-owned observation clock and wakeable monotonic timer.
///
/// The origin must stay fixed for the client's lifetime. All methods and future polls must
/// return promptly. Dropping a sleep future must cancel its outstanding registration.
pub trait Clock: Send + Sync {
    /// Samples wall time for receipt timestamps and interpretation of remote dates.
    fn utc(&self) -> SystemTime;

    /// Returns elapsed time since the fixed monotonic origin. This value must never decrease.
    fn now(&self) -> Duration;

    /// Wakes the waiter at or after `at` in the same domain as [`Self::now`].
    ///
    /// A due timer must be ready on the first poll. Register and recheck when pending so
    /// that advancing the clock during registration cannot lose the wakeup.
    fn sleep_until(&self, at: Duration) -> impl Future<Output = ()> + Send;
}

/// Level-triggered, cooperative cancellation for an operation.
///
/// A request must wake every registered waiter and remain observable forever. A signal can
/// stop new work. Once an evidence commit starts, its own finite timeout governs that wait.
pub trait CancelSignal: Send + Sync {
    /// Reports whether cancellation has been requested, without blocking.
    fn is_cancelled(&self) -> bool;

    /// Returns ready on cancellation. Otherwise register the waker and recheck the signal
    /// before returning pending. Support concurrent waiters when sharing a signal. Bound
    /// retained registrations and avoid saving duplicate wakers across repeated polls.
    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()>;
}

/// A signal that never requests cancellation. Deadlines still apply.
#[derive(Clone, Copy, Debug, Default)]
pub struct NeverCancel;

impl CancelSignal for NeverCancel {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

/// Failure to issue or use a client-bound deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeadlineError {
    /// The requested interval was zero.
    ZeroInterval,
    /// The interval or absolute monotonic deadline exceeds the supported range.
    Overflow,
    /// The deadline belongs to another client.
    ForeignDomain,
    /// The clock has reached or passed the deadline.
    Expired,
}

impl DeadlineError {
    /// Maps the clock error to an operation category without allocating an attempt.
    #[must_use]
    pub const fn failure_kind(&self) -> FailureKind {
        match self {
            Self::ZeroInterval | Self::Overflow | Self::ForeignDomain => FailureKind::InvalidInput,
            Self::Expired => FailureKind::Deadline,
        }
    }
}

impl fmt::Display for DeadlineError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::ZeroInterval => "the deadline interval must be positive",
            Self::Overflow => "the deadline exceeds the supported range",
            Self::ForeignDomain => "the deadline belongs to a different client",
            Self::Expired => "the deadline has elapsed",
        })
    }
}

impl Error for DeadlineError {}

#[cfg(test)]
mod tests;
