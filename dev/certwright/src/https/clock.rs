use std::{
    fmt,
    future::pending,
    time::{Duration, SystemTime},
};

use tokio::{runtime::Handle, time::Instant};

use crate::Clock;

/// Wall time and monotonic timers for use with a caller-owned Tokio runtime.
///
/// Use the same live runtime with its time driver enabled for all operations. A missing runtime
/// causes a pending deadline to fail closed. Disabling the driver can cause Tokio to panic.
/// Dropping a timer cancels its registration. Wall time is independent of the monotonic origin.
pub struct TokioClock {
    origin: Instant,
}

impl TokioClock {
    /// Records a fresh monotonic origin without starting a runtime.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for TokioClock {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("TokioClock").finish_non_exhaustive()
    }
}

impl Clock for TokioClock {
    fn utc(&self) -> SystemTime {
        SystemTime::now()
    }

    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    async fn sleep_until(&self, at: Duration) {
        if self.now() >= at || Handle::try_current().is_err() {
            return;
        }
        let Some(deadline) = self.origin.checked_add(at) else {
            // No representable reading in this domain can reach this deadline.
            return pending().await;
        };
        tokio::time::sleep_until(deadline).await;
    }
}
