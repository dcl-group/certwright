//! Public clock and cancellation adapter checks.
#![cfg(test)]

use std::{
    error::Error,
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use certwright::{CancelSignal, Clock, DeadlineError, FailureKind, NeverCancel};

const SECOND: Duration = Duration::from_secs(1);

fn check_error(error: &dyn Error) {
    assert!(error.source().is_none());
    assert_ne!(error.to_string(), "");
}

#[test]
fn downstream_clock_and_signal_use_send_futures_without_a_runtime() {
    struct StepClock(Mutex<Duration>);

    impl Clock for StepClock {
        fn utc(&self) -> SystemTime {
            SystemTime::UNIX_EPOCH
        }
        fn now(&self) -> Duration {
            *self.0.lock().unwrap()
        }
        async fn sleep_until(&self, at: Duration) {
            let mut ticks = self.0.lock().unwrap();
            *ticks = at.max(*ticks);
        }
    }

    fn assert_send<T: Send>(_: &T) {}

    let clock = StepClock(Mutex::default());
    let mut cx = Context::from_waker(Waker::noop());
    let signal: &dyn CancelSignal = &NeverCancel;
    assert!(!signal.is_cancelled());
    assert_eq!(signal.poll_cancelled(&mut cx), Poll::Pending);
    let sleep = clock.sleep_until(SECOND);
    assert_send(&sleep);
    assert_eq!(pin!(sleep).poll(&mut cx), Poll::Ready(()));
    assert_eq!(clock.now(), SECOND);
    assert_eq!(clock.utc(), SystemTime::UNIX_EPOCH);
}

#[test]
fn deadline_error_categories_do_not_expose_clock_values() {
    for error in [
        DeadlineError::ZeroInterval,
        DeadlineError::Overflow,
        DeadlineError::ForeignDomain,
    ] {
        check_error(&error);
        assert_eq!(error.failure_kind(), FailureKind::InvalidInput);
    }
    check_error(&DeadlineError::Expired);
    assert_eq!(DeadlineError::Expired.failure_kind(), FailureKind::Deadline);
}
