//! Deterministic stop, drop and commit boundaries from design §§2.5, 4.1 and 15.2.

use std::{
    collections::HashMap,
    future::{pending, poll_fn, ready},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, SystemTime},
};

use crate::core_types::FailureKind;

use super::{CancelSignal, Clock, DeadlineError, NeverCancel, Time};

const TICK: Duration = Duration::from_nanos(1);

#[derive(Default)]
struct Ticks {
    now: Duration,
    alarms: HashMap<usize, (Duration, Waker)>,
}

#[derive(Default)]
struct FakeClock {
    ticks: Mutex<Ticks>,
    reads: AtomicUsize,
    sleeps: AtomicUsize,
}

impl FakeClock {
    fn advance_to(&self, now: Duration) {
        let due: Vec<_> = {
            let mut ticks = self.ticks.lock().unwrap();
            assert!(ticks.now <= now);
            ticks.now = now;
            ticks.alarms.extract_if(|_, (at, _)| *at <= now).collect()
        };
        for (_, (_, waker)) in due {
            waker.wake();
        }
    }

    fn active(&self) -> usize {
        self.ticks.lock().unwrap().alarms.len()
    }
}

struct Alarm<'a> {
    clock: &'a FakeClock,
    id: usize,
    at: Duration,
}

impl Future for Alarm<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut ticks = self.clock.ticks.lock().unwrap();
        if ticks.now >= self.at {
            return Poll::Ready(());
        }
        ticks.alarms.insert(self.id, (self.at, cx.waker().clone()));
        Poll::Pending
    }
}

impl Drop for Alarm<'_> {
    fn drop(&mut self) {
        self.clock.ticks.lock().unwrap().alarms.remove(&self.id);
    }
}

impl Clock for FakeClock {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn now(&self) -> Duration {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.ticks.lock().unwrap().now
    }

    fn sleep_until(&self, at: Duration) -> impl Future<Output = ()> + Send {
        Alarm {
            clock: self,
            id: self.sleeps.fetch_add(1, Ordering::Relaxed),
            at,
        }
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl WakeCount {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct Signal {
    stopped: AtomicBool,
    waiters: Mutex<Vec<Waker>>,
}

impl Signal {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
        let waiters = std::mem::take(&mut *self.waiters.lock().unwrap());
        for waker in waiters {
            waker.wake();
        }
    }
}

impl CancelSignal for Signal {
    fn is_cancelled(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.is_cancelled() {
            return Poll::Ready(());
        }
        let mut waiters = self.waiters.lock().unwrap();
        if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
            waiters.push(cx.waker().clone());
        }
        if self.is_cancelled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

// Require the entire suspended computation, including borrowed adapters, to be Send.
fn poll_once<F: Future + Send>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn zero_overflow_and_exact_expiry_are_distinct() {
    let time = Time::new(FakeClock::default());
    assert_eq!(
        time.deadline_after(Duration::ZERO).unwrap_err(),
        DeadlineError::ZeroInterval
    );
    assert_eq!(time.clock().reads.load(Ordering::Relaxed), 0);
    time.clock().advance_to(TICK);
    assert_eq!(
        time.deadline_after(Duration::MAX).unwrap_err(),
        DeadlineError::Overflow
    );
    let end = time.deadline_after(TICK).unwrap();
    assert_eq!(time.remaining(&end.clone()), Ok(TICK));
    assert_eq!(format!("{end:?}"), "Deadline { .. }");
    time.clock().advance_to(Duration::from_nanos(2));
    assert_eq!(time.remaining(&end), Err(DeadlineError::Expired));
    assert_eq!(time.check(&end, &NeverCancel), Err(FailureKind::Deadline));
    time.clock().advance_to(Duration::MAX);
    assert_eq!(time.remaining(&end), Err(DeadlineError::Expired));
    assert_eq!(time.cap(&end, TICK).unwrap_err(), DeadlineError::Expired);
}

#[test]
fn foreign_domain_is_rejected_before_sampling_equal_ticks_or_polling_work() {
    let original = Time::new(FakeClock::default());
    let other = Time::new(FakeClock::default());
    let end = original.deadline_after(TICK).unwrap();
    assert_eq!(other.remaining(&end), Err(DeadlineError::ForeignDomain));
    assert_eq!(
        other.cap(&end, TICK).unwrap_err(),
        DeadlineError::ForeignDomain
    );
    let mut started = false;
    let result = poll_once(pin!(
        other.wait(&end, &NeverCancel, async { started = true })
    ));
    assert_eq!(result, Poll::Ready(Err(FailureKind::InvalidInput)));
    assert!(!started);
    assert_eq!(other.clock().reads.load(Ordering::Relaxed), 0);
    assert_eq!(other.clock().sleeps.load(Ordering::Relaxed), 0);
}

#[test]
fn phase_deadlines_only_shorten_the_original_interval() {
    let time = Time::new(FakeClock::default());
    let end = time.deadline_after(Duration::from_secs(10)).unwrap();
    time.clock().advance_to(Duration::from_secs(7));
    let shorter = time.cap(&end, TICK).unwrap();
    let longer = time.cap(&end, Duration::from_secs(20)).unwrap();
    assert_eq!(time.remaining(&shorter), Ok(TICK));
    assert_eq!(time.remaining(&longer), Ok(Duration::from_secs(3)));
    assert_eq!(
        time.cap(&end, Duration::ZERO).unwrap_err(),
        DeadlineError::ZeroInterval
    );
    time.clock().advance_to(Duration::from_secs(10));
    assert_eq!(time.cap(&end, TICK).unwrap_err(), DeadlineError::Expired);

    time.clock()
        .advance_to(Duration::MAX.checked_sub(Duration::from_secs(10)).unwrap());
    let short = time.deadline_after(Duration::from_secs(5)).unwrap();
    let phase = time.cap(&short, Duration::from_secs(20)).unwrap();
    assert_eq!(time.remaining(&phase), Ok(Duration::from_secs(5)));
    assert_eq!(
        time.deadline_after(Duration::from_secs(20)).unwrap_err(),
        DeadlineError::Overflow
    );
}

#[test]
fn clock_wakes_all_due_waits_and_expiry_wins_over_ready_work() {
    let time = Time::new(FakeClock::default());
    let end = time.deadline_after(Duration::from_nanos(2)).unwrap();
    let counter = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&counter));
    let mut cx = Context::from_waker(&waker);
    let polls = AtomicUsize::new(0);
    let work = poll_fn(|_| match polls.fetch_add(1, Ordering::Relaxed) {
        0 => Poll::Pending,
        _ => Poll::Ready(()),
    });
    let mut one = pin!(time.wait(&end, &NeverCancel, work));
    let mut two = pin!(time.wait(&end, &NeverCancel, pending::<()>()));
    assert!(one.as_mut().poll(&mut cx).is_pending());
    assert!(two.as_mut().poll(&mut cx).is_pending());
    assert_eq!(time.clock().active(), 2);
    time.clock().advance_to(TICK);
    assert_eq!(counter.count(), 0);
    time.clock().advance_to(Duration::from_nanos(2));
    assert_eq!(counter.count(), 2);
    assert_eq!(poll_once(one), Poll::Ready(Err(FailureKind::Deadline)));
    assert_eq!(poll_once(two), Poll::Ready(Err(FailureKind::Deadline)));
    assert_eq!(polls.load(Ordering::Relaxed), 1);
    assert_eq!(time.clock().active(), 0);
}

#[test]
fn cancellation_wakes_every_waiter_and_prevents_later_work() {
    let time = Time::new(FakeClock::default());
    let end = time.deadline_after(TICK).unwrap();
    let signal = Signal::default();
    let first = Arc::new(WakeCount::default());
    let second = Arc::new(WakeCount::default());
    let mut one = pin!(time.wait(&end, &signal, pending::<()>()));
    let mut two = pin!(time.wait(&end, &signal, pending::<()>()));
    for (wait, count) in [(one.as_mut(), &first), (two.as_mut(), &second)] {
        let waker = Waker::from(Arc::clone(count));
        assert!(wait.poll(&mut Context::from_waker(&waker)).is_pending());
    }
    signal.cancel();
    assert_eq!((first.count(), second.count()), (1, 1));
    assert_eq!(poll_once(one), Poll::Ready(Err(FailureKind::Cancelled)));
    assert_eq!(poll_once(two), Poll::Ready(Err(FailureKind::Cancelled)));
    let mut started = false;
    let result = poll_once(pin!(time.wait(&end, &signal, async { started = true })));
    assert_eq!(result, Poll::Ready(Err(FailureKind::Cancelled)));
    assert!(!started);
    assert_eq!(time.clock().active(), 0);
}

#[test]
fn stop_during_registration_does_not_need_another_wakeup() {
    enum DuringRegistration<'a> {
        Cancel(AtomicBool),
        Expire(&'a FakeClock),
    }

    impl CancelSignal for DuringRegistration<'_> {
        fn is_cancelled(&self) -> bool {
            matches!(self, Self::Cancel(flag) if flag.load(Ordering::Acquire))
        }

        fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
            // Model a stop just after registration but before the work can be polled.
            match self {
                Self::Cancel(flag) => flag.store(true, Ordering::Release),
                Self::Expire(clock) => clock.advance_to(TICK),
            }
            Poll::Pending
        }
    }

    let time = Time::new(FakeClock::default());
    let end = time.deadline_after(TICK).unwrap();
    for (signal, expected) in [
        (
            DuringRegistration::Cancel(AtomicBool::new(false)),
            FailureKind::Cancelled,
        ),
        (
            DuringRegistration::Expire(time.clock()),
            FailureKind::Deadline,
        ),
    ] {
        let mut started = false;
        let result = poll_once(pin!(time.wait(&end, &signal, async { started = true })));
        assert_eq!(result, Poll::Ready(Err(expected)));
        assert!(!started);
    }
}

#[test]
fn a_ready_observation_survives_cancellation_inside_its_poll() {
    let time = Time::new(FakeClock::default());
    let end = time.deadline_after(TICK).unwrap();
    let signal = Signal::default();
    let observed = time.wait(&end, &signal, async {
        signal.cancel();
        time.clock().utc()
    });
    assert_eq!(
        poll_once(pin!(observed)),
        Poll::Ready(Ok(SystemTime::UNIX_EPOCH))
    );
    assert_eq!(time.check(&end, &signal), Err(FailureKind::Cancelled));
    assert_eq!(time.clock().active(), 0);
}

#[test]
fn cooperative_stop_and_operation_expiry_do_not_interrupt_a_commit() {
    let time = Time::new(FakeClock::default());
    let signal = Signal::default();
    let end = time.deadline_after(TICK).unwrap();
    let mut commit = pin!(time.commit(
        Duration::from_nanos(3),
        time.clock().sleep_until(Duration::from_nanos(2))
    ));
    assert!(poll_once(commit.as_mut()).is_pending());
    signal.cancel();
    time.clock().advance_to(TICK);
    assert!(poll_once(commit.as_mut()).is_pending());
    time.clock().advance_to(Duration::from_nanos(2));
    assert_eq!(poll_once(commit), Poll::Ready(Ok(())));
    assert_eq!(time.remaining(&end), Err(DeadlineError::Expired));
    assert_eq!(time.check(&end, &signal), Err(FailureKind::Cancelled));
    assert_eq!(time.clock().active(), 0);
}

#[test]
fn bounded_commit_rejects_bad_intervals_and_drops_work_at_timeout() {
    let time = Time::new(FakeClock::default());
    for (timeout, expected) in [
        (Duration::ZERO, DeadlineError::ZeroInterval),
        (Duration::MAX, DeadlineError::Overflow),
    ] {
        assert_eq!(
            poll_once(pin!(time.commit(timeout, ready(())))),
            Poll::Ready(Err(expected))
        );
    }
    let mut commit = pin!(time.commit(TICK, time.clock().sleep_until(Duration::from_secs(1))));
    assert!(poll_once(commit.as_mut()).is_pending());
    assert_eq!(time.clock().active(), 2);
    time.clock().advance_to(TICK);
    assert_eq!(poll_once(commit), Poll::Ready(Err(DeadlineError::Expired)));
    assert_eq!(time.clock().active(), 0);
}

#[test]
fn hard_drop_releases_both_work_and_timer() {
    let time = Time::new(FakeClock::default());
    let end = time.deadline_after(TICK).unwrap();
    {
        let wait = pin!(time.wait(&end, &NeverCancel, time.clock().sleep_until(TICK)));
        assert!(poll_once(wait).is_pending());
        assert_eq!(time.clock().active(), 2);
    }
    assert_eq!(time.clock().active(), 0);
    {
        let commit = pin!(time.commit(TICK, time.clock().sleep_until(TICK)));
        assert!(poll_once(commit).is_pending());
        assert_eq!(time.clock().active(), 2);
    }
    assert_eq!(time.clock().active(), 0);
}
