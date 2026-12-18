//! Slot acquisition is an ordinary cancelable wait. No asynchronous cleanup is needed.

use std::{
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Wake, Waker},
};

use crate::FailureKind;

use super::{MAX_WAITERS, Slot, Slots};

struct CheckWake {
    slots: Arc<Slots>,
    calls: AtomicUsize,
}

impl Wake for CheckWake {
    fn wake(self: Arc<Self>) {
        assert!(
            self.slots.0.try_lock().is_ok(),
            "woke while holding the slot mutex"
        );
        self.calls.fetch_add(1, SeqCst);
    }
}

impl CheckWake {
    fn new(slots: &Arc<Slots>) -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::clone(slots),
            calls: AtomicUsize::new(0),
        })
    }

    fn register<F: Future>(self: &Arc<Self>, future: Pin<&mut F>) {
        let waker = Waker::from(Arc::clone(self));
        assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    }
}

fn acquire<'a>(work: impl Future<Output = Result<Slot<'a>, FailureKind>> + Send) -> Slot<'a> {
    let Poll::Ready(Ok(slot)) = pin!(work).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("no available slot");
    };
    slot
}

#[test]
fn cancellation_after_wakeup_hands_capacity_to_the_next_live_waiter() {
    let slots = Arc::new(Slots::new(1));
    let active = acquire(slots.acquire());
    let mut first = Box::pin(slots.acquire());
    let mut second = Box::pin(slots.acquire());
    let mut third = Box::pin(slots.acquire());
    let replaced = CheckWake::new(&slots);
    let front = CheckWake::new(&slots);
    let middle = CheckWake::new(&slots);
    let last = CheckWake::new(&slots);
    replaced.register(first.as_mut());
    front.register(first.as_mut());
    middle.register(second.as_mut());
    last.register(third.as_mut());
    drop(second);
    drop(active);
    assert_eq!(front.calls.load(SeqCst), 1);
    assert_eq!(last.calls.load(SeqCst), 0);
    // Capacity is free, but a newly arrived caller cannot bypass the queued front.
    let mut late = Box::pin(slots.acquire());
    let rear = CheckWake::new(&slots);
    rear.register(late.as_mut());
    drop(first);
    assert_eq!(last.calls.load(SeqCst), 1);
    let granted = acquire(third);
    assert_eq!(rear.calls.load(SeqCst), 0);
    drop(granted);
    assert_eq!(rear.calls.load(SeqCst), 1);
    drop(acquire(late));
    assert_eq!(replaced.calls.load(SeqCst), 0);
    assert_eq!(middle.calls.load(SeqCst), 0);
    let state = slots.0.lock().unwrap();
    assert!(state.queue.is_empty());
    assert_eq!(state.available, 1);
}

#[test]
fn queue_bound_and_canceled_waits_never_create_extra_credit() {
    for capacity in [1, 4, 64] {
        let slots = Slots::new(capacity);
        let mut cx = Context::from_waker(Waker::noop());
        let guards: Vec<_> = (0..capacity).map(|_| acquire(slots.acquire())).collect();
        let mut waits: Vec<_> = (0..MAX_WAITERS)
            .map(|_| Box::pin(slots.acquire()))
            .collect();
        for wait in &mut waits {
            assert!(wait.as_mut().poll(&mut cx).is_pending());
        }
        assert!(matches!(
            pin!(slots.acquire()).poll(&mut cx),
            Poll::Ready(Err(FailureKind::BudgetExhausted))
        ));
        assert_eq!(slots.0.lock().unwrap().queue.len(), MAX_WAITERS);
        drop(waits);
        assert!(slots.0.lock().unwrap().queue.is_empty());
        assert_eq!(slots.0.lock().unwrap().available, 0);
        drop(guards);
        assert_eq!(slots.0.lock().unwrap().available, capacity);
    }
}
