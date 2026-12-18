//! A slot covers one admitted attempt from dispatch through settlement, including waits.

use std::{
    collections::VecDeque,
    future::poll_fn,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use crate::FailureKind;

// A fixed queue also bounds cancellation scans and the number of retained task registrations.
const MAX_WAITERS: usize = 1_024;

pub(crate) struct Slots(Mutex<State>);

struct State {
    available: usize,
    queue: VecDeque<(Arc<()>, Option<Waker>)>,
}

impl State {
    // Take the waker without surrendering the waiter's place. A dropped front waiter passes
    // notification on. Never invoke a waker's clone, wake or drop callback under the mutex.
    fn next(&mut self) -> Option<Waker> {
        if self.available == 0 {
            return None;
        }
        self.queue.front_mut()?.1.take()
    }
}

impl Slots {
    pub(crate) fn new(concurrency: usize) -> Self {
        Self(Mutex::new(State {
            available: concurrency,
            queue: VecDeque::new(),
        }))
    }

    pub(super) async fn acquire(&self) -> Result<Slot<'_>, FailureKind> {
        let mut ticket = Ticket {
            slots: self,
            key: Arc::new(()),
            queued: false,
        };
        poll_fn(|cx| ticket.acquire(cx)).await
    }
}

struct Ticket<'a> {
    slots: &'a Slots,
    key: Arc<()>,
    queued: bool,
}

impl<'a> Ticket<'a> {
    fn acquire(&mut self, cx: &Context<'_>) -> Poll<Result<Slot<'a>, FailureKind>> {
        let waker = cx.waker().clone();
        let mut state = self.slots.0.lock().map_err(|_| FailureKind::Observer)?;
        let first = state
            .queue
            .front()
            .is_none_or(|(key, _)| Arc::ptr_eq(key, &self.key));
        if first && state.available > 0 {
            let removed = state.queue.pop_front();
            self.queued = false;
            state.available = state.available.saturating_sub(1);
            let next = state.next();
            drop(state);
            drop(removed);
            if let Some(waker) = next {
                waker.wake();
            }
            return Poll::Ready(Ok(Slot { owner: self.slots }));
        }

        if self.queued {
            let (_, saved) = state
                .queue
                .iter_mut()
                .find(|(key, _)| Arc::ptr_eq(key, &self.key))
                .ok_or(FailureKind::Observer)?;
            let previous = saved.replace(waker);
            drop(state);
            drop(previous);
        } else {
            if state.queue.len() >= MAX_WAITERS || state.queue.try_reserve(1).is_err() {
                return Poll::Ready(Err(FailureKind::BudgetExhausted));
            }
            state.queue.push_back((Arc::clone(&self.key), Some(waker)));
            self.queued = true;
        }
        Poll::Pending
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if !self.queued {
            return;
        }
        let Ok(mut state) = self.slots.0.lock() else {
            return;
        };
        let removed = state
            .queue
            .iter()
            .position(|(key, _)| Arc::ptr_eq(key, &self.key))
            .and_then(|index| state.queue.remove(index));
        let next = state.next();
        drop(state);
        drop(removed);
        if let Some(waker) = next {
            waker.wake();
        }
    }
}

/// A live exchange owns its slot, including on early return and hard drop.
pub(super) struct Slot<'a> {
    owner: &'a Slots,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let Ok(mut state) = self.owner.0.lock() else {
            return;
        };
        state.available = state.available.saturating_add(1);
        let next = state.next();
        drop(state);
        if let Some(waker) = next {
            waker.wake();
        }
    }
}

#[cfg(test)]
mod tests;
