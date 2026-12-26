use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::sync::oneshot;

use super::{Barrier, MAX_CONNECTIONS, MAX_TIMEOUT, MockError, Step, TlsGroup, TlsVersion};

const SCRIPT_BUDGET: usize = 16 * 1024 * 1024;

/// What happened on one accepted connection. No failure embeds a lower-level error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Outcome {
    /// The exchange has not yet finished.
    Active,
    /// All scripted bytes and the authenticated close were written.
    Complete,
    /// The script deliberately closed without a TLS close notification.
    Abrupt,
    /// A complete request arrived on a connection without a queued step.
    Exhausted,
    /// The request or SNI failed an in-memory expectation.
    Mismatch,
    /// Unsupported or malformed request framing or excessive request size.
    InvalidRequest,
    /// The bounded request buffer could not be reserved.
    ResourceLimit,
    /// A script invariant failed during execution.
    InvalidScript,
    /// The TLS handshake failed before any HTTP request could be read.
    TlsFailed,
    /// TLS negotiated HTTP/2 in a negotiation-only scenario. No HTTP parser ran.
    UnsupportedProtocol,
    /// A read or write failed, or the peer closed before completing its request.
    Disconnected,
    /// A scripted wait saw the client end its TLS stream or disconnect its socket.
    ClientClosed,
    /// The absolute connection deadline expired, possibly while paused.
    TimedOut,
    /// Controller shutdown interrupted the exchange.
    Stopped,
}

/// One scenario-local observation. Byte counts describe HTTP plaintext at the
/// server, without implying receipt, decoding, or acknowledgment by the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Event {
    /// One-based connection number, also the step number for a scripted exchange.
    pub id: usize,
    /// Numeric purpose alias from the script, zero by default.
    pub purpose: u16,
    /// Optional scripted status label. This is never inferred from raw bytes.
    pub status: Option<u16>,
    /// Version after a completed TLS handshake, if any.
    pub tls: Option<TlsVersion>,
    /// Group reported by the completed handshake, even if no HTTP request follows.
    /// Absent on handshake failure or when no key exchange occurred, as on TLS 1.2 resumption.
    pub group: Option<TlsGroup>,
    /// Whether a completed handshake carried a server name (RFC 6066 §3). No name is retained.
    pub sni_present: bool,
    /// Whether the handshake resumed a session. Absent if no handshake kind was observed.
    pub resumed: Option<bool>,
    /// If the first request read ended without a byte, did the TLS reader report
    /// `close_notify`? A read error yields `Some(false)`. Absent if the read never
    /// finished or any request byte arrived.
    pub close_notify_before_request: Option<bool>,
    /// Whether a complete, supported request was read, including a mismatched one.
    pub request: bool,
    /// Whether the script's synthetic effect occurred.
    pub effect: bool,
    /// Bytes read, including the HTTP request head and any partial request.
    pub request_bytes: usize,
    /// Bytes in fully flushed response fragments, including heads.
    pub response_bytes: usize,
    /// Flushed bytes in the scripted suffix, including any raw chunk framing.
    pub body_bytes: usize,
    /// The live pause, if any. Terminal observations never remain paused.
    pub paused: Option<Barrier>,
    /// Progress or terminal outcome of the connection.
    pub outcome: Outcome,
}

/// Bounded, ordered observations. No wire values, request targets, or keys are retained.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Journal {
    /// Accepted TCP connections, even when TLS failed.
    pub connections: usize,
    /// Complete HTTP requests, even on a mismatch or exhausted script.
    pub requests: usize,
    /// Synthetic effects, independent of successful delivery.
    pub effects: usize,
    /// HTTP request bytes read, including partial requests.
    pub request_bytes: usize,
    /// HTTP response bytes in fully flushed fragments.
    pub response_bytes: usize,
    /// Flushed bytes after the scripted head boundaries.
    pub body_bytes: usize,
    /// Connections accepted with no remaining script, even before a request.
    pub exhausted: usize,
    /// One observation per connection in acceptance order, up to 128.
    pub events: Vec<Event>,
}

struct State {
    queue: VecDeque<Step>,
    cost: usize,
    events: Vec<Event>,
    exhausted: usize,
    release: Option<oneshot::Sender<()>>,
    closed: bool,
}

pub(super) struct Control {
    state: Mutex<State>,
    changed: Condvar,
    #[cfg(test)]
    pub(super) listener: std::sync::OnceLock<std::sync::Weak<tokio::net::TcpListener>>,
}

impl Control {
    pub(super) fn new() -> Result<Self, MockError> {
        let mut state = State {
            queue: VecDeque::new(),
            cost: 0,
            events: Vec::new(),
            exhausted: 0,
            release: None,
            closed: false,
        };
        state
            .queue
            .try_reserve_exact(MAX_CONNECTIONS)
            .map_err(|_| MockError::Limit)?;
        state
            .events
            .try_reserve_exact(MAX_CONNECTIONS)
            .map_err(|_| MockError::Limit)?;
        Ok(Self {
            state: Mutex::new(state),
            changed: Condvar::new(),
            #[cfg(test)]
            listener: std::sync::OnceLock::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn enqueue(&self, step: Step) -> Result<usize, MockError> {
        let mut state = self.lock();
        if state.closed {
            return Err(MockError::Stopped);
        }
        let id = state
            .events
            .len()
            .checked_add(state.queue.len())
            .and_then(|n| n.checked_add(1))
            .filter(|&n| n <= MAX_CONNECTIONS)
            .ok_or(MockError::Limit)?;
        state.cost = state
            .cost
            .checked_add(step.cost()?)
            .filter(|&n| n <= SCRIPT_BUDGET)
            .ok_or(MockError::Limit)?;
        state.queue.push_back(step);
        Ok(id)
    }

    pub(super) fn begin(&self, id: usize) -> Option<Step> {
        let mut state = self.lock();
        let step = state.queue.pop_front();
        if step.is_none() {
            state.exhausted = state.exhausted.saturating_add(1);
        }
        state.events.push(Event {
            id,
            purpose: step.as_ref().map_or(0, |s| s.purpose),
            status: step.as_ref().and_then(|s| s.status),
            tls: None,
            group: None,
            sni_present: false,
            resumed: None,
            close_notify_before_request: None,
            request: false,
            effect: false,
            request_bytes: 0,
            response_bytes: 0,
            body_bytes: 0,
            paused: None,
            outcome: Outcome::Active,
        });
        step
    }

    // Only the serial worker updates observations. A snapshot never has to
    // reconcile separate atomics or retain a growing log of per-byte writes.
    pub(super) fn update(&self, update: impl FnOnce(&mut Event)) {
        if let Some(event) = self.lock().events.last_mut() {
            update(event);
        }
    }

    pub(super) fn record_input(&self, n: usize) {
        if n != 0 {
            self.update(|e| e.request_bytes = e.request_bytes.saturating_add(n));
            self.changed.notify_all();
        }
    }

    pub(super) fn snapshot(&self) -> Journal {
        let state = self.lock();
        // Even 128 replies at the individual 4 MiB limit fit in a 32-bit usize.
        Journal {
            connections: state.events.len(),
            requests: state.events.iter().filter(|e| e.request).count(),
            effects: state.events.iter().filter(|e| e.effect).count(),
            request_bytes: state.events.iter().map(|e| e.request_bytes).sum(),
            response_bytes: state.events.iter().map(|e| e.response_bytes).sum(),
            body_bytes: state.events.iter().map(|e| e.body_bytes).sum(),
            exhausted: state.exhausted,
            events: state.events.clone(),
        }
    }

    pub(super) async fn checkpoint(&self, step: &Step, at: Barrier) -> Result<(), Outcome> {
        if step.pauses_at(at) {
            let (release, resume) = oneshot::channel();
            {
                let mut state = self.lock();
                state
                    .events
                    .last_mut()
                    .ok_or(Outcome::InvalidScript)?
                    .paused = Some(at);
                state.release = Some(release);
            }
            self.changed.notify_all();
            // A shutdown or timeout drops the receiver. finish() removes the
            // sender and pause together before another connection can begin.
            resume.await.map_err(|_| Outcome::Stopped)?;
        }
        if step.disconnect == Some(at) {
            return Err(Outcome::Abrupt);
        }
        Ok(())
    }

    pub(super) fn wait(
        &self,
        id: usize,
        wait: Duration,
        ready: impl Fn(&Event) -> bool,
    ) -> Result<Event, MockError> {
        if !(1..=MAX_CONNECTIONS).contains(&id) || wait.is_zero() || wait > MAX_TIMEOUT {
            return Err(MockError::Invalid);
        }
        let index = id.saturating_sub(1);
        let reached = |state: &State| {
            state
                .events
                .get(index)
                .is_some_and(|event| event.outcome != Outcome::Active || ready(event))
        };
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), wait, |state| !state.closed && !reached(state))
            .unwrap_or_else(PoisonError::into_inner);
        if !reached(&state) {
            return Err(if state.closed {
                MockError::Stopped
            } else {
                MockError::Timeout
            });
        }
        state.events.get(index).copied().ok_or(MockError::Stopped)
    }

    pub(super) fn release(&self, id: usize, at: Barrier) -> Result<(), MockError> {
        let mut state = self.lock();
        let event = state.events.last_mut().ok_or(MockError::NotPaused)?;
        if event.id != id || event.paused != Some(at) {
            return Err(MockError::NotPaused);
        }
        event.paused = None;
        let resume = state.release.take().ok_or(MockError::NotPaused)?;
        drop(state);
        resume.send(()).map_err(|()| MockError::NotPaused)
    }

    pub(super) fn finish(&self, outcome: Outcome) {
        let mut state = self.lock();
        state.release = None;
        if let Some(event) = state.events.last_mut() {
            event.paused = None;
            event.outcome = outcome;
        }
        drop(state);
        self.changed.notify_all();
    }

    pub(super) fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.queue.clear();
        drop(state);
        self.changed.notify_all();
    }
}
