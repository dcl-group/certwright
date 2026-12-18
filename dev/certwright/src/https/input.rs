//! One operation owns both byte counters and the informational-response callback.
//! No lock is held while polling an inner stream, invoking a callback or waking the owner.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use hyper::{HeaderMap, Version, header};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{AdapterError, AdapterResult, Limits, protocol::ows};

pub(super) struct Input {
    pub(super) limits: Limits,
    grant: usize,
    write_failed: AtomicBool,
    state: Mutex<State>,
}

struct State {
    phase: Phase,
    plain: Counter,
    tls: Counter,
    fields_left: usize,
    interim_left: usize,
    refused: bool,
    exhausted: bool,
    clean_eof: bool,
}

enum Phase {
    Handshake,
    Head { read: bool },
    Body { read: bool },
}

struct Counter {
    used: usize,
    limit: usize,
}

#[derive(Clone, Copy)]
enum Layer {
    Socket,
    Plaintext,
}

impl State {
    fn counter(&mut self, layer: Layer) -> &mut Counter {
        match layer {
            Layer::Socket => &mut self.tls,
            Layer::Plaintext => &mut self.plain,
        }
    }

    fn allowance(&mut self, layer: Layer, per_read: usize) -> AdapterResult<Option<usize>> {
        if self.refused {
            return Err(AdapterError::InvalidResponse);
        }
        let counter = self.counter(layer);
        let left = counter
            .limit
            .checked_sub(counter.used)
            .ok_or(AdapterError::InvalidResponse)?;
        if left == 0 {
            // Even the TLS reader can ask for more input in the poll that finishes a head.
            // Returning an error now could poison an otherwise valid stream at exact equality.
            if matches!(self.phase, Phase::Head { .. }) {
                self.exhausted = true;
                return Ok(None);
            }
            return Err(AdapterError::InvalidResponse);
        }
        match (&self.phase, layer) {
            (Phase::Head { read }, Layer::Plaintext) => Ok((!*read).then_some(left.min(per_read))),
            (Phase::Body { read: true }, Layer::Plaintext) => Ok(None),
            _ => Ok(Some(left)),
        }
    }

    fn record(&mut self, layer: Layer, n: usize) -> AdapterResult<()> {
        let counter = self.counter(layer);
        counter.used = counter
            .used
            .checked_add(n)
            .filter(|&bytes| bytes <= counter.limit)
            .ok_or(AdapterError::InvalidResponse)?;
        if let Layer::Plaintext = layer {
            if let Phase::Head { read } | Phase::Body { read } = &mut self.phase {
                *read = true;
            }
            // The input buffer is nonempty. rustls reports an unauthenticated EOF as an
            // error, even when it first returns buffered data (RFC 8446 §6.1, RFC 5246 §7.2.1).
            self.clean_eof |= n == 0;
        }
        Ok(())
    }
}

impl Input {
    pub(super) fn new(limits: &Limits, grant: usize) -> AdapterResult<Arc<Self>> {
        let state = State {
            phase: Phase::Handshake,
            plain: Counter {
                used: 0,
                limit: limits.header_bytes(),
            },
            tls: Counter {
                used: 0,
                limit: limits
                    .tls_bytes(None)
                    .map_err(|_| AdapterError::PolicyDenied)?,
            },
            fields_left: limits.header_fields(),
            interim_left: limits.informational_responses(),
            refused: false,
            exhausted: false,
            clean_eof: false,
        };
        Ok(Arc::new(Self {
            limits: limits.clone(),
            grant,
            write_failed: AtomicBool::new(false),
            state: Mutex::new(state),
        }))
    }

    fn state(&self) -> AdapterResult<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| AdapterError::InvalidResponse)
    }

    pub(super) fn socket<S>(self: &Arc<Self>, io: S) -> Metered<S> {
        Metered {
            io,
            input: Arc::clone(self),
            layer: Layer::Socket,
        }
    }

    pub(super) fn plaintext<S>(self: &Arc<Self>, io: S) -> Metered<S> {
        Metered {
            io,
            input: Arc::clone(self),
            layer: Layer::Plaintext,
        }
    }

    /// The response future has already been polled. A blocked read now means the decoder
    /// actually needed more credit to complete the head.
    pub(super) fn turn(&self) -> AdapterResult<()> {
        let mut state = self.state()?;
        if state.exhausted || state.refused || matches!(state.phase, Phase::Body { .. }) {
            return Err(AdapterError::InvalidResponse);
        }
        state.phase = Phase::Head { read: false };
        Ok(())
    }

    pub(super) fn interim(&self, version: Version, fields: &HeaderMap) {
        let Ok(mut state) = self.state() else {
            // A poisoned lock also fails the mandatory check before exposing the final head.
            return;
        };
        // RFC 9110 §§7.8, 8.6 and 15.2, RFC 9112 §§6.1 and 6.3. Never retain field values.
        let counts = state
            .interim_left
            .checked_sub(1)
            .zip(state.fields_left.checked_sub(fields.len()));
        if let Some((responses, remaining)) = counts
            && version == Version::HTTP_11
            && !fields.contains_key(header::CONTENT_LENGTH)
            && !fields.contains_key(header::TRANSFER_ENCODING)
            && !fields.contains_key(header::TRAILER)
            && !fields.contains_key(header::UPGRADE)
            && !fields.get_all(header::CONNECTION).iter().any(|value| {
                value
                    .as_bytes()
                    .split(|b| *b == b',')
                    .any(|token| ows(token).eq_ignore_ascii_case(b"upgrade"))
            })
        {
            state.interim_left = responses;
            state.fields_left = remaining;
        } else {
            // Hyper can invoke this callback again before returning to the driver.
            state.refused = true;
        }
    }

    pub(super) fn final_head(&self, fields: usize) -> AdapterResult<()> {
        let state = self.state()?;
        if state.refused || fields > state.fields_left {
            return Err(AdapterError::InvalidResponse);
        }
        Ok(())
    }

    pub(super) fn resume(&self, grant: usize) -> AdapterResult<()> {
        let mut state = self.state()?;
        if grant == 0
            || grant > self.grant
            || !matches!(state.phase, Phase::Head { .. })
            || state.refused
        {
            return Err(AdapterError::PolicyDenied);
        }
        // Design §4.3. Raise both ceilings exactly once. Preserve all handshake and read-ahead bytes.
        state.plain.limit = self
            .limits
            .plaintext_bytes(Some(grant))
            .map_err(|_| AdapterError::PolicyDenied)?;
        state.tls.limit = self
            .limits
            .tls_bytes(Some(grant))
            .map_err(|_| AdapterError::PolicyDenied)?;
        state.phase = Phase::Body { read: false };
        Ok(())
    }

    pub(super) fn body_turn(&self) -> AdapterResult<()> {
        let mut state = self.state()?;
        let Phase::Body { read } = &mut state.phase else {
            return Err(AdapterError::PolicyDenied);
        };
        *read = false;
        Ok(())
    }

    pub(super) fn write_failed(&self) -> bool {
        self.write_failed.load(Ordering::Relaxed)
    }

    pub(super) fn clean_eof(&self) -> AdapterResult<bool> {
        Ok(self.state()?.clean_eof)
    }
}

/// Wrap TCP before TLS and wrap the decrypted stream immediately before Hyper.
pub(super) struct Metered<S> {
    io: S,
    input: Arc<Input>,
    layer: Layer,
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let allowance = this
            .input
            .state()
            .and_then(|mut state| {
                state.allowance(this.layer, this.input.limits.pre_ack_read_bytes())
            })
            .map_err(io::Error::other)?;
        let Some(allowance) = allowance else {
            // Only the owner can issue another turn, after checking the response future.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        let len = allowance.min(dst.remaining());
        let mut bounded = ReadBuf::new(dst.initialize_unfilled_to(len));
        ready!(Pin::new(&mut this.io).poll_read(cx, &mut bounded))?;
        let n = bounded.filled().len();
        this.input
            .state()
            .and_then(|mut state| state.record(this.layer, n))
            .map_err(io::Error::other)?;
        dst.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_write(cx, bytes);
        if matches!(result, Poll::Ready(Err(_)))
            || (!bytes.is_empty() && matches!(result, Poll::Ready(Ok(0))))
        {
            this.input.write_failed.store(true, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            this.input.write_failed.store(true, Ordering::Relaxed);
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
