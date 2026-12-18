//! An independent loopback HTTPS peer for repeatable client tests.
//!
//! [`MockServer`] generates a private test identity, accepts scripted [`Step`] values and
//! exposes a bounded [`Journal`] of counts. The controller is synchronous. Keep blocking waits
//! off the executor that drives the client. Never use live credentials.
//!
//! A script supplies raw responses, including deliberately invalid framing. The server checks
//! request bytes independently and counts requested synthetic effects. It implements no CA logic.

mod server;

pub use server::{Alpn, Barrier, Event, Journal, MockError, MockServer, Outcome, Step, TlsVersion};
