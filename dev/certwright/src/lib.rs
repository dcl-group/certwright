//! An asynchronous ACME client for DNS identifiers.
//!
//! [`Client::directory`] performs one unsigned discovery using a caller-supplied [`Transport`],
//! [`Observer`] and [`Clock`]. It never follows a redirect, registers an account or orders a
//! certificate. Start with a checked [`DirectoryUrl`], [`Scope`], [`RoutingPolicy`] and [`Limits`].
//!
//! Keep a separate client for each configuration. Inspect [`Evidence`] on success and failure.
//! An acknowledged hold survives an invalid body in the caller's journal. [`VolatileObserver`]
//! offers in-process accounting only. For recovery across exits, supply a durable observer.
//!
//! The API is under development. All network and persistence capabilities are explicit.

mod client;
mod clock;
mod core_types;
mod evidence;
mod exchange;
mod identity;
mod protocol;
mod routing;
mod transport;

pub use client::{Client, DirectorySnapshot};
pub use clock::{CancelSignal, Clock, Deadline, DeadlineError, NeverCancel};
pub use core_types::*;
pub use evidence::*;
pub use exchange::*;
pub use identity::*;
pub use protocol::*;
pub use routing::*;
pub use transport::{
    BodyBytes, BodyLimits, Dispatched, Receipt, ReceiptMetadata, Received, RefusalReceipt,
    Transport,
};
