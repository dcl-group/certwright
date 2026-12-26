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
//! Enable the `https` feature for a bundled single-use HTTP/1.1 transport. Supply a bounded
//! resolver and explicit DER roots or a prepared rustls root store. Poll on a Tokio runtime
//! with time and I/O enabled. [`EitherTransport`] selects one of two adapters at construction.
//! [`TlsPolicy::PreferHybrid`] is the default. Choose [`TlsPolicy::RequireHybrid`] for
//! TLS 1.3 with X25519MLKEM768. Inspect [`AttemptSummary::tls`] for each actual selection.
//! With `https`, use `Client::probe_tls` to check a permitted route without sending HTTP.
//!
//! Attach a [`Crypto`] adapter once with [`Client::with_crypto`]. The optional `aws-lc-rs`
//! feature supplies local account signing, public key validation, SHA-256 and scoped HS256.
//! The caller owns key custody and all provisioning. No provider is installed globally.
//!
//! Use [`AccountIdentity`] with [`Client::lookup_account`] to locate an existing account.
//! Only [`Client::register_account`] requests registration. Supply [`TermsConsent`] for
//! advertised terms and an [`EabHandle`] when required. An explicit [`ContactUpdate`]
//! cannot grant agreement. Record the account URL and its role before the next use.
//!
//! After a lost registration, preserve [`Evidence::provisional_account`] for comparison.
//! A lookup miss cannot justify replay. Before using a stored [`AccountRecord`], check its
//! authenticity and freshness, then use [`Client::resume_account`] and [`Client::read_account`].
//!
//! Start an explicit order with [`Client::new_order`]. For a pending order, use
//! [`Client::read_authorization`] to obtain each required DNS-01 challenge and
//! [`Client::dns01`] to compute its TXT value.
//! The caller publishes and observes the value before [`Dns01Material::approve`] and
//! [`Client::acknowledge`]. Preserve both values for an apex and wildcard at the same owner.
//! Use [`Client::read_order`] to check progress after validation. If creation already returned
//! a current [ready order](OrderSnapshot::ready), no extra read is required. Submit the caller's
//! signed CSR with [`Client::finalize_csr`] only while the order remains eligible.
//! Use [`Client::inspect_authorization`] to diagnose a member of an invalid order. Its
//! [observation](AuthorizationObservation) carries no DNS-01 approval or validation token.
//! [`Client::download`] returns one unverified [`Primary`]. Select a [`PathRef`] from its
//! [paths](Primary::paths) for each explicit [`Client::download_alternate`] call. Check
//! identity and trust independently for every candidate.
//!
//! The optional `mtc` feature adds explicit profile and algorithm selection for
//! Merkle Tree Certificates, extended PEM, optional path polling and restart records.
//! Use `Client::with_mtc` and `OrderInput::with_mtc` together for creation. The caller
//! verifies proofs, log consistency and trust before comparing issuance identities.
//!
//! Use a [`Predecessor`] from the protected issuance record to authorize a
//! [`Client::renewal_info`] GET or [`OrderInput::replacing`]. The caller owns scheduling
//! and withdraws the approval when the certificate has been replaced.
//!
//! Authenticate the original [`IssuanceRecord`] before [`Client::revoke`]. Use
//! [`Confirmed::as_revocation_only`] for an active account. A retired issuer requires a
//! separate [`Client::read_account_for_revocation`] for that exact issuance.
//!
//! Use [`Failure::creation_action`] after a failed creation. A listed [`CandidateEvidence`]
//! never grants order authority. [`OrderRecord`], [`ListCursorRecord`] and [`CollectionRecord`]
//! require authenticated inputs and an independent durable journal across restarts.
//!
//! The API is under development. All network and persistence capabilities are explicit.

mod account;
mod approval;
mod ari;
mod certificate;
mod client;
mod clock;
mod contacts;
mod core_types;
mod crypto;
mod csr;
mod evidence;
mod exchange;
#[cfg(feature = "https")]
mod https;
mod identity;
mod jose;
mod listing;
mod names;
mod nonce;
mod order;
mod protocol;
mod registry;
mod renewal;
mod resume;
mod routing;
mod tls;
mod transport;
mod validation;

pub use account::*;
pub use approval::{OperatorAction, ProfileSelection, TermsConsent};
pub use ari::{AriIdentifier, AriInputError, RenewalInfo};
#[cfg(feature = "mtc")]
pub use certificate::properties::*;
pub use certificate::{Alternate, CollectionBudget, Download, Formats, PathRef, Primary};
#[cfg(feature = "mtc")]
pub use certificate::{
    MtcIdentity, MtcPath, MtcProof, MtcVerification, PendingDownload, PollApproval, PollSchedule,
};
pub use client::{Client, DirectorySnapshot};
pub use clock::{CancelSignal, Clock, Deadline, DeadlineError, NeverCancel};
pub use contacts::{ContactError, ContactUpdate, Contacts, ObservedContacts};
pub use core_types::*;
pub use crypto::*;
pub use csr::{CheckedCsr, CsrError};
pub use evidence::*;
pub use exchange::*;
#[cfg(feature = "https")]
pub use https::{HttpsBody, HttpsError, HttpsTransport, TokioClock};
pub use identity::*;
pub use listing::*;
pub use names::{DnsName, DnsNameError, DnsNames};
pub use nonce::NonceStatus;
pub use order::*;
pub use protocol::*;
pub use registry::*;
pub use renewal::{EligiblePredecessor, Predecessor};
pub use resume::*;
pub use routing::*;
pub use tls::{NegotiatedTls, TlsGroup, TlsPolicy, TlsVersion};
pub use transport::{
    BodyBytes, BodyLimits, Dispatched, EitherBody, EitherTransport, Receipt, ReceiptMetadata,
    Received, RefusalReceipt, Transport,
};
pub use validation::*;
