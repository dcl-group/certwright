//! An authenticated order listing is evidence for investigation only (RFC 8555 §7.1.2.1).
//! The caller owns correlation to a missing order. Nothing here creates issuance authority.

use std::{sync::Arc, time::SystemTime};

use crate::{
    AccountReference, Crypto, Digest, DnsNames, FailureKind, Limits, ObservationId, OperationId,
    OrderDetails, Problem, RecordId, Target, order::same_account,
};

mod operations;

macro_rules! redacted {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

/// An accounted search for one original intent (design §10.4). Multiple pages, inspections
/// and nonce requests all consume one shared HTTP budget, independent of operation credit.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ListingBudget {
    search: RecordId,
    intent: OperationId,
    expires: SystemTime,
    attempts: u32,
    pages: usize,
    candidates: usize,
}

redacted!(ListingBudget);

impl ListingBudget {
    /// Grant a finite investigation. Use the original creation operation as the intent.
    /// The caller authenticates these values and retains all charges for this search ID.
    ///
    /// # Errors
    ///
    /// Rejects zero attempt credit. The current policy and time are checked before use.
    pub fn new(
        search: RecordId,
        intent: OperationId,
        expires: SystemTime,
        attempt_limit: u32,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        if attempt_limit == 0 {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self {
            search,
            intent,
            expires,
            attempts: attempt_limit,
            pages: limits.listing_pages(),
            candidates: limits.listing_candidates(),
        })
    }

    /// Stable cursor and ledger ID. A new operation does not replenish it.
    #[must_use]
    pub const fn search(&self) -> RecordId {
        self.search
    }

    /// Caller-authenticated intent under investigation. It never appears on the wire.
    #[must_use]
    pub const fn intent(&self) -> OperationId {
        self.intent
    }

    /// Original absolute UTC cutoff.
    #[must_use]
    pub const fn expires(&self) -> SystemTime {
        self.expires
    }

    /// Original total HTTP allowance.
    #[must_use]
    pub const fn attempt_limit(&self) -> u32 {
        self.attempts
    }

    /// Original allowance for distinct visited page URLs.
    #[must_use]
    pub const fn page_limit(&self) -> usize {
        self.pages
    }

    /// Original allowance for distinct listed URLs across all pages.
    #[must_use]
    pub const fn candidate_limit(&self) -> usize {
        self.candidates
    }

    pub(crate) fn check(&self, limits: &Limits) -> Result<(), FailureKind> {
        if self.pages > limits.listing_pages() || self.candidates > limits.listing_candidates() {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }
}

pub(crate) fn digest(crypto: &impl Crypto, target: &Target) -> Result<Digest, FailureKind> {
    crypto
        .sha256(target.as_str().as_bytes())
        .map_err(|_| FailureKind::Crypto)
}

/// Immutable pagination state. Keep the two digest sets confidential and authenticate
/// them together with the original budget and exact next URL.
#[derive(Clone)]
pub struct ListCursor(pub(crate) Arc<History>);

redacted!(ListCursor);

pub(crate) struct History {
    pub(crate) account: AccountReference,
    pub(crate) root: Target,
    pub(crate) budget: ListingBudget,
    pub(crate) pages: Vec<Digest>,
    pub(crate) candidates: Vec<Digest>,
    pub(crate) next: Option<Target>,
    pub(crate) incomplete: bool,
}

impl ListCursor {
    /// Account binding at the start of the search.
    #[must_use]
    pub fn account(&self) -> &AccountReference {
        &self.0.account
    }

    /// The checked orders endpoint from the account.
    #[must_use]
    pub fn root(&self) -> &Target {
        &self.0.root
    }

    /// Original search grant.
    #[must_use]
    pub fn budget(&self) -> &ListingBudget {
        &self.0.budget
    }

    /// The next approved URL, if advertised. Calling the client still requires credit.
    #[must_use]
    pub fn next(&self) -> Option<&Target> {
        self.0.next.as_ref()
    }

    /// The observed sequence has an outstanding continuation or an explicit local gap.
    /// Even a final page cannot establish whether a missing order was ever created.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.0.incomplete
    }

    /// SHA-256 of exact visited page URLs, in traversal order.
    #[must_use]
    pub fn pages(&self) -> &[Digest] {
        &self.0.pages
    }

    /// SHA-256 of distinct candidate URLs, in order of discovery.
    #[must_use]
    pub fn candidates(&self) -> &[Digest] {
        &self.0.candidates
    }

    /// Distinct page credits left after the last checked page.
    #[must_use]
    pub fn pages_left(&self) -> usize {
        self.budget()
            .page_limit()
            .saturating_sub(self.pages().len())
    }

    /// Distinct candidate credits left after the last checked page.
    #[must_use]
    pub fn candidates_left(&self) -> usize {
        self.budget()
            .candidate_limit()
            .saturating_sub(self.candidates().len())
    }

    pub(crate) fn same_state(&self, other: &Self) -> bool {
        same_account(self.account(), other.account())
            && self.root() == other.root()
            && self.budget() == other.budget()
            && self.next() == other.next()
            && self.incomplete() == other.incomplete()
            && self.pages() == other.pages()
            && self.candidates() == other.candidates()
    }
}

/// One page request. The observer compares the complete cursor before it can record dispatch.
#[derive(Clone)]
pub struct PageRequest {
    before: ListCursor,
    url: Target,
}

redacted!(PageRequest);

impl PageRequest {
    /// Expected prior state, including the initial empty history for the first page.
    #[must_use]
    pub const fn before(&self) -> &ListCursor {
        &self.before
    }

    /// Exact URL for this signed page read.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }
}

/// One read-only listed URL. It supplies no challenge, CSR or certificate reference.
#[derive(Clone)]
pub struct ListedCandidate {
    pub(crate) source: ListCursor,
    pub(crate) url: Target,
    pub(crate) digest: Digest,
}

redacted!(ListedCandidate);

impl ListedCandidate {
    /// The cursor proving inclusion in this authenticated search.
    #[must_use]
    pub const fn source(&self) -> &ListCursor {
        &self.source
    }

    /// Candidate URL for explicit, protected comparison.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// Digest for the investigation record. A digest alone cannot authorize a target.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }
}

/// One complete page and the state to commit with its observation.
#[derive(Clone)]
pub struct OrderPage {
    cursor: ListCursor,
    candidates: Arc<[ListedCandidate]>,
    observed_by: ObservationId,
    observed_at: SystemTime,
}

redacted!(OrderPage);

impl OrderPage {
    /// Checked cursor after this page, including a final empty page.
    #[must_use]
    pub const fn cursor(&self) -> &ListCursor {
        &self.cursor
    }

    /// One handle per distinct URL on this page. Repetitions across pages cost one slot.
    #[must_use]
    pub fn candidates(&self) -> &[ListedCandidate] {
        &self.candidates
    }

    /// Observation to join to the search ledger.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.observed_by
    }

    /// UTC at receipt of the page head.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }
}

/// Read-only comparison evidence. No status, name match or timestamp permits adoption.
#[derive(Clone)]
pub struct CandidateEvidence {
    candidate: ListedCandidate,
    observed_by: ObservationId,
    observed_at: SystemTime,
    identifiers: DnsNames,
    details: Arc<OrderDetails>,
    replaces: Option<String>,
    error: Option<Arc<Problem>>,
}

redacted!(CandidateEvidence);

impl CandidateEvidence {
    /// Source and listing membership.
    #[must_use]
    pub const fn candidate(&self) -> &ListedCandidate {
        &self.candidate
    }

    /// The successful candidate read.
    #[must_use]
    pub const fn observed_by(&self) -> ObservationId {
        self.observed_by
    }

    /// UTC at receipt, distinct from any order validity times.
    #[must_use]
    pub const fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Checked DNS set for comparison with the original request.
    #[must_use]
    pub const fn identifiers(&self) -> &DnsNames {
        &self.identifiers
    }

    /// Observed fields only. Even a ready observation cannot yield a submission handle.
    #[must_use]
    pub fn details(&self) -> &OrderDetails {
        &self.details
    }

    /// An inert replacement echo, retained only for comparison.
    #[must_use]
    pub fn replaces(&self) -> Option<&str> {
        self.replaces.as_deref()
    }

    /// Inert problem from the listed order.
    #[must_use]
    pub fn error(&self) -> Option<&Problem> {
        self.error.as_deref()
    }
}
