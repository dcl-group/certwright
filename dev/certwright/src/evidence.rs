//! Observations are descriptive. No value returned here grants authority to send.

use std::{error::Error, fmt, sync::Arc, time::Duration};

use crate::{
    AttemptId, AttemptOrigin, CancelSignal, Certainty, CorrelationToken, Deadline, FailureKind,
    FinalizeRetry, JournalId, Method, OperationId, OperatorAction, PinId, Plan, Problem,
    ProvisionalAccountLocation, Purpose, Receipt, RegistryId, ReleaseKind, Scope, Stage, Target,
};

/// Caller-owned intent and scheduling policy, checked before each operation.
///
/// Issue the deadline from the same client. Supply a unique operation ID and a shared
/// cancellation signal for work that must stop together. Never persist a monotonic deadline.
pub struct OperationContext<'a> {
    /// The exact provider, generation and directory allowed to service this intent.
    pub scope: &'a Scope,
    /// The caller's unique identifier for this intent across attempts.
    pub operation: OperationId,
    /// Opaque value for a protected caller log or journal.
    pub correlation: &'a CorrelationToken,
    /// Absolute deadline in this client's monotonic clock domain.
    pub deadline: Deadline,
    /// Cooperative stop signal for all work except active commits.
    pub cancellation: &'a dyn CancelSignal,
    /// Maximum total dispatches for this operation. Must be positive.
    pub attempt_limit: u32,
    /// Independent, positive timeout for each observer commit, at most `u32::MAX` seconds.
    pub commit_timeout: Duration,
}

impl OperationContext<'_> {
    pub(crate) fn local_failure(&self, kind: FailureKind, effect: Certainty) -> Failure {
        let mut failure = Evidence::local(self).failure(kind);
        failure.effect = effect;
        failure
    }
}

impl fmt::Debug for OperationContext<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("OperationContext").finish_non_exhaustive()
    }
}

/// A definitive refusal of one signed attempt, independent of any later attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Rejection {
    /// HTTP 400 with a unique, matching top-level badNonce problem (RFC 8555 §6.5).
    BadNonce,
    /// HTTP 403 with a matching top-level userActionRequired problem (RFC 8555 §7.3.3).
    UserActionRequired,
    /// HTTP 403 with a matching orderNotReady on finalize (RFC 8555 §7.4).
    OrderNotReady,
    /// HTTP 400 with a matching badCSR on finalize (RFC 8555 §7.4, design §7.4).
    BadCsr,
    /// HTTP 400 alreadyRevoked for this certificate (RFC 8555 §7.6, design §9.3).
    AlreadyRevoked,
    /// HTTP 400 badRevocationReason on a revocation attempt (RFC 8555 §7.6).
    BadRevocationReason,
    /// A replacement request was refused with HTTP 409 alreadyReplaced (RFC 9773 §5).
    AlreadyReplaced,
    /// The replacement order was refused with HTTP 400 malformed (RFC 8555 §6.7).
    /// The refusal does not establish which request field the issuer rejected.
    MalformedOrder,
    /// HTTP 400 invalidProfile on a profiled creation or finalization (Profiles draft 03 §4).
    /// The issuer declined the profile. Never drop it or switch profiles automatically.
    InvalidProfile,
}

impl Rejection {
    // ACME Profiles draft 03 §§4 and 6.3. As a local policy require a single,
    // unambiguous HTTP 400 problem and an actual profile on this exact operation.
    pub(crate) fn for_profile(plan: &Plan, status: u16, problem: &Problem) -> Option<Self> {
        if status != 400
            || !problem.status_matches(status)
            || problem.problem_type() != "urn:ietf:params:acme:error:invalidProfile"
            || !problem.subproblems().is_empty()
        {
            return None;
        }
        let selected = match plan.issuance()? {
            crate::Issuance::Create(input) => input.profile().is_some(),
            crate::Issuance::Finalize { order, .. } => {
                order.observation().details().selected_profile().is_some()
            }
            _ => false,
        };
        selected.then_some(Self::InvalidProfile)
    }

    // RFC 9773 §§5 and 7.4, RFC 8555 §6.7 and design §9.2. Only explicit replacement
    // requests qualify. Neither reason authorizes an automatic fallback order.
    pub(crate) fn for_replacement(status: u16, problem: &Problem) -> Option<Self> {
        if !problem.status_matches(status) {
            return None;
        }
        match (status, problem.problem_type()) {
            (409, "urn:ietf:params:acme:error:alreadyReplaced") => Some(Self::AlreadyReplaced),
            (400, "urn:ietf:params:acme:error:malformed") => Some(Self::MalformedOrder),
            _ => None,
        }
    }

    // RFC 8555 §§6.5 and 7.4. A nested type, different status or different operation
    // must not close an uncertain submission or release its reservation.
    pub(crate) fn for_problem(purpose: Purpose, status: u16, problem: &Problem) -> Option<Self> {
        if !problem.status_matches(status) {
            return None;
        }
        match (purpose, status, problem.problem_type()) {
            (_, 400, "urn:ietf:params:acme:error:badNonce") => Some(Self::BadNonce),
            (Purpose::Finalize, 403, "urn:ietf:params:acme:error:orderNotReady") => {
                Some(Self::OrderNotReady)
            }
            (Purpose::Finalize, 400, "urn:ietf:params:acme:error:badCSR") => Some(Self::BadCsr),
            // RFC 8555 §7.6. Local policy (design §9.3) requires the example's HTTP 400.
            (Purpose::RevokeCert, 400, "urn:ietf:params:acme:error:alreadyRevoked") => {
                Some(Self::AlreadyRevoked)
            }
            (Purpose::RevokeCert, 400, "urn:ietf:params:acme:error:badRevocationReason") => {
                Some(Self::BadRevocationReason)
            }
            _ => None,
        }
    }
}

/// Proven disposition of a reserved finalization successor (design §10.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RetryHandoff {
    /// The named successor now has its own admission and independent fence.
    Admitted(AttemptId),
    /// The observer explicitly canceled the unused reservation.
    Closed,
}

/// A refusal validated by this process and the status of the observer transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RejectionEvidence {
    /// What the verified response established.
    pub reason: Rejection,
    /// True only after the observer confirmed this refusal independently of settlement.
    pub acknowledged: bool,
}

/// A key-role reservation and its last known disposition. Never a release proof.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PinEvidence {
    /// Registry associated with the journal allocation before reservation.
    pub registry: RegistryId,
    /// Acknowledged pin ID, if any. An absent acknowledgment can conceal a reservation.
    pub id: Option<PinId>,
    /// Proof kind accepted by the registry. None requires reconciliation before reuse.
    pub released: Option<ReleaseKind>,
}

/// Whether this attempt could have started writing its HTTP request.
///
/// This describes one exchange, including a nonce or retry child. It says nothing about
/// DNS, TCP or TLS traffic. It never refunds a dispatch or authorizes another request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpWrite {
    /// There was no transport handoff, the operation was TLS-only, or the bundled HTTPS
    /// connector stopped before the request could reach its HTTP driver.
    NotStarted,
    /// A write was possible, including when a response was received. This also covers
    /// any handoff to a custom transport, even one forwarding to the bundled connector.
    Possible,
}

/// The furthest facts established for one allocated exchange.
///
/// Commit flags record acknowledged outcomes. A missing acknowledgment may mean the underlying
/// transaction committed and its reply was lost. Reconcile such a record with its issuing journal.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AttemptSummary {
    /// Unique within the named journal.
    pub id: AttemptId,
    /// The parent of an auxiliary exchange, if any.
    pub parent: Option<AttemptId>,
    /// Definitively rejected predecessor of a signed retry, never a nonce parent.
    pub retry_of: Option<AttemptId>,
    /// Actual HTTP method or [TLS-only operation](Method::TlsProbe).
    pub method: Method,
    /// Key reservation evidence on registration and finalization attempts only.
    pub pin: Option<PinEvidence>,
    /// Resource class for the attempt.
    pub purpose: Purpose,
    /// Furthest established observation.
    pub stage: Stage,
    pub(crate) http_write: HttpWrite,
    /// The authenticated TLS selection for this attempt, even if HTTP later failed.
    /// Absent before a completed handshake or when a custom adapter did not report it.
    pub tls: Option<crate::NegotiatedTls>,
    /// Reliable final response status, if available.
    pub status: Option<u16>,
    /// Bounded header evidence even when a later step failed.
    pub metadata: Option<Receipt>,
    /// Complete, validated ACME problem for this attempt only. All remote text is untrusted.
    /// This stays with a nonce child or a rejected predecessor even when another attempt
    /// determines the result. Inspect the status and operation before acting on it.
    pub problem: Option<Arc<Problem>>,
    /// Effect on the intended mutation. Always [`Certainty::NotApplicable`] on a directory read.
    pub effect: Certainty,
    /// A definitive refusal, including on loss of its journal acknowledgment.
    pub rejection: Option<RejectionEvidence>,
    /// Requested successor reservation at settlement. A missing acknowledgment still
    /// requires the caller to reconcile the predecessor and any assigned successor.
    pub finalize_retry: FinalizeRetry,
    /// An acknowledged transfer or closure. Absence after Reserve requires reconciliation.
    pub retry_handoff: Option<RetryHandoff>,
    /// Checked account status on this attempt, including a terminal status that prevented
    /// confirmation or revocation access. Commit it with the original account binding at
    /// settlement. An absent status cannot clear an earlier restriction. This observation
    /// alone grants no permission, even when the value is [valid](crate::AccountStatus::Valid).
    pub account_status: Option<Arc<crate::AccountStatus>>,
    /// Resource-specific evidence for settlement and reconciliation, even when delivery stops.
    pub issuance: crate::IssuanceEvidence,
    /// Verified operator request from this signed attempt, including an incomplete challenge.
    pub operator_action: Option<OperatorAction>,
    /// The observer acknowledged the accepted or refused head.
    pub headers_recorded: bool,
    /// The observer acknowledged a top-level rate limit discovered in the body.
    pub body_limit_recorded: bool,
    /// The observer acknowledged final usage for a recorded dispatch.
    pub settled: bool,
    /// Acknowledged allowance for this dispatch, including zero on HEAD and TLS probes.
    /// Reconcile an absent acknowledgment before spending the credit elsewhere.
    pub body_grant: Option<usize>,
    /// Bytes in a complete application body. Zero after acknowledging an accepted
    /// bodyless head, even for an unexpected status. Unknown on a partial or failed read.
    pub body_bytes: Option<usize>,
}

impl AttemptSummary {
    /// Whether the observer acknowledged an attempt debit. A lost acknowledgment still
    /// requires reconciliation, even when this returns false.
    #[must_use]
    pub fn dispatched(&self) -> bool {
        self.stage == Stage::Dispatched || self.handed_off()
    }

    /// Whether the client handed the request to the transport. This remains true if
    /// the connector later proves that [HTTP never started](Self::http_write).
    #[must_use]
    pub fn handed_off(&self) -> bool {
        matches!(
            self.stage,
            Stage::TlsProbe
                | Stage::PossibleWrite
                | Stage::Headers
                | Stage::BodyComplete
                | Stage::Validated
        )
    }

    /// The HTTP write boundary for this attempt, independent of [handoff](Self::handed_off).
    ///
    /// The bundled connector can establish [`HttpWrite::NotStarted`] even after a successful
    /// TLS handshake. Missing TLS or response metadata alone never establishes this fact.
    /// For hold recovery, persist [`crate::Settlement::may_have_lost_hold`] with the settlement.
    /// A missing settlement requires reconciliation. Never use this observation to retry a
    /// mutation, release a pin or clear an existing hold.
    #[must_use]
    pub const fn http_write(&self) -> HttpWrite {
        self.http_write
    }

    // RFC 8555 §§7.3 and 7.3.1. A lookup requires 200. Only a pinned registration
    // can also contribute a 201. This is comparison evidence before any body read.
    pub(crate) fn account_location(&self) -> Option<(&Scope, &Target)> {
        let Some(Receipt::Headers(head)) = &self.metadata else {
            return None;
        };
        if self.parent.is_none()
            && self.purpose == Purpose::NewAccount
            && self.method == Method::Post
            && (head.status() == 200 || (head.status() == 201 && self.pin.is_some()))
        {
            Some((head.scope(), head.info().location_target()?))
        } else {
            None
        }
    }

    // Design §6.2. A checked 200 Location on a KID operation can contradict
    // the known binding. It must never become a provisional JWK result.
    pub(crate) fn account_comparison(&self) -> Option<&Target> {
        if self.purpose == Purpose::NewAccount {
            return self.account_location().map(|(_, url)| url);
        }
        let Some(Receipt::Headers(head)) = &self.metadata else {
            return None;
        };
        if self.method == Method::Post
            && self.parent.is_none()
            && matches!(
                self.purpose,
                Purpose::ReadAccount | Purpose::ReadAccountForRevocation | Purpose::UpdateContacts
            )
            && head.status() == 200
        {
            head.info().location_target()
        } else {
            None
        }
    }

    pub(crate) fn allocated(plan: &Plan, effect: Certainty) -> Self {
        let (parent, retry_of) = match plan.origin() {
            AttemptOrigin::Initial => (None, None),
            AttemptOrigin::NonceFor(parent) => (Some(parent), None),
            AttemptOrigin::RetryOf(previous) => (None, Some(previous)),
        };
        Self {
            id: plan.attempt(),
            parent,
            retry_of,
            method: plan.method(),
            purpose: plan.purpose(),
            pin: plan.binding().map(|binding| PinEvidence {
                registry: binding.intent().registry(),
                id: None,
                released: None,
            }),
            stage: Stage::Allocated,
            http_write: HttpWrite::NotStarted,
            tls: None,
            status: None,
            metadata: None,
            problem: None,
            effect,
            rejection: None,
            finalize_retry: FinalizeRetry::NoReservation,
            retry_handoff: None,
            account_status: None,
            issuance: crate::IssuanceEvidence::default(),
            operator_action: None,
            headers_recorded: false,
            body_limit_recorded: false,
            settled: false,
            body_grant: None,
            body_bytes: None,
        }
    }
}

/// Evidence for the complete operation, including local failures without an HTTP attempt.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Evidence {
    /// The caller's intent.
    pub operation: OperationId,
    /// Issuing journal, present after allocation.
    pub journal: Option<JournalId>,
    /// Correlation value, redacted in diagnostics.
    pub correlation: CorrelationToken,
    /// The caller's signal was set when the outcome was formed. An uncertain journal
    /// acknowledgment still takes precedence over cancellation in the failure kind.
    pub cancellation_requested: bool,
    /// Identifier of the exchange responsible for the outcome.
    pub decisive: Option<AttemptId>,
    /// Comparison-only Location if an account result could not be delivered. A nonce
    /// child, redirect, error response or refused head can never supply this evidence.
    pub provisional_account: Option<ProvisionalAccountLocation>,
    /// Original order Location for a separate, approved read. A confirmed conflict
    /// revokes this authority even if a copy of the receipt still names the target.
    pub provisional_order: Option<crate::OrderReference>,
    /// Preserve a conflict independently of any later observer, registry or stop error.
    pub binding_conflict: Option<crate::BindingConflict>,
    /// Attempts in allocation order. An empty list means no allocation was acknowledged.
    pub attempts: Vec<AttemptSummary>,
}

impl Evidence {
    pub(crate) fn local(op: &OperationContext<'_>) -> Self {
        Self {
            operation: op.operation,
            journal: None,
            correlation: op.correlation.clone(),
            cancellation_requested: op.cancellation.is_cancelled(),
            decisive: None,
            provisional_account: None,
            provisional_order: None,
            binding_conflict: None,
            attempts: Vec::new(),
        }
    }

    pub(crate) fn sample_stop(&mut self, op: &OperationContext<'_>) {
        self.cancellation_requested |= op.cancellation.is_cancelled();
    }

    /// The decisive observation, even if an auxiliary operation was allocated later.
    #[must_use]
    pub fn decisive_attempt(&self) -> Option<&AttemptSummary> {
        let id = self.decisive?;
        self.attempts.iter().find(|attempt| attempt.id == id)
    }

    /// Returns the decisive signed attempt's operator challenge. It grants no consent.
    /// Keep a complete challenge for explicit resolution on the client that observed it.
    #[must_use]
    pub fn operator_action(&self) -> Option<OperatorAction> {
        self.decisive_attempt()?.operator_action.clone()
    }

    pub(crate) fn failure(self, kind: FailureKind) -> Failure {
        let attempt = self.decisive_attempt();
        Failure {
            kind,
            stage: attempt.map_or(Stage::Local, |a| a.stage),
            effect: attempt.map_or(Certainty::NotApplicable, |a| a.effect),
            problem: attempt.and_then(|a| a.problem.clone()),
            evidence: Box::new(self),
        }
    }
}

/// An operation failure. Inspect stage and certainty independently of the failure category.
#[non_exhaustive]
pub struct Failure {
    /// Local classification for caller policy.
    pub kind: FailureKind,
    /// Last established stage of the decisive attempt.
    pub stage: Stage,
    /// Mutation certainty, independent of failure classification and HTTP status.
    pub effect: Certainty,
    /// Shared view of the decisive attempt's validated problem, if present. Its text is untrusted.
    /// Inspect [`AttemptSummary::problem`] for other attempts, including nonce acquisitions.
    pub problem: Option<Arc<Problem>>,
    /// The same operation and attempt evidence available on success.
    pub evidence: Box<Evidence>,
}

impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(out)
    }
}

impl fmt::Debug for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Failure")
            .field("kind", &self.kind)
            .field("stage", &self.stage)
            .field("effect", &self.effect)
            .finish_non_exhaustive()
    }
}

impl Error for Failure {}

/// An owned observation with its exchange history.
pub struct Observed<T> {
    /// Validated result of the operation.
    pub value: T,
    /// Evidence the caller can reconcile with the observer journal.
    pub evidence: Evidence,
}

impl<T> fmt::Debug for Observed<T> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Observed")
            .field("evidence", &self.evidence)
            .finish_non_exhaustive()
    }
}

/// Result of an ACME operation. Both branches retain evidence.
pub type Outcome<T> = Result<Observed<T>, Failure>;
