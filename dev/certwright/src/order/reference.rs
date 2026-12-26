//! Creation coordinates survive a failed delivery. No issuer supplies local attempt identity.

use std::{sync::Arc, time::SystemTime};

use crate::{
    AccountReference, AttemptId, Certainty, DnsNames, EligiblePredecessor, Failure, FailureKind,
    JournalId, Limits, OperationId, Predecessor, ProfileSelection, Purpose, RoutingPolicy, Target,
    protocol::valid_profile_name,
};

/// An attempt in its original journal. Preserve both fields across restarts.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ObservationId {
    journal: JournalId,
    attempt: AttemptId,
}

redacted!(ObservationId);

impl ObservationId {
    /// Pairs independently checked identifiers. The caller authenticates their association.
    #[must_use]
    pub const fn new(journal: JournalId, attempt: AttemptId) -> Self {
        Self { journal, attempt }
    }

    /// The stable observer namespace.
    #[must_use]
    pub const fn journal(self) -> JournalId {
        self.journal
    }

    /// The individual attempt within that namespace.
    #[must_use]
    pub const fn attempt(self) -> AttemptId {
        self.attempt
    }
}

/// A proposed new order for a validated DNS set (RFC 8555 §7.4).
/// The caller approves each new intent and supplies a fresh operation ID.
#[derive(Clone)]
pub struct OrderInput {
    names: DnsNames,
    profile: Option<ProfileSelection>,
    replacement: Option<EligiblePredecessor>,
    #[cfg(feature = "mtc")]
    mtc: Option<crate::MtcCapability>,
}

redacted!(OrderInput);

impl OrderInput {
    /// Leaves the profile to the issuer. No replacement or validity period is requested.
    #[must_use]
    pub const fn new(names: DnsNames) -> Self {
        Self {
            names,
            profile: None,
            replacement: None,
            #[cfg(feature = "mtc")]
            mtc: None,
        }
    }

    /// Requests the exact name from one directory publication (ACME Profiles draft 03 §4).
    #[must_use]
    pub fn with_profile(mut self, selection: ProfileSelection) -> Self {
        self.profile = Some(selection);
        self
    }

    /// Select MTC for this order only (MTC draft 09 §9.2, ACME Profiles draft 03 §4).
    /// Also enable the same capability on [the client](crate::Client::with_mtc).
    /// No default profile, alternative format or replacement is substituted on failure.
    ///
    /// # Errors
    ///
    /// Rejects a prior selection, replacement, different scope or different profile.
    /// Creation checks the current advertisement and configuration again.
    #[cfg(feature = "mtc")]
    pub fn with_mtc(
        mut self,
        profile: ProfileSelection,
        capability: &crate::MtcCapability,
    ) -> Result<Self, FailureKind> {
        if self.profile.is_some()
            || self.replacement.is_some()
            || profile.scope() != capability.scope()
            || profile.name() != capability.profile()
        {
            return Err(FailureKind::BindingMismatch);
        }
        self.profile = Some(profile);
        self.mtc = Some(capability.clone());
        Ok(self)
    }

    /// The reviewed MTC settings supplied explicitly for this creation, if any.
    #[cfg(feature = "mtc")]
    #[must_use]
    pub const fn mtc(&self) -> Option<&crate::MtcCapability> {
        self.mtc.as_ref()
    }

    pub(crate) fn matches_intent(&self, intent: &OrderIntent) -> bool {
        #[cfg(feature = "mtc")]
        if self.mtc() != intent.mtc() {
            return false;
        }
        self.names() == intent.names()
            && self.profile().map(ProfileSelection::name) == intent.requested_profile()
            && intent.same_predecessor(self.predecessor().map(EligiblePredecessor::certificate))
    }

    /// Explicitly request a replacement under RFC 9773 §5.
    ///
    /// The client rechecks the issuing account, directory, DNS overlap and eligibility before
    /// sending. It never removes the hint on a failed or uncertain creation.
    #[must_use]
    pub fn replacing(mut self, predecessor: &EligiblePredecessor) -> Self {
        self.replacement = Some(predecessor.clone());
        self
    }

    /// The approved predecessor, if the caller requested a replacement.
    #[must_use]
    pub const fn predecessor(&self) -> Option<&EligiblePredecessor> {
        self.replacement.as_ref()
    }

    /// The original normalized request set in the caller's order.
    #[must_use]
    pub const fn names(&self) -> &DnsNames {
        &self.names
    }

    /// The explicit profile selection, if any.
    #[must_use]
    pub const fn profile(&self) -> Option<&ProfileSelection> {
        self.profile.as_ref()
    }
}

/// Independently authenticated original intent and the attempt that may have created an order.
///
/// This record contains no current permission. Keep the original account, requested set, profile
/// and exact creation attempt even when a different attempt supplies a later observation.
#[derive(Clone)]
pub struct OrderIntent(Arc<Intent>);

#[derive(Clone)]
struct Intent {
    account: AccountReference,
    operation: OperationId,
    creation: ObservationId,
    names: DnsNames,
    profile: Option<String>,
    replacement: Option<Predecessor>,
    #[cfg(feature = "mtc")]
    mtc: Option<crate::MtcCapability>,
}

redacted!(OrderIntent);

impl OrderIntent {
    /// Reconstructs an intent from the caller's protected request and attempt rows (design §10).
    ///
    /// The caller checks their authenticity, freshness, association and absence of quarantine.
    /// A listing hit, matching names or a successful account lookup alone cannot supply this proof.
    ///
    /// # Errors
    ///
    /// Rejects overlapping journal and registry identities, an invalid requested profile or a
    /// set above the active limit.
    pub fn from_trusted(
        account: &AccountReference,
        operation: OperationId,
        creation: ObservationId,
        names: DnsNames,
        requested_profile: Option<&str>,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        if creation.journal().as_bytes() == account.claim().registry().as_bytes() {
            return Err(FailureKind::BindingMismatch);
        }
        if names.len() > limits.identifiers()
            || requested_profile.is_some_and(|p| !valid_profile_name(p, limits))
        {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self(Arc::new(Intent {
            account: account.clone(),
            operation,
            creation,
            names,
            profile: requested_profile.map(str::to_owned),
            replacement: None,
            #[cfg(feature = "mtc")]
            mtc: None,
        })))
    }

    /// Restore the original reviewed MTC selection from the authenticated creation record.
    /// Apply this to [the trusted intent](Self::from_trusted) before constructing an
    /// order reference. This authorizes neither a new order nor a change of dialect.
    ///
    /// # Errors
    ///
    /// Rejects a second selection, replacement or a scope or profile mismatch.
    #[cfg(feature = "mtc")]
    pub fn with_mtc(mut self, capability: &crate::MtcCapability) -> Result<Self, FailureKind> {
        if self.mtc().is_some()
            || self.predecessor().is_some()
            || self.account().scope() != capability.scope()
            || self.requested_profile() != Some(capability.profile())
        {
            return Err(FailureKind::BindingMismatch);
        }
        Arc::make_mut(&mut self.0).mtc = Some(capability.clone());
        Ok(self)
    }

    /// The pinned MTC selection from this creation. No profile name implies one.
    #[cfg(feature = "mtc")]
    #[must_use]
    pub fn mtc(&self) -> Option<&crate::MtcCapability> {
        self.0.mtc.as_ref()
    }

    /// Required portable download policy, independent of future directory publications.
    #[must_use]
    pub fn formats(&self) -> crate::Formats {
        #[cfg(feature = "mtc")]
        if let Some(capability) = self.mtc() {
            return capability.formats();
        }
        crate::Formats::PemChain
    }

    /// Bind the independently authenticated predecessor of an existing order (RFC 9773 §5).
    ///
    /// Only use the predecessor from the original request record. Its current eligibility
    /// is irrelevant to a reconciliation read. This cannot authorize a new order.
    ///
    /// # Errors
    ///
    /// Refuses a second binding, a different issuing account or disjoint identifiers.
    pub fn with_replacement(mut self, predecessor: &Predecessor) -> Result<Self, FailureKind> {
        if self.formats().is_mtc()
            || self.predecessor().is_some()
            || !predecessor.matches(self.account(), self.names())
        {
            return Err(FailureKind::BindingMismatch);
        }
        Arc::make_mut(&mut self.0).replacement = Some(predecessor.clone());
        Ok(self)
    }

    /// Protected predecessor identity from the original creation, without live approval.
    #[must_use]
    pub fn predecessor(&self) -> Option<&Predecessor> {
        self.0.replacement.as_ref()
    }

    pub(crate) fn same_predecessor(&self, other: Option<&Predecessor>) -> bool {
        match (self.predecessor(), other) {
            (None, None) => true,
            (Some(a), Some(b)) => a.same_identity(b),
            _ => false,
        }
    }

    /// Original local account and exact account URL.
    #[must_use]
    pub fn account(&self) -> &AccountReference {
        &self.0.account
    }

    /// The logical creation operation. It may have had several allocated attempts.
    #[must_use]
    pub fn operation(&self) -> OperationId {
        self.0.operation
    }

    /// The exact originating POST, even when a later read observes a conflict.
    #[must_use]
    pub fn creation(&self) -> ObservationId {
        self.0.creation
    }

    /// DNS identifiers the caller originally requested.
    #[must_use]
    pub fn names(&self) -> &DnsNames {
        &self.0.names
    }

    /// Original explicit profile, separate from a server-selected default.
    #[must_use]
    pub fn requested_profile(&self) -> Option<&str> {
        self.0.profile.as_deref()
    }
}

/// A located order. Permits at most an authenticated reconciliation read after fresh preflight.
/// Never synthesize a location from an identifier or from the finalization endpoint.
#[derive(Clone)]
pub struct OrderReference {
    intent: OrderIntent,
    url: Target,
    details: Option<Arc<super::OrderDetails>>,
    // Private comparison state. Never fill in an omitted wire field in a snapshot.
    pub(crate) known_expiry: Option<SystemTime>,
}

redacted!(OrderReference);

impl OrderReference {
    /// Binds a caller-authenticated 201 Location or separately approved adoption to an intent.
    ///
    /// This constructor is for a provisional reference without a committed order body.
    /// Verify the original journal, account, dispatch and exact approved Location externally.
    /// A quarantined intent cannot be restored. Keep any previously observed stable fields
    /// with the complete order record.
    ///
    /// # Errors
    ///
    /// Rejects a different provider generation, a disabled route or a reduced input limit.
    pub fn from_trusted(
        intent: OrderIntent,
        url: &Target,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        let account = intent.account();
        if account.scope() != routing.scope() {
            return Err(FailureKind::BindingMismatch);
        }
        if intent.names().len() > limits.identifiers()
            || intent
                .requested_profile()
                .is_some_and(|p| !valid_profile_name(p, limits))
        {
            return Err(FailureKind::InvalidInput);
        }
        for (purpose, target) in [
            (Purpose::Directory, account.scope().directory().target()),
            (Purpose::ReadAccount, account.url()),
            (Purpose::ReadOrder, url),
        ] {
            routing
                .authorize(purpose, target, limits)
                .map_err(|_| FailureKind::PolicyDenied)?;
        }
        Ok(Self {
            intent,
            url: url.clone(),
            details: None,
            known_expiry: None,
        })
    }

    // Compare the entire original binding even if both URLs or both attempt IDs match.
    pub(crate) fn same_resource(&self, other: &Self) -> bool {
        let left = self.intent();
        let right = other.intent();
        #[cfg(feature = "mtc")]
        if left.mtc() != right.mtc() {
            return false;
        }
        self.url() == other.url()
            && super::same_account(left.account(), right.account())
            && left.creation() == right.creation()
            && left.operation() == right.operation()
            && left.names() == right.names()
            && left.requested_profile() == right.requested_profile()
            && left.same_predecessor(right.predecessor())
    }

    /// Previous fields to compare at the next read. Absent for a provisional Location.
    #[must_use]
    pub fn details(&self) -> Option<&super::OrderDetails> {
        self.details.as_deref()
    }

    pub(crate) fn bound(mut self, details: impl Into<Arc<super::OrderDetails>>) -> Self {
        let details = details.into();
        self.known_expiry = details.expires().or(self.known_expiry);
        self.details = Some(details);
        self
    }

    /// The authenticated comparison coordinates.
    #[must_use]
    pub const fn intent(&self) -> &OrderIntent {
        &self.intent
    }

    /// The exact order URL. Access only for comparison or protected persistence.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }
}

/// Strength of a resource discrepancy, separate from the certainty of the requested effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BindingConflict {
    /// Missing or inconsistent echo. Retain the checked Location for reconciliation.
    Provisional,
    /// Positive evidence such as a complete, different DNS set. Quarantine the creation.
    Confirmed,
}

/// Conservative handling of a failed order creation (design §§3.2 and 10.3).
/// No branch permits automatic creation or retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CreationAction {
    /// Revoke the original reference even if the server provided a Location.
    Quarantine,
    /// Preserve the reference and seek approval for a separate authenticated read.
    ReconcileLocation,
    /// Investigate the original intent without inferring an order URL or retry authority.
    InvestigateMissingLocation,
    /// Stop for policy, caller or journal reconciliation.
    Stop,
}

impl Failure {
    /// Classifies evidence after a failed order creation. Always persist the complete failure.
    /// A failed observation blocks progression even after a provisional reference was captured.
    #[must_use]
    pub fn creation_action(&self) -> CreationAction {
        if self.evidence.binding_conflict == Some(BindingConflict::Confirmed) {
            CreationAction::Quarantine
        } else if self.kind == FailureKind::Observer
            || self.effect != Certainty::Unknown
            || (self.kind == FailureKind::BindingMismatch
                && self.evidence.binding_conflict.is_none())
            || self
                .evidence
                .decisive_attempt()
                .is_none_or(|a| a.purpose != Purpose::NewOrder)
        {
            CreationAction::Stop
        } else if self.evidence.provisional_order.is_some() {
            CreationAction::ReconcileLocation
        } else {
            CreationAction::InvestigateMissingLocation
        }
    }
}
