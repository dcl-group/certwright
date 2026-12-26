//! Local decisions about one published directory. No metadata is fetched or interpreted as code.

use std::{fmt, sync::Arc, time::SystemTime};

use crate::{
    DirectorySnapshot, DisplayReference, FailureKind, Limits, Problem, ReceiptMetadata,
    protocol::valid_profile_name,
};

// An unchanged endpoint revision and even an identical receipt time can span two
// publications. A retained snapshot cannot keep its metadata guard alive.
fn require_current(
    selected: &DirectorySnapshot,
    current: &DirectorySnapshot,
) -> Result<(), FailureKind> {
    if !selected.same_observation(current) || !current.guard(true).live() {
        return Err(FailureKind::BindingMismatch);
    }
    Ok(())
}

/// An explicit, advertised profile choice for one directory observation.
///
/// Omit the selection to leave the choice to the issuer (ACME Profiles draft 03 §4).
/// A selection grants no authority to place an order.
///
/// ```
/// use certwright::{DirectorySnapshot, FailureKind, Limits, ProfileSelection};
///
/// fn choose(
///     directory: &DirectorySnapshot,
///     requested: Option<&str>,
///     limits: &Limits,
/// ) -> Result<Option<ProfileSelection>, FailureKind> {
///     requested.map(|name| directory.select_profile(name, limits)).transpose()
/// }
/// ```
#[derive(Clone)]
pub struct ProfileSelection {
    directory: DirectorySnapshot,
    name: Arc<str>,
}

impl DirectorySnapshot {
    /// Selects an exact decoded name without reading or following its descriptor.
    ///
    /// This client requires an advertised name, including for privately arranged profiles.
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::InvalidInput`] for an empty name, Unicode control character
    /// or excess UTF-8 bytes under either the profile or JSON key limit. Returns
    /// [`FailureKind::BindingMismatch`] for an expired observation, then
    /// [`FailureKind::Unsupported`] for an unadvertised name on a live observation.
    pub fn select_profile(
        &self,
        name: &str,
        limits: &Limits,
    ) -> Result<ProfileSelection, FailureKind> {
        if !valid_profile_name(name, limits) {
            return Err(FailureKind::InvalidInput);
        }
        // A superseded list cannot establish whether a valid name is supported.
        if !self.guard(true).live() {
            return Err(FailureKind::BindingMismatch);
        }
        if !self
            .data()
            .profiles()
            .iter()
            .any(|profile| profile.name() == name)
        {
            return Err(FailureKind::Unsupported);
        }
        Ok(ProfileSelection {
            directory: self.clone(),
            name: Arc::from(name),
        })
    }
}

impl ProfileSelection {
    #[cfg(feature = "mtc")]
    pub(crate) fn scope(&self) -> &crate::Scope {
        self.directory.scope()
    }

    /// The exact, potentially sensitive name. No trimming, case folding or normalization.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Checks the choice against a current snapshot and active name limits.
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::BindingMismatch`] for a different or expired publication,
    /// including a refresh with unchanged metadata. A tighter limit can return
    /// [`FailureKind::InvalidInput`]. A failed check never selects a replacement.
    pub fn check(&self, current: &DirectorySnapshot, limits: &Limits) -> Result<(), FailureKind> {
        if !valid_profile_name(self.name(), limits) {
            return Err(FailureKind::InvalidInput);
        }
        // The advertised list is immutable for this exact observation.
        require_current(&self.directory, current)
    }
}

impl fmt::Debug for ProfileSelection {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ProfileSelection").finish_non_exhaustive()
    }
}

// Design §6.3. A revision is opaque host evidence with a local storage bound.
// RFC 8555 §7.1.1 defines no terms revision on the wire.
const MAX_REVISION_BYTES: usize = 256;

// Pebble v2.10.3, wfe/wfe.go ToSURL. Design §15.3 and docs/vectors/pebble.json
// pin both strings independently. Never decode a data URL to obtain the reviewed text.
pub(crate) const FIXTURE_REFERENCE: &str = "data:text/plain,Do%20what%20thou%20wilt";
const FIXTURE_TEXT: &str = "Do what thou wilt";

#[derive(Clone)]
enum Reviewed {
    Https(Arc<str>),
    LocalFixture,
}

/// Explicit caller approval of the terms published in one directory observation.
///
/// Only create a receipt after independent review. Discovery and an [`OperatorAction`]
/// never imply consent. When the issuer publishes no terms, omit the receipt.
/// A new publication requires a new decision even when the reference is unchanged.
/// The application must verify its current approval and any trusted revision at dispatch.
///
/// ```
/// use certwright::{DirectorySnapshot, FailureKind, TermsConsent};
///
/// fn reviewed_terms(
///     directory: &DirectorySnapshot,
///     approval: Option<(&str, &str)>,
/// ) -> Result<Option<TermsConsent>, FailureKind> {
///     match (directory.data().terms_of_service(), approval) {
///         (None, None) => Ok(None),
///         (Some(_), Some((reviewed, revision))) => {
///             TermsConsent::approve(directory, reviewed, Some(revision)).map(Some)
///         }
///         _ => Err(FailureKind::PolicyDenied),
///     }
/// }
/// ```
#[derive(Clone)]
pub struct TermsConsent {
    directory: DirectorySnapshot,
    reviewed: Reviewed,
    revision: Option<Arc<str>>,
}

impl TermsConsent {
    /// Records explicit approval of the exact published HTTPS reference (RFC 8555 §§7.1.1, 7.3).
    ///
    /// Supply the reference that the operator actually reviewed and an optional revision
    /// from a trusted source. This method neither fetches the terms nor verifies their content.
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::PolicyDenied`] for absent terms or an unsafe display URL and
    /// [`FailureKind::BindingMismatch`] for a different reference or stale publication.
    /// A supplied revision outside 1–256 UTF-8 bytes or containing Unicode control
    /// characters returns [`FailureKind::InvalidInput`].
    pub fn approve(
        directory: &DirectorySnapshot,
        reviewed: &str,
        revision: Option<&str>,
    ) -> Result<Self, FailureKind> {
        let published = directory
            .data()
            .terms_of_service()
            .and_then(DisplayReference::display_url)
            .ok_or(FailureKind::PolicyDenied)?;
        if reviewed != published {
            return Err(FailureKind::BindingMismatch);
        }
        Self::record(directory, Reviewed::Https(Arc::from(published)), revision)
    }

    /// Records out-of-band approval for the pinned Pebble v2.10.3 loopback test fixture.
    ///
    /// Supply both the exact reviewed inline reference and its independently reviewed
    /// plain text. Both directory and registration hosts must be loopback literals or
    /// localhost names (RFC 6761 §6.3). The caller must pin the test server identity.
    /// Registration also requires explicit loopback address pins. This exception cannot
    /// answer an operator challenge.
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::PolicyDenied`] for any other reference, text or host.
    /// The observed terms must match the pinned reference and still be current or this
    /// returns [`FailureKind::BindingMismatch`]. The revision rules and
    /// [`FailureKind::InvalidInput`] outcome are the same as for [`Self::approve`].
    pub fn approve_local_fixture(
        directory: &DirectorySnapshot,
        reviewed: &str,
        reviewed_text: &str,
        revision: Option<&str>,
    ) -> Result<Self, FailureKind> {
        if reviewed != FIXTURE_REFERENCE
            || reviewed_text != FIXTURE_TEXT
            || !directory.scope().directory().target().is_loopback_name()
            || !directory.data().new_account().is_loopback_name()
        {
            return Err(FailureKind::PolicyDenied);
        }
        Self::record(directory, Reviewed::LocalFixture, revision)
    }

    fn record(
        directory: &DirectorySnapshot,
        reviewed: Reviewed,
        revision: Option<&str>,
    ) -> Result<Self, FailureKind> {
        if revision.is_some_and(|value| {
            value.is_empty()
                || value.len() > MAX_REVISION_BYTES
                || value.chars().any(char::is_control)
        }) {
            return Err(FailureKind::InvalidInput);
        }
        let receipt = Self {
            directory: directory.clone(),
            reviewed,
            revision: revision.map(Arc::from),
        };
        receipt.check(directory)?;
        Ok(receipt)
    }

    /// The exact approved reference for protected comparison. It can contain sensitive data.
    #[must_use]
    pub fn reference(&self) -> &str {
        match &self.reviewed {
            Reviewed::Https(url) => url,
            Reviewed::LocalFixture => FIXTURE_REFERENCE,
        }
    }

    /// The exact caller-supplied policy revision, if any. This value stays off the wire.
    #[must_use]
    pub fn revision(&self) -> Option<&str> {
        self.revision.as_deref()
    }

    /// The UTC observation time of the approved directory response.
    #[must_use]
    pub fn observed_at(&self) -> SystemTime {
        self.directory.observed_at()
    }

    /// Whether this receipt is restricted to the pinned loopback test fixture.
    #[must_use]
    pub const fn is_local_fixture(&self) -> bool {
        matches!(self.reviewed, Reviewed::LocalFixture)
    }

    // The host separately checks its authoritative revision and continued approval at debit.
    pub(crate) fn check(&self, current: &DirectorySnapshot) -> Result<(), FailureKind> {
        require_current(&self.directory, current)?;
        if current
            .data()
            .terms_of_service()
            .map(DisplayReference::as_str)
            != Some(self.reference())
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }
}

impl fmt::Debug for TermsConsent {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("TermsConsent").finish_non_exhaustive()
    }
}

// RFC 8555 §§6.7 and 7.3.3 require the exact top-level problem type and HTTP 403.
const USER_ACTION_REQUIRED: &str = "urn:ietf:params:acme:error:userActionRequired";

/// An inert terms challenge. Both complete and incomplete challenges require intervention.
///
/// Neither form confers consent, authorizes a request or permits automatic navigation.
///
/// ```
/// use certwright::{AttemptSummary, OperatorAction, Receipt};
///
/// fn inspect(attempt: &AttemptSummary) -> Option<OperatorAction> {
///     let Receipt::Headers(head) = attempt.metadata.as_ref()? else { return None };
///     OperatorAction::from_problem(head, attempt.problem.as_deref()?)
/// }
/// ```
#[derive(Clone)]
pub struct OperatorAction(Action);

#[derive(Clone)]
enum Action {
    Complete { terms: Arc<str>, instance: Arc<str> },
    Incomplete,
}

impl OperatorAction {
    /// Classifies a validated problem and its response head (RFC 8555 §7.3.3).
    ///
    /// Supply the head and complete problem from the **same attempt**. This projection
    /// cannot authenticate their association. It returns `None` for other problems or
    /// incompatible HTTP evidence. An incomplete challenge exposes neither reference.
    #[must_use]
    pub fn from_problem(head: &ReceiptMetadata, problem: &Problem) -> Option<Self> {
        let info = head.info();
        if head.status() != 403
            || !info.accepts_problem()
            || !problem.status_matches(head.status())
            || problem.problem_type() != USER_ACTION_REQUIRED
        {
            return None;
        }
        // RFC 8288 §§3.1–3.3. An unusable index can hide a competing terms relation
        // from the public link list. Only the parser knows whether the link is unique.
        let terms = info
            .unique_terms_of_service()
            .and_then(DisplayReference::display_url);
        let instance = problem.instance().and_then(DisplayReference::display_url);
        let action = match (terms, instance) {
            (Some(terms), Some(instance)) => Action::Complete {
                terms: Arc::from(terms),
                instance: Arc::from(instance),
            },
            _ => Action::Incomplete,
        };
        Some(Self(action))
    }

    // Only a clone of the observation that blocked this client can release that block.
    // Reconstructing the same strings from another reply must not approve a later challenge.
    pub(crate) fn same_challenge(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0),
            (Action::Complete { instance: a, .. }, Action::Complete { instance: b, .. })
                if Arc::ptr_eq(a, b)
        )
    }

    /// Whether both required display references were present, unambiguous and valid.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.0, Action::Complete { .. })
    }

    /// The sensitive, untrusted terms URL for operator inspection on a complete challenge.
    #[must_use]
    pub fn terms(&self) -> Option<&str> {
        match &self.0 {
            Action::Complete { terms, .. } => Some(terms),
            Action::Incomplete => None,
        }
    }

    /// The sensitive, untrusted instructions URL on a complete challenge. It may contain a token.
    #[must_use]
    pub fn instance(&self) -> Option<&str> {
        match &self.0 {
            Action::Complete { instance, .. } => Some(instance),
            Action::Incomplete => None,
        }
    }
}

impl fmt::Debug for OperatorAction {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("OperatorAction")
            .field("complete", &self.is_complete())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
