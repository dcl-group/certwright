//! Explicit chain retrieval. Every candidate is unverified (RFC 8555 §7.4.2).
//! Signature, SAN, usage, time, trust and reserved leaf key checks belong to the consumer.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

use crate::{
    Account, Certainty, CertificateRef, Client, Clock, Crypto, Digest, FailureKind, Issuance,
    Limits, MediaType, ObservationId, Observed, Observer, OperationContext, OrderReference,
    Outcome, ReceiptMetadata, RecordId, Registry, Signer, Target, Transport, exchange::Decoded,
    protocol::PEM_CHAIN,
};

pub(crate) mod der;
pub(crate) use der::check as check_der;
pub(crate) mod pem;

// Design §12.3. Never delegate formatting to certificate bytes, paths, links or hashes.
macro_rules! redacted {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

pub(crate) mod graph;
#[cfg(feature = "mtc")]
mod identity;
#[cfg(feature = "mtc")]
pub use identity::*;
#[cfg(feature = "mtc")]
mod poll;
#[cfg(feature = "mtc")]
pub(crate) mod properties;
#[cfg(feature = "mtc")]
pub use poll::*;

pub use graph::PathRef;

/// Ordered representation policy bound to every request in a collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Formats {
    /// Only application/pem-certificate-chain, without parameters (RFC 8555 §9.1).
    PemChain,
    /// Explicit local Pebble v2.10.3 fixture only. Accept its exact extra UTF-8 parameter
    /// on the isolated pinned origin. Use a dedicated test trust root and separate
    /// collection. No compatibility exception applies to ordinary providers or storage.
    LocalPebble,
    /// Prefer extended PEM and allow ordinary PEM without properties (MTC draft 09 §9.2).
    #[cfg(feature = "mtc")]
    MtcFlexible,
    /// Require extended PEM, including the leading property list (TAI draft 08 §7.3).
    /// An encoded empty list is present. The caller evaluates its suitability.
    #[cfg(feature = "mtc")]
    MtcStrict,
}

impl Formats {
    pub(crate) fn permits(self, info: &crate::ResponseInfo) -> bool {
        self.permits_media(info.media_type()) && info.accepts_coding()
    }

    pub(crate) fn permits_media(self, media: MediaType) -> bool {
        match self {
            Self::PemChain => media == MediaType::PemChain,
            Self::LocalPebble => matches!(media, MediaType::PemChain | MediaType::PebblePemChain),
            #[cfg(feature = "mtc")]
            Self::MtcFlexible => matches!(
                media,
                MediaType::PemChain | MediaType::PemChainWithProperties
            ),
            #[cfg(feature = "mtc")]
            Self::MtcStrict => media == MediaType::PemChainWithProperties,
        }
    }

    /// Whether this policy belongs to the pinned MTC and Trust Anchor IDs dialect.
    #[must_use]
    pub const fn is_mtc(self) -> bool {
        !matches!(self, Self::PemChain | Self::LocalPebble)
    }

    pub(crate) const fn media_types(self) -> &'static [&'static str] {
        match self {
            Self::PemChain | Self::LocalPebble => &[PEM_CHAIN],
            #[cfg(feature = "mtc")]
            Self::MtcFlexible => &[crate::protocol::PEM_CHAIN_WITH_PROPERTIES, PEM_CHAIN],
            #[cfg(feature = "mtc")]
            Self::MtcStrict => &[crate::protocol::PEM_CHAIN_WITH_PROPERTIES],
        }
    }

    /// The exact ordered Accept list. No implicit content negotiation.
    #[must_use]
    pub const fn accept(self) -> &'static str {
        match self {
            Self::PemChain | Self::LocalPebble => PEM_CHAIN,
            #[cfg(feature = "mtc")]
            Self::MtcFlexible => crate::protocol::FLEXIBLE,
            #[cfg(feature = "mtc")]
            Self::MtcStrict => crate::protocol::PEM_CHAIN_WITH_PROPERTIES,
        }
    }
}

pub(crate) struct DecodedChain {
    pub(crate) chain: Vec<Vec<u8>>,
    #[cfg(feature = "mtc")]
    pub(crate) properties: Option<crate::CertificateProperties>,
}

// Select by the actual response. A malformed extended body is never ordinary PEM.
pub(crate) fn decode_chain(
    bytes: &[u8],
    media: MediaType,
    limits: &Limits,
) -> Result<DecodedChain, FailureKind> {
    match media {
        MediaType::PemChain | MediaType::PebblePemChain => Ok(DecodedChain {
            chain: pem::decode(bytes, limits)?,
            #[cfg(feature = "mtc")]
            properties: None,
        }),
        #[cfg(feature = "mtc")]
        MediaType::PemChainWithProperties => {
            let (properties, chain) = pem::decode_extended(bytes, limits)?;
            Ok(DecodedChain {
                chain,
                properties: Some(properties),
            })
        }
        _ => Err(FailureKind::InvalidResponse),
    }
}

/// Authenticated caller grant for one collection (design §8.3).
/// Copies share ledger identity. The observer retains all existing reservations and charges.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CollectionBudget {
    collection: RecordId,
    issuance: RecordId,
    expires: SystemTime,
    attempts: u32,
    bytes: usize,
    paths: usize,
}

redacted!(CollectionBudget);

impl CollectionBudget {
    /// Bind an original grant to one distinct collection and issuance.
    ///
    /// Use the same values across operations. Apply any lower byte and path ceilings with
    /// [the limits](Limits) before construction. Restore existing debits in the observer.
    ///
    /// # Errors
    ///
    /// Rejects overlapping identities and zero attempt credit. The client checks expiry and
    /// the current, possibly lower, policy again before use.
    pub fn new(
        collection: RecordId,
        issuance: RecordId,
        expires: SystemTime,
        attempt_limit: u32,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        if collection == issuance || attempt_limit == 0 {
            return Err(FailureKind::InvalidInput);
        }
        Ok(Self {
            collection,
            issuance,
            expires,
            attempts: attempt_limit,
            bytes: limits.collection_bytes(),
            paths: limits.collection_paths(),
        })
    }

    /// The stable accounting namespace. A new operation never refreshes this grant.
    #[must_use]
    pub const fn collection(&self) -> RecordId {
        self.collection
    }

    /// The caller's issuance identity, independent of the selected path.
    #[must_use]
    pub const fn issuance(&self) -> RecordId {
        self.issuance
    }

    /// Absolute UTC cutoff, in addition to the operation deadline.
    #[must_use]
    pub const fn expires(&self) -> SystemTime {
        self.expires
    }

    /// Every actual dispatch, including HEAD, fallback GET and signed retries.
    #[must_use]
    pub const fn attempt_limit(&self) -> u32 {
        self.attempts
    }

    /// Combined ceiling on spent bytes plus outstanding reservations.
    #[must_use]
    pub const fn byte_limit(&self) -> usize {
        self.bytes
    }

    /// Distinct certificate targets, excluding nonce resources.
    #[must_use]
    pub const fn path_limit(&self) -> usize {
        self.paths
    }

    pub(crate) fn check(&self, limits: &Limits) -> Result<(), FailureKind> {
        if self.bytes > limits.collection_bytes() || self.paths > limits.collection_paths() {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }
}

/// Protected comparison data for a chain read and its auxiliary exchanges.
/// The certificate always names the original primary. Compare the selected [target](Self::target)
/// separately, together with the source observation for an alternate.
#[derive(Clone)]
pub struct Download {
    pub(crate) certificate: CertificateRef,
    path: Option<PathRef>,
    #[cfg(feature = "mtc")]
    poll: Option<Arc<PollApproval>>,
    formats: Formats,
    budget: CollectionBudget,
}

redacted!(Download);

impl Download {
    /// Bound primary on a validated order.
    #[must_use]
    pub const fn certificate(&self) -> &CertificateRef {
        &self.certificate
    }

    /// Exact destination for the signed POST-as-GET. Nonce children have their own target.
    #[must_use]
    pub fn target(&self) -> &Target {
        self.path
            .as_ref()
            .map_or_else(|| self.certificate.url(), PathRef::url)
    }

    /// The observed incoming edge for an alternate. A primary has no incoming edge.
    #[must_use]
    pub const fn path(&self) -> Option<&PathRef> {
        self.path.as_ref()
    }

    /// The exact pending response and caller decision for this poll, if any.
    /// Check them against the complete protected target state at admission and dispatch.
    #[cfg(feature = "mtc")]
    #[must_use]
    pub fn poll(&self) -> Option<&PollApproval> {
        self.poll.as_deref()
    }

    /// Exact format selection for the entire collection.
    #[must_use]
    pub const fn formats(&self) -> Formats {
        self.formats
    }

    /// The shared grant whose ledger must be checked before debit.
    #[must_use]
    pub const fn budget(&self) -> &CollectionBudget {
        &self.budget
    }
}

/// A structurally checked primary chain. **No certificate or issuer is trusted yet.**
///
/// Preserve this original representation and its artifact reference together. The consumer
/// verifies the chain, account and issuance association, SAN set, validity, usage and leaf key
/// before installation. No link is followed automatically.
#[derive(Clone)]
pub struct Primary(Chain);

redacted!(Primary);

/// One unverified additional path. Ordinary edges require their advertising leaf
/// (RFC 8555 §7.4.2). An MTC optional edge can carry different proof bytes and a
/// different leaf. Independently verify the same issuance before using that path.
#[derive(Clone)]
pub struct Alternate(Chain, ObservationId, ObservationId, Publication);

redacted!(Alternate);

// A sibling can complete between byte settlement and publication. Only an explicit
// rejection of attachment can reopen that slot in the volatile observer. Cancellation,
// an uncertain settlement and a dropped result must leave the slot closed.
#[derive(Clone, Default)]
pub(crate) struct Publication(Arc<AtomicBool>);

impl Publication {
    pub(crate) fn rejected(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn reject(&self) {
        self.0.store(true, Ordering::Release);
    }
}

// One checked response can represent exactly one destination in this collection.
#[derive(Clone)]
pub(crate) enum DownloadEvidence {
    Primary(Primary),
    Alternate(Alternate),
    #[cfg(feature = "mtc")]
    Pending(PendingDownload),
}

impl Alternate {
    pub(crate) fn publication(&self) -> Publication {
        self.3.clone()
    }

    /// Fetch of the primary that started this graph, even across a restart.
    #[must_use]
    pub const fn primary_attempt(&self) -> ObservationId {
        self.2
    }

    /// Attempt that advertised the selected edge, distinct from [the fetch](Self::observed_by).
    #[must_use]
    pub const fn advertised_by(&self) -> ObservationId {
        self.1
    }
}

// Settlement retains the exact candidate. Only the successful return value
// receives outgoing path permissions, after all acknowledgments and stop checks.
#[derive(Clone)]
struct Chain {
    candidate: Arc<Candidate>,
    paths: Arc<[PathRef]>,
}

struct Candidate {
    #[cfg(feature = "mtc")]
    properties: Option<crate::CertificateProperties>,
    certificate: CertificateRef,
    budget: CollectionBudget,
    formats: Formats,
    observed_by: ObservationId,
    metadata: ReceiptMetadata,
    digest: Digest,
    pem: Box<[u8]>,
    leaf: Vec<u8>,
    rest: Vec<Vec<u8>>,
}

// Both kinds preserve the same bytes and evidence. Keep their types distinct so
// that an alternate cannot be supplied where the original primary is required.
macro_rules! candidate_accessors {
    ($name:ident) => {
        impl $name {
            pub(crate) fn order_observation(&self) -> &crate::OrderObservation {
                self.0.candidate.certificate.order()
            }

            /// Authenticated order used for this download, without live submission authority.
            #[must_use]
            pub fn order(&self) -> &OrderReference {
                self.0.candidate.certificate.order().reference()
            }

            /// Exact approved URL of this response, even for an alternate.
            #[must_use]
            pub fn source(&self) -> &Target {
                self.0.candidate.metadata.target()
            }

            /// Journal and signed fetch attempt, distinct from any nonce attempt.
            #[must_use]
            pub fn observed_by(&self) -> ObservationId {
                self.0.candidate.observed_by
            }

            /// Observed response time, links and field diagnostics. Inspect links only as data.
            #[must_use]
            pub fn metadata(&self) -> &ReceiptMetadata {
                &self.0.candidate.metadata
            }

            /// The actual validated media type, independent of the requested formats.
            #[must_use]
            pub fn media_type(&self) -> MediaType {
                self.0.candidate.metadata.info().media_type()
            }

            /// Accepted representations for this collection.
            #[must_use]
            pub fn formats(&self) -> Formats {
                self.0.candidate.formats
            }

            /// Original typed properties for this exact path. Ordinary PEM has none.
            /// Hints do not establish trust or identify an issuance (TAI draft 08 §7).
            #[cfg(feature = "mtc")]
            #[must_use]
            pub fn properties(&self) -> Option<&crate::CertificateProperties> {
                self.0.candidate.properties.as_ref()
            }

            /// Bound issuance and collection. Reconcile consumption in the journal.
            #[must_use]
            pub fn budget(&self) -> &CollectionBudget {
                &self.0.candidate.budget
            }

            /// Original bounded response bytes, including every PEM line ending.
            #[must_use]
            pub fn pem(&self) -> &[u8] {
                &self.0.candidate.pem
            }

            /// SHA-256 of the entire original representation for the caller's protected artifact.
            #[must_use]
            pub fn digest(&self) -> Digest {
                self.0.candidate.digest
            }

            /// First certificate in wire order. The caller verifies its role and identity.
            #[must_use]
            pub fn leaf_der(&self) -> &[u8] {
                &self.0.candidate.leaf
            }

            /// Original DER in wire order, including the first certificate.
            pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
                std::iter::once(self.leaf_der())
                    .chain(self.0.candidate.rest.iter().map(Vec::as_slice))
            }

            /// Approved outgoing edges in first-observed order. Only a successful
            /// operation result carries these live references. The observer's evidence carries
            /// the original [links](Self::metadata) without new authority.
            ///
            /// Self-links, cycles and unsupported relations give no reference. A malformed
            /// or excessive Link list leaves no paths. The original chain stays available.
            #[must_use]
            pub fn paths(&self) -> &[PathRef] {
                &self.0.paths
            }
        }
    };
}

candidate_accessors!(Primary);
candidate_accessors!(Alternate);

impl Candidate {
    fn from_response(
        request: &Download,
        id: ObservationId,
        head: &ReceiptMetadata,
        bytes: &[u8],
        crypto: &impl Crypto,
        limits: &Limits,
    ) -> Result<Arc<Self>, FailureKind> {
        let intent = request.certificate.order().reference().intent();
        // RFC 8555 §7.4.2 and design §8.2. Only a completed 200 can supply a source.
        if head.status() != 200
            || !request.formats.permits(head.info())
            || head.scope() != intent.account().scope()
            || id.journal() != intent.creation().journal()
            || head.target() != request.target()
            || bytes.len() > request.budget.byte_limit()
        {
            return Err(FailureKind::InvalidResponse);
        }
        let decoded = decode_chain(bytes, head.info().media_type(), limits)?;
        let mut blocks = decoded.chain.into_iter();
        let leaf = blocks.next().ok_or(FailureKind::InvalidResponse)?;
        // RFC 8555 §7.4.2 and design §8.2. Compare DER itself, never a subject,
        // public key, digest or reconstructed encoding.
        if let Some(path) = request.path() {
            path.check_candidate(head, &leaf)?;
        }
        let mut original = Vec::new();
        original
            .try_reserve_exact(bytes.len())
            .map_err(|_| FailureKind::BudgetExhausted)?;
        original.extend_from_slice(bytes);
        let digest = crypto.sha256(bytes).map_err(|_| FailureKind::Crypto)?;
        Ok(Arc::new(Self {
            #[cfg(feature = "mtc")]
            properties: decoded.properties,
            certificate: request.certificate.clone(),
            budget: request.budget,
            formats: request.formats,
            observed_by: id,
            metadata: head.clone(),
            digest,
            pem: original.into_boxed_slice(),
            leaf,
            rest: blocks.collect(),
        }))
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Download the primary on one current, valid order by POST-as-GET (RFC 8555 §7.4.2).
    /// The result is unverified. Commit a protected copy and verify it before deployment.
    ///
    /// # Cancellation
    ///
    /// Reconcile the fetch attempt and ledger before resuming the collection. Uncertain
    /// consumption forfeits its entire allowance. A header alone never proves completion.
    ///
    /// # Errors
    ///
    /// Rejects stale associations, inadmissible grants, non-200 or mismatched content,
    /// malformed PEM or DER, and interrupted transport or accounting. A 202 is not a chain.
    pub async fn download<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        certificate: &CertificateRef,
        formats: &Formats,
        budget: &CollectionBudget,
    ) -> Outcome<Primary> {
        #[cfg(feature = "mtc")]
        let certificate = if formats.is_mtc() {
            let epoch = self
                .orders
                .path_epoch(&certificate.view.guard)
                .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
            certificate.with_path_epoch(epoch)
        } else {
            certificate.clone()
        };
        #[cfg(not(feature = "mtc"))]
        let certificate = certificate.clone();
        let request = Download {
            certificate,
            path: None,
            #[cfg(feature = "mtc")]
            poll: None,
            formats: *formats,
            budget: *budget,
        };
        let Observed { value, evidence } = self.retrieve(op, account, request).await?;
        let DownloadEvidence::Primary(value) = value else {
            return Err(evidence.failure(FailureKind::InvalidResponse));
        };
        Ok(Observed { value, evidence })
    }

    /// Retrieve one explicitly selected ordinary alternate by POST-as-GET (RFC 8555 §7.4.2).
    ///
    /// Use a [path](Primary::paths) from a successful primary or [alternate](Alternate::paths),
    /// the same confirmed account, [`Formats::PemChain`] and the entire original grant. Commit
    /// the source and its outgoing edges together before continuing. The client never follows
    /// further links or selects a deployment. Verify the returned chain independently.
    ///
    /// Concurrent attempts for the same destination return [`FailureKind::Deferred`].
    /// After completion, look up [`PathRef::fetched_by`] instead of issuing another request.
    /// A duplicate fetch returns [`FailureKind::PolicyDenied`] without spending credit.
    ///
    /// ```
    /// use certwright::{
    ///     Account, Alternate, Client, Clock, Crypto, Formats, Observer, OperationContext,
    ///     Outcome, PathRef, Registry, Signer, Transport,
    /// };
    ///
    /// fn fetch_selected(
    ///     client: &Client<impl Transport, impl Observer, impl Clock, impl Crypto>,
    ///     op: &OperationContext<'_>,
    ///     account: &Account<'_, impl Signer, impl Registry>,
    ///     selected: &PathRef,
    /// ) -> impl Future<Output = Outcome<Alternate>> + Send {
    ///     client.download_alternate(op, account, selected, &Formats::PemChain, selected.budget())
    /// }
    /// ```
    ///
    /// # Cancellation
    ///
    /// Reconcile the original dispatch, holds and byte reservation before any new work.
    /// An interrupted operation grants no path references, even after body validation.
    ///
    /// # Errors
    ///
    /// Rejects stale, foreign or already fetched paths, concurrent visits, exhausted grants,
    /// expired permissions, transport and journal failures, non-200 or malformed chains and
    /// a different leaf. Keep the primary and earlier paths on every failure.
    pub async fn download_alternate<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        path: &PathRef,
        formats: &Formats,
        budget: &CollectionBudget,
    ) -> Outcome<Alternate> {
        if path.formats().is_mtc() {
            return Err(op.local_failure(FailureKind::Unsupported, Certainty::NotApplicable));
        }
        let request = Download {
            certificate: path.primary().certificate.clone(),
            path: Some(path.clone()),
            #[cfg(feature = "mtc")]
            poll: None,
            formats: *formats,
            budget: *budget,
        };
        let Observed { value, evidence } = self.retrieve(op, account, request).await?;
        let DownloadEvidence::Alternate(value) = value else {
            return Err(evidence.failure(FailureKind::InvalidResponse));
        };
        Ok(Observed { value, evidence })
    }

    /// Read one explicitly selected MTC path under its original policy and grant.
    ///
    /// Supply `None` on the first visit. Only an exclusively optional target can
    /// return [pending evidence](MtcPath::Pending). Keep the primary available.
    /// For each later visit obtain a new operation and [approve](PollSchedule::approve)
    /// the [current timer](PathRef::pending). The observer enforces further holds,
    /// admission and byte accounting, including for nonce requests and retries.
    /// No automatic polling occurs. A complete candidate is unverified.
    ///
    /// ```
    /// use certwright::{
    ///     Account, Client, Clock, Crypto, MtcPath, Observer, OperationContext, Outcome,
    ///     PathRef, PollApproval, Registry, Signer, Transport,
    /// };
    ///
    /// fn visit(
    ///     client: &Client<impl Transport, impl Observer, impl Clock, impl Crypto>,
    ///     op: &OperationContext<'_>,
    ///     account: &Account<'_, impl Signer, impl Registry>,
    ///     path: &PathRef,
    ///     approval: Option<&PollApproval>,
    /// ) -> impl Future<Output = Outcome<MtcPath>> + Send {
    ///     client.download_mtc_path(op, account, path, approval)
    /// }
    /// ```
    ///
    /// # Cancellation
    ///
    /// Keep every debit. Reconcile the original dispatch, any observed advice and
    /// completion evidence before attempting another visit. A lost result conveys
    /// no new path authority.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent, concurrent, early, expired or completed visits, an
    /// unsupported status, a different ordinary leaf, an invalid representation,
    /// exhausted credit or a transport or observer failure.
    #[cfg(feature = "mtc")]
    pub async fn download_mtc_path<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        path: &PathRef,
        poll: Option<&PollApproval>,
    ) -> Outcome<MtcPath> {
        if !path.formats().is_mtc() {
            return Err(op.local_failure(FailureKind::Unsupported, Certainty::NotApplicable));
        }
        let request = Download {
            certificate: path.primary().certificate.clone(),
            path: Some(path.clone()),
            poll: poll.cloned().map(Arc::new),
            formats: path.formats(),
            budget: *path.budget(),
        };
        let Observed { value, evidence } = self.retrieve(op, account, request).await?;
        let value = match value {
            DownloadEvidence::Pending(pending) => MtcPath::Pending(pending),
            DownloadEvidence::Alternate(candidate) => MtcPath::Complete(candidate),
            DownloadEvidence::Primary(_) => {
                return Err(evidence.failure(FailureKind::InvalidResponse));
            }
        };
        Ok(Observed { value, evidence })
    }

    async fn retrieve<S: Signer, G: Registry>(
        &self,
        op: &OperationContext<'_>,
        account: &Account<'_, S, G>,
        request: Download,
    ) -> Outcome<DownloadEvidence> {
        let local = |kind| op.local_failure(kind, Certainty::NotApplicable);
        let plan = self
            .issue_plan(op, account, Issuance::Download(request.clone()))
            .map_err(local)?;
        // One owner spans nonce work, every authorized retry and the final publication.
        let visit = request
            .path()
            .map(|path| path.begin(&request))
            .transpose()
            .map_err(local)?;
        // The schedule is now matched under the graph lock. Check the original
        // monotonic delay before any admission. Later samples cannot be earlier.
        #[cfg(feature = "mtc")]
        if let Some(decision) = request.poll() {
            decision
                .check_elapsed(self.time.clock().now())
                .map_err(local)?;
        }
        let outcome = self
            .issue(op, account, &plan, &[], |reply| {
                // Observation precedes the journal callback. A clock correction during
                // that callback cannot legitimize an early or expired receipt on replay.
                #[cfg(feature = "mtc")]
                if request.formats().is_mtc() {
                    plan.check(reply.head.observed_at())?;
                }
                let result = DownloadEvidence::decode(
                    self,
                    &request,
                    reply.id,
                    reply.head,
                    reply.body,
                    #[cfg(feature = "mtc")]
                    reply.received,
                )?;
                reply.facts.download = Some(result.clone());
                Ok(Decoded::confirmed(result))
            })
            .await
            .and_then(|mut observed| {
                // Settlement can outlive an order or collection. Recheck live authority
                // after clock and cancellation callbacks, before publication.
                let now = self.time.clock().utc();
                let publication = self
                    .time
                    .check(&op.deadline, op.cancellation)
                    .and_then(|()| plan.check(now))
                    .and_then(|()| {
                        observed.value.publish(
                            &request,
                            #[cfg(feature = "mtc")]
                            &self.orders,
                        )
                    });
                if let Err(kind) = publication {
                    observed.evidence.sample_stop(op);
                    return Err(observed.evidence.failure(kind));
                }
                Ok(observed)
            });
        // A volatile visit is held from settlement through the last publication
        // check. A lost acknowledgment, dropped future or stop cannot reopen it.
        if let Some(visit) = visit
            && !matches!(&outcome, Err(failure) if matches!(failure.kind,
                FailureKind::Cancelled | FailureKind::Deadline | FailureKind::Observer))
        {
            visit.delivered();
        }
        outcome
    }
}

impl DownloadEvidence {
    fn decode(
        client: &Client<impl Transport, impl Observer, impl Clock, impl Crypto>,
        request: &Download,
        id: ObservationId,
        head: &ReceiptMetadata,
        body: &[u8],
        #[cfg(feature = "mtc")] received: std::time::Duration,
    ) -> Result<Self, FailureKind> {
        #[cfg(feature = "mtc")]
        if head.status() == 202 {
            let path = request.path().ok_or(FailureKind::InvalidResponse)?;
            return PendingDownload::new(&client.orders, path, id, head, received, body.len())
                .map(Self::Pending);
        }
        let chain = Chain {
            candidate: Candidate::from_response(
                request,
                id,
                head,
                body,
                client.crypto(),
                &client.limits,
            )?,
            paths: Arc::default(),
        };
        Ok(match request.path() {
            Some(path) => Self::Alternate(Alternate(
                chain,
                path.source_attempt(),
                path.primary_attempt(),
                Publication::default(),
            )),
            None => Self::Primary(Primary(chain)),
        })
    }

    fn publish(
        &mut self,
        request: &Download,
        #[cfg(feature = "mtc")] orders: &crate::order::OrderBook,
    ) -> Result<(), FailureKind> {
        match (self, request.path()) {
            (Self::Primary(Primary(chain)), None) => {
                if request.formats() != Formats::LocalPebble {
                    chain.paths = graph::start(&chain.candidate)?;
                }
            }
            (Self::Alternate(Alternate(chain, _, _, publication)), Some(path)) => {
                chain.paths = path.attach(&chain.candidate).inspect_err(|reason| {
                    if *reason == FailureKind::BindingMismatch {
                        publication.reject();
                    }
                })?;
            }
            #[cfg(feature = "mtc")]
            (Self::Pending(pending), Some(path)) => {
                path.confirm_poll(pending.schedule())?;
                orders.commit_poll(&request.certificate.view.guard, pending.schedule())?;
            }
            _ => return Err(FailureKind::BindingMismatch),
        }
        Ok(())
    }
}
