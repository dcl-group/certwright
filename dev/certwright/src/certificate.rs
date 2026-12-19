//! An ordinary primary response is an unverified candidate (RFC 8555 §7.4.2).
//! Signature, SAN, usage, time, trust and reserved leaf key checks belong to the consumer.

use std::{sync::Arc, time::SystemTime};

use crate::{
    Account, Certainty, CertificateRef, Client, Clock, Crypto, Digest, FailureKind, Issuance,
    Limits, MediaType, ObservationId, Observer, OperationContext, OrderReference, Outcome,
    ReceiptMetadata, RecordId, Registry, Signer, Target, Transport, exchange::Decoded,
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
}

impl Formats {
    pub(crate) fn permits(self, info: &crate::ResponseInfo) -> bool {
        info.accepts_pem_chain()
            || (self == Self::LocalPebble
                && info.media_type() == MediaType::PebblePemChain
                && info.accepts_coding())
    }

    /// The exact ordered Accept list. No implicit content negotiation.
    #[must_use]
    pub const fn accept(self) -> &'static str {
        match self {
            Self::PemChain | Self::LocalPebble => PEM_CHAIN,
        }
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

/// Protected comparison data for a primary read and its auxiliary exchanges.
#[derive(Clone)]
pub struct Download {
    pub(crate) certificate: CertificateRef,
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
pub struct Primary(Arc<Candidate>);

redacted!(Primary);

struct Candidate {
    order: crate::OrderObservation,
    budget: CollectionBudget,
    formats: Formats,
    observed_by: ObservationId,
    metadata: ReceiptMetadata,
    digest: Digest,
    pem: Box<[u8]>,
    leaf: Vec<u8>,
    rest: Vec<Vec<u8>>,
}

impl Primary {
    /// Authenticated order used for this download, without live submission authority.
    #[must_use]
    pub fn order(&self) -> &OrderReference {
        self.order_observation().reference()
    }

    pub(crate) fn order_observation(&self) -> &crate::OrderObservation {
        &self.0.order
    }

    /// Exact approved certificate URL. A primary has no incoming edge.
    #[must_use]
    pub fn source(&self) -> &Target {
        self.0.metadata.target()
    }

    /// Journal and signed fetch attempt, distinct from any nonce attempt.
    #[must_use]
    pub fn observed_by(&self) -> ObservationId {
        self.0.observed_by
    }

    /// Observed response time, links and field diagnostics. Inspect links only as data.
    #[must_use]
    pub fn metadata(&self) -> &ReceiptMetadata {
        &self.0.metadata
    }

    /// The actual validated media type, independent of the requested formats.
    #[must_use]
    pub fn media_type(&self) -> MediaType {
        self.0.metadata.info().media_type()
    }

    /// Accepted representations for this collection.
    #[must_use]
    pub fn formats(&self) -> Formats {
        self.0.formats
    }

    /// Bound issuance and collection. Reconcile consumption in the journal.
    #[must_use]
    pub fn budget(&self) -> &CollectionBudget {
        &self.0.budget
    }

    /// Original bounded response bytes, including every PEM line ending.
    #[must_use]
    pub fn pem(&self) -> &[u8] {
        &self.0.pem
    }

    /// SHA-256 of the entire original representation for the caller's protected artifact.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.0.digest
    }

    /// First certificate in wire order. The caller verifies its role and identity.
    #[must_use]
    pub fn leaf_der(&self) -> &[u8] {
        &self.0.leaf
    }

    /// Original DER in wire order, including the first certificate.
    pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(self.leaf_der()).chain(self.0.rest.iter().map(Vec::as_slice))
    }

    fn from_response(
        request: &Download,
        id: ObservationId,
        head: &ReceiptMetadata,
        bytes: &[u8],
        crypto: &impl Crypto,
        limits: &Limits,
    ) -> Result<Self, FailureKind> {
        if head.status() != 200
            || !request.formats.permits(head.info())
            || head.target() != request.certificate.url()
            || bytes.len() > request.budget.byte_limit()
        {
            return Err(FailureKind::InvalidResponse);
        }
        let mut blocks = pem::decode(bytes, limits)?.into_iter();
        let leaf = blocks.next().ok_or(FailureKind::InvalidResponse)?;
        let mut original = Vec::new();
        original
            .try_reserve_exact(bytes.len())
            .map_err(|_| FailureKind::BudgetExhausted)?;
        original.extend_from_slice(bytes);
        let digest = crypto.sha256(bytes).map_err(|_| FailureKind::Crypto)?;
        Ok(Self(Arc::new(Candidate {
            order: request.certificate.order().clone(),
            budget: request.budget,
            formats: request.formats,
            observed_by: id,
            metadata: head.clone(),
            digest,
            pem: original.into_boxed_slice(),
            leaf,
            rest: blocks.collect(),
        })))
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
        let request = Download {
            certificate: certificate.clone(),
            formats: *formats,
            budget: *budget,
        };
        let plan = self
            .issue_plan(op, account, Issuance::Download(request.clone()))
            .map_err(|kind| op.local_failure(kind, Certainty::NotApplicable))?;
        self.issue(op, account, &plan, &[], |reply| {
            let primary = Primary::from_response(
                &request,
                reply.id,
                reply.head,
                reply.body,
                self.crypto(),
                &self.limits,
            )?;
            let journal = reply.facts;
            journal.primary = Some(primary.clone());
            Ok(Decoded::confirmed(primary))
        })
        .await
    }
}
