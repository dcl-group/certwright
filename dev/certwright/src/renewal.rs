//! A protected certificate identity survives the authority to use it (design §9).

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

use crate::{
    AccountReference, AriIdentifier, Client, Clock, Crypto, Digest, DirectorySnapshot, DnsNames,
    FailureKind, IssuanceRecord, Limits, Observer, OperationContext, Outcome, Purpose, RecordId,
    RenewalInfo, Target, Transport, exchange, order::same_account,
};

/// Authenticated historical identity of a classic certificate (RFC 9773 §§4.1 and 5).
///
/// The application verifies the original leaf, its canonical DNS names, issuer account and UTC
/// expiry and authenticates their association in its inventory. Retain the identity for order
/// reconciliation after the certificate expires or has been replaced.
#[derive(Clone)]
pub struct Predecessor(Arc<Identity>);

struct Identity {
    account: AccountReference,
    issuance: RecordId,
    digest: Digest,
    identifier: AriIdentifier,
    names: DnsNames,
    expires: SystemTime,
    withdrawn: AtomicBool,
}

impl fmt::Debug for Predecessor {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Predecessor").finish_non_exhaustive()
    }
}

impl Predecessor {
    /// Recover the identity from one authenticated issuance and its exact original leaf.
    ///
    /// Supply the verified DNS set and certificate expiration from that same protected record.
    /// The caller checks the certificate's signature, trust, names, validity and association
    /// with the issuance. This constructor compares the approved digest and exact `notAfter`
    /// instant before deriving the ARI ID.
    /// Without an AKI key identifier there is no ARI resource, so it returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Rejects oversized or malformed input, a different leaf or expiry, or a digest provider failure.
    pub fn from_trusted(
        issuance: &IssuanceRecord,
        leaf_der: &[u8],
        names: DnsNames,
        expires: SystemTime,
        crypto: &impl Crypto,
        limits: &Limits,
    ) -> Result<Option<Self>, FailureKind> {
        if leaf_der.is_empty()
            || leaf_der.len() > limits.body_bytes()
            || names.len() > limits.identifiers()
        {
            return Err(FailureKind::InvalidInput);
        }
        let digest = crypto.sha256(leaf_der).map_err(|_| FailureKind::Crypto)?;
        if digest != issuance.digest() {
            return Err(FailureKind::BindingMismatch);
        }
        let fields =
            crate::certificate::der::inspect(leaf_der).map_err(|_| FailureKind::InvalidInput)?;
        // RFC 9773 §4.3 and RFC 5280 §4.1.2.5. A saved deadline cannot extend this leaf.
        if crate::protocol::civil(expires) != Some(fields.not_after) {
            return Err(FailureKind::BindingMismatch);
        }
        let Some(identifier) =
            AriIdentifier::from_fields(&fields).map_err(|_| FailureKind::InvalidInput)?
        else {
            return Ok(None);
        };
        Ok(Some(Self(Arc::new(Identity {
            account: issuance.account().clone(),
            issuance: issuance.issuance(),
            digest,
            identifier,
            names,
            expires,
            withdrawn: AtomicBool::new(false),
        }))))
    }

    /// The original issuer account, including scope, generation and key claim.
    #[must_use]
    pub fn account(&self) -> &AccountReference {
        &self.0.account
    }

    /// Stable caller identity for this issuance, independent of the deployed chain.
    #[must_use]
    pub fn issuance(&self) -> RecordId {
        self.0.issuance
    }

    /// SHA-256 of the approved original leaf DER.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.0.digest
    }

    /// RFC 9773 §4.1 resource identifier. Protect it like a resource URL.
    #[must_use]
    pub fn identifier(&self) -> &AriIdentifier {
        &self.0.identifier
    }

    /// Independently verified canonical names, retaining each wildcard marker.
    #[must_use]
    pub fn names(&self) -> &DnsNames {
        &self.0.names
    }

    /// The certificate's original expiration, independent of the polling schedule.
    #[must_use]
    pub fn expires(&self) -> SystemTime {
        self.0.expires
    }

    /// Attest that the certificate remains eligible for renewal in the current inventory.
    ///
    /// Share the resulting state across all local workers. On restore check the authenticated
    /// replacement history before approving it again. The observer must also check this decision
    /// at admission and dispatch against the authoritative cross-process state.
    ///
    /// # Errors
    ///
    /// Refuses a withdrawn predecessor. The client checks expiry using its own clock.
    pub fn approve(&self) -> Result<EligiblePredecessor, FailureKind> {
        if self.is_withdrawn() {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(EligiblePredecessor(self.clone()))
    }

    /// Stop future renewal checks and replacement requests through all copies of this identity.
    ///
    /// Call when the application considers the certificate replaced (RFC 9773 §4.3) or otherwise
    /// withdraws approval. Persist that decision independently. Already dispatched work still
    /// requires settlement and reconciliation.
    pub fn withdraw(&self) {
        self.0.withdrawn.store(true, Ordering::Release);
    }

    /// Whether this in-process approval has been withdrawn.
    #[must_use]
    pub fn is_withdrawn(&self) -> bool {
        self.0.withdrawn.load(Ordering::Acquire)
    }

    pub(crate) fn matches(&self, account: &AccountReference, names: &DnsNames) -> bool {
        // RFC 9773 §5. A covered host and a wildcard are distinct identifiers.
        same_account(self.account(), account)
            && names.iter().any(|name| self.names().contains(name))
    }

    pub(crate) fn same_identity(&self, other: &Self) -> bool {
        same_account(self.account(), other.account())
            && self.issuance() == other.issuance()
            && self.digest() == other.digest()
            && self.identifier() == other.identifier()
            && self.names() == other.names()
            && self.expires() == other.expires()
    }
}

/// Current caller approval to use one verified predecessor (RFC 9773 §§4.3 and 5).
#[derive(Clone, Debug)]
pub struct EligiblePredecessor(Predecessor);

impl EligiblePredecessor {
    /// Historical certificate binding shared with the caller's withdrawal handle.
    #[must_use]
    pub const fn certificate(&self) -> &Predecessor {
        &self.0
    }

    pub(crate) fn check(&self, now: SystemTime) -> Result<(), FailureKind> {
        if now >= self.0.expires() {
            return Err(FailureKind::Deadline);
        }
        if self.0.is_withdrawn() {
            return Err(FailureKind::PolicyDenied);
        }
        Ok(())
    }
}

impl<T: Transport, O: Observer, C: Clock, K: Send + Sync> Client<T, O, C, K> {
    /// Fetch one certificate's renewal window by unauthenticated GET (RFC 9773 §4.1).
    ///
    /// Inspect the response metadata for Retry-After separately from the returned window.
    /// The caller schedules future checks and renewal. This method sends no account credential,
    /// acquires no nonce and never follows a redirect or explanation URL.
    ///
    /// # Cancellation
    ///
    /// A stop prevents further network work. A recorded dispatch or hold can survive a dropped
    /// future. Reconcile the original attempt before deciding when to poll again.
    ///
    /// # Errors
    ///
    /// Returns [`FailureKind::Unsupported`] if the directory has no renewal endpoint. Rejects
    /// stale or expired approval, scope and routing mismatches, failed exchanges and invalid
    /// windows. Approval and the current endpoint revision must still be live when
    /// delivering a settled response. Missing or unusable polling advice alone does
    /// not invalidate a window.
    pub async fn renewal_info(
        &self,
        op: &OperationContext<'_>,
        directory: &DirectorySnapshot,
        predecessor: &EligiblePredecessor,
    ) -> Outcome<RenewalInfo> {
        let local = |kind| op.local_failure(kind, crate::Certainty::NotApplicable);
        self.check_local_context(op).map_err(local)?;
        self.current_for(directory).map_err(local)?;
        let certificate = predecessor.certificate();
        if certificate.account().scope() != self.scope() {
            return Err(local(FailureKind::BindingMismatch));
        }
        predecessor.check(self.time.clock().utc()).map_err(local)?;
        let base = directory
            .data()
            .renewal_info()
            .ok_or_else(|| local(FailureKind::Unsupported))?;
        let target = renewal_target(base, certificate.identifier(), &self.limits).map_err(local)?;
        self.routing
            .authorize(Purpose::RenewalInfo, &target, &self.limits)
            .map_err(|_| local(FailureKind::PolicyDenied))?;
        self.check_transport().map_err(local)?;
        exchange::renewal(self, op, directory, predecessor, &target).await
    }
}

// RFC 9773 §4.1 concatenates a literal slash, even when the base ends in a slash.
fn renewal_target(
    base: &Target,
    id: &AriIdentifier,
    limits: &Limits,
) -> Result<Target, FailureKind> {
    if !crate::protocol::valid_renewal_target(base) {
        return Err(FailureKind::InvalidInput);
    }
    let length = base
        .as_str()
        .len()
        .checked_add(1)
        .and_then(|len| len.checked_add(id.as_str().len()))
        .filter(|&len| len <= limits.url_bytes())
        .ok_or(FailureKind::InvalidInput)?;
    let mut expanded = String::new();
    expanded
        .try_reserve_exact(length)
        .map_err(|_| FailureKind::BudgetExhausted)?;
    expanded.push_str(base.as_str());
    expanded.push('/');
    expanded.push_str(id.as_str());
    Target::parse(&expanded, limits).map_err(|_| FailureKind::InvalidInput)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_url_limit_includes_the_separator_and_both_unpadded_components() {
        // RFC 9773 §4.1. Preserve an encoded segment and a trailing slash literally.
        let expected = "https://ari.example/info/%41//AQID.AIA";
        let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(2))
            .unwrap()
            .with_url_bytes(expected.len())
            .unwrap();
        let base = Target::parse("https://ari.example/info/%41/", &limits).unwrap();
        let id = AriIdentifier::from_canonical("AQID.AIA").unwrap();
        for suffix in ["?", "?x=1"] {
            let queried =
                Target::parse(&format!("https://ari.example/info{suffix}"), &limits).unwrap();
            assert_eq!(
                renewal_target(&queried, &id, &limits).unwrap_err(),
                FailureKind::InvalidInput
            );
        }
        assert!(
            renewal_target(&base, &id, &limits)
                .unwrap()
                .as_str()
                .eq(expected)
        );
        let short = limits
            .with_url_bytes(expected.len().checked_sub(1).unwrap())
            .unwrap();
        assert_eq!(
            renewal_target(&base, &id, &short).unwrap_err(),
            FailureKind::InvalidInput
        );
    }
}
