//! Project linked in-memory observations without rebuilding the issuance lineage by hand.
//! Design §10.1. V1 omits the latest attempt ID from these resource bodies. Check it whenever
//! supplied in memory. The application authenticates that join when reading a stored parent.

use crate::{
    AuthorizationObservation, AuthorizationSnapshot, CertificateRef, ChallengeRef, Limits,
    OrderObservation, RecordId, RoutingPolicy,
};

use super::{
    AccountRecord, AuthorizationRecord, AuthorizationRecordFields, CertificateRecord,
    ChallengeRecord, OrderRecord, RecordVersion, ResumeError,
};

impl OrderRecord {
    /// Record the order fields and time from one complete response. Retain the observation
    /// identity in memory for child comparisons. Store that identity in the protected journal.
    ///
    /// # Errors
    ///
    /// Returns the same projection errors as [`Self::new`].
    pub fn from_observation(
        version: RecordVersion,
        parent: &AccountRecord,
        order: &OrderObservation,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let mut record = Self::new(
            version,
            parent,
            order.reference(),
            order.observed_at(),
            routing,
            limits,
        )?;
        record.observation = Some(order.observed_by());
        Ok(record)
    }

    pub(super) fn compare_observation(&self, order: &OrderObservation) -> Result<(), ResumeError> {
        if self.observation.is_some_and(|id| id != order.observed_by())
            || self.observed_at() != order.observed_at()
            || !self.reference().same_resource(order.reference())
            || self.details()? != order.details()
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }
}

impl AuthorizationRecord {
    /// Save a response under the order revision that supplied the authorization URL.
    /// Authenticate the order's latest observation ID separately for imported parents.
    ///
    /// # Errors
    ///
    /// Rejects a different parent observation or any failure of [`Self::new`].
    pub fn from_snapshot(
        version: RecordVersion,
        parent: &OrderRecord,
        snapshot: &AuthorizationSnapshot,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        parent.compare_observation(snapshot.reference().order())?;
        let facts = snapshot.observation();
        let fields = AuthorizationRecordFields {
            name: facts.name(),
            status: facts.status().as_str(),
            expires: facts.expires(),
        };
        let mut record = Self::new(
            version,
            parent,
            facts.url(),
            fields,
            facts.observed_at(),
            routing,
            limits,
        )?;
        record.observation = Some(facts.observed_by());
        Ok(record)
    }

    fn compare_observation(&self, facts: &AuthorizationObservation) -> Result<(), ResumeError> {
        if self.observation.is_some_and(|id| id != facts.observed_by())
            || self.observed_at() != facts.observed_at()
            || self.url() != facts.url()
            || self.name() != facts.name()
            || self.status() != facts.status().as_str()
            || self.expires() != facts.expires()
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }
}

impl ChallengeRecord {
    /// Record only the selected DNS-01 URL, type and latest status with the receipt time.
    /// No approval, token or response problem enters the projection. Authenticate the
    /// parent attempt joins separately when either parent was imported.
    ///
    /// # Errors
    ///
    /// Rejects a different order or authorization observation or any failure of [`Self::new`].
    pub fn from_reference(
        version: RecordVersion,
        parent: &AuthorizationRecord,
        challenge: &ChallengeRef,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        parent
            .order
            .compare_observation(challenge.authorization().order())?;
        parent.compare_observation(challenge.authorization_observation())?;
        Self::new(
            version,
            parent,
            challenge.url(),
            challenge.details().status().as_str(),
            challenge.observed_at(),
            routing,
            limits,
        )
    }
}

impl CertificateRecord {
    /// Record the primary endpoint from a valid order for the ordinary PEM format.
    /// The caller assigns the issuance ID and authenticates any imported parent attempt.
    /// This grants no permission to fetch or use the resulting chain.
    ///
    /// # Errors
    ///
    /// Rejects a different order observation or any failure of [`Self::new`].
    pub fn from_reference(
        version: RecordVersion,
        parent: &OrderRecord,
        certificate: &CertificateRef,
        issuance: RecordId,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        parent.compare_observation(certificate.order())?;
        Self::new(
            version,
            parent,
            certificate.url(),
            issuance,
            certificate.order().observed_at(),
            routing,
            limits,
        )
    }
}
