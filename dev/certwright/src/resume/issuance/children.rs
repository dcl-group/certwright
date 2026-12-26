//! Parent-bound observations. A challenge list and its secret material stay outside v1.

use std::time::SystemTime;

use zeroize::Zeroizing;

use crate::{
    DnsName, Limits, OrderStatus, Purpose, RecordId, RoutingPolicy, Target, resume::TEXT_BYTES,
};

use super::{
    EncodedRecord, Kind, Metadata, OrderRecord, RecordVersion, ResumeError, authorize, decode,
    encode,
};

// RFC 8555 §8.4. The only supported challenge type in this projection.
pub(super) const DNS_01: &str = "dns-01";

/// Fields of a caller-authenticated authorization observation (RFC 8555 §7.1.4).
/// Never supply a challenge body, token, TXT value or approval as status text.
#[derive(Clone, Copy)]
pub struct AuthorizationRecordFields<'a> {
    /// The order identifier matching the observed base and wildcard flag together.
    pub name: &'a DnsName,
    /// Exact, untrusted authorization status, including unknown spellings.
    pub status: &'a str,
    /// The observed expiry, required for a valid authorization.
    pub expires: Option<SystemTime>,
}

redacted!(AuthorizationRecordFields<'_>);

/// One authorization on a particular complete order revision.
/// Recheck the order and reread the authorization after restore. A shared DNS name or a
/// previously valid status cannot establish current authorization.
pub struct AuthorizationRecord {
    meta: Metadata,
    // Keep the shared order reference for current route checks when restoring a challenge.
    pub(super) order: OrderRecord,
    pub(super) observation: Option<crate::ObservationId>,
    url: Target,
    name: DnsName,
    status: Zeroizing<String>,
    expires: Option<SystemTime>,
}

record!(AuthorizationRecord, Authorization);

impl AuthorizationRecord {
    /// Records a checked authorization URL and its observed identifier and status.
    /// The caller authenticates the association between this URL and the identifier.
    ///
    /// # Errors
    ///
    /// Rejects a URL or name outside the order, a denied route, malformed status,
    /// missing required expiry, invalid time or a projection beyond the active limits.
    pub fn new(
        version: RecordVersion,
        parent: &OrderRecord,
        url: &Target,
        fields: AuthorizationRecordFields<'_>,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        // RFC 8555 §7.1.4. Local expiry is separate from the historical observation.
        if fields.status == "valid" && fields.expires.is_none() {
            return Err(ResumeError::InvalidRecord);
        }
        let record = Self {
            meta: Metadata::new(version, parent.version(), observed_at, routing)?
                .with_formats(parent.dialect()),
            order: parent.clone(),
            observation: None,
            url: url.clone(),
            name: fields.name.clone(),
            status: status(fields.status, limits)?,
            expires: fields.expires,
        };
        record.recheck(routing, limits)?;
        record.measured(limits)
    }

    /// Checks authenticated bytes against the exact parent, URL and independently trusted
    /// order name. The name binds the wildcard bit even if the order also includes the apex.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, unsupported formats, mismatched coordinates,
    /// noncanonical identifiers and any failure of [local projection](Self::new).
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &OrderRecord,
        trusted_url: &Target,
        trusted_name: &DnsName,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let (observed_at, saved) = decode::read_for::<decode::Authorization>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            Some(trusted_url),
            routing,
            limits,
            parent.dialect(),
        )?;
        let fields = saved.fields(trusted_name)?;
        Self::new(
            version,
            parent,
            trusted_url,
            fields,
            observed_at,
            routing,
            limits,
        )
    }

    fn recheck(&self, routing: &RoutingPolicy, limits: &Limits) -> Result<(), ResumeError> {
        let details = self.order.recheck(routing, limits)?;
        if self.version().id() == self.order.parent().id() {
            return Err(ResumeError::VersionMismatch);
        }
        // RFC 8555 §§7.1.3–7.1.4. OrderDetails::check authorized each ReadAuthorization URL.
        // Do not infer this URL from the DNS name or a position in the array.
        if !details.authorizations().contains(&self.url)
            || !self.order.reference().intent().names().contains(&self.name)
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }

    /// The exact authorization URL listed on the parent order.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// The canonical requested name, including its wildcard marker if applicable.
    #[must_use]
    pub const fn name(&self) -> &DnsName {
        &self.name
    }

    /// The authorization identifier without a wildcard marker.
    #[must_use]
    pub fn base(&self) -> &str {
        self.name.base()
    }

    /// Whether this authorization was for the wildcard form of its base name.
    #[must_use]
    pub fn wildcard(&self) -> bool {
        self.name.is_wildcard()
    }

    /// Exact historical status. Treat unknown text as untrusted and stop progression.
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// The original expiry, even if it has passed.
    #[must_use]
    pub const fn expires(&self) -> Option<SystemTime> {
        self.expires
    }
}

/// A DNS-01 challenge reference and status only (RFC 8555 §§7.5.1 and 8.4).
/// The caller checks the exact URL against the authenticated authorization's challenge list.
/// Reread the order and authorization, verify the current challenge and obtain fresh approval
/// before acknowledging. No token, TXT value or permission survives in this record.
pub struct ChallengeRecord {
    meta: Metadata,
    url: Target,
    status: Zeroizing<String>,
}

record!(ChallengeRecord, Challenge);

impl ChallengeRecord {
    /// Records a caller-authenticated DNS-01 URL on the given authorization revision.
    /// Both direct reads and acknowledgments must pass the current endpoint policy.
    ///
    /// # Errors
    ///
    /// Rejects an inconsistent parent, a denied route, malformed status, invalid time
    /// or a projection beyond the active limits.
    pub fn new(
        version: RecordVersion,
        parent: &AuthorizationRecord,
        url: &Target,
        status_text: &str,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        parent.recheck(routing, limits)?;
        if version.id() == parent.parent().id() || version.id() == parent.order.parent().id() {
            return Err(ResumeError::VersionMismatch);
        }
        for purpose in [Purpose::ReadChallenge, Purpose::Acknowledge] {
            authorize(routing, purpose, url, limits)?;
        }
        Self {
            meta: Metadata::new(version, parent.version(), observed_at, routing)?
                .with_formats(parent.dialect()),
            url: url.clone(),
            status: status(status_text, limits)?,
        }
        .measured(limits)
    }

    /// Restores authenticated bytes against a separately verified DNS-01 URL from this
    /// authorization. The parent's portable projection intentionally omits its challenge list.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, unsupported formats or challenge types,
    /// changed bindings and any failure of [local projection](Self::new).
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &AuthorizationRecord,
        trusted_url: &Target,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let (observed_at, saved) = decode::read_for::<decode::Challenge>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            Some(trusted_url),
            routing,
            limits,
            parent.dialect(),
        )?;
        Self::new(
            version,
            parent,
            trusted_url,
            saved.status()?,
            observed_at,
            routing,
            limits,
        )
    }

    /// The exact caller-authenticated challenge URL.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// The only supported challenge type, `dns-01`.
    #[must_use]
    pub const fn challenge_type(&self) -> &'static str {
        DNS_01
    }

    /// Exact historical challenge status. Even a pending status conveys no permission.
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }
}

/// A primary certificate URL and the order's pinned download formats (RFC 8555 §7.4.2).
/// Retain the verified identity, original DER, collection and acceptance decisions separately.
/// This projection cannot authorize a download or establish trust in a certificate.
pub struct CertificateRecord {
    formats: crate::Formats,
    meta: Metadata,
    pub(super) order: OrderRecord,
    url: Target,
    issuance: RecordId,
}

record!(CertificateRecord, Certificate);

impl CertificateRecord {
    /// Binds the primary certificate of a valid order to a caller-assigned issuance ID.
    ///
    /// # Errors
    ///
    /// Rejects a different URL, an order without valid status, denied routes, invalid time or a
    /// projection beyond the active limits.
    pub fn new(
        version: RecordVersion,
        parent: &OrderRecord,
        url: &Target,
        issuance: RecordId,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let details = parent.recheck(routing, limits)?;
        if version.id() == parent.parent().id() {
            return Err(ResumeError::VersionMismatch);
        }
        // RFC 8555 §§7.1.3 and 7.4.2. OrderDetails::check authorized the Download target.
        if details.status() != &OrderStatus::Valid || details.certificate() != Some(url) {
            return Err(ResumeError::BindingMismatch);
        }
        Self {
            meta: Metadata::new(version, parent.version(), observed_at, routing)?
                .with_formats(parent.dialect()),
            url: url.clone(),
            order: parent.clone(),
            formats: parent.reference().intent().formats(),
            issuance,
        }
        .measured(limits)
    }

    /// Restores authenticated bytes against the exact parent, URL and issuance identity.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, unsupported formats, changed bindings
    /// and any failure of [local projection](Self::new).
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &OrderRecord,
        trusted_url: &Target,
        issuance: RecordId,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let (observed_at, saved) = decode::read_for::<decode::Certificate>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            Some(trusted_url),
            routing,
            limits,
            parent.dialect(),
        )?;
        saved.check(issuance, parent.reference().intent().formats())?;
        Self::new(
            version,
            parent,
            trusted_url,
            issuance,
            observed_at,
            routing,
            limits,
        )
    }

    /// The checked primary certificate URL on the parent order.
    #[must_use]
    pub const fn url(&self) -> &Target {
        &self.url
    }

    /// The immutable, ordered list of accepted media types for this issuance.
    #[must_use]
    pub const fn formats(&self) -> &'static [&'static str] {
        self.formats.media_types()
    }

    /// Negotiation policy bound to every path under this certificate record.
    #[must_use]
    pub const fn policy(&self) -> crate::Formats {
        self.formats
    }

    /// The caller's protected issuance identity.
    #[must_use]
    pub const fn issuance(&self) -> RecordId {
        self.issuance
    }
}

// Design §10.1. Bound caller input before copying or scanning for controls.
fn status(value: &str, limits: &Limits) -> Result<Zeroizing<String>, ResumeError> {
    if value.len() > TEXT_BYTES.min(limits.resume_bytes()) {
        return Err(ResumeError::LimitExceeded);
    }
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(ResumeError::InvalidRecord);
    }
    let mut owned = Zeroizing::new(String::new());
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| ResumeError::Capacity)?;
    owned.push_str(value);
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use crate::{DirectoryUrl, ProviderId, Scope};

    use super::{
        ChallengeRecord, Limits, Metadata, RecordId, RecordVersion, ResumeError, RoutingPolicy,
        Target,
    };

    #[test]
    fn a_mismeasured_record_cannot_return_partial_or_padded_plaintext() {
        // Design §§10.1 and 12.4. Exercise the fixed writer independently of parent validation.
        let limits = Limits::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap();
        let directory = DirectoryUrl::new("https://ca.example/d", &limits).unwrap();
        let routes =
            RoutingPolicy::new(Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory));
        let version = |byte| RecordVersion::new(RecordId::new([byte; 16]).unwrap(), 1);
        let mut record = ChallengeRecord {
            meta: Metadata::new(version(2), version(3), UNIX_EPOCH, &routes).unwrap(),
            url: Target::parse("https://ca.example/c", &limits).unwrap(),
            status: zeroize::Zeroizing::new("pending".to_owned()),
        }
        .measured(&limits)
        .unwrap();
        let size = record.encode().unwrap().as_bytes().len();
        for wrong in [
            size.checked_sub(1).unwrap(),
            size.checked_add(1).unwrap(),
            usize::MAX,
        ] {
            record.meta.encoded_len = wrong;
            assert_eq!(record.encode().unwrap_err(), ResumeError::Capacity);
        }
    }
}
