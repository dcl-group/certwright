//! Inert, caller-authenticated issuance projections. Design §§3.1, 10.1 and 12.3.
//! Recheck the directory, account and current resources before authorizing any operation.

use std::time::SystemTime;

use crate::{
    FailureKind, Limits, OrderDetails, OrderReference, Purpose, RouteError, RoutingPolicy, Scope,
    Target,
};

use super::{AccountRecord, EncodedRecord, RecordVersion, ResumeError};

// Design §10.1. Only a complete order can outgrow the ordinary record ceiling.
#[derive(Clone, Copy)]
enum Kind {
    ProvisionalOrder,
    Order,
    Authorization,
    Challenge,
    Certificate,
    Path,
    ListCursor,
    Collection,
}

impl Kind {
    const fn tag(self) -> &'static str {
        match self {
            Self::ProvisionalOrder => "provisional_order",
            Self::Order => "order",
            Self::Authorization => "authorization",
            Self::Challenge => "challenge",
            Self::Certificate => "certificate",
            Self::Path => "path",
            Self::ListCursor => "list_cursor",
            Self::Collection => "collection",
        }
    }

    const fn limit(self, limits: &Limits) -> usize {
        match self {
            Self::Order => limits.order_resume_bytes(),
            _ => limits.resume_bytes(),
        }
    }
}

#[derive(Clone)]
struct Metadata {
    dialect: crate::RecordDialect,
    version: RecordVersion,
    parent: RecordVersion,
    observed_at: SystemTime,
    scope: Scope,
    encoded_len: usize,
}

impl Metadata {
    fn with_formats(mut self, selection: impl Into<crate::RecordDialect>) -> Self {
        self.dialect = selection.into();
        self
    }

    fn new(
        version: RecordVersion,
        parent: RecordVersion,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
    ) -> Result<Self, ResumeError> {
        if version.id() == parent.id() {
            return Err(ResumeError::VersionMismatch);
        }
        Ok(Self {
            dialect: crate::RecordDialect::Classic,
            version,
            parent,
            observed_at,
            scope: routing.scope().clone(),
            encoded_len: 0,
        })
    }
}

// Design §12.3. Never delegate formatting to stored data, even in alternate Debug.
macro_rules! redacted {
    ($name:ident $(<$lt:lifetime>)?) => {
        impl std::fmt::Debug for $name $(<$lt>)? {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    };
}

macro_rules! record {
    ($name:ident, $kind:ident) => {
        redacted!($name);

        impl $name {
            const KIND: Kind = Kind::$kind;

            fn measured(mut self, limits: &Limits) -> Result<Self, ResumeError> {
                self.meta.encoded_len = encode::measure(Self::KIND, &self.meta, &self, limits)?;
                Ok(self)
            }

            /// Emits one compact plaintext object. Encrypt and authenticate it before storage.
            /// The returned buffer is wiped on ordinary drop. Protect other copies independently.
            ///
            /// # Errors
            ///
            /// Fails if the checked size cannot be allocated or the exact bytes cannot be written.
            pub fn encode(&self) -> Result<EncodedRecord, ResumeError> {
                encode::write(Self::KIND, &self.meta, self)
            }

            /// The caller's authenticated resource identity and revision.
            #[must_use]
            pub const fn version(&self) -> RecordVersion {
                self.meta.version
            }

            /// Exact dialect checked against the protected parent record.
            #[must_use]
            pub const fn dialect(&self) -> crate::RecordDialect {
                self.meta.dialect
            }

            /// The exact parent record and revision required by this observation.
            #[must_use]
            pub const fn parent(&self) -> RecordVersion {
                self.meta.parent
            }

            /// The original UTC observation instant. It conveys no freshness guarantee.
            #[must_use]
            pub const fn observed_at(&self) -> SystemTime {
                self.meta.observed_at
            }
        }
    };
}

mod children;
mod collection;
pub use collection::*;
mod cursor;
pub use cursor::ListCursorRecord;
mod decode;
mod encode;
mod observed;
mod path;

pub use path::{PathRecord, PathRecordFields};

pub use children::{
    AuthorizationRecord, AuthorizationRecordFields, CertificateRecord, ChallengeRecord,
};

/// An authenticated order Location and creation intent without a checked order body.
/// After account recovery, use it only to reconcile by a separately admitted order read.
/// Quarantined evidence must never be supplied to this codec.
pub struct ProvisionalOrderRecord {
    meta: Metadata,
    reference: OrderReference,
}

record!(ProvisionalOrderRecord, ProvisionalOrder);

impl ProvisionalOrderRecord {
    /// Projects the authenticated Location of the original creation attempt (design §10.1).
    ///
    /// # Errors
    ///
    /// Rejects a complete order, a different account, a denied route, invalid time or an
    /// active limit violation. A complete order cannot be downgraded by discarding its echoes.
    pub fn new(
        version: RecordVersion,
        parent: &AccountRecord,
        reference: &OrderReference,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        if reference.details().is_some() {
            return Err(ResumeError::InvalidRecord);
        }
        check_account(parent, reference)?;
        check_reference(reference, routing, limits)?;
        Self {
            meta: Metadata::new(version, parent.version(), observed_at, routing)?
                .with_formats(parent.dialect()),
            reference: reference.clone(),
        }
        .measured(limits)
    }

    /// Restores an authenticated, fresh provisional record without granting a live permission.
    /// Independently verify the request, attempt, Location and absence of quarantine first.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, unsupported formats, changed bindings and
    /// any failure of [local projection](Self::new).
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &AccountRecord,
        trusted: &OrderReference,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let (observed_at, request) = decode::read_for::<decode::Request>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            Some(trusted.url()),
            routing,
            limits,
            parent.dialect(),
        )?;
        request.check(trusted.intent())?;
        Self::new(version, parent, trusted, observed_at, routing, limits)
    }

    /// The exact caller-authenticated reconciliation reference, without order details.
    #[must_use]
    pub const fn reference(&self) -> &OrderReference {
        &self.reference
    }
}

/// A complete classic order observation, including its immutable echoes (RFC 8555 §7.1.3).
/// A stored status never grants authority to acknowledge, finalize or download. Revalidate
/// the directory, read the account and reread the order and relevant authorizations first.
#[derive(Clone)]
pub struct OrderRecord {
    meta: Metadata,
    // V1 stores the resource projection only. The caller authenticates the attempt join.
    observation: Option<crate::ObservationId>,
    reference: OrderReference,
}

record!(OrderRecord, Order);

impl OrderRecord {
    /// Projects a checked order response or a previously restored complete reference.
    ///
    /// # Errors
    ///
    /// Rejects a provisional Location, different account, inconsistent order, denied route,
    /// invalid instant or a projection outside the current limits.
    pub fn new(
        version: RecordVersion,
        parent: &AccountRecord,
        reference: &OrderReference,
        observed_at: SystemTime,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        check_account(parent, reference)?;
        let record = Self {
            meta: Metadata::new(version, parent.version(), observed_at, routing)?
                .with_formats(parent.dialect()),
            reference: reference.clone(),
            observation: None,
        };
        record.recheck(routing, limits)?;
        record.measured(limits)
    }

    /// Restores a complete order after authenticating the bytes and latest record coordinates.
    ///
    /// Supply the independently verified request, attempt and exact Location. If `trusted`
    /// includes previous details, their stable fields are compared with this observation.
    /// With a provisional reference the caller must check any separately committed immutable
    /// echoes and quarantine state before using the result. No network request is made.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized input, unsupported formats, changed bindings or stable
    /// echoes and any failure of [local projection](Self::new).
    pub fn decode(
        bytes: &[u8],
        version: RecordVersion,
        parent: &AccountRecord,
        trusted: &OrderReference,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Self, ResumeError> {
        let (observed_at, order) = decode::read_for::<decode::Order>(
            bytes,
            Self::KIND,
            version,
            parent.version(),
            Some(trusted.url()),
            routing,
            limits,
            parent.dialect(),
        )?;
        let details = order.details(trusted.intent(), limits)?;
        let reference = trusted.clone().bound(details);
        let record = Self::new(version, parent, &reference, observed_at, routing, limits)?;
        if let Some(previous) = trusted.details() {
            previous
                .compare(record.details()?)
                .map_err(|_| ResumeError::BindingMismatch)?;
        }
        Ok(record)
    }

    /// The original request and exact order URL with checked details for comparison on reread.
    #[must_use]
    pub const fn reference(&self) -> &OrderReference {
        &self.reference
    }

    fn details(&self) -> Result<&OrderDetails, ResumeError> {
        self.reference.details().ok_or(ResumeError::InvalidRecord)
    }

    fn recheck(
        &self,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<&OrderDetails, ResumeError> {
        check_reference(&self.reference, routing, limits)?;
        let details = self.details()?;
        details
            .check(self.reference.intent(), routing, limits)
            .map_err(failure)?;
        Ok(details)
    }
}

fn check_account(parent: &AccountRecord, reference: &OrderReference) -> Result<(), ResumeError> {
    if parent.dialect() != reference.intent().formats().into() {
        return Err(ResumeError::BindingMismatch);
    }
    let trusted = parent.reference();
    let account = reference.intent().account();
    if !crate::order::same_account(trusted, account) {
        return Err(ResumeError::BindingMismatch);
    }
    Ok(())
}

fn check_reference(
    reference: &OrderReference,
    routing: &RoutingPolicy,
    limits: &Limits,
) -> Result<(), ResumeError> {
    // Reuse the current request, directory, account and ReadOrder checks, including reduced
    // limits on a reference built under an earlier policy. Never replace the original intent.
    OrderReference::from_trusted(reference.intent().clone(), reference.url(), routing, limits)
        .map_err(failure)?;
    Ok(())
}

fn failure(error: FailureKind) -> ResumeError {
    match error {
        FailureKind::BindingMismatch => ResumeError::BindingMismatch,
        FailureKind::PolicyDenied => ResumeError::PolicyDenied,
        FailureKind::InvalidInput => ResumeError::LimitExceeded,
        _ => ResumeError::InvalidRecord,
    }
}

fn authorize(
    routing: &RoutingPolicy,
    purpose: Purpose,
    target: &Target,
    limits: &Limits,
) -> Result<(), ResumeError> {
    routing.authorize(purpose, target, limits).map_err(|error| {
        if error == RouteError::TooLong {
            ResumeError::LimitExceeded
        } else {
            ResumeError::PolicyDenied
        }
    })
}
