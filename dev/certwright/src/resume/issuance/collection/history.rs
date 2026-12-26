//! Design §§3.1, 6.1 and 10.1. Operation IDs are opaque. Compare resource revisions
//! independently of the order in which the operation bindings and debits were joined.

use std::{cmp::Reverse, ptr};

use crate::{
    Limits, Purpose, RecordVersion, ResumeError, RoutingPolicy, Target, resume::issuance::authorize,
};

use super::{CertificateRecord, History};

pub(super) fn check(
    parent: &CertificateRecord,
    nonce: Option<&Target>,
    history: History<'_>,
    routing: &RoutingPolicy,
    limits: &Limits,
) -> Result<(), ResumeError> {
    // The operation join has already bounded this slice by the actual dispatch count
    // and released its scratch space. Borrow one pointer per operation, never a copy
    // of an order or its authorization URLs.
    let mut certificates = Vec::new();
    certificates
        .try_reserve_exact(history.len())
        .map_err(|_| ResumeError::Capacity)?;
    if let Some(target) = nonce {
        authorize(routing, Purpose::NewNonce, target, limits)?;
    }
    for operation in history.bindings() {
        if let Some(target) = operation.nonce {
            authorize(routing, Purpose::NewNonce, target, limits)?;
        }
        certificates.push(operation.certificate);
    }
    certificates.sort_unstable_by_key(|cert| Reverse(cert.version().revision()));

    // Compare neighbors, including the current parent even if it has no dispatch yet.
    // Comparing only to the current revision would miss forks between older records.
    let mut later = parent;
    let mut observation = parent.order.observation;
    for earlier in certificates {
        if ptr::eq(earlier, later) {
            continue;
        }
        check_versions(earlier, later)?;
        let order = &earlier.order;
        let next = &later.order;
        if earlier.issuance() != later.issuance()
            || earlier.policy() != later.policy()
            || earlier.url() != later.url()
            || !order.reference().same_resource(next.reference())
        {
            return Err(ResumeError::BindingMismatch);
        }
        let details = order.recheck(routing, limits)?;
        if order.version() == next.version() {
            // V1 omits the observing attempt. Keep the known ID across imported copies
            // of the same revision so they cannot mask two different live observations.
            if order.observed_at() != next.observed_at()
                || details != next.details()?
                || observation
                    .zip(order.observation)
                    .is_some_and(|(a, b)| a != b)
            {
                return Err(ResumeError::BindingMismatch);
            }
            observation = observation.or(order.observation);
        } else {
            details
                .compare(next.details()?)
                .map_err(|_| ResumeError::BindingMismatch)?;
            observation = order.observation;
        }
        later = earlier;
    }
    Ok(())
}

fn check_versions(
    earlier: &CertificateRecord,
    later: &CertificateRecord,
) -> Result<(), ResumeError> {
    let ordered =
        |a: RecordVersion, b: RecordVersion| a.id() == b.id() && a.revision() <= b.revision();
    if !ordered(earlier.version(), later.version())
        || !ordered(earlier.parent(), later.parent())
        || !ordered(earlier.order.parent(), later.order.parent())
        || (earlier.version() == later.version()
            && (earlier.parent() != later.parent() || earlier.observed_at() != later.observed_at()))
        || (earlier.parent() == later.parent() && earlier.order.parent() != later.order.parent())
    {
        return Err(ResumeError::VersionMismatch);
    }
    Ok(())
}
