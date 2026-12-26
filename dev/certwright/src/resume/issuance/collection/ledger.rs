//! Cross-check both authenticated sources before inspecting a completed body.
//! The chronological dispatch and refund decisions belong to the observer's transaction.
//! This check is order independent after joining the sorted attempt IDs (design §§8.3, 10.1).

use crate::{
    Crypto, Digest, Formats, Limits, Method, ObservationId, Purpose, RecordVersion, ResumeError,
    RoutingPolicy, Target,
    exchange::signed::MAX_POSTS,
    order::same_account,
    resume::{issuance::authorize, utc},
};

use super::{
    CertificateRecord, CollectionCharge, CollectionDebit, CollectionDispatch, CollectionOperation,
    CollectionSnapshot, History, Input, PathAttempt, artifact::Fetch, history,
};

#[derive(Default)]
pub(super) struct Totals {
    pub(super) attempts: u32,
    pub(super) spent: usize,
    pub(super) reserved: usize,
    pub(super) outstanding: u32,
    pub(super) target: Option<Digest>,
    pub(super) targets: Vec<Digest>,
    pub(super) visits: Vec<Visit>,
    pub(super) primary: Option<Fetch>,
    pub(super) alternates: Vec<Fetch>,
}

pub(super) struct Visit {
    pub(super) url: Target,
    pub(super) outstanding: bool,
    completed: bool,
}

fn check_grant(
    version: RecordVersion,
    input: &Input<'_>,
    routing: &RoutingPolicy,
    limits: &Limits,
) -> Result<u32, ResumeError> {
    let parent = input.parent;
    let snapshot = input.snapshot;
    let grant = &snapshot.budget;
    if snapshot.formats == Formats::LocalPebble {
        return Err(ResumeError::Unsupported);
    }
    #[cfg(feature = "mtc")]
    if snapshot.formats.is_mtc() != input.is_mtc() {
        return Err(ResumeError::Unsupported);
    }
    let order = &parent.order;
    order.recheck(routing, limits)?;
    if version.id() != grant.collection()
        || parent.policy() != snapshot.formats
        || parent.issuance() != grant.issuance()
        || order.reference().intent().creation().journal() != snapshot.journal
    {
        return Err(ResumeError::BindingMismatch);
    }
    let ancestors = [
        order.parent().id(),
        order.version().id(),
        parent.version().id(),
    ];
    if (input.paths().is_some() && ancestors.contains(&grant.issuance()))
        || ancestors.contains(&version.id())
        || ancestors.contains(&snapshot.ledger.id())
        || snapshot.ledger.id() == grant.collection()
        || snapshot.ledger.id() == grant.issuance()
    {
        return Err(ResumeError::VersionMismatch);
    }
    utc::observation(grant.expires())?;
    if grant.check(limits).is_err() {
        return Err(ResumeError::LimitExceeded);
    }
    if snapshot.attempts.len() != snapshot.debits.len()
        || input
            .history
            .is_some_and(|bindings| bindings.len() > snapshot.attempts.len())
    {
        return Err(ResumeError::BindingMismatch);
    }
    let attempts =
        u32::try_from(snapshot.attempts.len()).map_err(|_| ResumeError::LimitExceeded)?;
    if attempts > grant.attempt_limit() {
        return Err(ResumeError::LimitExceeded);
    }
    if let Some(paths) = input.paths() {
        paths.check_inputs(limits)?;
    }
    Ok(attempts)
}

pub(super) fn check(
    version: RecordVersion,
    input: &Input<'_>,
    routing: &RoutingPolicy,
    limits: &Limits,
    crypto: &impl Crypto,
) -> Result<Totals, ResumeError> {
    let attempts = check_grant(version, input, routing, limits)?;
    let parent = input.parent;
    let snapshot = input.snapshot;
    let grant = &snapshot.budget;
    let mut totals = Totals {
        attempts,
        ..Totals::default()
    };
    let mut previous = None;
    for (index, (row, debit)) in snapshot.attempts.iter().zip(snapshot.debits).enumerate() {
        if previous.is_some_and(|last| last >= row.id.attempt()) {
            return Err(ResumeError::InvalidRecord);
        }
        previous = Some(row.id.attempt());
        compare(row, debit, snapshot, parent, input.paths().is_some())?;
        let extension = input.paths().and_then(|paths| paths.attempts.get(index));
        if extension.is_some_and(|attempt| attempt.id != row.id) {
            return Err(ResumeError::BindingMismatch);
        }
        let target = row.target;
        let ceiling = match (row.method, row.purpose) {
            (Method::Head | Method::Get, Purpose::NewNonce) => {
                authorize(routing, Purpose::NewNonce, target, limits)?;
                if row.primary.is_some() || extension.is_some_and(|proof| proof.alternate.is_some())
                {
                    return Err(ResumeError::BindingMismatch);
                }
                if row.method == Method::Head {
                    0
                } else {
                    limits.nonce_error_bytes()
                }
            }
            (Method::Post, Purpose::Download) => {
                authorize(routing, Purpose::Download, target, limits)?;
                totals.visit(row, debit.target, parent, extension, grant.path_limit())?;
                limits.body_bytes()
            }
            _ => return Err(ResumeError::BindingMismatch),
        };
        if row.reserved > ceiling.min(grant.byte_limit()) || (row.reserved == 0) != (ceiling == 0) {
            return Err(ResumeError::LimitExceeded);
        }
        // Design §10.1. Compare exact URL bytes, including case and escapes, after
        // checking the purpose-specific route. A digest alone is never authority.
        if crypto
            .sha256(target.as_str().as_bytes())
            .map_err(|_| ResumeError::Crypto)?
            != debit.target
        {
            return Err(ResumeError::BindingMismatch);
        }
        totals.add(row, grant.byte_limit())?;
    }
    operations(input)?;
    if let Some(history) = input.history {
        history::check(parent, snapshot.nonce, history, routing, limits)?;
    }
    Ok(totals)
}

fn compare(
    row: &CollectionDispatch<'_>,
    debit: &CollectionDebit,
    snapshot: &CollectionSnapshot<'_>,
    parent: &CertificateRecord,
    with_paths: bool,
) -> Result<(), ResumeError> {
    // A revalidated completion requires the full path history, including its original
    // artifact and operation. The primary-only API still pins the current parent.
    if row.id != ObservationId::new(snapshot.journal, debit.attempt)
        || (!with_paths && row.primary.is_some() && row.certificate != parent.version())
        || !same_account(row.account, parent.order.reference().intent().account())
        || row.collection != snapshot.budget.collection()
        || row.collection != debit.collection
        || row.reserved != debit.reserved
        || row.charge != debit.charge
    {
        return Err(ResumeError::BindingMismatch);
    }
    Ok(())
}

impl Totals {
    fn visit(
        &mut self,
        row: &CollectionDispatch<'_>,
        target: Digest,
        parent: &CertificateRecord,
        extension: Option<&PathAttempt<'_>>,
        limit: usize,
    ) -> Result<(), ResumeError> {
        let primary = row.target == parent.url();
        let alternate = extension.and_then(|proof| proof.alternate);
        if primary == extension.is_some_and(|proof| proof.selection.is_some())
            || (primary && alternate.is_some())
            || (!primary && row.primary.is_some())
        {
            return Err(ResumeError::BindingMismatch);
        }
        let receipt = row.primary.or(alternate);
        let outstanding = row.charge == CollectionCharge::Reserved;
        // Never deduplicate by digest alone. Distinct spellings with the same digest
        // cannot be represented unambiguously by the v1 target set.
        if let Some(index) = self.targets.iter().position(|digest| *digest == target) {
            let visit = self
                .visits
                .get_mut(index)
                .ok_or(ResumeError::InvalidRecord)?;
            if &visit.url != row.target
                || (visit.completed && receipt.is_some())
                || (extension.is_some()
                    && ((visit.outstanding && (outstanding || receipt.is_some()))
                        || (outstanding && visit.completed)))
            {
                return Err(ResumeError::BindingMismatch);
            }
            visit.outstanding |= outstanding;
            visit.completed |= receipt.is_some();
        } else {
            if self.targets.len() >= limit {
                return Err(ResumeError::LimitExceeded);
            }
            if self.visits.iter().any(|visit| &visit.url == row.target) {
                return Err(ResumeError::BindingMismatch);
            }
            self.targets.push(target);
            self.visits.push(Visit {
                url: row.target.clone(),
                outstanding,
                completed: receipt.is_some(),
            });
        }
        if primary {
            self.target = Some(target);
        }
        if let Some(receipt) = receipt {
            let CollectionCharge::Settled(size) = row.charge else {
                return Err(ResumeError::BindingMismatch);
            };
            let fetch = Fetch {
                id: row.id,
                url: row.target.clone(),
                target,
                size,
                receipt,
            };
            if primary {
                self.primary = Some(fetch);
            } else {
                self.alternates.push(fetch);
            }
        }
        Ok(())
    }

    fn add(&mut self, row: &CollectionDispatch<'_>, limit: usize) -> Result<(), ResumeError> {
        let spent = match row.charge {
            CollectionCharge::Reserved => {
                self.reserved = self
                    .reserved
                    .checked_add(row.reserved)
                    .ok_or(ResumeError::LimitExceeded)?;
                self.outstanding = self
                    .outstanding
                    .checked_add(1)
                    .ok_or(ResumeError::LimitExceeded)?;
                0
            }
            CollectionCharge::Forfeited => row.reserved,
            CollectionCharge::Settled(bytes) if bytes <= row.reserved => bytes,
            CollectionCharge::Settled(_) => return Err(ResumeError::LimitExceeded),
        };
        self.spent = self
            .spent
            .checked_add(spent)
            .ok_or(ResumeError::LimitExceeded)?;
        if self
            .spent
            .checked_add(self.reserved)
            .is_none_or(|sum| sum > limit)
        {
            return Err(ResumeError::LimitExceeded);
        }
        Ok(())
    }
}

fn operations(input: &Input<'_>) -> Result<(), ResumeError> {
    let attempts = input.snapshot.attempts;
    let mut history = input.history.map(History::bindings);
    // At most one pointer per authenticated HTTP debit. No allocation based on the
    // serialized attempt_limit. Group independently of adapter-assigned ID ordering.
    let mut rows = Vec::<&CollectionDispatch<'_>>::new();
    rows.try_reserve_exact(attempts.len())
        .map_err(|_| ResumeError::Capacity)?;
    rows.extend(attempts.iter());
    rows.sort_unstable_by_key(|row| row.operation);
    for group in rows.chunk_by(|a, b| a.operation == b.operation) {
        let first = group.first().ok_or(ResumeError::InvalidRecord)?;
        // A one-to-one merge also rejects unsorted, duplicate and missing bindings.
        // An operation may have spent only a HEAD or a HEAD and fallback GET.
        let binding = match &mut history {
            Some(entries) => entries
                .next()
                .filter(|entry| entry.operation == first.operation)
                .ok_or(ResumeError::BindingMismatch)?,
            None => &CollectionOperation {
                operation: first.operation,
                attempt_limit: first.attempt_limit,
                certificate: input.parent,
                nonce: input.snapshot.nonce,
            },
        };
        if group.iter().any(|row| {
            row.certificate != binding.certificate.version()
                || (row.purpose == Purpose::NewNonce && Some(row.target) != binding.nonce)
        }) {
            return Err(ResumeError::BindingMismatch);
        }
        if u32::try_from(group.len()).map_err(|_| ResumeError::LimitExceeded)?
            > binding.attempt_limit
            || group
                .iter()
                .any(|row| row.attempt_limit != binding.attempt_limit)
        {
            return Err(ResumeError::LimitExceeded);
        }
        // RFC 8555 §§6.5 and 7.2, design §5.2. Only the initial POST can acquire
        // a nonce. Every retry uses a valid replacement from its rejection.
        let count = |method| group.iter().filter(|row| row.method == method).count();
        let heads = count(Method::Head);
        let gets = count(Method::Get);
        let posts = count(Method::Post);
        if heads > 1
            || gets > heads
            || posts > usize::from(MAX_POSTS)
            || count(Method::TlsProbe) != 0
        {
            return Err(ResumeError::InvalidRecord);
        }
        // RFC 8555 §7.2, RFC 9112 §6.3 and design §5.2. Even a HEAD 405/501 must
        // settle before fallback. Only a bodyless GET 204 can lead to a POST.
        // Zero settlement is necessary, never proof of status or nonce usability.
        // A terminal child can retain a reservation, forfeiture or GET error charge.
        if group.iter().any(|row| {
            let has_successor = match row.method {
                Method::Head => gets != 0 || posts != 0,
                Method::Get => posts != 0,
                Method::Post | Method::TlsProbe => false,
            };
            has_successor && row.charge != CollectionCharge::Settled(0)
        }) {
            return Err(ResumeError::BindingMismatch);
        }
    }
    if history.is_some_and(|remaining| remaining.count() != 0) {
        return Err(ResumeError::BindingMismatch);
    }
    Ok(())
}
