//! Rebuild in authenticated publication order, never in opaque attempt ID order.
//! Each source must be reachable before it can advertise any further destinations.
//! Compare the entire accepted edge sequence, including links not yet selected (design §8.2).

use std::{
    collections::{BTreeMap, BTreeSet},
    slice,
};

use crate::{
    CertificateRecord, Crypto, Digest, DownloadHead, FramingPolicy, IndexStatus, Limits,
    ObservationId, OrderRecord, PathRecord, Purpose, ReceiptMetadata, RecordId, RecordVersion,
    Relation, ResumeError, RoutingPolicy, Target, certificate::graph, resume::issuance::authorize,
};

use super::{
    Input, PathReceipt, PathSnapshot, PrimaryArtifact, RecoveredAlternate, RecoveredPrimary,
    artifact::{self, Material},
    ledger::Totals,
};

pub(super) struct Restored {
    pub(super) order: OrderRecord,
    pub(super) nonce: Option<Target>,
    pub(super) routing: RoutingPolicy,
    pub(super) limits: Limits,
    pub(super) sources: Vec<Source>,
    pub(super) paths: Vec<PathRecord>,
    pub(super) alternates: Vec<RecoveredAlternate>,
    #[cfg(feature = "mtc")]
    pub(super) pending: Vec<super::PendingPoll>,
    #[cfg(feature = "mtc")]
    pub(super) nonce_leases: Vec<Target>,
}

pub(super) struct Source {
    pub(super) head: ReceiptMetadata,
    pub(super) leaf_digest: Digest,
    fetch: ObservationId,
    edges: Vec<Target>,
}

struct Edge<'a> {
    current: &'a PathRecord,
    original: RecordVersion,
    certificate: RecordVersion,
    digest: Digest,
}

struct Replay<'a> {
    parent: &'a CertificateRecord,
    snapshot: &'a PathSnapshot<'a>,
    routing: &'a RoutingPolicy,
    limits: &'a Limits,
    ids: BTreeSet<RecordId>,
    remaining: slice::Iter<'a, PathRecord>,
    edges: BTreeMap<RecordId, Edge<'a>>,
    sources: Vec<Source>,
}

pub(super) fn check(
    input: &Input<'_>,
    totals: &Totals,
    primary: Option<&RecoveredPrimary>,
    routing: &RoutingPolicy,
    limits: &Limits,
    crypto: &impl Crypto,
) -> Result<Option<Box<Restored>>, ResumeError> {
    let Some(snapshot) = input.paths() else {
        return Ok(None);
    };
    if totals.alternates.len() != snapshot.alternates.len() {
        return Err(ResumeError::BindingMismatch);
    }
    let mut replay = Replay {
        parent: input.parent,
        snapshot,
        routing,
        limits,
        ids: BTreeSet::from([snapshot.collection.ledger.id()]),
        remaining: snapshot.paths.iter(),
        edges: BTreeMap::new(),
        sources: Vec::new(),
    };
    if let Some(root) = primary {
        let receipt = snapshot
            .primary
            .as_ref()
            .ok_or(ResumeError::BindingMismatch)?;
        replay.publish(receipt, &root.0, crypto)?;
    }
    let mut alternates = Vec::new();
    for row in snapshot.alternates {
        let fetch = totals
            .alternates
            .iter()
            .find(|fetch| fetch.id == row.artifact.fetch)
            .ok_or(ResumeError::BindingMismatch)?;
        if replay.sources.iter().any(|source| source.fetch == fetch.id) {
            return Err(ResumeError::BindingMismatch);
        }
        let material = artifact::recover(input, &row.artifact, row.body, fetch, limits, crypto)?;
        replay.publish(&row.receipt, &material, crypto)?;
        alternates.push(RecoveredAlternate {
            material,
            advertised_by: row
                .receipt
                .advertised_by
                .ok_or(ResumeError::BindingMismatch)?,
        });
    }
    if replay.remaining.len() != 0 {
        return Err(ResumeError::BindingMismatch);
    }
    ordinary_edges(snapshot.paths, primary, &alternates)?;
    replay.operations()?;
    Ok(Some(Box::new(Restored {
        order: input.parent.order.clone(),
        nonce: input.snapshot.nonce.cloned(),
        routing: routing.clone(),
        limits: limits.clone(),
        sources: replay.sources,
        paths: snapshot.paths.to_vec(),
        alternates,
        #[cfg(feature = "mtc")]
        pending: super::pending::check(input)?,
        #[cfg(feature = "mtc")]
        nonce_leases: super::pending::nonce_leases(input, totals)?,
    })))
}

// RFC 8555 §7.4.2 and MTC-09 §9.1. Compare exact DER at both ends of every ordinary
// edge, even when the source itself was optional, the link also named the optional
// relation, or the destination was committed before this edge appeared.
fn ordinary_edges(
    paths: &[PathRecord],
    primary: Option<&RecoveredPrimary>,
    alternates: &[RecoveredAlternate],
) -> Result<(), ResumeError> {
    let materials = primary
        .map(|root| &root.0)
        .into_iter()
        .chain(alternates.iter().map(|row| &row.material));
    for path in paths {
        if path.relations().contains(&Relation::Alternate)
            && let Some(target) = materials.clone().find(|row| &row.url == path.url())
        {
            let source = materials
                .clone()
                .find(|row| row.artifact.fetch == path.source_attempt())
                .ok_or(ResumeError::BindingMismatch)?;
            if source.chain.first() != target.chain.first() {
                return Err(ResumeError::BindingMismatch);
            }
        }
    }
    Ok(())
}

impl<'a> Replay<'a> {
    fn publish(
        &mut self,
        receipt: &PathReceipt<'a>,
        material: &Material,
        crypto: &impl Crypto,
    ) -> Result<(), ResumeError> {
        let row = &material.artifact;
        self.check_fetch(receipt, material)?;
        self.distinct(row.version.id())?;
        self.distinct(row.body.id())?;
        if let Some(decision) = row.acceptance {
            self.distinct(decision.id())?;
        }
        if let Some(past) = receipt.original.acceptance
            && Some(past.id()) != row.acceptance.as_ref().map(RecordVersion::id)
        {
            self.distinct(past.id())?;
        }
        let leaf = material.chain.first().ok_or(ResumeError::InvalidRecord)?;
        if crypto.sha256(leaf).map_err(|_| ResumeError::Crypto)? != receipt.leaf_digest {
            return Err(ResumeError::BindingMismatch);
        }
        let head = receipt.head.check(row, self.routing, self.limits)?;
        if !receipt.formats.permits(head.info()) {
            return Err(ResumeError::BindingMismatch);
        }
        let prior = self
            .sources
            .iter()
            .map(|source| (source.head.target(), source.edges.as_slice()));
        let accepted = graph::accepted(&head, &prior, receipt.formats);
        if accepted.len() != receipt.edges.len() {
            return Err(ResumeError::BindingMismatch);
        }
        let mut edges = Vec::new();
        for (link, &original) in accepted.into_iter().zip(receipt.edges) {
            let path = self.remaining.next().ok_or(ResumeError::BindingMismatch)?;
            self.distinct(path.version().id())?;
            path.check_parent(self.parent, self.limits)?;
            revision(
                original,
                receipt.original.certificate,
                path.version(),
                path.parent(),
            )?;
            if path.source_attempt() != row.fetch
                || path.observed_at() != row.observed_at
                || path.collection() != row.collection
                || path.url() != link.resolved()
                || path.relations() != link.relations()
            {
                return Err(ResumeError::BindingMismatch);
            }
            edges.push(path.url().clone());
            self.edges.insert(
                path.version().id(),
                Edge {
                    current: path,
                    original,
                    certificate: receipt.original.certificate,
                    digest: row.digest,
                },
            );
        }
        self.sources.push(Source {
            head,
            leaf_digest: receipt.leaf_digest,
            fetch: row.fetch,
            edges,
        });
        Ok(())
    }

    fn distinct(&mut self, id: RecordId) -> Result<(), ResumeError> {
        if self.ids.insert(id) {
            Ok(())
        } else {
            Err(ResumeError::VersionMismatch)
        }
    }

    fn check_fetch(
        &self,
        receipt: &PathReceipt<'_>,
        material: &Material,
    ) -> Result<(), ResumeError> {
        let row = material.artifact;
        let original = receipt.original;
        let index = self
            .snapshot
            .collection
            .attempts
            .binary_search_by_key(&row.fetch, |dispatch| dispatch.id)
            .map_err(|_| ResumeError::BindingMismatch)?;
        let dispatch = self
            .snapshot
            .collection
            .attempts
            .get(index)
            .ok_or(ResumeError::BindingMismatch)?;
        let attempt = self
            .snapshot
            .attempts
            .get(index)
            .ok_or(ResumeError::BindingMismatch)?;
        if original.certificate != dispatch.certificate
            || receipt.head.target != &material.url
            || receipt.advertised_by != attempt.selection.map(|selection| selection.source)
            || receipt.advertised_by.is_some() == self.sources.is_empty()
            || receipt.advertised_by.is_some_and(|id| {
                !self
                    .sources
                    .iter()
                    .any(|prior| prior.fetch == id && prior.edges.contains(&material.url))
            })
        {
            return Err(ResumeError::BindingMismatch);
        }
        artifact::distinct_ids(self.parent, &self.snapshot.collection, &original)?;
        check_artifact(&original, &row)
    }
}

// Design §10.1. A caller can verify a representation after its initial publication.
// This decision changes only the authenticated external reference. The body and all
// immutable fetch facts stay pinned, including when a parent is revalidated too.
fn check_artifact(
    original: &PrimaryArtifact<'_>,
    current: &PrimaryArtifact<'_>,
) -> Result<(), ResumeError> {
    if original.acceptance == current.acceptance {
        revision(
            original.version,
            original.certificate,
            current.version,
            current.certificate,
        )?;
    } else if original.version.id() != current.version.id()
        || original.version.revision() >= current.version.revision()
        || original.certificate.id() != current.certificate.id()
        || original.certificate.revision() > current.certificate.revision()
        || original
            .acceptance
            .zip(current.acceptance)
            .is_some_and(|(past, latest)| {
                past.id() == latest.id() && past.revision() >= latest.revision()
            })
    {
        return Err(ResumeError::VersionMismatch);
    }
    let expected = PrimaryArtifact {
        version: current.version,
        certificate: current.certificate,
        acceptance: current.acceptance,
        ..*original
    };
    if expected != *current {
        return Err(ResumeError::BindingMismatch);
    }
    Ok(())
}

impl DownloadHead<'_> {
    fn check(
        &self,
        artifact: &PrimaryArtifact<'_>,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<ReceiptMetadata, ResumeError> {
        if self.scope != routing.scope()
            || self.observed_at != artifact.observed_at
            || self.index == IndexStatus::NotApplicable
            || (routing.required_framing() == FramingPolicy::RawHttp1
                && self.framing != FramingPolicy::RawHttp1)
        {
            return Err(ResumeError::BindingMismatch);
        }
        let mut unique = BTreeSet::new();
        for link in self.links {
            authorize(routing, Purpose::Download, link.resolved(), limits)?;
            if !unique.insert(link.target()) {
                return Err(ResumeError::InvalidRecord);
            }
        }
        Ok(ReceiptMetadata::recovered(self))
    }
}

// Design §10.1. Revalidation advances the child together with its parent. A stale
// revision, a fork under an unchanged parent or a different child ID is not a refresh.
fn revision(
    first: RecordVersion,
    parent: RecordVersion,
    next: RecordVersion,
    later: RecordVersion,
) -> Result<(), ResumeError> {
    if first.id() != next.id()
        || parent.id() != later.id()
        || parent.revision() > later.revision()
        || first.revision().cmp(&next.revision()) != parent.revision().cmp(&later.revision())
    {
        return Err(ResumeError::VersionMismatch);
    }
    Ok(())
}

impl Replay<'_> {
    fn operations(&self) -> Result<(), ResumeError> {
        let collection = &self.snapshot.collection;
        let mut selected = Vec::new();
        selected
            .try_reserve_exact(self.snapshot.operations.len())
            .map_err(|_| ResumeError::Capacity)?;
        self.check_observation(&self.parent.order)?;
        for operation in self.snapshot.operations {
            self.check_observation(&operation.binding.certificate.order)?;
            if operation.budget != collection.budget || operation.formats != collection.formats {
                return Err(ResumeError::BindingMismatch);
            }
            if let Some(path) = operation.path {
                path.check_parent(operation.binding.certificate, self.limits)?;
                let edge = self.edge(path)?;
                let current = edge.current;
                revision(
                    edge.original,
                    edge.certificate,
                    path.version(),
                    path.parent(),
                )?;
                revision(
                    path.version(),
                    path.parent(),
                    current.version(),
                    current.parent(),
                )?;
                if path.url() != current.url()
                    || path.source_attempt() != current.source_attempt()
                    || path.observed_at() != current.observed_at()
                    || path.relations() != current.relations()
                    || path.collection() != current.collection()
                {
                    return Err(ResumeError::BindingMismatch);
                }
                selected.push(path);
            }
        }
        // Check intervening path revisions too. Opaque operation IDs imply no chronology.
        selected.sort_unstable_by_key(|path| (path.version().id(), path.parent().revision()));
        for pair in selected.windows(2) {
            if let [a, b] = pair
                && a.version().id() == b.version().id()
            {
                revision(a.version(), a.parent(), b.version(), b.parent())?;
            }
        }
        drop(selected);
        for (row, attempt) in collection.attempts.iter().zip(self.snapshot.attempts) {
            let operations = self.snapshot.operations;
            let index = operations
                .binary_search_by_key(&row.operation, |op| op.binding.operation)
                .map_err(|_| ResumeError::BindingMismatch)?;
            let operation = operations.get(index).ok_or(ResumeError::BindingMismatch)?;
            let order = &operation.binding.certificate.order;
            if row.id == order.reference().intent().creation()
                || row.operation == order.reference().intent().operation()
            {
                return Err(ResumeError::BindingMismatch);
            }
            if let Some(receipt) = row.primary.or(attempt.alternate)
                && (receipt.observed_at >= operation.budget.expires()
                    || order
                        .details()?
                        .expires()
                        .is_none_or(|end| receipt.observed_at >= end))
            {
                return Err(ResumeError::BindingMismatch);
            }
            match (operation.path, attempt.selection) {
                (None, None) => {}
                (Some(path), Some(via))
                    if via.path == path.version()
                        && via.url == path.url()
                        && via.relations == path.relations()
                        && via.source == path.source_attempt()
                        && via.source_digest == self.edge(path)?.digest
                        && Some(via.primary) == collection.artifact.map(|root| root.fetch)
                        && (row.purpose != Purpose::Download || row.target == via.url) => {}
                _ => return Err(ResumeError::BindingMismatch),
            }
        }
        Ok(())
    }

    fn check_observation(&self, order: &OrderRecord) -> Result<(), ResumeError> {
        // A reset allocator must not reuse a historical collection exchange for
        // a new order observation, even if the old exchange was only a nonce.
        if let Some(id) = order.observation
            && (id.journal() != self.snapshot.collection.journal
                || self
                    .snapshot
                    .collection
                    .attempts
                    .binary_search_by_key(&id, |row| row.id)
                    .is_ok())
        {
            return Err(ResumeError::BindingMismatch);
        }
        Ok(())
    }

    fn edge(&self, path: &PathRecord) -> Result<&Edge<'_>, ResumeError> {
        self.edges
            .get(&path.version().id())
            .ok_or(ResumeError::BindingMismatch)
    }
}
