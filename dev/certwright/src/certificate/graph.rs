//! One live, bounded graph for a completed primary (design §§8.2 and 10.1).
//! Only the observer can authorize dispatch or debit the collection. This graph
//! joins successful results in this process without granting restart authority.

use std::{
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::{
    CollectionBudget, Deferral, Digest, Download, FailureKind, Formats, Limits, Link, LinkStatus,
    ObservationId, Purpose, ReceiptMetadata, Relation, RoutingPolicy, Target,
};

use super::Candidate;

#[cfg(feature = "mtc")]
mod polling;

// Design §§4.3 and 10.1. At most 16 successful sources with 32 links each.
pub(crate) const MAX_EDGES: usize = 512;

/// One alternate advertised by an original, successfully retrieved chain.
///
/// Preserve the advertising attempt and all its applicable relations separately
/// from the destination's fetch attempt. A URL, digest or header alone cannot
/// produce this reference. Clones share the same graph and never replenish the grant.
///
/// ```compile_fail
/// use certwright::{PathRef, Target};
/// fn from_url(url: Target) -> PathRef {
///     PathRef { url }
/// }
/// ```
#[derive(Clone)]
pub struct PathRef {
    collection: Arc<Collection>,
    source: Arc<Candidate>,
    link: Link,
}

redacted!(PathRef);

// Only the graph and the operation own a visit. A plan or a receipt can outlive
// the operation without keeping it active. Volatile settlement can finish before
// the operation returns. Until delivery, losing the operation closes every alias.
#[derive(Clone, Default)]
pub(super) struct Visit(Arc<AtomicBool>);

impl Visit {
    fn active(&self) -> bool {
        Arc::strong_count(&self.0) > 1
    }

    fn withheld(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub(super) fn delivered(self) {
        self.0.store(false, Ordering::Release);
    }
}

impl PathRef {
    /// Exact resolved destination for a separate, authenticated POST-as-GET.
    #[must_use]
    pub fn url(&self) -> &Target {
        self.link.resolved()
    }

    /// The complete observed relation set for this exact source and destination.
    /// Only the ordinary alternate relation is actionable in the classic profile.
    #[must_use]
    pub fn relations(&self) -> &[Relation] {
        self.link.relations()
    }

    /// Journal and signed attempt that fetched the advertising representation.
    #[must_use]
    pub fn source_attempt(&self) -> ObservationId {
        self.source.observed_by
    }

    /// Protected receipt of the actual advertising response, including its exact URL.
    /// After recovery this is the [resource projection](crate::DownloadHead). Location and
    /// retry diagnostics are unavailable and human links are omitted. Consult the protected
    /// journal for the original advice and holds.
    #[must_use]
    pub fn source_metadata(&self) -> &ReceiptMetadata {
        &self.source.metadata
    }

    /// SHA-256 of the entire original advertising representation for storage comparison.
    #[must_use]
    pub fn source_digest(&self) -> Digest {
        self.source.digest
    }

    /// The original primary fetch, including for a link on another alternate.
    #[must_use]
    pub fn primary_attempt(&self) -> ObservationId {
        self.primary().observed_by
    }

    /// Immutable grant for the entire collection.
    #[must_use]
    pub fn budget(&self) -> &CollectionBudget {
        &self.primary().budget
    }

    /// Ordered negotiation policy of the original collection.
    #[must_use]
    pub fn formats(&self) -> Formats {
        self.primary().formats
    }

    pub(super) fn check_candidate(
        &self,
        head: &ReceiptMetadata,
        leaf: &[u8],
    ) -> Result<(), FailureKind> {
        let graph = self.collection.lock()?;
        graph.check_edge(self)?;
        graph.check_leaf(self.url(), leaf)?;
        // A contradictory outgoing edge cannot be recorded as a completed visit.
        // Publication checks again in case a sibling settled in the meantime.
        if self.formats().is_mtc() {
            graph.outgoing(self.primary(), head, leaf)?;
        }
        Ok(())
    }

    // Called by volatile settlement while the operation still has exclusive ownership.
    // No second observer transaction is needed if delivery is interrupted.
    pub(crate) fn withhold_until_delivery(&self) -> Result<(), FailureKind> {
        let graph = self.collection.lock()?;
        let (_, visit) = graph
            .active
            .iter()
            .find(|(url, visit)| url == self.url() && visit.active())
            .ok_or(FailureKind::BindingMismatch)?;
        visit.0.store(true, Ordering::Release);
        Ok(())
    }

    /// Snapshot of all accepted advertising attempts for this exact destination,
    /// in publication order. A durable observer must compare each with its own
    /// protected receipt and edge records. Another source can arrive concurrently.
    ///
    /// # Errors
    ///
    /// Fails closed if a source or the collection no longer matches the original path.
    pub fn incoming_sources(&self) -> Result<Vec<ObservationId>, FailureKind> {
        let graph = self.collection.lock()?;
        graph.check_edge(self)?;
        graph
            .sources
            .iter()
            .filter(|node| node.edges.contains(self.url()))
            .map(|node| {
                node.candidate.check_against(self.primary())?;
                Ok(node.candidate.observed_by)
            })
            .collect()
    }

    /// Look up the already completed fetch for this exact destination, including
    /// through a different edge. This historical observation gives no trust decision.
    /// An absent result does not rule out an outstanding request or authorize a send.
    ///
    /// # Errors
    ///
    /// Fails closed if the graph or a prior result no longer matches the collection.
    pub fn fetched_by(&self) -> Result<Option<ObservationId>, FailureKind> {
        let graph = self.collection.lock()?;
        graph.check_edge(self)?;
        graph.completed(self.primary(), self.url())
    }

    pub(crate) fn order_observation(&self) -> &crate::OrderObservation {
        self.primary().certificate.order()
    }

    pub(super) fn primary(&self) -> &Candidate {
        &self.collection.primary
    }

    pub(crate) fn check(
        &self,
        request: &Download,
        routing: &RoutingPolicy,
        limits: &Limits,
    ) -> Result<Option<Weak<()>>, FailureKind> {
        if request.formats() == Formats::LocalPebble {
            return Err(FailureKind::Unsupported);
        }
        let root = self.primary();
        if request.formats() != root.formats
            || request.budget() != &root.budget
            || request.certificate().url() != root.metadata.target()
            || request.certificate().order().observed_by() != root.certificate.order().observed_by()
            || root.metadata.scope() != routing.scope()
        {
            return Err(FailureKind::BindingMismatch);
        }
        // The plan separately checks the original certificate and the selected destination.
        routing
            .authorize(Purpose::Download, self.source.metadata.target(), limits)
            .map_err(|_| FailureKind::PolicyDenied)?;
        let mut graph = self.collection.lock()?;
        graph.check_visit(self)?;
        Ok(self.formats().is_mtc().then(|| graph.watch(self.url())))
    }

    // An unsettled debit is still fenced separately by the observer.
    pub(super) fn begin(&self, request: &Download) -> Result<Visit, FailureKind> {
        let mut graph = self.collection.lock()?;
        graph.check_visit(self)?;
        if request.target() != self.url() {
            return Err(FailureKind::BindingMismatch);
        }
        if graph.completed(self.primary(), self.url())?.is_some() {
            return Err(FailureKind::PolicyDenied);
        }
        graph
            .active
            .retain(|(_, visit)| visit.active() || visit.withheld());
        if graph.active.iter().any(|(url, _)| url == self.url()) {
            return Err(FailureKind::Deferred(
                Deferral::new(Duration::from_secs(1)).map_err(|_| FailureKind::PolicyDenied)?,
            ));
        }
        #[cfg(feature = "mtc")]
        graph.check_approval(self, request.poll())?;
        let visit = Visit::default();
        graph.active.push((self.url().clone(), visit.clone()));
        Ok(visit)
    }

    pub(super) fn attach(&self, result: &Arc<Candidate>) -> Result<Arc<[Self]>, FailureKind> {
        let mut graph = self.collection.lock()?;
        graph.check_edge(self)?;
        if result.metadata.target() != self.url() {
            return Err(FailureKind::BindingMismatch);
        }
        graph.publish(&self.collection, result)
    }
}

struct Collection {
    primary: Arc<Candidate>,
    graph: Mutex<Graph>,
}

impl Collection {
    fn lock(&self) -> Result<MutexGuard<'_, Graph>, FailureKind> {
        self.graph.lock().map_err(|_| FailureKind::Observer)
    }
}

pub(super) fn start(primary: &Arc<Candidate>) -> Result<Arc<[PathRef]>, FailureKind> {
    let collection = Arc::new(Collection {
        primary: Arc::clone(primary),
        graph: Mutex::default(),
    });
    let mut graph = collection.lock()?;
    graph.publish(&collection, primary)
}

// These are verified, committed sources only. A successful reconstruction shares one
// graph across all returned references. No historical bytes can supply the live order.
pub(crate) struct Committed<'a> {
    pub(crate) formats: Formats,
    #[cfg(feature = "mtc")]
    pub(crate) properties: Option<&'a crate::CertificateProperties>,
    pub(crate) head: &'a ReceiptMetadata,
    pub(crate) fetch: ObservationId,
    pub(crate) digest: Digest,
    pub(crate) pem: &'a [u8],
    pub(crate) chain: &'a [Vec<u8>],
}

pub(crate) fn restore<'a>(
    certificate: &crate::CertificateRef,
    budget: CollectionBudget,
    sources: impl Iterator<Item = Committed<'a>>,
    #[cfg(feature = "mtc")] pending: &[crate::PendingPoll],
    #[cfg(feature = "mtc")] clock: &impl crate::Clock,
    #[cfg(feature = "mtc")] origins: Option<&mut super::PollOrigins>,
) -> Result<Vec<PathRef>, FailureKind> {
    #[cfg(feature = "mtc")]
    let timers = if pending.is_empty() {
        Vec::new()
    } else {
        let origins = origins.ok_or(FailureKind::BindingMismatch)?;
        let origin = (clock.utc(), clock.now());
        pending
            .iter()
            .map(|poll| {
                super::PollSchedule::restored(
                    poll,
                    budget,
                    origin,
                    origins,
                    &certificate.view.guard,
                )
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut candidates = sources.map(|source| {
        let (leaf, rest) = source
            .chain
            .split_first()
            .ok_or(FailureKind::BindingMismatch)?;
        Ok(Arc::new(Candidate {
            certificate: certificate.clone(),
            budget,
            formats: source.formats,
            #[cfg(feature = "mtc")]
            properties: source.properties.cloned(),
            observed_by: source.fetch,
            metadata: source.head.clone(),
            digest: source.digest,
            pem: source.pem.into(),
            leaf: leaf.clone(),
            rest: rest.to_vec(),
        }))
    });
    let primary = candidates.next().ok_or(FailureKind::BindingMismatch)??;
    let collection = Arc::new(Collection {
        primary: Arc::clone(&primary),
        graph: Mutex::default(),
    });
    let mut graph = collection.lock()?;
    let mut paths = Vec::new();
    for candidate in std::iter::once(Ok(primary)).chain(candidates) {
        paths.extend(graph.publish(&collection, &candidate?)?.iter().cloned());
    }
    #[cfg(feature = "mtc")]
    {
        graph.pending = timers;
    }
    paths.retain(|path| {
        !graph
            .sources
            .iter()
            .any(|node| node.candidate.metadata.target() == path.url())
    });
    Ok(paths)
}

// Keep no PathRef in the graph itself. Every published source owns just its original
// immutable candidate and the subset of destination URLs accepted for traversal.
struct Source {
    candidate: Arc<Candidate>,
    edges: Vec<Target>,
}

#[derive(Default)]
struct Graph {
    sources: Vec<Source>,
    active: Vec<(Target, Visit)>,
    // One withdrawal handle per selected destination. A pending signature, nonce
    // request or socket can observe a conflict without acquiring the graph lock.
    watches: Vec<(Target, Arc<()>)>,
    #[cfg(feature = "mtc")]
    pending: Vec<super::PollSchedule>,
    edges: usize,
}

impl Graph {
    fn watch(&mut self, url: &Target) -> Weak<()> {
        self.watches.retain(|(_, token)| Arc::weak_count(token) > 0);
        if let Some((_, token)) = self.watches.iter().find(|(target, _)| target == url) {
            return Arc::downgrade(token);
        }
        let token = Arc::new(());
        let guard = Arc::downgrade(&token);
        self.watches.push((url.clone(), token));
        guard
    }

    fn check_edge(&self, path: &PathRef) -> Result<(), FailureKind> {
        let source = &path.source;
        let info = source.metadata.info();
        if !self
            .sources
            .iter()
            .any(|node| Arc::ptr_eq(&node.candidate, source) && node.edges.contains(path.url()))
            || info.link_status() != LinkStatus::Valid
            || !actionable(path.relations(), path.formats())
            || !info
                .links()
                .iter()
                .any(|link| link.resolved() == path.url() && link.relations() == path.relations())
        {
            return Err(FailureKind::BindingMismatch);
        }
        source.check_against(path.primary())
    }

    fn incoming<'a>(&'a self, url: &'a Target) -> impl Iterator<Item = (&'a Candidate, &'a Link)> {
        self.sources.iter().filter_map(move |node| {
            if !node.edges.contains(url) {
                return None;
            }
            let link = node
                .candidate
                .metadata
                .info()
                .links()
                .iter()
                .find(|link| link.resolved() == url)?;
            Some((node.candidate.as_ref(), link))
        })
    }

    // RFC 8555 §7.4.2 binds an ordinary edge to the advertising leaf. MTC draft 09 §9.1
    // can introduce a distinct leaf through an optional edge. Even before a fetch, two
    // different ordinary requirements rule out every possible response at this target.
    fn required_leaf<'a>(&'a self, url: &'a Target) -> Result<Option<&'a [u8]>, FailureKind> {
        let mut leaves = self.incoming(url).filter_map(|(source, link)| {
            link.relations()
                .contains(&Relation::Alternate)
                .then_some(source.leaf.as_slice())
        });
        let first = leaves.next();
        if leaves.any(|leaf| Some(leaf) != first) {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(first)
    }

    fn check_visit(&self, path: &PathRef) -> Result<(), FailureKind> {
        self.check_edge(path)?;
        if self
            .active
            .iter()
            .any(|(target, visit)| target == path.url() && !visit.active() && visit.withheld())
        {
            return Err(FailureKind::PolicyDenied);
        }
        self.required_leaf(path.url())?;
        Ok(())
    }

    fn check_leaf(&self, url: &Target, leaf: &[u8]) -> Result<(), FailureKind> {
        if self
            .required_leaf(url)?
            .is_some_and(|required| required != leaf)
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }

    // Every incoming edge shares the original artifact, even if it appeared after
    // completion. Recheck all ordinary constraints before using that association.
    fn completed(
        &self,
        root: &Candidate,
        url: &Target,
    ) -> Result<Option<ObservationId>, FailureKind> {
        let Some(node) = self
            .sources
            .iter()
            .find(|node| node.candidate.metadata.target() == url)
        else {
            return Ok(None);
        };
        node.candidate.check_against(root)?;
        self.check_leaf(url, &node.candidate.leaf)?;
        Ok(Some(node.candidate.observed_by))
    }

    fn outgoing<'a>(
        &self,
        root: &Candidate,
        head: &'a ReceiptMetadata,
        leaf: &[u8],
    ) -> Result<Vec<&'a Link>, FailureKind> {
        let prior = self
            .sources
            .iter()
            .map(|node| (node.candidate.metadata.target(), node.edges.as_slice()));
        let links = accepted(head, &prior, root.formats);
        for link in &links {
            if self.completed(root, link.resolved())?.is_some()
                && link.relations().contains(&Relation::Alternate)
                && self.sources.iter().any(|node| {
                    node.candidate.metadata.target() == link.resolved()
                        && node.candidate.leaf != leaf
                })
            {
                return Err(FailureKind::BindingMismatch);
            }
        }
        Ok(links)
    }

    fn publish(
        &mut self,
        collection: &Arc<Collection>,
        candidate: &Arc<Candidate>,
    ) -> Result<Arc<[PathRef]>, FailureKind> {
        let root = &collection.primary;
        let url = candidate.metadata.target();
        candidate.check_against(root)?;
        if !self.sources.is_empty() {
            if self.incoming(url).next().is_none() {
                return Err(FailureKind::BindingMismatch);
            }
            self.check_leaf(url, &candidate.leaf)?;
        }
        if self.sources.len() >= root.budget.path_limit() {
            return Err(FailureKind::BudgetExhausted);
        }
        if self.sources.iter().any(|node| {
            node.candidate.metadata.target() == url
                || node.candidate.observed_by == candidate.observed_by
        }) {
            return Err(FailureKind::BindingMismatch);
        }
        // Serialize cycle detection, reuse checks and insertion. The bounded RFC 8288
        // parser already merged identical destinations and rejected ambiguous lists.
        let mut paths = Vec::new();
        let mut edges = Vec::new();
        for link in self.outgoing(root, &candidate.metadata, &candidate.leaf)? {
            edges.push(link.resolved().clone());
            paths.push(PathRef {
                collection: Arc::clone(collection),
                source: Arc::clone(candidate),
                link: link.clone(),
            });
        }
        self.add_edges(edges.len())?;
        // Only withdraw after all fallible checks. A failed publication cannot
        // change another branch. Existing observations remain available.
        for path in &paths {
            if path.relations().contains(&Relation::Alternate)
                && self.watches.iter().any(|(target, _)| target == path.url())
                && self.check_leaf(path.url(), &candidate.leaf).is_err()
            {
                self.watches.retain(|(target, _)| target != path.url());
            }
        }
        #[cfg(feature = "mtc")]
        self.pending.retain(|poll| poll.target() != url);
        self.sources.push(Source {
            candidate: Arc::clone(candidate),
            edges,
        });
        Ok(paths.into())
    }

    fn add_edges(&mut self, additional: usize) -> Result<(), FailureKind> {
        self.edges = self
            .edges
            .checked_add(additional)
            .filter(|&count| count <= MAX_EDGES)
            .ok_or(FailureKind::BudgetExhausted)?;
        Ok(())
    }
}

// Replay and live publication must accept precisely the same subset of a complete
// resource receipt. Compute reverse reachability once per source, including the source
// itself. At most the path ceiling plus one URL can become an ancestor (design §8.2).
pub(crate) fn accepted<'a, 'b>(
    head: &'a ReceiptMetadata,
    prior: &(impl Iterator<Item = (&'b Target, &'b [Target])> + Clone),
    formats: Formats,
) -> Vec<&'a Link> {
    let info = head.info();
    if info.link_status() != LinkStatus::Valid {
        return Vec::new();
    }
    let mut ancestors = vec![head.target()];
    let mut pending = vec![head.target()];
    while let Some(url) = pending.pop() {
        for (parent, edges) in prior.clone() {
            if edges.contains(url) && !ancestors.contains(&parent) {
                ancestors.push(parent);
                pending.push(parent);
            }
        }
    }
    info.links()
        .iter()
        .filter(|link| {
            actionable(link.relations(), formats) && !ancestors.contains(&link.resolved())
        })
        .collect()
}

// MTC draft 09 §9.1. In classic collections an optional relation remains inert.
fn actionable(relations: &[Relation], formats: Formats) -> bool {
    relations.contains(&Relation::Alternate)
        || (formats.is_mtc() && relations.contains(&Relation::OptionalAlternate))
}

impl Candidate {
    // RFC 8555 §7.4.2 and design §8.2. Reuse requires the exact ordinary leaf
    // and a completed response in this collection and order observation.
    fn check_against(&self, primary: &Self) -> Result<(), FailureKind> {
        if self.formats != primary.formats
            || self.formats == Formats::LocalPebble
            || self.formats != self.certificate.order().reference().intent().formats()
            || self.budget != primary.budget
            || self.observed_by.journal() != primary.observed_by.journal()
            || self.certificate.order().observed_by() != primary.certificate.order().observed_by()
            || self.certificate.url() != primary.metadata.target()
            || self.metadata.scope() != primary.metadata.scope()
            || self.metadata.status() != 200
            || !self.formats.permits(self.metadata.info())
            || (!self.formats.is_mtc() && self.leaf != primary.leaf)
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::FailureKind;

    use super::Graph;

    // Design §§4.3 and 10.1. Reject the entire addition, including on arithmetic
    // overflow. The full graph can arise from 16 successful sources on the wire.
    #[test]
    fn excessive_edges_never_truncate_or_mutate_the_accepted_graph() {
        let mut graph = Graph::default();
        graph.add_edges(511).unwrap();
        for excess in [2, usize::MAX] {
            assert_eq!(graph.add_edges(excess), Err(FailureKind::BudgetExhausted));
            assert_eq!(graph.edges, 511);
        }
        graph.add_edges(1).unwrap();
        assert_eq!(graph.add_edges(1), Err(FailureKind::BudgetExhausted));
        assert_eq!(graph.edges, 512);
    }
}
