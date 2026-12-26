//! Rebind selected destinations only after live account and order verification.
//! No request, admission, key access or grant mutation occurs here (design §§8.2 and 10.1).

use crate::{
    AccountOrigin, AccountSnapshot, CertificateRef, Client, Clock, Crypto, Durability, FailureKind,
    Observer, OrderOrigin, PathRef, Transport, certificate::graph, order::same_account,
};

use super::{
    CollectionRecord,
    artifact::Material,
    replay::{Restored, Source},
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto> Client<T, O, C, K> {
    /// Rebuild one shared graph and return its unfetched references in publication
    /// order, excluding outstanding visits and destinations that would exceed the path grant.
    /// A failed, settled visit keeps its slot. Different sources can name the same destination.
    ///
    /// First authenticate and [check the entire stored collection](CollectionRecord::decode_with_paths)
    /// locally. Fence old workers, reconcile uncertain transactions, revalidate the directory,
    /// [read the account](Self::read_account) and [reread the order](Self::read_order).
    /// Project the current order with [its observation](crate::OrderRecord::from_observation)
    /// and revalidate the certificate, artifacts and edges under new child revisions. Use
    /// [the complete history](CollectionRecord::new_with_paths) with this client's routes,
    /// limits and provider. For MTC, use `decode_mtc` and `new_mtc` with the original visit
    /// history and active polls. If supplied, the current nonce endpoint must match the latest
    /// directory. Commit the new revision atomically before continuing.
    ///
    /// This local step never downloads, retries, resets credit or establishes trust. The durable
    /// observer must still serialize visits, enforce current status, holds and every original
    /// charge, and recheck all source bindings at admission and dispatch. A separate caller
    /// decision and operation are required for each new request. For MTC, use
    /// `download_mtc_path` and check the restored timer even on a newly ordinary edge.
    /// A successful MTC rebind supersedes earlier path handles for the same order on
    /// this client, even when no new handles are available. Reapprove pending
    /// polls on the returned handles. The new path permissions and restored timer
    /// origins take effect together. A failed rebind leaves the current graph intact.
    ///
    /// # Errors
    ///
    /// Rejects volatile accounting, unverified or stale permissions, different policy or
    /// bindings, changed digests, elapsed expiry and exhausted HTTP or byte grants. If all
    /// remaining credit is reserved, no references are returned until reconciliation.
    /// A concurrent MTC rebind or a new timer can supersede this reconstruction.
    pub fn resume_paths(
        &self,
        account: &AccountSnapshot,
        certificate: &CertificateRef,
        collection: &CollectionRecord,
    ) -> Result<Vec<PathRef>, FailureKind> {
        if self.observer.durability() != Durability::Durable || !self.observer.supports_issuance() {
            return Err(FailureKind::Unsupported);
        }
        let history = collection
            .restored
            .as_deref()
            .ok_or(FailureKind::BindingMismatch)?;
        let root = collection.primary().ok_or(FailureKind::BindingMismatch)?;
        let current = certificate.order();
        let confirmed = account.usable().ok_or(FailureKind::BindingMismatch)?;
        let reference = confirmed.as_unconfirmed().reference();
        if account.origin() != AccountOrigin::Read
            || current.origin() != OrderOrigin::Read
            || current.observed_by().journal() != self.observer.namespace()
            || !same_account(reference, current.reference().intent().account())
            || history.order.observation != Some(current.observed_by())
            || history.order.compare_observation(current).is_err()
            || root.source() != certificate.url()
            || self.routing != history.routing
            || self.limits != history.limits
        {
            return Err(FailureKind::BindingMismatch);
        }
        let directory = self
            .cached_directory()?
            .ok_or(FailureKind::BindingMismatch)?;
        if history
            .nonce
            .as_ref()
            .is_some_and(|target| target != directory.data().new_nonce())
        {
            return Err(FailureKind::BindingMismatch);
        }
        let active = self.accounts.current_confirmation(confirmed)?;
        self.orders.current(&certificate.view.guard)?;
        let end = current
            .details()
            .expires()
            .ok_or(FailureKind::BindingMismatch)?
            .min(collection.budget().expires());
        if self.time.clock().utc() >= end {
            return Err(FailureKind::Deadline);
        }
        if collection.attempts_used() >= collection.budget().attempt_limit()
            || collection.spent_bytes() >= collection.budget().byte_limit()
        {
            return Err(FailureKind::BudgetExhausted);
        }
        #[cfg(feature = "mtc")]
        let mut next = (collection.dialect() == crate::RecordDialect::Mtc09Tai08)
            .then(|| self.orders.prepare_paths(&certificate.view.guard))
            .transpose()?;
        #[cfg(feature = "mtc")]
        let rebound = next
            .as_ref()
            .map(|state| certificate.with_path_epoch(std::sync::Arc::downgrade(&state.epoch)));
        let mut paths = history.rebind(
            #[cfg(feature = "mtc")]
            rebound.as_ref().unwrap_or(certificate),
            #[cfg(not(feature = "mtc"))]
            certificate,
            collection,
            &root.0,
            self.crypto(),
            #[cfg(feature = "mtc")]
            self.time.clock(),
            #[cfg(feature = "mtc")]
            next.as_mut().map(|state| &mut state.origins),
        )?;
        // Reservations affect eligibility only. Authenticate every source and
        // reconstruct the original waits even if no credit is currently available.
        if collection
            .spent_bytes()
            .checked_add(collection.reserved_bytes())
            == Some(collection.budget().byte_limit())
        {
            paths.clear();
        }
        #[cfg(feature = "mtc")]
        paths.retain(|path| !history.nonce_leases.contains(path.url()));
        let visits = &collection.totals.visits;
        paths.retain(
            |path| match visits.iter().find(|visit| &visit.url == path.url()) {
                None => visits.len() < collection.budget().path_limit(),
                Some(visit) => !visit.outstanding,
            },
        );
        // A provider or clock callback can interleave with a directory, account or order read.
        if self.time.clock().utc() >= end {
            return Err(FailureKind::Deadline);
        }
        if !active.live() {
            return Err(FailureKind::BindingMismatch);
        }
        self.orders.current(&certificate.view.guard)?;
        self.current_for(&directory)?;
        #[cfg(feature = "mtc")]
        if let Some(state) = next {
            self.orders.install_paths(&certificate.view.guard, state)?;
        }
        Ok(paths)
    }
}

impl Restored {
    fn rebind(
        &self,
        certificate: &CertificateRef,
        collection: &CollectionRecord,
        root: &Material,
        crypto: &impl Crypto,
        #[cfg(feature = "mtc")] clock: &impl Clock,
        #[cfg(feature = "mtc")] origins: Option<&mut crate::certificate::PollOrigins>,
    ) -> Result<Vec<PathRef>, FailureKind> {
        let materials =
            std::iter::once(root).chain(self.alternates.iter().map(|row| &row.material));
        let mut sources = Vec::new();
        let formats = self.order.reference().intent().formats();
        for (source, material) in self.sources.iter().zip(materials) {
            sources.push(source.committed(material, formats, crypto)?);
        }
        #[cfg(feature = "mtc")]
        for poll in collection.pending() {
            if crypto
                .sha256(poll.target().as_str().as_bytes())
                .map_err(|_| FailureKind::Crypto)?
                != poll.digest()
            {
                return Err(FailureKind::BindingMismatch);
            }
        }
        graph::restore(
            certificate,
            *collection.budget(),
            sources.into_iter(),
            #[cfg(feature = "mtc")]
            collection.pending(),
            #[cfg(feature = "mtc")]
            clock,
            #[cfg(feature = "mtc")]
            origins,
        )
    }
}

impl Source {
    fn committed<'a>(
        &'a self,
        material: &'a Material,
        formats: crate::Formats,
        crypto: &impl Crypto,
    ) -> Result<graph::Committed<'a>, FailureKind> {
        let digest = |bytes| crypto.sha256(bytes).map_err(|_| FailureKind::Crypto);
        let leaf = material.chain.first().ok_or(FailureKind::BindingMismatch)?;
        let row = &material.artifact;
        if digest(material.url.as_str().as_bytes())? != row.target
            || digest(&material.pem)? != row.digest
            || digest(leaf)? != self.leaf_digest
        {
            return Err(FailureKind::BindingMismatch);
        }
        Ok(graph::Committed {
            head: &self.head,
            fetch: row.fetch,
            digest: row.digest,
            pem: &material.pem,
            chain: &material.chain,
            formats,
            #[cfg(feature = "mtc")]
            properties: material.properties.as_ref(),
        })
    }
}
