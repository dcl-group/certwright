//! One shared timer for each exact destination, regardless of its incoming edge count.

use std::time::SystemTime;

use crate::{Deferral, FailureKind, PollApproval, PollSchedule, Relation, Target};

use super::{Graph, PathRef};

impl PathRef {
    /// Current timing restriction on the destination, including via another source.
    /// Use a fresh poll approval for this exact response. The absence of a local
    /// restriction never overrides the protected journal or a provider hold.
    ///
    /// # Errors
    ///
    /// Fails if the edge or shared collection is no longer consistent.
    pub fn pending(&self) -> Result<Option<PollSchedule>, FailureKind> {
        let graph = self.collection.lock()?;
        graph.check_edge(self)?;
        Ok(graph.timer(self.url()).cloned())
    }

    /// Whether a 202 would be eligible for a pending result at this instant.
    /// A newly published ordinary edge can make this false before completion.
    ///
    /// # Errors
    ///
    /// Fails if the source or collection is no longer consistent.
    pub fn optional_only(&self) -> Result<bool, FailureKind> {
        let graph = self.collection.lock()?;
        graph.check_edge(self)?;
        Ok(graph.optional_only(self))
    }

    pub(in crate::certificate) fn remember_poll(
        &self,
        timer: &PollSchedule,
    ) -> Result<(), FailureKind> {
        let mut graph = self.collection.lock()?;
        graph.check_edge(self)?;
        // An ordinary edge can arrive while a different branch is being fetched.
        // On a complete 202 under that stronger rule retire the earlier timer.
        if !graph.optional_only(self) {
            graph.pending.retain(|row| row.target() != self.url());
            return Err(FailureKind::InvalidResponse);
        }
        if let Some(row) = graph
            .pending
            .iter_mut()
            .find(|row| row.target() == self.url())
        {
            row.clone_from(timer);
        } else {
            if graph.pending.len() >= self.budget().path_limit() {
                return Err(FailureKind::BudgetExhausted);
            }
            graph.pending.push(timer.clone());
        }
        Ok(())
    }

    pub(in crate::certificate) fn confirm_poll(
        &self,
        timer: &PollSchedule,
    ) -> Result<(), FailureKind> {
        let mut graph = self.collection.lock()?;
        graph.check_edge(self)?;
        if graph.timer(self.url()) != Some(timer) {
            return Err(FailureKind::BindingMismatch);
        }
        if !graph.optional_only(self) {
            graph.pending.retain(|row| row.target() != self.url());
            return Err(FailureKind::InvalidResponse);
        }
        Ok(())
    }
}

impl Graph {
    fn timer(&self, url: &Target) -> Option<&PollSchedule> {
        self.pending.iter().find(|timer| timer.target() == url)
    }

    fn optional_only(&self, path: &PathRef) -> bool {
        path.formats().is_mtc()
            && path.relations().contains(&Relation::OptionalAlternate)
            && !self
                .incoming(path.url())
                .any(|(_, link)| link.relations().contains(&Relation::Alternate))
    }

    pub(super) fn check_approval(
        &self,
        path: &PathRef,
        decision: Option<&PollApproval>,
    ) -> Result<(), FailureKind> {
        match (self.timer(path.url()), decision) {
            (None, None) => Ok(()),
            (Some(timer), Some(approval)) if approval.applies_to(timer) => Ok(()),
            (Some(_), None) => Err(FailureKind::PolicyDenied),
            _ => Err(FailureKind::BindingMismatch),
        }
    }
}

impl PollApproval {
    pub(crate) fn check_time(&self, now: SystemTime) -> Result<(), FailureKind> {
        self.check_decision()?;
        if now >= self.not_before() {
            return Ok(());
        }
        let delay = self
            .not_before()
            .duration_since(now)
            .map_err(|_| FailureKind::PolicyDenied)?;
        Err(Deferral::new(delay).map_or(FailureKind::PolicyDenied, FailureKind::Deferred))
    }
}
