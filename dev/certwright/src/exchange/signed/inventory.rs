//! Timed transitions in the caller's key inventory. Never hold a storage lock across a send.

use crate::{
    AccountRole, Clock, Crypto, FailureKind, Observer, PinPurpose, PinReservation, Registry,
    RegistryResult, Signer, Target, Transport,
};

use super::{
    super::{Attempt, Exchange},
    Access, Flow,
};

impl<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>
    Flow<'_, T, O, C, K, S, G>
{
    pub(super) fn stores(&self) -> Result<(), FailureKind> {
        let request = &self.request;
        request
            .claim
            .check_scope(self.op.scope)
            .map_err(|error| error.failure_kind())?;
        if request.registry.namespace() != request.claim.registry()
            || self.journal.as_bytes() == request.claim.registry().as_bytes()
        {
            return Err(FailureKind::Registry);
        }
        if self.client.observer.namespace() != self.journal
            || self.client.observer.durability() != self.durability
        {
            return Err(FailureKind::Observer);
        }
        Ok(())
    }

    async fn transaction<R>(
        &self,
        work: impl Future<Output = RegistryResult<R>> + Send,
    ) -> Result<R, FailureKind> {
        self.stores()?;
        let result = self
            .client
            .time
            .commit(self.op.commit_timeout, work)
            .await
            .map_err(|_| FailureKind::Registry)?;
        self.stores()?;
        result.map_err(|error| error.failure_kind())
    }

    /// Check an existing role before the first call to the signer, including `public()`.
    /// Registration establishes its own dedicated pending role during reservation.
    pub(super) async fn account(&self) -> Result<Option<Target>, FailureKind> {
        self.stores()?;
        self.client
            .time
            .check(&self.op.deadline, self.op.cancellation)?;
        let r = &self.request;
        if matches!(r.access, Access::Register { .. }) {
            return Ok(None);
        }
        let role = self
            .transaction(async { r.registry.account_role(self.op.scope, r.claim).await })
            .await?;
        self.client
            .time
            .check(&self.op.deadline, self.op.cancellation)?;
        match (&r.access, role) {
            (Access::Lookup { .. }, AccountRole::Pending | AccountRole::UnlocatedExisting) => {
                Ok(None)
            }
            (Access::Lookup { .. }, AccountRole::Active(url)) => Ok(Some(url)),
            (Access::Revocation(work), role) if work.intent.permits(&role) => {
                Ok(Some(work.kid().clone()))
            }
            (Access::Account { kid, .. }, AccountRole::Active(url)) if **kid == url => {
                Ok(Some(url))
            }
            _ => Err(FailureKind::KeyConflict),
        }
    }

    pub(super) async fn reserve(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        attempt: &mut Attempt,
    ) -> Result<(), FailureKind> {
        let Some(binding) = exchange.plan.binding() else {
            return Ok(());
        };
        self.client
            .time
            .check(&self.op.deadline, self.op.cancellation)?;
        let r = &self.request;
        let result = self
            .transaction(async {
                match binding.intent().purpose() {
                    PinPurpose::Register(_) => {
                        r.registry.reserve_account_key(r.claim, binding).await
                    }
                    PinPurpose::Finalize(_) => r.registry.pin_csr_exclusion(binding).await,
                }
            })
            .await?;
        match result {
            PinReservation::Deferred(delay) => Err(FailureKind::Deferred(delay)),
            PinReservation::Pinned(witness) if witness.binding() == binding => {
                let info = attempt.summary.pin.as_mut().ok_or(FailureKind::Registry)?;
                info.id = Some(witness.pin());
                attempt.witness = Some(witness);
                self.client
                    .time
                    .check(&self.op.deadline, self.op.cancellation)
            }
            PinReservation::Pinned(_) => Err(FailureKind::Registry),
        }
    }

    pub(super) async fn revalidate(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        attempt: &Attempt,
        original: Option<&Target>,
    ) -> Result<(), FailureKind> {
        let r = &self.request;
        match (exchange.plan.binding(), attempt.witness.as_ref()) {
            (Some(binding), Some(witness)) if binding == witness.binding() => {
                self.transaction(async { r.registry.revalidate_pin(witness).await })
                    .await?;
            }
            (None, None) if !matches!(r.access, Access::Register { .. }) => {}
            _ => return Err(FailureKind::Registry),
        }
        if self.account().await?.as_ref() != original {
            return Err(FailureKind::KeyConflict);
        }
        Ok(())
    }

    pub(super) async fn release(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        attempt: &mut Attempt,
    ) -> Result<(), FailureKind> {
        let Some(proof) = attempt.release.take() else {
            return Ok(());
        };
        let binding = exchange
            .plan
            .binding()
            .filter(|b| *b == proof.binding())
            .ok_or(FailureKind::Registry)?;
        // This is cleanup after a confirmed journal transition, including on cooperative stop.
        self.transaction(async { self.request.registry.release_pin(binding, &proof).await })
            .await?;
        let pin = attempt.summary.pin.as_mut().ok_or(FailureKind::Registry)?;
        pin.released = Some(proof.kind());
        Ok(())
    }
}
