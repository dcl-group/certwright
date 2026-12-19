//! Separate leaf pins for competing attempts. A pin cannot grant order ownership (design §5.5).

use certwright::{
    AccountClaim, AccountRole, ExclusionWitness, PinBinding, PinId, PinReservation, Registry,
    RegistryError, RegistryId, RegistryResult, ReleaseKind, ReleaseProof, Scope,
};

use super::{Claim, Cut, Fault, Phase, Store, submission};

#[expect(
    clippy::unused_async_trait_impl,
    reason = "unpolled transactions must leave the inventory untouched"
)]
impl Registry for Store {
    fn namespace(&self) -> RegistryId {
        self.account.claim().registry()
    }

    async fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> RegistryResult<AccountRole> {
        assert_eq!(scope, self.account.scope());
        assert_eq!(claim, self.account.claim());
        Ok(AccountRole::Active(self.account.url().clone()))
    }

    async fn reserve_account_key(
        &self,
        _: &AccountClaim,
        _: &PinBinding,
    ) -> RegistryResult<PinReservation> {
        panic!("this account is already active")
    }

    async fn pin_csr_exclusion(&self, binding: &PinBinding) -> RegistryResult<PinReservation> {
        let pin = submission(binding);
        assert_eq!(binding.intent().claim(), self.account.claim());
        assert_eq!(pin.account(), self.account.url());
        assert_ne!(pin.leaf_fingerprint(), self.account.claim().fingerprint());
        let witness = {
            let mut state = self.lock();
            if pin.retry_of().is_some() && state.fail(Fault::Repin) {
                return Err(RegistryError::Unavailable);
            }
            let row = state.row(binding.attempt());
            if row.binding.as_ref() != Some(binding) || row.released.is_some() {
                return Err(RegistryError::InvalidBinding);
            }
            assert_eq!(row.phase, Phase::Allocated);
            let mut bytes = *binding.attempt().as_bytes();
            bytes[0] = 5;
            let id = PinId::new(bytes).unwrap();
            assert!(row.pin.replace(id).is_none());
            binding.witness(id)
        };
        if pin.retry_of().is_some() {
            self.pause(Cut::RetryPinned).await;
            if self.lock().fail(Fault::PinReply) {
                return Err(RegistryError::Unavailable);
            }
        }
        Ok(PinReservation::Pinned(witness))
    }

    async fn revalidate_pin(&self, witness: &ExclusionWitness) -> RegistryResult<()> {
        let state = self.lock();
        let row = &state.rows[&witness.binding().attempt()];
        if row.binding.as_ref() != Some(witness.binding())
            || row.pin != Some(witness.pin())
            || row.released.is_some()
        {
            return Err(RegistryError::InvalidBinding);
        }
        Ok(())
    }

    async fn release_pin(&self, binding: &PinBinding, proof: &ReleaseProof) -> RegistryResult<()> {
        let mut state = self.lock();
        let row = state.row(binding.attempt());
        assert_eq!(proof.binding(), binding);
        assert_eq!(row.binding.as_ref(), Some(binding));
        assert!(row.released.is_none());
        let expected = match row.phase {
            Phase::Fenced => ReleaseKind::Fenced,
            Phase::Settled(_) if row.pin.is_some() => ReleaseKind::Settled,
            _ => panic!("missing evidence for pin release"),
        };
        assert_eq!(proof.kind(), expected);
        if state.fail(Fault::Release) {
            return Err(RegistryError::Unavailable);
        }
        state.row(binding.attempt()).released = Some(proof.kind());
        if proof.kind() == ReleaseKind::Fenced && state.claim == Claim::Admitted(binding.attempt())
        {
            state.claim = Claim::Open;
        }
        Ok(())
    }
}
