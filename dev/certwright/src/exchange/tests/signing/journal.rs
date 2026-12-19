//! Trusted test adapters. Success of the journal methods models committed storage.

use std::future::ready;

use crate::{
    AccountClaim, AccountRole, AdapterResult, Admission, AdmissionRequest, Allocation,
    AllocationRequest, AttemptId, AttemptOrigin, BudgetStatus, CloseRequest, Dispatch,
    DispatchRequest, Durability, ExclusionWitness, JournalId, ListingBudget, Method, Observation,
    ObservationKind, Observer, PinBinding, PinReservation, Plan, Registry, RegistryError,
    RegistryId, RegistryResult, ReleaseProof, Scope, Settlement, UnsentProof,
};

use super::{Inventory, Journal, Mark, journal_id};

// A single search across several operations. The independent read cannot
// spend credit. Only committed dispatches, including nonce children, count.
#[derive(Default)]
pub(super) struct Search {
    pub(super) grant: Option<ListingBudget>,
    pub(super) inquiries: Vec<AttemptId>,
    pub(super) debits: Vec<AttemptId>,
}

impl Search {
    fn status(&self, plan: &Plan) -> BudgetStatus {
        let Some(grant) = self.grant else {
            return BudgetStatus::Denied;
        };
        assert_eq!(plan.listing(), Some(&grant));
        if u32::try_from(self.debits.len()).unwrap() < grant.attempt_limit() {
            BudgetStatus::Available
        } else {
            BudgetStatus::Exhausted
        }
    }
}

impl Observer for Journal {
    // These deterministic scripts model an isolated successful host transaction.
    fn supports_issuance(&self) -> bool {
        true
    }

    fn namespace(&self) -> JournalId {
        journal_id()
    }
    fn durability(&self) -> Durability {
        if self.0.volatile {
            Durability::Volatile
        } else {
            Durability::Durable
        }
    }

    fn check_budget(
        &self,
        plan: &Plan,
    ) -> impl Future<Output = AdapterResult<BudgetStatus>> + Send {
        assert_eq!(plan.method(), Method::Post);
        let mut search = self.0.search.lock().unwrap();
        search.inquiries.push(plan.attempt());
        ready(Ok(search.status(plan)))
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        if self
            .0
            .disk
            .as_ref()
            .is_some_and(|disk| disk.fenced(request.operation()))
        {
            return ready(Err(crate::AdapterError::PolicyDenied));
        }
        let result = self.0.note(Mark::Allocate).map(|()| {
            let id = if self.0.repeat_id {
                1
            } else {
                self.0.count(Mark::Allocate)
            };
            let origin = request.origin();
            let pin = request.pin_intent().cloned();
            if matches!(origin, AttemptOrigin::NonceFor(_)) {
                assert!(pin.is_none());
            }
            let allocation = request
                .allocated(AttemptId::new(u128::try_from(id).unwrap().to_be_bytes()).unwrap());
            assert_eq!(allocation.binding().map(PinBinding::intent), pin.as_ref());
            allocation
        });
        ready(result)
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        assert_eq!(
            request.plan().endpoint_revision().is_none(),
            request.plan().purpose() == crate::Purpose::Directory
        );
        ready(
            self.0
                .note(Mark::Admit)
                .and_then(|()| request.grant_for(self.0.permit_lifetime.unwrap_or(super::SECOND))),
        )
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let purpose = request.plan().purpose();
        let pause = self
            .0
            .pause_operation
            .is_none_or(|id| request.plan().operation() == id)
            && (!self.0.pause_in_retry
                || matches!(request.plan().origin(), AttemptOrigin::RetryOf(_)));
        if pause && self.0.pause_dispatch == Some((purpose, super::StopAt::BeforeRecord)) {
            self.0.control.wait_for_release().await;
        }
        // The application commits the current approval and credential eligibility
        // in the same transaction as the proposed signed debit (design §6.3).
        if self.0.policy_withdrawn.load(super::SeqCst) {
            assert!(request.plan().uses_external_binding());
            assert_eq!(
                request.plan().terms_consent().unwrap().revision(),
                Some("policy-1")
            );
            return Ok(request.deny());
        }
        let binding = request.plan().binding();
        assert_eq!(binding, request.witness().map(ExclusionWitness::binding));
        let mut grant = request.plan().body_limit();
        if let Some((_, allowance)) = self.0.response_budget
            && request.plan().method() == crate::Method::Post
        {
            grant = allowance;
        }
        let decision = if request.plan().listing().is_some() {
            let mut search = self.0.search.lock().unwrap();
            assert_eq!(search.status(request.plan()), BudgetStatus::Available);
            let id = request.plan().attempt();
            let decision = request.record(grant);
            if matches!(decision, Dispatch::Recorded(_)) {
                search.debits.push(id);
            }
            decision
        } else {
            request.record(grant)
        };
        if matches!(decision, Dispatch::Recorded(_)) {
            self.0.note(Mark::Debit)?;
            if pause && self.0.pause_dispatch == Some((purpose, super::StopAt::AfterRecord)) {
                self.0.control.wait_for_release().await;
            }
        }
        Ok(decision)
    }

    fn close_unsent(
        &self,
        request: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        *self.0.closed.lock().unwrap() = Some(request.reason());
        ready(self.0.note(Mark::Close).map(|()| request.closed()))
    }

    async fn observe(&self, event: Observation<'_>) -> AdapterResult<()> {
        let mark = match event.kind() {
            ObservationKind::Headers | ObservationKind::FramingRefused => Mark::Head,
            ObservationKind::Rejected(_) => Mark::Reject,
            ObservationKind::BodyLimit => return Ok(()),
            ObservationKind::Quarantine(_) => return Err(crate::AdapterError::PolicyDenied),
        };
        self.0.note(mark)?;
        if self.0.pause_signed_observation == Some(mark)
            && event.plan().method() == crate::Method::Post
        {
            self.0.control.wait_for_release().await;
        }
        Ok(())
    }

    async fn settle(&self, settlement: Settlement<'_>) -> AdapterResult<()> {
        assert_eq!(settlement.plan().attempt(), settlement.attempt().id);
        assert!(settlement.attempt().dispatched());
        self.0
            .effects
            .lock()
            .unwrap()
            .push(settlement.attempt().effect);
        self.0.note(Mark::Settle)?;
        let pause_rejection =
            self.0.pause_after == Some(Mark::Reject) && settlement.attempt().rejection.is_some();
        let pause_timeout = self.0.pause_after == Some(Mark::Settle)
            && settlement.failure() == Some(crate::FailureKind::Deadline);
        if pause_rejection || pause_timeout {
            self.0.control.wait_for_release().await;
        }
        Ok(())
    }
}

impl Registry for Inventory {
    fn namespace(&self) -> RegistryId {
        self.isolated.namespace()
    }

    async fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> RegistryResult<AccountRole> {
        if let Some(role) = &self.log.external_role {
            return role.clone();
        }
        self.isolated.account_role(scope, claim).await
    }

    async fn reserve_account_key(
        &self,
        claim: &AccountClaim,
        binding: &PinBinding,
    ) -> RegistryResult<PinReservation> {
        if let Some(disk) = &self.log.disk {
            disk.before_reservation(claim, binding);
        }
        let result = self.isolated.reserve_account_key(claim, binding).await?;
        self.log
            .note(Mark::Reserve)
            .map_err(|_| RegistryError::Unavailable)?;
        Ok(result)
    }

    async fn pin_csr_exclusion(&self, binding: &PinBinding) -> RegistryResult<PinReservation> {
        self.isolated.pin_csr_exclusion(binding).await
    }

    async fn revalidate_pin(&self, witness: &ExclusionWitness) -> RegistryResult<()> {
        self.isolated.revalidate_pin(witness).await
    }

    async fn release_pin(&self, binding: &PinBinding, proof: &ReleaseProof) -> RegistryResult<()> {
        self.isolated.release_pin(binding, proof).await?;
        self.log
            .note(Mark::Release)
            .map_err(|_| RegistryError::Unavailable)
    }
}
