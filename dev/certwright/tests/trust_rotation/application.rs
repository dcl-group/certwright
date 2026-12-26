//! Test-only caller policy for existing accounts. One critical section covers trust
//! generation changes, inventory eligibility and the journal's decision to debit.

use std::{
    collections::BTreeMap,
    future::{poll_fn, ready},
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

use certwright::{
    AccountClaim, AccountReference, AccountRole, AdapterError, AdapterResult, Admission,
    AdmissionRequest, Allocation, AllocationRequest, AttemptId, AttemptOrigin, CancelSignal,
    Certainty, CloseRequest, Confirmed, DirectorySnapshot, Dispatch, DispatchRequest, Evidence,
    ExclusionWitness, FailureKind, HttpWrite, JournalId, Method, Observation, ObservationKind,
    Observer, OperationContext, OperationId, PinBinding, PinReservation, Plan, ProfileSelection,
    ProviderId, Purpose, Receipt, Registry, RegistryError, RegistryId, RegistryResult,
    ReleaseProof, Scope, Settlement, UnsentProof,
};

#[derive(Clone)]
pub(super) struct Access {
    pub directory: DirectorySnapshot,
    pub profile: ProfileSelection,
    pub confirmed: Confirmed,
}

struct Current {
    account: AccountReference,
    access: Option<Access>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cut {
    BeforeDebit,
    AfterDebit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Allocated,
    Admitted,
    Denied,
    Debited,
    Settled,
}

struct Row {
    scope: Scope,
    operation: OperationId,
    origin: AttemptOrigin,
    purpose: Option<Purpose>,
    phase: Phase,
    grant: Option<usize>,
    status: Option<u16>,
}

#[derive(Default)]
struct State {
    current: BTreeMap<ProviderId, Current>,
    rows: BTreeMap<AttemptId, Row>,
    delay: Option<(OperationId, Cut)>,
}

impl State {
    fn active(&self, scope: &Scope) -> Option<&Current> {
        self.current
            .get(&scope.provider())
            .filter(|entry| entry.account.scope() == scope)
    }

    // Check every other prerequisite independently. A mismatched target or account
    // must not satisfy the test for the stale generation.
    fn current_generation(&self, plan: &Plan) -> bool {
        let scope = plan.scope();
        let current = &self.current[&scope.provider()];
        let account = &current.account;
        assert_eq!(account.scope().directory(), scope.directory());
        assert!(plan.binding().is_none());
        let eligible = match (plan.purpose(), plan.method(), plan.origin()) {
            (Purpose::Directory, Method::Get, AttemptOrigin::Initial) => {
                plan.target() == plan.scope().directory().target() && plan.claim().is_none()
            }
            (Purpose::NewNonce, Method::Head, AttemptOrigin::NonceFor(parent)) => {
                let row = &self.rows[&parent];
                row.phase == Phase::Admitted
                    && row.operation == plan.operation()
                    && &row.scope == plan.scope()
                    && plan.claim().is_none()
                    && plan.target().authority() == account.url().authority()
                    && plan.target().origin_form() == super::peer::NONCE
            }
            (
                Purpose::ReadAccount | Purpose::UpdateContacts,
                Method::Post,
                AttemptOrigin::Initial,
            ) => {
                plan.claim() == Some(account.claim())
                    && plan.account_url() == Some(account.url())
                    && plan.target() == account.url()
            }
            _ => false,
        };
        assert!(eligible);
        let current_generation = account.scope().generation() == scope.generation();
        if current_generation && plan.purpose() == Purpose::UpdateContacts {
            assert!(current.access.is_some());
        }
        current_generation
    }

    fn row(&mut self, plan: &Plan, phase: Phase) -> &mut Row {
        let row = self.rows.get_mut(&plan.attempt()).unwrap();
        assert_eq!(&row.scope, plan.scope());
        assert_eq!(row.operation, plan.operation());
        assert_eq!(row.origin, plan.origin());
        assert_eq!(row.phase, phase);
        if row.phase != Phase::Allocated {
            assert_eq!(row.purpose, Some(plan.purpose()));
        }
        row
    }
}

#[derive(Default)]
pub(super) struct Application {
    state: Mutex<State>,
}

impl Application {
    // The application reauthorizes the existing key and account under a new generation.
    // Replacing this entry drops its cached permissions, even when the roots change back.
    pub fn activate(&self, account: AccountReference) {
        let mut state = self.state.lock().unwrap();
        let provider = account.scope().provider();
        if let Some(old) = state.current.get(&provider) {
            assert!(account.scope().generation() > old.account.scope().generation());
            assert_eq!(account.claim(), old.account.claim());
            assert_eq!(account.url(), old.account.url());
        }
        state.current.insert(
            provider,
            Current {
                account,
                access: None,
            },
        );
    }

    pub fn publish(&self, access: Access) -> bool {
        let mut state = self.state.lock().unwrap();
        let scope = access.directory.scope();
        let entry = state.current.get_mut(&scope.provider()).unwrap();
        if entry.account.scope() != scope {
            return false;
        }
        let observed = access.confirmed.as_unconfirmed().reference();
        assert_eq!(observed.scope(), scope);
        assert_eq!(observed.claim(), entry.account.claim());
        assert_eq!(observed.url(), entry.account.url());
        assert!(entry.access.replace(access).is_none());
        true
    }

    pub fn cached(&self, scope: &Scope) -> Option<Access> {
        self.state.lock().unwrap().active(scope)?.access.clone()
    }

    // Drive the operation only to the selected side of the dispatch transaction.
    // The scenario chooses when to poll it again. No timing assumption orders the calls.
    pub async fn suspend(&self, op: OperationId, cut: Cut, mut work: Pin<&mut impl Future>) {
        let previous = self.state.lock().unwrap().delay.replace((op, cut));
        assert!(previous.is_none());
        poll_fn(|cx| {
            assert!(
                work.as_mut().poll(cx).is_pending(),
                "update missed dispatch pause"
            );
            if self.state.lock().unwrap().delay.is_none() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    async fn pause(&self, op: OperationId, cut: Cut) {
        let pause = self
            .state
            .lock()
            .unwrap()
            .delay
            .take_if(|next| *next == (op, cut));
        if pause.is_some() {
            tokio::task::yield_now().await;
        }
    }

    // Allocations, committed debits (including no handoff), and settlements.
    pub fn counts(&self) -> (usize, usize, usize) {
        let state = self.state.lock().unwrap();
        let debits = state
            .rows
            .values()
            .filter(|row| row.grant.is_some())
            .count();
        let settled = state
            .rows
            .values()
            .filter(|row| row.phase == Phase::Settled)
            .count();
        (state.rows.len(), debits, settled)
    }

    pub fn check(&self, op: &OperationContext<'_>, evidence: &Evidence) {
        assert_eq!(evidence.operation, op.operation);
        assert_eq!(&evidence.correlation, op.correlation);
        assert_eq!(
            evidence.cancellation_requested,
            op.cancellation.is_cancelled()
        );
        let state = self.state.lock().unwrap();
        assert_eq!(evidence.journal, Some(Journal(self).namespace()));
        assert_eq!(
            state
                .rows
                .values()
                .filter(|row| row.operation == evidence.operation)
                .count(),
            evidence.attempts.len()
        );
        for attempt in &evidence.attempts {
            let row = &state.rows[&attempt.id];
            assert_eq!(&row.scope, op.scope);
            assert_eq!(row.operation, evidence.operation);
            assert_eq!(row.purpose, Some(attempt.purpose));
            assert_eq!(row.grant, attempt.body_grant);
            assert_eq!(row.grant.is_some(), attempt.dispatched());
            assert_eq!(row.status, attempt.status);
            assert_eq!(row.status.is_some(), attempt.headers_recorded);
            assert_eq!(
                row.phase,
                if attempt.settled {
                    Phase::Settled
                } else {
                    Phase::Denied
                }
            );
            assert!(attempt.pin.is_none() && attempt.retry_of.is_none());
        }
    }
}

// One shared inventory with a preexisting synthetic account per provider. No registration,
// key reservations, issuance, or changes of key ownership are allowed in this fixture.
impl Registry for Application {
    fn namespace(&self) -> RegistryId {
        RegistryId::new([10; 16]).unwrap()
    }

    fn account_role(
        &self,
        scope: &Scope,
        claim: &AccountClaim,
    ) -> impl Future<Output = RegistryResult<AccountRole>> + Send {
        ready(
            self.state
                .lock()
                .unwrap()
                .active(scope)
                .filter(|entry| entry.account.claim() == claim)
                .map(|entry| AccountRole::Active(entry.account.url().clone()))
                .ok_or(RegistryError::KeyConflict),
        )
    }

    fn reserve_account_key(
        &self,
        _: &AccountClaim,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn pin_csr_exclusion(
        &self,
        _: &PinBinding,
    ) -> impl Future<Output = RegistryResult<PinReservation>> + Send {
        ready(Err(RegistryError::KeyConflict))
    }

    fn revalidate_pin(
        &self,
        _: &ExclusionWitness,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::InvalidBinding))
    }

    fn release_pin(
        &self,
        _: &PinBinding,
        _: &ReleaseProof,
    ) -> impl Future<Output = RegistryResult<()>> + Send {
        ready(Err(RegistryError::InvalidBinding))
    }
}

pub(super) struct Journal<'a>(pub &'a Application);

impl Observer for Journal<'_> {
    fn namespace(&self) -> JournalId {
        JournalId::new([11; 16]).unwrap()
    }

    fn allocate(
        &self,
        request: AllocationRequest<'_>,
    ) -> impl Future<Output = AdapterResult<Allocation>> + Send {
        let mut state = self.0.state.lock().unwrap();
        assert_eq!(request.journal(), self.namespace());
        assert!(request.pin_intent().is_none());
        if state.active(request.scope()).is_none() {
            return ready(Err(AdapterError::PolicyDenied));
        }
        let number = u128::try_from(state.rows.len())
            .unwrap()
            .checked_add(1)
            .unwrap();
        let id = AttemptId::new(number.to_be_bytes()).unwrap();
        let row = Row {
            scope: request.scope().clone(),
            operation: request.operation(),
            origin: request.origin(),
            purpose: None,
            phase: Phase::Allocated,
            grant: None,
            status: None,
        };
        assert!(state.rows.insert(id, row).is_none());
        ready(Ok(request.allocated(id)))
    }

    fn admit<'a>(
        &self,
        request: AdmissionRequest<'a>,
    ) -> impl Future<Output = AdapterResult<Admission<'a>>> + Send {
        let mut state = self.0.state.lock().unwrap();
        let plan = request.plan();
        assert!(state.current_generation(plan));
        let row = state.row(plan, Phase::Allocated);
        row.purpose = Some(plan.purpose());
        row.phase = Phase::Admitted;
        ready(Ok(request.grant()))
    }

    async fn dispatch(&self, request: DispatchRequest<'_>) -> AdapterResult<Dispatch> {
        let op = request.plan().operation();
        assert!(request.witness().is_none());
        self.0.pause(op, Cut::BeforeDebit).await;
        let decision = {
            let mut state = self.0.state.lock().unwrap();
            let plan = request.plan();
            let current = state.current_generation(plan);
            let limit = plan.body_limit();
            let row = state.row(plan, Phase::Admitted);
            if !current {
                row.phase = Phase::Denied;
                return Ok(request.deny());
            }
            let decision = request.record(limit);
            let Dispatch::Recorded(receipt) = &decision else {
                panic!("unexpected local dispatch refusal");
            };
            assert_eq!(receipt.body_limit(), limit);
            row.phase = Phase::Debited;
            row.grant = Some(receipt.body_limit());
            decision
        };
        self.0.pause(op, Cut::AfterDebit).await;
        Ok(decision)
    }

    fn close_unsent(
        &self,
        _: CloseRequest<'_>,
    ) -> impl Future<Output = AdapterResult<UnsentProof>> + Send {
        // The stale permit must reach the dispatch decision, never stop at an earlier check.
        ready(Err(AdapterError::Failed))
    }

    fn observe(&self, event: Observation<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut state = self.0.state.lock().unwrap();
        let row = state.row(event.plan(), Phase::Debited);
        assert_eq!(event.kind(), ObservationKind::Headers);
        let Receipt::Headers(head) = event.receipt() else {
            panic!("missing accepted head")
        };
        assert_eq!(head.scope(), event.plan().scope());
        assert_eq!(head.target(), event.plan().target());
        assert_eq!(head.status(), 200);
        assert!(row.status.replace(head.status()).is_none());
        ready(Ok(()))
    }

    fn settle(&self, request: Settlement<'_>) -> impl Future<Output = AdapterResult<()>> + Send {
        let mut state = self.0.state.lock().unwrap();
        let row = state.row(request.plan(), Phase::Debited);
        let attempt = request.attempt();
        assert_eq!(attempt.id, request.plan().attempt());
        assert_eq!(row.grant, Some(request.body_limit()));
        assert_eq!(row.status.is_some(), attempt.headers_recorded);
        if !attempt.handed_off() {
            assert_eq!(request.failure(), Some(FailureKind::Cancelled));
            assert_eq!(attempt.effect, Certainty::Unknown);
            assert_eq!(request.body_charge(), 0);
            assert!(!request.may_have_lost_hold());
        } else if row.status.is_none() {
            assert_eq!(request.failure(), Some(FailureKind::TlsCertificate));
            assert_eq!(request.body_charge(), request.body_limit());
            assert_eq!(attempt.http_write(), HttpWrite::NotStarted);
            assert!(!request.may_have_lost_hold());
        } else {
            assert_eq!(request.failure(), None);
            assert_eq!(Some(request.body_charge()), attempt.body_bytes);
        }
        row.phase = Phase::Settled;
        ready(Ok(()))
    }
}

// A single operation owns this signal and has one polling task.
#[derive(Default)]
pub(super) struct Stop(Mutex<(bool, Option<Waker>)>);

impl Stop {
    pub fn request(&self) {
        let mut state = self.0.lock().unwrap();
        state.0 = true;
        let waker = state.1.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl CancelSignal for Stop {
    fn is_cancelled(&self) -> bool {
        self.0.lock().unwrap().0
    }

    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.0.lock().unwrap();
        if state.0 {
            return Poll::Ready(());
        }
        state.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}
