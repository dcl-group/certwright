//! An operation signs only after admission. The HTTP path remains the same as for discovery.

use std::sync::Arc;

use zeroize::Zeroizing;

use crate::{
    AccountClaim, AccountKey, AttemptOrigin, Certainty, Client, Clock, Crypto, DirectorySnapshot,
    Durability, EabHandle, FailureKind, FinalizeRetry, JournalId, Method, Observer,
    OperationContext, Outcome, PinBinding, Purpose, ReceiptMetadata, Registry, RetryHandoff,
    Signer, Stage, Target, TermsConsent, Transport,
    account::AccountGuard,
    nonce::{Partition, Session},
    transport::RequestSpec,
};

use self::history::History;
use super::{Attempt, Decoded, Exchange, Permit};

// These references exist only for validation of the current POST. In particular the
// original EAB stays inside wiping storage, even if the request has to be signed again.
pub(crate) struct Representation<'a> {
    #[cfg(feature = "mtc")]
    pub(crate) received: std::time::Duration,
    pub(crate) operation: crate::OperationId,
    pub(crate) id: crate::ObservationId,
    pub(crate) facts: &'a mut crate::IssuanceEvidence,
    pub(crate) account_status: &'a mut Option<Arc<crate::AccountStatus>>,
    pub(crate) head: &'a ReceiptMetadata,
    pub(crate) body: &'a [u8],
    pub(crate) original: Option<&'a Target>,
    pub(crate) expected_eab: Option<&'a [u8]>,
}

mod acquisition;
mod history;
mod inventory;
mod requirements;

// RFC 8555 §6.5 and design §5.2. One initial signature and at most five successors.
pub(crate) const MAX_POSTS: u8 = 6;
type Body = Zeroizing<Vec<u8>>;
type Registration<'a> = dyn Fn(Option<&[u8]>) -> Result<Body, FailureKind> + Send + Sync + 'a;

/// Selected by a typed operation only. No raw POST or signing service is public.
pub(crate) enum Access<'a> {
    Lookup {
        payload: &'a [u8],
    },
    Register {
        external: Option<&'a EabHandle>,
        encode: &'a Registration<'a>,
    },
    Account {
        kid: &'a Target,
        payload: &'a [u8],
    },
    Revocation(&'a crate::account::RevocationRequest<'a>),
}

pub(crate) struct Request<'a, S, G> {
    pub(crate) directory: &'a DirectorySnapshot,
    pub(crate) claim: &'a AccountClaim,
    pub(crate) signer: &'a S,
    pub(crate) registry: &'a G,
    pub(crate) access: Access<'a>,
    pub(crate) consent: Option<&'a TermsConsent>,
    pub(crate) account_guard: Option<&'a AccountGuard>,
    pub(crate) issuance: Option<std::sync::Arc<crate::order::IssuePlan>>,
    pub(crate) target: &'a Target,
    pub(crate) purpose: Purpose,
    pub(crate) effect: Certainty,
    pub(crate) body_limit: usize,
}

struct Flow<'a, T: Transport, O: Observer, C: Clock, K, S, G> {
    client: &'a Client<T, O, C, K>,
    op: &'a OperationContext<'a>,
    request: Request<'a, S, G>,
    journal: JournalId,
    durability: Durability,
    mutation: Option<std::sync::Weak<()>>,
}

struct State<'a> {
    key: &'a AccountKey,
    original: Option<Target>,
    session: Session<'a>,
    registration: Option<Body>,
    external_binding: Option<Body>,
    origin: AttemptOrigin,
}

// Only crate-owned operations may construct these typed inputs.
pub(crate) async fn execute<
    T: Transport,
    O: Observer,
    C: Clock,
    K: Crypto,
    S: Signer,
    G: Registry,
    R: Send,
>(
    client: &Client<T, O, C, K>,
    op: &OperationContext<'_>,
    request: Request<'_, S, G>,
    decode: impl Fn(Representation<'_>) -> Result<Decoded<R>, FailureKind> + Sync,
) -> Outcome<R> {
    let mut history = History::new(op, request.effect);
    // RFC 8555 §7.3.3 and design §6.3. Keep reconciliation reads available.
    let mutation = if request.effect == Certainty::NotApplicable {
        None
    } else {
        Some(
            client
                .mutation_guard()
                .map_err(|kind| op.local_failure(kind, request.effect))?,
        )
    };
    let flow = Flow {
        client,
        mutation,
        op,
        request,
        journal: client.observer.namespace(),
        durability: client.observer.durability(),
    };
    let mut result = flow.run(&mut history, &decode).await;
    if let Some(binding) = history.reserved.take()
        && flow.close_retry(&binding, &mut history).await.is_err()
    {
        result = Err(FailureKind::Observer);
    }
    if result.is_err() && flow.request.purpose == Purpose::NewAccount {
        history.retain_account_location(flow.request.claim);
    }
    if result.is_err()
        && flow.request.purpose == Purpose::NewOrder
        && let Some(issue) = &flow.request.issuance
        && let Some(row) = history.evidence.decisive_attempt()
        && row.purpose == Purpose::NewOrder
        && row.parent.is_none()
        && history.evidence.binding_conflict != Some(crate::BindingConflict::Confirmed)
        && let Some(crate::Receipt::Headers(head)) = &row.metadata
    {
        history.evidence.provisional_order = issue.created_location(
            op.operation,
            crate::ObservationId::new(flow.journal, row.id),
            head,
            &client.routing,
            &client.limits,
        );
    }
    history.finish(op, result)
}

impl<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>
    Flow<'_, T, O, C, K, S, G>
{
    // A cooperative stop still closes an unconsumed reservation under a fresh commit timer.
    // After a hard drop the caller must recover by predecessor identity (design §10.1).
    async fn close_retry(
        &self,
        binding: &PinBinding,
        history: &mut History,
    ) -> Result<(), FailureKind> {
        let observer = &self.client.observer;
        if observer.namespace() != binding.journal() {
            return Err(FailureKind::Observer);
        }
        self.client
            .time
            .commit(self.op.commit_timeout, async {
                observer.close_finalization_retry(binding).await
            })
            .await
            .map_err(|_| FailureKind::Observer)?
            .map_err(|_| FailureKind::Observer)?;
        if observer.namespace() != binding.journal() {
            return Err(FailureKind::Observer);
        }
        history
            .evidence
            .attempts
            .iter_mut()
            .find(|row| row.id == binding.attempt())
            .ok_or(FailureKind::Observer)?
            .retry_handoff = Some(RetryHandoff::Closed);
        Ok(())
    }

    async fn run<R: Send>(
        &self,
        history: &mut History,
        decode: &(impl Fn(Representation<'_>) -> Result<Decoded<R>, FailureKind> + Sync),
    ) -> Result<R, FailureKind> {
        let mut state = self.start().await?;
        let r = &self.request;
        for ordinal in 1..=MAX_POSTS {
            history.credit()?;
            self.authorize(&state, &self.op.deadline).await?;
            let spec = RequestSpec {
                method: Method::Post,
                purpose: r.purpose,
                target: r.target,
                payload: &[],
                body_limit: r.body_limit.min(self.client.limits.body_bytes()),
            };
            let exchange =
                Exchange::allocate(self.client, self.op, &spec, self.conditions(state.origin))
                    .await?;
            let mut attempt = history.begin(self.journal, &exchange.plan, r.effect)?;
            let result = self
                .submit(
                    &exchange,
                    &mut attempt,
                    &mut state,
                    history,
                    decode,
                    ordinal,
                )
                .await;
            // Each confirmed closure gets one cleanup transaction even on cooperative stop.
            let release = self.release(&exchange, &mut attempt).await;
            // A failed parent fence or decisive registry release needs recovery by the
            // parent ID. A settled nonce child retains its own independent HTTP facts.
            // The predecessor pin must have closed before any transfer. An uncertain
            // successor fence or release requires caller recovery before closing it.
            if attempt.fence_failed || release.is_err() {
                history.reserved = None;
            } else if attempt.summary.settled
                && attempt.summary.finalize_retry == FinalizeRetry::Reserve
            {
                history.reserved = exchange.plan.binding().cloned();
            }
            let cleanup_failed = attempt.fence_failed
                || (release.is_err() && !matches!(result, Err(FailureKind::Observer)));
            let result = match (result, release) {
                (Err(FailureKind::Observer), _) => Err(FailureKind::Observer),
                (_, Err(kind)) => Err(kind),
                (result, Ok(())) => result,
            };
            let retry = attempt.summary.settled && attempt.replacement_reserved;
            let nonce = attempt.nonce.take();
            history.end(attempt, cleanup_failed)?;
            if matches!(result, Err(FailureKind::Observer | FailureKind::Registry)) {
                return result;
            }
            self.client
                .time
                .check(&self.op.deadline, self.op.cancellation)?;
            if let Ok(value) = result {
                // A missing, duplicated, stale or otherwise unusable optional response
                // nonce cannot undo a verified resource. The pool fails closed on reuse.
                if let Some((value, at)) = nonce {
                    let _ = state
                        .session
                        .cache(value, at, self.client.time.clock().now());
                }
                return Ok(value);
            }
            if !matches!(result, Err(FailureKind::Acme)) || !retry {
                return result;
            }
            history.credit()?;
            state.session.current(self.client.time.clock().now())?;
            state.origin = AttemptOrigin::RetryOf(exchange.plan.attempt());
        }
        Err(FailureKind::BudgetExhausted)
    }

    async fn submit<R: Send>(
        &self,
        exchange: &Exchange<'_, T, O, C, K>,
        attempt: &mut Attempt,
        state: &mut State<'_>,
        history: &mut History,
        decode: &(impl Fn(Representation<'_>) -> Result<Decoded<R>, FailureKind> + Sync),
        ordinal: u8,
    ) -> Result<R, FailureKind> {
        let ready = self.prepare(exchange, attempt, state, history).await;
        let (permit, payload) = match ready {
            Ok(ready) => ready,
            Err(reason) => return Err(exchange.close(attempt, reason).await),
        };
        let slot = match exchange.slot(&permit).await {
            Ok(slot) => slot,
            Err(reason) => return Err(exchange.close(attempt, reason).await),
        };
        // Slot contention can outlast the witness, role, nonce or admission.
        let ready = async {
            self.check_revocation(exchange, &permit).await?;
            self.recheck(exchange, attempt, state, &permit).await?;
            state.session.freshness(self.client.time.clock().now())
        }
        .await;
        match ready {
            Ok(validity) => attempt.input_nonce = Some(validity),
            Err(reason) => {
                drop(slot);
                return Err(exchange.close(attempt, reason).await);
            }
        }
        let retry = (self.durability == Durability::Durable && ordinal < MAX_POSTS).then_some(
            super::Retry {
                session: &mut state.session,
                has_credit: history.can_retry(),
            },
        );
        exchange
            .emit(
                slot,
                permit,
                attempt,
                &payload,
                |response| {
                    decode(Representation {
                        #[cfg(feature = "mtc")]
                        received: response.received,
                        id: crate::ObservationId::new(
                            exchange.plan.journal(),
                            exchange.plan.attempt(),
                        ),
                        operation: exchange.plan.operation(),
                        facts: response.issuance,
                        account_status: response.account_status,
                        head: response.head,
                        body: response.body,
                        original: state.original.as_ref(),
                        expected_eab: state
                            .external_binding
                            .as_ref()
                            .map(|bytes| bytes.as_slice()),
                    })
                },
                retry,
            )
            .await
    }

    async fn prepare<'e>(
        &self,
        exchange: &'e Exchange<'_, T, O, C, K>,
        attempt: &mut Attempt,
        state: &mut State<'_>,
        history: &mut History,
    ) -> Result<(Permit<'e>, Body), FailureKind> {
        self.reserve(exchange, attempt).await?;
        self.authorize(state, &self.op.deadline).await?;
        let permit = exchange.admit(&mut attempt.summary).await?;
        // Admission transfers any predecessor reservation to the new attempt.
        if let Some(binding) = history.reserved.take() {
            let row = history
                .evidence
                .attempts
                .iter_mut()
                .find(|row| row.id == binding.attempt())
                .ok_or(FailureKind::Observer)?;
            row.retry_handoff = Some(RetryHandoff::Admitted(exchange.plan.attempt()));
        }
        self.recheck(exchange, attempt, state, &permit).await?;
        self.prepare_registration(state, &permit)
            .await
            .map_err(|kind| exchange.permit_error(kind))?;
        self.input(state)?.preflight(&self.client.limits)?;
        self.check_revocation(exchange, &permit).await?;
        self.recheck(exchange, attempt, state, &permit).await?;
        if state.origin == AttemptOrigin::Initial
            && !state.session.checkout(self.client.time.clock().now())?
        {
            self.acquire(exchange, attempt, state, history, &permit)
                .await?;
        }
        history.credit()?;
        self.check_approval(exchange, &permit).await?;
        self.recheck(exchange, attempt, state, &permit).await?;
        let input = self.input(state)?;
        let payload = self
            .client
            .time
            .wait(&permit.expiry, self.op.cancellation, async {
                let nonce = state.session.current(self.client.time.clock().now())?;
                input
                    .sign(
                        self.client.crypto(),
                        self.request.signer,
                        nonce,
                        &self.client.limits,
                    )
                    .await
            })
            .await
            .map_err(|kind| exchange.permit_error(kind))??;
        attempt.summary.stage = Stage::Signed;
        self.recheck(exchange, attempt, state, &permit).await?;
        Ok((permit, payload))
    }
}
