//! A narrow application for an existing account and an interrupted classic order.
//! The caller authenticated a Location and an earlier submission before the first run.
//! No worker is allowed to create an order, change DNS or submit a CSR.

use std::{
    error::Error,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AccountRecord, AccountReference,
    AdapterError::{Failed, PolicyDenied},
    AdapterResult, AttemptId, AwsLcCrypto, CancelSignal, Client, Clock, CollectionBudget,
    CorrelationToken, Digest, DnsNames, Formats, IssuanceRecord, JournalId, Limits, ObservationId,
    OperationContext, OperationId, OrderIntent, OrderReference, OrderStatus, ProductVersion,
    ProvisionalOrderRecord, RecordId, RecordVersion, RegistryId, RevocationOutcome,
    RevocationReason, RoutingPolicy, Target, Transport, TransportIdentity,
};
use serde_json::{Value, json};

use super::service::{self, Startup};

#[path = "session/journal.rs"]
mod journal;
#[path = "session/records.rs"]
mod records;

use journal::Journal;

pub(crate) type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
pub(crate) const COLLECTED: u8 = 1;
pub(crate) const RECOVERED: u8 = 2;
pub(crate) const REVOKED: u8 = 3;
pub(crate) const STOP: u8 = 4;
pub(crate) const CANCELLED: u8 = 5;
pub(crate) const UNCERTAIN: u8 = 6;
pub(crate) const REJECTED: u8 = 7;
pub(crate) const VISITED: u8 = 9;
pub(crate) const RECORDED: u8 = 10;
// The demo authorizes one optional visit to this exact synthetic destination.
pub(crate) const ALTERNATE: &str = "/cert/%41?issuer=2";

const EXCHANGES: u32 = 4;
const WAIT: Duration = Duration::from_secs(10);
const CAP: usize = 16 * 1024;
const COLLECTION: usize = 8 * CAP;
const MAX_ATTEMPTS: u32 = 64;

fn version(byte: u8, revision: u64) -> Result<RecordVersion> {
    Ok(RecordVersion::new(RecordId::new([byte; 16])?, revision))
}

fn instant(seconds: u64) -> Result<SystemTime> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| Failed.into())
}

fn number(value: &Value, key: &str) -> AdapterResult<u64> {
    value.get(key).and_then(Value::as_u64).ok_or(Failed)
}

fn text<'a>(value: &'a Value, key: &str) -> AdapterResult<&'a str> {
    value.get(key).and_then(Value::as_str).ok_or(Failed)
}

fn encoded(value: &certwright::EncodedRecord) -> Result<&str> {
    Ok(std::str::from_utf8(value.as_bytes())?)
}

fn sequence(bytes: &[u8; 16]) -> AdapterResult<u64> {
    u64::try_from(u128::from_be_bytes(*bytes)).map_err(|_| Failed)
}

fn attempt(number: u64) -> Result<AttemptId> {
    Ok(AttemptId::new(u128::from(number).to_be_bytes())?)
}

fn operation(number: u64) -> Result<OperationId> {
    Ok(OperationId::new(u128::from(number).to_be_bytes())?)
}

pub(crate) fn limits() -> Result<Limits> {
    Ok(Limits::new(Duration::from_secs(4), WAIT)?
        .with_concurrency(1)?
        .with_body_bytes(CAP)?
        .with_collection_paths(2)?
        .with_collection_bytes(COLLECTION)?)
}

// These fixed identifiers are local to one newly provisioned, single-issuance store.
// A multi-account service allocates independent IDs in its protected inventory.
pub(crate) struct Binding {
    routes: RoutingPolicy,
    limits: Limits,
    journal: JournalId,
    account: AccountReference,
    original: OrderReference,
    certificate: Target,
    alternate: Target,
    nonce: Target,
    revoke: Target,
    grant: CollectionBudget,
}

impl Binding {
    pub(crate) fn new(
        routes: RoutingPolicy,
        key: &AccountKey,
        origin: &str,
        expires: u64,
    ) -> Result<Self> {
        let limits = limits()?;
        let url = |path: &str| Target::parse(&format!("{origin}{path}"), &limits);
        let scope = routes.scope();
        if scope.directory().target() != &url("/directory")? {
            return Err(PolicyDenied.into());
        }
        let claim = AccountClaim::new(
            RegistryId::new([2; 16])?,
            scope,
            AccountId::new([3; 16])?,
            key.fingerprint(&AwsLcCrypto)?,
        );
        let account =
            AccountReference::from_trusted(&routes, &claim, &url("/accounts/1")?, &limits)?;
        let journal = JournalId::new([4; 16])?;
        let intent = OrderIntent::from_trusted(
            &account,
            operation(1)?,
            ObservationId::new(journal, attempt(1)?),
            DnsNames::parse(["example.org", "*.example.org"], &limits)?,
            None,
            &limits,
        )?;
        let original = OrderReference::from_trusted(intent, &url("/orders/1")?, &routes, &limits)?;
        let grant = CollectionBudget::new(
            RecordId::new([8; 16])?,
            RecordId::new([9; 16])?,
            instant(expires)?,
            8,
            &limits,
        )?;
        Ok(Self {
            certificate: url("/cert/1")?,
            alternate: url(ALTERNATE)?,
            nonce: url("/nonce")?,
            revoke: url("/revoke")?,
            routes,
            limits,
            journal,
            account,
            original,
            grant,
        })
    }

    pub(crate) fn seed(&self, at: u64, roots: Digest) -> Result<Value> {
        let account = AccountRecord::new(
            version(5, 1)?,
            &self.account,
            instant(at)?,
            "valid",
            None,
            &self.routes,
            &self.limits,
        )?;
        let pending = ProvisionalOrderRecord::new(
            version(6, 1)?,
            &account,
            &self.original,
            instant(at)?,
            &self.routes,
            &self.limits,
        )?;
        Ok(json!({
            "event": "seed", "at": at, "account": encoded(&account.encode()?)?,
            "pending": encoded(&pending.encode()?)?, "anchor": roots.as_bytes(),
            "until": self.grant.expires().duration_since(UNIX_EPOCH)?.as_secs(),
            "issuance": self.grant.issuance().as_bytes(), "collection": self.grant.collection().as_bytes(),
            "attempts": self.grant.attempt_limit(), "paths": self.grant.path_limit(), "bytes": self.grant.byte_limit()
        }))
    }
}

struct Application {
    binding: Binding,
    key: AccountKey,
    approved: Option<Digest>,
    acceptance: Option<Value>,
    retired: bool,
    visit: bool,
    at: u64,
    log: Mutex<Vec<Value>>,
    cancelled: AtomicBool,
    tag: CorrelationToken,
}

impl Application {
    fn append(&self, event: Value) -> AdapterResult<()> {
        let mut history = self.log.lock().map_err(|_| Failed)?;
        self.commit(&mut history, event)
    }

    fn commit(&self, history: &mut Vec<Value>, event: Value) -> AdapterResult<()> {
        let stop = service::commit(&event)?;
        history.push(event);
        if stop {
            self.cancelled.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn op<'a, T: Transport, C: Clock>(
        &'a self,
        client: &'a Host<'_, T, C>,
    ) -> Result<OperationContext<'a>> {
        // The supervisor leases this append-only journal to one worker. Reserve an
        // intent even for local restoration and operations refused before allocation.
        // The seed owns operation 1. An interrupted append cannot expose a reusable ID.
        let next = {
            let mut rows = self.log.lock().map_err(|_| Failed)?;
            let number = u64::try_from(rows.len())?.checked_add(1).ok_or(Failed)?;
            self.commit(
                &mut rows,
                json!({"event":"intent","op":number,"at":self.at}),
            )?;
            number
        };
        Ok(OperationContext {
            scope: client.scope(),
            operation: operation(next)?,
            deadline: client.deadline_after(WAIT)?,
            correlation: &self.tag,
            cancellation: self,
            attempt_limit: EXCHANGES,
            commit_timeout: Duration::from_secs(5),
        })
    }

    fn next(&self) -> AdapterResult<u64> {
        let log = self.log.lock().map_err(|_| Failed)?;
        let allocated = log
            .iter()
            .filter(|v| matches!(text(v, "event"), Ok("allocate" | "acceptance")))
            .count();
        u64::try_from(allocated)
            .map_err(|_| Failed)?
            .checked_add(2)
            .ok_or(Failed)
    }
}

// Cancellation happens synchronously while handling an acknowledged commit.
// Production cancellation from another task must also register and wake the waiter.
impl CancelSignal for Application {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
        if self.is_cancelled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

type Host<'a, T, C> = Client<T, Journal<'a>, C, AwsLcCrypto>;

pub(crate) async fn run<T: Transport, C: Clock>(
    start: Startup,
    binding: Binding,
    roots: Digest,
    transport: T,
    clock: C,
) -> Result<u8> {
    let at = clock.utc().duration_since(UNIX_EPOCH)?.as_secs();
    let first = start.history.first().ok_or(Failed)?;
    let issued = number(first, "at")?;
    if at < issued
        || start
            .history
            .iter()
            .filter_map(|row| row.get("at").and_then(Value::as_u64))
            .any(|seen| seen > at)
        || binding.seed(issued, roots)? != *first
        || start.key.fingerprint(&AwsLcCrypto)? != binding.account.claim().fingerprint()
    {
        return Ok(STOP);
    }
    let approved = start
        .job
        .get("approved")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .map(Digest::new);
    let worker = Application {
        binding,
        key: start.key,
        acceptance: start.job.get("acceptance").cloned(),
        approved,
        retired: start.job.get("retired") == Some(&Value::Bool(true)),
        visit: start.job.get("visit") == Some(&Value::Bool(true)),
        at,
        log: Mutex::new(start.history),
        cancelled: AtomicBool::new(false),
        tag: CorrelationToken::new("restart-example")?,
    };
    let client = Client::new(
        transport,
        Journal(&worker),
        clock,
        worker.binding.limits.clone(),
        worker.binding.routes.clone(),
        TransportIdentity::new(ProductVersion::new("recovery/1")?, None),
    )
    .with_crypto(AwsLcCrypto);
    let result = worker.continue_order(&client).await;
    if worker.is_cancelled() {
        return Ok(CANCELLED);
    }
    result
}

impl Application {
    fn local_decision(&self, saved: &records::Saved) -> Result<Option<u8>> {
        if let Some(decision) = &self.acceptance {
            if self.visit || self.retired || self.approved.is_some() || saved.leaf.is_none() {
                return Ok(Some(STOP));
            }
            self.save_acceptance(decision)?;
            return Ok(Some(RECORDED));
        }
        if self.visit {
            if self.approved.is_some() || self.retired || !saved.has_edge {
                return Ok(Some(STOP));
            }
            if saved.visited {
                return Ok(Some(RECOVERED));
            }
        } else if self.approved.is_some() {
            return Ok(saved.leaf.is_none().then_some(STOP));
        } else if saved.leaf.is_some() {
            return Ok(Some(RECOVERED));
        }
        Ok((self.retired || !self.collection_open()?).then_some(STOP))
    }

    async fn continue_order<T: Transport, C: Clock>(&self, client: &Host<'_, T, C>) -> Result<u8> {
        let b = &self.binding;
        let saved = self.restore()?;
        if let Some(status) = self.stop_status()? {
            return Ok(status);
        }
        if let Some(result) = self.local_decision(&saved)? {
            return Ok(result);
        }
        let local = client.resume_account(&self.op(client)?, self, saved.account.reference())?;
        let discovery = self.op(client)?;
        if local.evidence.operation == discovery.operation || !local.evidence.attempts.is_empty() {
            return Err(Failed.into());
        }
        let restored = local.value;
        let directory = client
            .directory(&discovery, client.scope().directory())
            .await?
            .value;
        let identity = AccountIdentity::new(&directory, self, self, b.account.claim());
        let refresh = Account::new(&identity, &restored);

        if let (Some(expected), Some(leaf)) = (self.approved, saved.leaf) {
            let history =
                IssuanceRecord::from_trusted_classic(&b.account, b.grant.issuance(), expected);
            let active;
            let retired;
            let access = if self.retired {
                retired = client
                    .read_account_for_revocation(&self.op(client)?, &refresh, &history)
                    .await?
                    .value;
                &retired
            } else {
                active = client
                    .read_account(&self.op(client)?, &refresh)
                    .await?
                    .value;
                active.usable().ok_or(PolicyDenied)?.as_revocation_only()
            };
            let narrow = Account::new(&identity, access);
            let response = client
                .revoke(
                    &self.op(client)?,
                    &narrow,
                    &history,
                    &leaf,
                    Some(RevocationReason::Superseded),
                )
                .await;
            return Ok(revocation_result(response));
        }

        let confirmed = client
            .read_account(&self.op(client)?, &refresh)
            .await?
            .value;
        let account = Account::new(&identity, confirmed.usable().ok_or(PolicyDenied)?);
        let current = client
            .read_order(&self.op(client)?, &account, &saved.order)
            .await?
            .value;
        if current.status() != &OrderStatus::Valid {
            return Ok(STOP);
        }
        let certificate = current.certificate().ok_or(PolicyDenied)?;
        let collection = self.save_order(&saved.account, &current, certificate)?;
        if self.visit {
            let history = collection.ok_or(Failed)?;
            let options = client.resume_paths(&confirmed, certificate, &history)?;
            let [path] = options.as_slice() else {
                return Ok(STOP);
            };
            if path.url() != &b.alternate {
                return Ok(STOP);
            }
            let response = client
                .download_alternate(
                    &self.op(client)?,
                    &account,
                    path,
                    &Formats::PemChain,
                    &b.grant,
                )
                .await?;
            self.save_alternate(&response.value)?;
            return Ok(VISITED);
        }
        let result = client
            .download(
                &self.op(client)?,
                &account,
                certificate,
                &Formats::PemChain,
                &b.grant,
            )
            .await?;
        // Settlement and storage are distinct. A lost commit cannot grant a candidate.
        self.save_primary(&result.value)?;
        Ok(COLLECTED)
    }
}

fn revocation_result(response: certwright::Outcome<RevocationOutcome>) -> u8 {
    match response {
        Ok(value)
            if matches!(
                value.value,
                RevocationOutcome::Revoked | RevocationOutcome::AlreadyRevoked
            ) =>
        {
            REVOKED
        }
        Err(failure) if failure.effect == certwright::Certainty::Unknown => UNCERTAIN,
        Err(failure) if failure.effect == certwright::Certainty::Rejected => REJECTED,
        _ => STOP,
    }
}
