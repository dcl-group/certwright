//! Signed operation sequencing (design sections 4.1, 5.2 and 5.5).
//! The journal simulates acknowledgments. The real provider and peer are tested independently.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use zeroize::Zeroizing;

use crate::{
    AccountClaim, AccountKey, AdapterError, AdapterResult, Certainty, Client, CorrelationToken,
    Crypto, Digest, DirectorySnapshot, EabHandle, FailureKind, IsolatedRegistry, JournalId, Limits,
    OperationContext, OperationId, Outcome, PublicKey, Purpose, RoutingPolicy, Signature, Signer,
    exchange::signed::{self, Access, Request},
};

use super::{
    Control, ENDPOINTS, Fixture, ManualClock, OPERATION, SECOND, Script, delay, drive,
    reservations::claim,
};

mod account;
mod acquisition;
mod bounds;
mod cases;
mod consent;
mod issuance;
mod journal;
mod lifecycle;
mod lookup;
mod privacy;
mod recovery;
mod retry;
mod volatile;
mod wire;

use self::wire::{Reply, Wire};

// RFC 7515 Appendix A.3. Only public material is used in this fixture.
const JWK: &str = concat!(
    r#"{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","#,
    r#""y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
);

const CORRELATION: &str = "signed-intent-opaque-739";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mark {
    Allocate,
    Reserve,
    Admit,
    Debit,
    Sign,
    Verify,
    Write,
    Mac,
    Head,
    Body,
    Reject,
    Settle,
    Release,
    Close,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum StopAt {
    BeforeRecord,
    AfterRecord,
}

#[derive(Default)]
struct Log {
    marks: Mutex<Vec<Mark>>,
    failure: Option<(Mark, usize)>,
    external_role: Option<crate::RegistryResult<crate::AccountRole>>,
    wire_deadline: Option<(crate::Method, Duration)>,
    at_handoff: Mutex<Option<super::ClockAction>>,
    signed_starts: AtomicUsize,
    start_check: Mutex<Option<super::ClockAction>>,
    response_budget: Option<(usize, usize)>,
    search: Mutex<journal::Search>,
    decoded: AtomicUsize,
    mutation: Option<Certainty>,
    effects: Mutex<Vec<Certainty>>,
    closed: Mutex<Option<FailureKind>>,
    stop: Option<Mark>,
    volatile: bool,
    repeat_id: bool,
    signer_delay: Duration,
    permit_lifetime: Option<Duration>,
    nonce_lifetime: Option<Duration>,
    commit_timeout: Option<Duration>,
    pause_in_retry: bool,
    concurrency: Option<usize>,
    control: Arc<Control>,
    public: AtomicUsize,
    capability: AtomicUsize,
    credential_spent: AtomicBool,
    policy_withdrawn: AtomicBool,
    pause_after: Option<Mark>,
    pause_signed_observation: Option<Mark>,
    pause_dispatch: Option<(Purpose, StopAt)>,
    pause_operation: Option<OperationId>,
    disk: Option<recovery::Disk>,
}

impl Log {
    fn count(&self, mark: Mark) -> usize {
        self.marks
            .lock()
            .unwrap()
            .iter()
            .filter(|m| **m == mark)
            .count()
    }

    fn note(&self, mark: Mark) -> AdapterResult<()> {
        self.marks.lock().unwrap().push(mark);
        if let Some(disk) = &self.disk {
            disk.record(mark);
        }
        if self.stop == Some(mark) {
            self.control.cancel();
        }
        if self.failure == Some((mark, self.count(mark))) {
            return Err(AdapterError::Failed);
        }
        Ok(())
    }
}

struct Key {
    public: AccountKey,
    log: Arc<Log>,
}

struct Provider(Arc<Log>);

impl Crypto for Provider {
    fn sha256(&self, input: &[u8]) -> AdapterResult<Digest> {
        // Listing tests need distinct, exact SHA-256 URL digests. Keep the synthetic
        // fingerprint and deterministic signer used by the rest of this fixture.
        #[cfg(feature = "aws-lc-rs")]
        if input.starts_with(b"https://") {
            return crate::AwsLcCrypto.sha256(input);
        }
        #[cfg(not(feature = "aws-lc-rs"))]
        let _ = input;
        Ok(Digest::new([8; 32]))
    }
    fn validate_key(&self, _: &PublicKey) -> AdapterResult<()> {
        Ok(())
    }
    fn verify_es256(&self, _: &AccountKey, _: &[u8], signature: &Signature) -> AdapterResult<()> {
        self.0.note(Mark::Verify)?;
        assert!(signature.as_bytes().eq(&[12; 64]));
        Ok(())
    }
    fn supports_eab(&self, handle: &EabHandle) -> bool {
        self.0.capability.fetch_add(1, SeqCst);
        handle.key::<()>().is_some() && !self.0.credential_spent.load(SeqCst)
    }
    fn hs256(
        &self,
        _: &EabHandle,
        _: &[u8],
    ) -> impl Future<Output = AdapterResult<[u8; 32]>> + Send {
        std::future::ready(self.0.note(Mark::Mac).map(|()| [9; 32]))
    }
}

impl Signer for Key {
    fn public(&self) -> AdapterResult<&AccountKey> {
        self.log.public.fetch_add(1, SeqCst);
        Ok(&self.public)
    }

    async fn sign(&self, _: &[u8]) -> AdapterResult<Signature> {
        self.log.note(Mark::Sign)?;
        if self.log.pause_after == Some(Mark::Sign) {
            self.log.control.wait_for_release().await;
        }
        if !self.log.signer_delay.is_zero() {
            self.log.control.advance_to(self.log.signer_delay);
        }
        Ok(Signature::new([12; 64]))
    }
}

struct Inventory {
    isolated: Arc<IsolatedRegistry>,
    log: Arc<Log>,
}

struct Journal(Arc<Log>);

type Host<O> = Client<Wire, O, ManualClock, Provider>;

struct Scenario<O: crate::Observer> {
    client: Host<O>,
    directory: DirectorySnapshot,
    key: Key,
    claim: AccountClaim,
    registry: Inventory,
    log: Arc<Log>,
}

fn journal_id() -> JournalId {
    JournalId::new([1; 16]).unwrap()
}

fn setup(log: Log, replies: Vec<Reply>) -> Scenario<Journal> {
    scenario(log, replies, |log, _| Journal(log))
}

fn scenario<O: crate::Observer>(
    log: Log,
    replies: Vec<Reply>,
    observer: impl FnOnce(Arc<Log>, Arc<IsolatedRegistry>) -> O,
) -> Scenario<O> {
    let source = Fixture::new(Script::default());
    let scope = source.client.scope().clone();
    let claim = claim(&scope);
    let log = Arc::new(log);
    let isolated = Arc::new(
        IsolatedRegistry::new(scope.clone(), claim.clone(), journal_id(), delay()).unwrap(),
    );
    let observer = observer(log.clone(), isolated.clone());
    let registry = Inventory {
        isolated,
        log: log.clone(),
    };
    let provider = Provider(log.clone());
    let key = Key {
        public: AccountKey::from_jwk(JWK, &provider).unwrap(),
        log: log.clone(),
    };
    let client = Client::new(
        Wire {
            queue: Mutex::new(VecDeque::from(replies)),
            log: log.clone(),
        },
        observer,
        ManualClock(log.control.clone()),
        Limits::new(SECOND, OPERATION)
            .unwrap()
            .with_concurrency(log.concurrency.unwrap_or(1))
            .unwrap()
            .with_nonce_lifetime(log.nonce_lifetime.unwrap_or(Duration::from_secs(300)))
            .unwrap()
            .with_body_bytes(log.response_budget.map_or(1_048_576, |(cap, _)| cap))
            .unwrap(),
        RoutingPolicy::new(scope),
        source.client.identity.clone(),
    )
    .with_crypto(provider);
    let directory = client.install_fixture(ENDPOINTS).unwrap();
    Scenario {
        client,
        directory,
        key,
        claim,
        registry,
        log,
    }
}

impl<O: crate::Observer> Scenario<O> {
    async fn submit(&self, id: u128, credit: u32, access: Access<'_>) -> Outcome<()> {
        self.submit_to(id, credit, access, Purpose::NewOrder).await
    }

    async fn submit_to(
        &self,
        id: u128,
        credit: u32,
        access: Access<'_>,
        resource: Purpose,
    ) -> Outcome<()> {
        self.approved_submission(id, credit, access, resource, None)
            .await
    }

    async fn approved_submission(
        &self,
        id: u128,
        credit: u32,
        access: Access<'_>,
        resource: Purpose,
        consent: Option<&crate::TermsConsent>,
    ) -> Outcome<()> {
        let op = OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new(id.to_be_bytes()).unwrap(),
            correlation: &CorrelationToken::new(CORRELATION).unwrap(),
            deadline: self.client.deadline_after(OPERATION).unwrap(),
            cancellation: self.log.control.as_ref(),
            attempt_limit: credit,
            commit_timeout: self.log.commit_timeout.unwrap_or(SECOND),
        };
        let (target, purpose, effect) = match &access {
            Access::Register { .. } => (
                self.directory.data().new_account(),
                Purpose::NewAccount,
                Certainty::Unsent,
            ),
            Access::Lookup { .. } => (
                self.directory.data().new_account(),
                Purpose::NewAccount,
                Certainty::NotApplicable,
            ),
            Access::Revocation(work) => (
                work.intent.target(),
                work.intent.purpose(),
                work.intent.effect(),
            ),
            Access::Account { kid, .. } if resource == Purpose::ReadAccount => {
                (*kid, resource, Certainty::NotApplicable)
            }
            Access::Account { kid, .. } if resource == Purpose::UpdateContacts => {
                (*kid, resource, Certainty::Unsent)
            }
            Access::Account { .. } => (
                self.directory.data().new_order(),
                Purpose::NewOrder,
                Certainty::Unsent,
            ),
        };
        let uses_eab = matches!(
            access,
            Access::Register {
                external: Some(_),
                ..
            }
        );
        let request = Request {
            directory: &self.directory,
            claim: &self.claim,
            signer: &self.key,
            registry: &self.registry,
            consent,
            issuance: None,
            account_guard: None,
            access,
            target,
            purpose,
            effect,
            body_limit: 1_024,
        };
        signed::execute(&self.client, &op, request, |response| {
            self.log.decoded.fetch_add(1, SeqCst);
            assert_eq!(response.expected_eab.is_some(), uses_eab);
            if purpose == Purpose::NewOrder {
                assert!(response.original.is_some());
            }
            if matches!(response.head.status(), 200 | 201) && response.body == b"{}" {
                Ok(crate::exchange::Decoded {
                    value: (),
                    confirms_effect: self.log.mutation != Some(Certainty::Unknown),
                })
            } else {
                Err(FailureKind::InvalidResponse)
            }
        })
        .await
    }

    fn register(&self, id: u128, credit: u32) -> Outcome<()> {
        drive(self.submit(
            id,
            credit,
            Access::Register {
                external: None,
                encode: &registration,
            },
        ))
    }
}

fn registration_with_eab(eab: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    let mut body = Zeroizing::new(br#"{"externalAccountBinding":"#.to_vec());
    body.extend_from_slice(eab.ok_or(FailureKind::InvalidInput)?);
    body.push(b'}');
    Ok(body)
}

fn registration(inner: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, FailureKind> {
    if inner.is_some() {
        return Err(FailureKind::InvalidInput);
    }
    Ok(Zeroizing::new(b"{}".to_vec()))
}
