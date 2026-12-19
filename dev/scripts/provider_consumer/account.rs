//! Exercise caller-owned account activation and restoration with the packaged provider.

use std::{
    error::Error,
    future::{pending, ready},
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountLookup, AccountOrigin, AccountRecord,
    AccountReference, AccountRole, AccountSnapshot, AccountStatus, AdapterError, AdapterResult,
    AwsLcCrypto, AwsLcSigner, BodyBytes, BodyLimits, Certainty, Client, Clock, ContactUpdate,
    Contacts, CorrelationToken, Deferral, DirectorySnapshot, Dispatched, EabHandle,
    ExternalAssociation, FailureKind, FramingPolicy, IsolatedRegistry, JournalId, KeyFingerprint,
    Limits, Method, NeverCancel, Observed, OperationContext, OperationId, Outcome, PendingAccount,
    ProductVersion, Purpose, Received, RecordId, RecordVersion, Registration, Registry, RegistryId,
    ReleaseKind, ResumeError, RoutingPolicy, Scope, Signer, Target, TermsConsent, Transport,
    TransportIdentity, Unconfirmed, VolatileObserver,
};

#[path = "checkpoints.rs"]
mod checkpoints;
#[path = "issuance.rs"]
mod issuance;
#[path = "replies.rs"]
mod replies;

// RFC 8555 §§7.1.1 and 7.3.4, ACME Profiles draft 03 §4. No URL is dereferenced.
const DIRECTORY: &[u8] = br#"{
    "newNonce":"https://127.0.0.1/nonce",
    "newAccount":"https://127.0.0.1/register",
    "newOrder":"https://127.0.0.1/order",
    "meta":{"termsOfService":"https://127.0.0.1/terms","externalAccountRequired":true,
            "profiles":{"test":"offline"}}
}"#;
// RFC 8555 §§7.1.2 and 7.3. An existing account may ignore registration inputs.
const LOCATION: &str = "https://127.0.0.1/acct/%41";
const EXISTING: &[u8] = br#"{"status":"valid","orders":"https://127.0.0.1/list"}"#;
const UPDATED: &[u8] = br#"{"status":"valid","orders":"https://127.0.0.1/list",
    "contact":["mailto:ops@example.org"]}"#;
const ACCOUNT_RECORD: [u8; 16] = [5; 16];

struct Peer {
    routing: RoutingPolicy,
    calls: Arc<AtomicUsize>,
}

impl Peer {
    fn respond(&self, request: Dispatched<'_>) -> AdapterResult<Received<&'static [u8]>> {
        request.check()?;
        // RFC 8555 §§6.3, 6.5, 7.2 and 7.3. The first KID request needs its own nonce.
        let index = self.calls.fetch_add(1, Ordering::Relaxed);
        let (expected, body, nonce) = match (index, request.method(), request.purpose()) {
            (0, Method::Get, Purpose::Directory) => ("/directory", DIRECTORY, None),
            (1, Method::Head, Purpose::NewNonce) => ("/nonce", b"".as_slice(), Some("AQ")),
            (2, Method::Post, Purpose::NewAccount) => ("/register", EXISTING, Some("Ag")),
            (3, Method::Post, Purpose::NewAccount) => ("/register", EXISTING, Some("Aw")),
            (4, Method::Head, Purpose::NewNonce) => ("/nonce", b"".as_slice(), Some("BA")),
            (5, Method::Post, Purpose::ReadAccount) => ("/acct/%41", EXISTING, Some("BQ")),
            (6, Method::Post, Purpose::UpdateContacts) => ("/acct/%41", UPDATED, Some("Bg")),
            _ => replies::step(index, &request)?,
        };
        let target = request.target().clone();
        let has_body = !request.payload().is_empty();
        let accept = (request.purpose() == Purpose::Download).then_some(replies::PEM);
        if target.authority() != "127.0.0.1"
            || target.origin_form() != expected
            || has_body != (request.method() == Method::Post)
            || request.accept() != accept
        {
            return Err(AdapterError::PolicyDenied);
        }
        let length = body.len().to_string();
        let mut fields = vec![
            (
                "Content-Type",
                accept.unwrap_or("application/json").as_bytes(),
            ),
            ("Content-Length", length.as_bytes()),
        ];
        if let Some(value) = nonce {
            fields.push(("Replay-Nonce", value.as_bytes()));
        }
        if request.purpose() == Purpose::NewAccount {
            fields.push(("Location", LOCATION.as_bytes()));
        }
        // RFC 8555 §7.4. Only creation returns a 201 and a new order Location.
        if request.purpose() == Purpose::NewOrder {
            fields.push(("Location", replies::LOCATION.as_bytes()));
            return request.respond(&target, 201, fields, body);
        }
        request.respond(&target, 200, fields, body)
    }
}

impl Transport for Peer {
    type Body = &'static [u8];

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, routing: &RoutingPolicy) -> bool {
        &self.routing == routing
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        ready(self.respond(request))
    }

    fn read(
        &self,
        body: Self::Body,
        limits: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        if body.len() > limits.max_bytes() {
            return ready(Err(AdapterError::InvalidResponse));
        }
        ready(limits.finish(body.to_vec()))
    }
}

struct Frozen;

impl Clock for Frozen {
    fn utc(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    async fn sleep_until(&self, at: Duration) {
        if !at.is_zero() {
            pending::<()>().await;
        }
    }
}

fn accepted<T>(
    outcome: Outcome<T>,
    purpose: Purpose,
    effect: Certainty,
) -> Result<T, Box<dyn Error>> {
    Ok(accepted_observation(outcome, purpose, effect)?.value)
}

fn accepted_observation<T>(
    outcome: Outcome<T>,
    purpose: Purpose,
    effect: Certainty,
) -> Result<Observed<T>, Box<dyn Error>> {
    let observed = outcome?;
    let evidence = &observed.evidence;
    let attempt = evidence
        .decisive_attempt()
        .ok_or("missing exchange evidence")?;
    assert_eq!(attempt.purpose, purpose);
    let status = if purpose == Purpose::NewOrder {
        201
    } else {
        200
    };
    assert_eq!(attempt.status, Some(status));
    assert_eq!(attempt.effect, effect);
    // Only registration and the first authenticated account read need a nonce child here.
    if !matches!(purpose, Purpose::NewAccount | Purpose::ReadAccount) {
        assert_eq!(evidence.attempts.len(), 1);
    }
    if purpose == Purpose::Finalize {
        assert!(
            attempt.pin.as_ref().is_some_and(|pin| {
                pin.id.is_some() && pin.released == Some(ReleaseKind::Settled)
            })
        );
    } else if purpose != Purpose::NewAccount {
        assert!(attempt.pin.is_none());
    }
    if purpose == Purpose::Download {
        assert_eq!(attempt.body_grant, Some(replies::CHAIN.len()));
        assert_eq!(attempt.body_bytes, attempt.body_grant);
        assert!(attempt.issuance.primary().is_some_and(|candidate| {
            candidate.observed_by().attempt() == attempt.id
                && Some(candidate.observed_by().journal()) == evidence.journal
        }));
    }
    assert!(
        evidence
            .attempts
            .iter()
            .all(|a| a.handed_off() && a.headers_recorded && a.settled)
    );
    Ok(observed)
}

fn denied<T>(outcome: Outcome<T>, kind: FailureKind) {
    assert!(matches!(outcome, Err(failure) if failure.kind == kind
        && failure.effect == Certainty::Unsent && failure.evidence.attempts.is_empty()));
}

struct Caller {
    client: Client<Peer, VolatileObserver, Frozen, AwsLcCrypto>,
    inventory: Arc<IsolatedRegistry>,
    claim: AccountClaim,
    routing: RoutingPolicy,
    correlation: CorrelationToken,
}

impl Caller {
    fn new(
        scope: &Scope,
        fingerprint: KeyFingerprint,
        limits: Limits,
        calls: Arc<AtomicUsize>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut routing = RoutingPolicy::new(scope.clone());
        for purpose in [
            Purpose::Directory,
            Purpose::NewAccount,
            Purpose::NewNonce,
            Purpose::NewOrder,
            Purpose::ReadAccount,
            Purpose::UpdateContacts,
            Purpose::ListOrders,
            Purpose::ReadOrder,
            Purpose::ReadAuthorization,
            Purpose::ReadChallenge,
            Purpose::Acknowledge,
            Purpose::Finalize,
            Purpose::Download,
        ] {
            routing = routing.with_address(
                purpose,
                scope.directory().target(),
                Ipv4Addr::LOCALHOST.into(),
            )?;
        }
        let claim = AccountClaim::new(
            RegistryId::new([2; 16])?,
            scope,
            AccountId::new([3; 16])?,
            fingerprint,
        );
        let second = Duration::from_secs(1);
        let inventory = Arc::new(IsolatedRegistry::new(
            scope.clone(),
            claim.clone(),
            JournalId::new([4; 16])?,
            Deferral::new(second)?,
        )?);
        let client = Client::new(
            Peer {
                routing: routing.clone(),
                calls,
            },
            VolatileObserver::for_account(Arc::clone(&inventory))?,
            Frozen,
            limits,
            routing.clone(),
            TransportIdentity::new(ProductVersion::new("offline/1")?, None),
        )
        .with_crypto(AwsLcCrypto);

        Ok(Self {
            client,
            inventory,
            claim,
            routing,
            correlation: CorrelationToken::new("offline")?,
        })
    }

    fn op(&self, id: u8) -> Result<OperationContext<'_>, Box<dyn Error>> {
        let second = Duration::from_secs(1);
        Ok(OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([id; 16])?,
            correlation: &self.correlation,
            deadline: self.client.deadline_after(second)?,
            cancellation: &NeverCancel,
            attempt_limit: 2,
            commit_timeout: second,
        })
    }

    async fn register(
        &self,
        identity: &AccountIdentity<'_, AwsLcSigner, IsolatedRegistry>,
        directory: &DirectorySnapshot,
        credential: &EabHandle,
    ) -> Result<(), Box<dyn Error>> {
        let client = &self.client;
        let scope = client.scope();
        let pending = PendingAccount::new(identity).with_eab(credential);
        denied(
            client
                .register_account(&self.op(11)?, &pending, Registration::new())
                .await,
            FailureKind::PolicyDenied,
        );
        let consent =
            TermsConsent::approve(directory, "https://127.0.0.1/terms", Some("review-1"))?;
        let approved = Registration::new().with_consent(consent.clone());
        denied(
            client
                .register_account(&self.op(12)?, &PendingAccount::new(identity), approved)
                .await,
            FailureKind::InvalidInput,
        );
        let registration = Registration::new()
            .with_consent(consent)
            .with_contacts(Contacts::new(&["mailto:new@example.org"], client.limits())?);
        let existing = accepted(
            client
                .register_account(&self.op(13)?, &pending, registration)
                .await,
            Purpose::NewAccount,
            Certainty::Confirmed,
        )?;
        assert_eq!(existing.origin(), AccountOrigin::Existing);
        assert_eq!(existing.status(), &AccountStatus::Valid);
        assert!(existing.contacts().is_none());
        assert_eq!(
            existing.reference().reference().association(),
            ExternalAssociation::Unproven
        );
        assert_eq!(
            self.inventory.account_role(scope, &self.claim).await?,
            AccountRole::Pending
        );
        let observed = Account::new(identity, existing.usable().ok_or("missing confirmation")?);
        denied(
            client
                .update_contacts(&self.op(14)?, &observed, ContactUpdate::clear(scope))
                .await,
            FailureKind::KeyConflict,
        );

        Ok(())
    }

    // Design §10.1. Use the independent current index and inventory binding for restoration.
    async fn confirm_and_resume(
        &self,
        snapshot: &AccountSnapshot,
        signer: &AwsLcSigner,
    ) -> Result<Unconfirmed, Box<dyn Error>> {
        let scope = self.client.scope();
        let limits = self.client.limits();
        let routing = &self.routing;
        let confirmed = snapshot.usable().ok_or("lookup did not confirm account")?;
        let url = confirmed.as_unconfirmed().reference().url();
        assert_eq!(url, &Target::parse(LOCATION, limits)?);
        self.inventory
            .record_confirmation(scope, &self.claim, url)?;
        let role = self.inventory.account_role(scope, &self.claim).await?;
        let trusted =
            AccountReference::from_trusted(routing, &self.claim, role.active_target()?, limits)?;
        let id = RecordId::new(ACCOUNT_RECORD)?;
        let version = RecordVersion::new(id, 1);
        let bytes = snapshot.record(version, routing, limits)?.encode()?;
        assert!(matches!(
            AccountRecord::decode(
                bytes.as_bytes(),
                RecordVersion::new(id, 2),
                &trusted,
                routing,
                limits
            ),
            Err(ResumeError::VersionMismatch)
        ));
        let saved = AccountRecord::decode(bytes.as_bytes(), version, &trusted, routing, limits)?;
        assert_eq!(saved.reference().url(), trusted.url());
        assert!(
            saved
                .orders()
                .is_some_and(|url| url.origin_form() == "/list")
        );
        let local = self
            .client
            .resume_account(&self.op(16)?, signer, saved.reference())?;
        assert!(local.evidence.attempts.is_empty());
        Ok(local.value)
    }
}

pub(super) async fn exercise(
    scope: &Scope,
    fingerprint: KeyFingerprint,
    signer: &AwsLcSigner,
    credential: &EabHandle,
    limits: Limits,
) -> Result<(), Box<dyn Error>> {
    let calls = Arc::new(AtomicUsize::new(0));
    let limits = limits
        .with_listing_pages(1)?
        .with_listing_candidates(1)?
        .with_collection_paths(1)?
        .with_collection_bytes(replies::CHAIN.len())?;
    let caller = Caller::new(scope, fingerprint, limits, Arc::clone(&calls))?;
    let client = &caller.client;
    let inventory = caller.inventory.as_ref();
    let claim = &caller.claim;
    let directory = accepted(
        client.directory(&caller.op(10)?, scope.directory()).await,
        Purpose::Directory,
        Certainty::NotApplicable,
    )?;
    directory
        .select_profile("test", client.limits())?
        .check(&directory, client.limits())?;
    let identity = AccountIdentity::new(&directory, signer, inventory, claim);
    caller.register(&identity, &directory, credential).await?;

    let AccountLookup::Found(hit) = accepted(
        client.lookup_account(&caller.op(15)?, &identity).await,
        Purpose::NewAccount,
        Certainty::NotApplicable,
    )?
    else {
        return Err("expected original-key lookup hit".into());
    };
    assert_eq!(hit.origin(), AccountOrigin::Lookup);
    let local = caller.confirm_and_resume(&hit, signer).await?;
    let refresh = Account::new(&identity, &local);
    let read = accepted(
        client.read_account(&caller.op(17)?, &refresh).await,
        Purpose::ReadAccount,
        Certainty::NotApplicable,
    )?;
    assert_eq!(read.origin(), AccountOrigin::Read);
    let active = Account::new(
        &identity,
        read.usable().ok_or("refresh did not confirm account")?,
    );
    let contacts = ["mailto:ops@example.org"];
    let replacement = ContactUpdate::replace(Contacts::new(&contacts, client.limits())?)?;
    let updated = accepted(
        client
            .update_contacts(&caller.op(18)?, &active, replacement)
            .await,
        Purpose::UpdateContacts,
        Certainty::Confirmed,
    )?;
    assert_eq!(updated.origin(), AccountOrigin::Updated);
    assert!(
        updated
            .contacts()
            .is_some_and(|echo| echo.as_slice() == contacts)
    );

    assert_eq!(calls.load(Ordering::Relaxed), 7);
    let current = Account::new(&identity, updated.usable().ok_or("missing active account")?);
    let parent = updated.record(
        RecordVersion::new(RecordId::new(ACCOUNT_RECORD)?, 2),
        &caller.routing,
        client.limits(),
    )?;
    issuance::exercise(&caller, &current, &parent, &directory, signer.public()?).await?;

    inventory.retire(scope, claim)?;
    denied(
        client
            .update_contacts(&caller.op(19)?, &active, ContactUpdate::clear(scope))
            .await,
        FailureKind::KeyConflict,
    );
    assert_eq!(calls.load(Ordering::Relaxed), replies::EXCHANGES);
    Ok(())
}
