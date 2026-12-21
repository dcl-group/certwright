//! Recover an interrupted registration, reconcile a contact clear and handle a generic refusal.
//! Run `cargo run --frozen --example account --features aws-lc-rs` from the crate directory.
//!
//! The application chooses each operation. Only the local script can complete in one poll.
//! Use a durable journal, protected storage and separate policy decisions in a service.

use std::{
    error::Error,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use aws_lc_rs::{
    hmac,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountLookup, AccountOrigin, AccountRecord,
    AccountRole, AccountSnapshot, AwsLcCrypto, AwsLcSigner, Certainty, Client, ContactDiscrepancy,
    ContactUpdate, Contacts, CorrelationToken, Deferral, DirectoryUrl, EabHandle, Failure,
    FailureKind, IsolatedRegistry, JournalId, Limits, NeverCancel, Observed, ObservedContacts,
    OperationContext, OperationId, PendingAccount, ProductVersion, ProviderId, RecordId,
    RecordVersion, Registration, Registry, RegistryId, RoutingPolicy, Scope, Signer, Target,
    TermsConsent, TransportIdentity, VolatileObserver,
};

mod offline;
use offline::{FrozenClock, Scenario, Script};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Demo = Client<Script, VolatileObserver, FrozenClock, AwsLcCrypto>;
type Identity<'a> = AccountIdentity<'a, AwsLcSigner, IsolatedRegistry>;

// RFC 8555 §7.3. The operator approved removal of this one synthetic contact.
const CONTACT: &str = "mailto:ops@example.org";

fn main() -> Result<()> {
    // Independent fixtures, each with its own key, claim and volatile journal.
    for scenario in [Scenario::LostBody, Scenario::Refusal] {
        let Poll::Ready(result) = pin!(run(scenario)).poll(&mut Context::from_waker(Waker::noop()))
        else {
            return Err("offline adapter unexpectedly suspended".into());
        };
        result?;
    }
    Ok(())
}

async fn run(scenario: Scenario) -> Result<()> {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, Duration::from_secs(5))?;
    let url = DirectoryUrl::new("https://ca.example/directory", &limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, url);
    let routes = RoutingPolicy::new(scope.clone());
    let (registry, account, journal) = match scenario {
        Scenario::LostBody => (2, 3, 4),
        Scenario::Refusal => (6, 7, 8),
    };

    // A real host keeps this account key and its original claim across recovery.
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| "could not generate the synthetic account key")?;
    let signer = AwsLcSigner::new(pair)?;
    let claim = AccountClaim::new(
        RegistryId::new([registry; 16])?,
        &scope,
        AccountId::new([account; 16])?,
        signer.public()?.fingerprint(&AwsLcCrypto)?,
    );
    let inventory = Arc::new(IsolatedRegistry::new(
        scope,
        claim.clone(),
        JournalId::new([journal; 16])?,
        Deferral::new(second)?,
    )?);
    let observer = VolatileObserver::for_account(Arc::clone(&inventory))?;
    let script = Script::new(routes.clone(), scenario);
    let client = Client::new(
        script.clone(),
        observer,
        FrozenClock,
        limits,
        routes.clone(),
        TransportIdentity::new(ProductVersion::new("offline/1")?, None),
    )
    .with_crypto(AwsLcCrypto);
    let tag = CorrelationToken::new("registration-demo")?;
    let op = |id| operation(&client, &tag, id);
    let directory = client
        .directory(&op(1)?, client.scope().directory())
        .await?
        .value;
    // In this fixture an operator already reviewed this exact reference under this policy.
    let consent = TermsConsent::approve(&directory, "https://ca.example/terms", Some("demo-1"))?;
    let identity = AccountIdentity::new(&directory, &signer, inventory.as_ref(), &claim);
    if let Scenario::Refusal = scenario {
        let credential = approved_credential(&client, &claim)?;
        let identity = identity.require_external_association();
        let review = register_with_eab(&client, &tag, &identity, consent, &credential).await?;
        if inventory.account_role(client.scope(), &claim).await? != AccountRole::Pending {
            return Err("lost the pending account claim".into());
        }
        return script.finish(&review.registration.evidence, &review.lookup.evidence);
    }

    let input = Registration::new()
        .with_consent(consent)
        .with_contacts(Contacts::new(&[CONTACT], client.limits())?);
    let Err(interrupted) = client
        .register_account(&op(2)?, &PendingAccount::new(&identity), input)
        .await
    else {
        return Err("the script expected an interrupted body".into());
    };
    if interrupted.kind != FailureKind::Transport || interrupted.effect != Certainty::Unknown {
        return Err(interrupted.into());
    }

    // The test policy permits one original-key lookup after this particular interruption.
    // The URL is comparison evidence only. A miss could precede delayed acceptance.
    let location = interrupted
        .evidence
        .provisional_account
        .as_ref()
        .ok_or("no comparison evidence")?;
    let recovery = AccountIdentity::new(&directory, &signer, inventory.as_ref(), &claim)
        .with_provisional(location);
    let AccountLookup::Found(hit) = client.lookup_account(&op(3)?, &recovery).await?.value else {
        return Err("registration unresolved, retain the original claim".into());
    };
    let confirmed = hit.usable().ok_or("account unavailable")?;
    let trusted = confirmed.as_unconfirmed().reference();
    inventory.record_confirmation(client.scope(), &claim, trusted.url())?;

    // Demonstrate the record boundary in memory. An actual store must encrypt and
    // authenticate the bytes and supply the latest coordinates and binding independently.
    let version = RecordVersion::new(RecordId::new([5; 16])?, 1);
    let bytes = hit.record(version, &routes, client.limits())?.encode()?;
    let record =
        AccountRecord::decode(bytes.as_bytes(), version, trusted, &routes, client.limits())?;
    let restored = client
        .resume_account(&op(4)?, &signer, record.reference())?
        .value;
    let account = Account::new(&identity, &restored);
    let current = client.read_account(&op(5)?, &account).await?;
    let pending = clear_last_contact(&client, &op(6)?, &identity, &current.value).await?;

    // Policy separately permits one authenticated read. Another omission leaves the clear open.
    let view = Account::new(&identity, pending.update.value.reference());
    let read = client.read_account(&op(7)?, &view).await?;
    if read.value.origin() != AccountOrigin::Read
        || read.value.contacts().is_some()
        || pending.last_confirmed.as_slice() != [CONTACT]
    {
        return Err("expected an unresolved clear with the original contact".into());
    }
    script.finish(&pending.update.evidence, &read.evidence)
}

// Keep the confirmed list separate from the intent and its unconfirmed observation.
struct PendingClear<'a> {
    last_confirmed: &'a ObservedContacts,
    update: Observed<AccountSnapshot>,
}

async fn clear_last_contact<'a>(
    client: &Demo,
    approval: &OperationContext<'_>,
    identity: &Identity<'_>,
    current: &'a AccountSnapshot,
) -> Result<PendingClear<'a>> {
    let last_confirmed = current.contacts().ok_or("no confirmed contacts")?;
    if last_confirmed.as_slice() != [CONTACT] {
        return Err("the approved last contact changed".into());
    }
    let account = Account::new(
        identity,
        current.usable().ok_or("account no longer usable")?,
    );
    // The operator requested removal and verified this provider's empty-array rule.
    // RFC 8555 §7.3.2 leaves that rule to the provider.
    let clear = ContactUpdate::clear(client.scope());
    let update = client.update_contacts(approval, &account, clear).await?;
    if update.value.origin() != AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing)
        || update.value.contacts().is_some()
    {
        return Err("expected a missing contact echo".into());
    }

    Ok(PendingClear {
        last_confirmed,
        update,
    })
}

// RFC 7518 §3.2 and RFC 8555 §7.3.4. This synthetic provisioner generates 32 bytes for HS256.
// Imported keys need at least 32 verified decoded bytes. Resolve short or unknown lengths with
// the provider before binding. This local check does not revoke an existing account.
fn approved_credential(client: &Demo, claim: &AccountClaim) -> Result<EabHandle> {
    let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
        .map_err(|_| "could not generate the synthetic binding key")?;
    Ok(EabHandle::new(
        client.scope().clone(),
        Target::parse("https://ca.example/register", client.limits())?,
        claim.fingerprint(),
        "synthetic",
        Arc::new(key),
        32,
        client.limits(),
    )?)
}

struct OperatorReview {
    registration: Failure,
    lookup: Observed<AccountLookup>,
}

async fn register_with_eab(
    client: &Demo,
    tag: &CorrelationToken,
    identity: &Identity<'_>,
    consent: TermsConsent,
    credential: &EabHandle,
) -> Result<OperatorReview> {
    let pending = PendingAccount::new(identity).with_eab(credential);
    let input = Registration::new().with_consent(consent);
    let Err(registration) = client
        .register_account(&operation(client, tag, 2)?, &pending, input)
        .await
    else {
        return Err("expected a registration refusal".into());
    };
    // RFC 8555 §7.3.4. A generic 403 cannot establish what happened to the credential.
    let Some(attempt) = registration.evidence.decisive_attempt() else {
        return Err(registration.into());
    };
    if registration.kind != FailureKind::Acme
        || registration.effect != Certainty::Unknown
        || attempt.status != Some(403)
        || attempt.pin.is_none()
        || attempt.rejection.is_some()
    {
        return Err(registration.into());
    }
    // Only the original key is approved for this separate lookup. No EAB accompanies it.
    let lookup = client
        .lookup_account(&operation(client, tag, 3)?, identity)
        .await?;
    if !matches!(lookup.value, AccountLookup::Absent) {
        return Err("expected a lookup miss".into());
    }
    // A miss can precede delayed acceptance. Retain the key, charge and unresolved pin.
    // A later submission requires provider assurance about the request and credential,
    // an audited decision, current consent and fresh admission. This journal has no override.
    Ok(OperatorReview {
        registration,
        lookup,
    })
}

fn operation<'a>(
    client: &'a Demo,
    tag: &'a CorrelationToken,
    id: u8,
) -> Result<OperationContext<'a>> {
    Ok(OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16])?,
        correlation: tag,
        deadline: client.deadline_after(Duration::from_secs(10))?,
        cancellation: &NeverCancel,
        attempt_limit: 2,
        commit_timeout: Duration::from_secs(1),
    })
}
