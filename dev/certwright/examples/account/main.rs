//! Recover an interrupted registration and refresh the discovered account, entirely offline.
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

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountLookup, AccountRecord, AwsLcCrypto,
    AwsLcSigner, Certainty, Client, CorrelationToken, Deferral, DirectoryUrl, FailureKind,
    IsolatedRegistry, JournalId, Limits, NeverCancel, OperationContext, OperationId,
    PendingAccount, ProductVersion, ProviderId, RecordId, RecordVersion, Registration, RegistryId,
    RoutingPolicy, Scope, Signer, TermsConsent, TransportIdentity, VolatileObserver,
};

mod offline;
use offline::{FrozenClock, Script};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Demo = Client<Script, VolatileObserver, FrozenClock, AwsLcCrypto>;

fn main() -> Result<()> {
    match pin!(run()).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err("offline adapter unexpectedly suspended".into()),
    }
}

async fn run() -> Result<()> {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, Duration::from_secs(5))?;
    let url = DirectoryUrl::new("https://ca.example/directory", &limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, url);
    let routes = RoutingPolicy::new(scope.clone());

    // A real host keeps this account key and its original claim across recovery.
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| "could not generate the synthetic account key")?;
    let signer = AwsLcSigner::new(pair)?;
    let claim = AccountClaim::new(
        RegistryId::new([2; 16])?,
        &scope,
        AccountId::new([3; 16])?,
        signer.public()?.fingerprint(&AwsLcCrypto)?,
    );
    let inventory = Arc::new(IsolatedRegistry::new(
        scope,
        claim.clone(),
        JournalId::new([4; 16])?,
        Deferral::new(second)?,
    )?);
    let observer = VolatileObserver::for_account(Arc::clone(&inventory))?;
    let client = Client::new(
        Script::new(routes.clone()),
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
    let registration = client
        .register_account(
            &op(2)?,
            &PendingAccount::new(&identity),
            Registration::new().with_consent(consent),
        )
        .await;
    let interrupted = match registration {
        Err(failure)
            if failure.effect == Certainty::Unknown && failure.kind == FailureKind::Transport =>
        {
            failure
        }
        Err(failure) => return Err(failure.into()),
        Ok(_) => return Err("the script expected an interrupted body".into()),
    };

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
    let current = client.read_account(&op(5)?, &account).await?.value;
    current.usable().ok_or("account no longer usable")?;
    Ok(())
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
