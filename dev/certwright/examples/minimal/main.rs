//! One classic issuance, entirely offline.
//! Run `cargo run --frozen --example minimal --features aws-lc-rs` from the crate directory.
//!
//! The fresh inventory and volatile journal last for this demonstration only. They authorize
//! no automatic signed retries. After a possible write, reconcile the original intent before
//! doing more work. Never restart a real issuance by rerunning this program.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AccountKey, AuthorizationSnapshot,
    AuthorizationStatus, AwsLcCrypto, AwsLcSigner, ChallengeStatus, Client, Clock,
    CollectionBudget, CorrelationToken, CreationAction, Deferral, DnsNames, Formats,
    IsolatedRegistry, JournalId, Limits, OrderInput, OrderSnapshot, OrderStatus, PendingAccount,
    ProductVersion, RecordId, Registration, RegistryId, Signer, TermsConsent, TransportIdentity,
    VolatileObserver,
};

#[path = "../offline/chain.rs"]
mod chain;
mod fixture;
#[path = "../offline/mod.rs"]
mod offline;
use offline::{DemoClock, Result, Script, after, operation};

type Demo = Client<Script, VolatileObserver, DemoClock, AwsLcCrypto>;
type Active<'a> = Account<'a, AwsLcSigner, IsolatedRegistry>;

fn main() -> Result<()> {
    offline::run(issue())
}

async fn issue() -> Result<()> {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, Duration::from_secs(5))?
        .with_collection_paths(1)?
        .with_collection_bytes(fixture::CHAIN.len())?;
    let routes = offline::routes(&limits)?;
    let clock = DemoClock::new()?;

    // Only the account key signs ACME requests. Keep its claim and key together in a real host.
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| "account key generation failed")?;
    let signer = AwsLcSigner::new(pair)?;
    let key = signer.public()?;
    let claim = AccountClaim::new(
        RegistryId::new([2; 16])?,
        routes.scope(),
        AccountId::new([3; 16])?,
        key.fingerprint(&AwsLcCrypto)?,
    );
    let inventory = Arc::new(IsolatedRegistry::new(
        routes.scope().clone(),
        claim.clone(),
        JournalId::new([4; 16])?,
        Deferral::new(second)?,
    )?);
    let client = Client::new(
        fixture::peer(&routes),
        VolatileObserver::for_account(Arc::clone(&inventory))?,
        clock.clone(),
        limits,
        routes,
        TransportIdentity::new(ProductVersion::new("offline/1")?, None),
    )
    .with_crypto(AwsLcCrypto);
    let tag = CorrelationToken::new("issuance-demo")?;
    let op = |id| operation(&client, &tag, id, 2);

    let directory = client
        .directory(&op(1)?, client.scope().directory())
        .await?
        .value;
    // The operator reviewed this exact reference under the fixture's current policy.
    let consent = TermsConsent::approve(&directory, "https://ca.example/terms", Some("demo-1"))?;
    let identity = AccountIdentity::new(&directory, &signer, inventory.as_ref(), &claim);
    let created = client
        .register_account(
            &op(2)?,
            &PendingAccount::new(&identity),
            Registration::new().with_consent(consent),
        )
        .await?
        .value;
    let confirmed = created.usable().ok_or("account unavailable")?;
    inventory.record_confirmation(
        client.scope(),
        &claim,
        confirmed.as_unconfirmed().reference().url(),
    )?;
    let account = Account::new(&identity, confirmed);

    let current = request_order(&client, &account, key, &clock, &tag).await?;
    let ready = current.ready().ok_or("order is not ready")?;
    let request = fixture::signed_request(current.identifiers(), client.limits())?;
    if request.fingerprint() == claim.fingerprint() {
        return Err("refusing to certify the account key".into());
    }
    let issued = client
        .finalize_csr(&op(10)?, &account, &ready, request.der())
        .await?
        .value;
    // The script returns valid immediately. A processing order needs a later approved read.
    let certificate = issued
        .certificate()
        .ok_or("no current certificate reference")?;
    let budget = CollectionBudget::new(
        RecordId::new([5; 16])?,
        RecordId::new([6; 16])?,
        after(clock.utc(), Duration::from_mins(1))?,
        1,
        client.limits(),
    )?;
    let primary = client
        .download(&op(11)?, &account, certificate, &Formats::PemChain, &budget)
        .await?
        .value;
    // This checks delivery only. The application must verify the reserved key, names, time,
    // usage, signatures and trust path against explicit roots before accepting or deploying.
    if primary.pem() != fixture::CHAIN.as_bytes() || primary.certificates().count() != 2 {
        return Err("unexpected primary representation".into());
    }
    Ok(())
}

async fn request_order(
    client: &Demo,
    account: &Active<'_>,
    key: &AccountKey,
    clock: &DemoClock,
    tag: &CorrelationToken,
) -> Result<OrderSnapshot> {
    let op = |id| operation(client, tag, id, 2);
    let names = DnsNames::parse(["example.org", "*.example.org"], client.limits())?;
    let order = match client
        .new_order(&op(3)?, account, OrderInput::new(names))
        .await
    {
        Ok(observed) => observed.value,
        // A service retains the full failure. This script approves no recovery requests.
        Err(failure) => {
            return Err(match failure.creation_action() {
                CreationAction::Quarantine => "quarantine the conflicting order".into(),
                CreationAction::ReconcileLocation => {
                    "preserve the location for an approved read".into()
                }
                CreationAction::InvestigateMissingLocation => {
                    "investigate the original order".into()
                }
                _ => failure.into(),
            });
        }
    };
    Ok(match order.status() {
        OrderStatus::Pending => {
            authorize(client, account, key, &order, clock, tag).await?;
            client
                .read_order(&op(9)?, account, order.reference())
                .await?
                .value
        }
        OrderStatus::Ready => order,
        _ => return Err("stop and reconcile the order".into()),
    })
}

fn valid(authorization: &AuthorizationSnapshot, clock: &DemoClock) -> bool {
    authorization.status() == &AuthorizationStatus::Valid
        && authorization
            .observation()
            .expires()
            .is_some_and(|at| at > clock.utc())
}

async fn authorize(
    client: &Demo,
    account: &Active<'_>,
    key: &AccountKey,
    order: &OrderSnapshot,
    clock: &DemoClock,
    tag: &CorrelationToken,
) -> Result<()> {
    // The fixture lists a reusable apex followed by a pending wildcard (RFC 8555 §7.1.4).
    let [apex, wildcard] = order.authorizations() else {
        return Err("unexpected authorization set".into());
    };
    let op = |id| operation(client, tag, id, 2);
    let reused = client
        .read_authorization(&op(4)?, account, apex)
        .await?
        .value;
    if !valid(&reused, clock) || reused.observation().name().is_wildcard() {
        return Err("apex authorization unavailable".into());
    }
    let pending = client
        .read_authorization(&op(5)?, account, wildcard)
        .await?
        .value;
    if !pending.observation().name().is_wildcard()
        || pending
            .challenge()
            .is_none_or(|c| c.details().status() != &ChallengeStatus::Pending)
    {
        return Err("no pending wildcard challenge".into());
    }
    let material = client.dns01(&op(6)?, key, order, &pending)?.value;

    // RFC 8555 §§7.5.1 and 8.4. This inert set models publication and observation.
    // In production wait for independent DNS propagation evidence at the expected owner.
    let owner = "_acme-challenge.example.org";
    let mut records = BTreeSet::from(["unrelated TXT value".to_owned()]);
    let published = material.value().to_owned();
    if material.owner() != owner || !records.insert(published.clone()) {
        return Err("publication refused".into());
    }
    clock.advance_to(after(clock.utc(), Duration::from_secs(2))?)?;
    let observed = records.get(&published).ok_or("propagation incomplete")?;
    let approval = material.approve(owner, observed)?;
    let challenge = client.acknowledge(&op(7)?, account, approval).await?.value;
    match challenge.status() {
        ChallengeStatus::Processing | ChallengeStatus::Valid => {}
        ChallengeStatus::Invalid => {
            records.remove(&published);
            return Err("challenge failed".into());
        }
        _ => return Err("challenge unresolved, retain the publication".into()),
    }
    // Keep this value while processing. Waiting and cleanup belong to the DNS operator.
    clock.advance_to(after(clock.utc(), Duration::from_secs(5))?)?;
    let checked = client
        .read_authorization(&op(8)?, account, wildcard)
        .await?
        .value;
    match checked.status() {
        AuthorizationStatus::Valid
        | AuthorizationStatus::Invalid
        | AuthorizationStatus::Expired
        | AuthorizationStatus::Deactivated
        | AuthorizationStatus::Revoked => {
            records.remove(&published);
        }
        _ => return Err("validation incomplete, retain the publication".into()),
    }
    if !valid(&checked, clock) {
        return Err("authorization failed or expired".into());
    }
    Ok(())
}
