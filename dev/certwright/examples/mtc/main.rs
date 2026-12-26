//! One explicit order, one primary and one separately scheduled MTC representation.
//! Run `cargo run --frozen --example mtc --features aws-lc-rs,mtc` from the client.
//!
//! The in-memory peer uses an ordinary synthetic certificate for both responses.
//! It provides no MTC proof. Keep all candidates unverified until a separate verifier
//! checks the issuance, each proof, trust, time, names, usage and the reserved public key.

use std::{sync::Arc, time::Duration};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AwsLcCrypto, AwsLcSigner, CheckedCsr,
    Client, Clock, CollectionBudget, CorrelationToken, Deferral, Digest, DnsNames, Formats,
    IsolatedRegistry, JournalId, KeyAlgorithm, Limits, MtcCapability, MtcPath, OrderInput,
    PendingAccount, ProductVersion, RecordId, Registration, RegistryId, Signer, TermsConsent,
    TransportIdentity, VolatileObserver,
};

mod fixture;
#[path = "../offline/mod.rs"]
mod offline;
mod transcript;

use offline::{DemoClock, Result, Script, after, decode, operation};

fn main() -> Result<()> {
    offline::run(issue())
}

// RFC 2986 §4 and RFC 9881 §§2–4. The fixture signature was verified at generation.
// Pin those exact public bytes. A production caller must verify its own signed request.
fn request(names: &DnsNames, limits: &Limits) -> Result<CheckedCsr> {
    let checked =
        CheckedCsr::from_der(&decode::<3846>(fixture::CSR)?, names, &AwsLcCrypto, limits)?;
    let approved = Digest::new(decode("RVMGlkgDGoqwJ8gGyhZUXOmr19NJqEmMEwXZ5vusZUQ")?);
    if checked.digest() != approved || checked.public_key().algorithm() != KeyAlgorithm::MlDsa44 {
        return Err("unapproved fixture request".into());
    }
    Ok(checked)
}

async fn issue() -> Result<()> {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, Duration::from_secs(5))?.with_collection_paths(2)?;
    let routes = offline::routes(&limits)?;
    let clock = DemoClock::new()?;
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| "account key generation failed")?;
    let signer = AwsLcSigner::new(key)?;
    let claim = AccountClaim::new(
        RegistryId::new([2; 16])?,
        routes.scope(),
        AccountId::new([3; 16])?,
        signer.public()?.fingerprint(&AwsLcCrypto)?,
    );
    let inventory = Arc::new(IsolatedRegistry::new(
        routes.scope().clone(),
        claim.clone(),
        JournalId::new([4; 16])?,
        Deferral::new(second)?,
    )?);
    // MTC draft 09 §9.2. The operator approved exactly this synthetic issuer and profile.
    let capability = MtcCapability::new(
        routes.scope(),
        "offline",
        KeyAlgorithm::MlDsa44,
        Formats::MtcFlexible,
        &limits,
    )?;
    let client = Client::new(
        transcript::peer(&routes),
        VolatileObserver::for_account(Arc::clone(&inventory))?,
        clock.clone(),
        limits,
        routes,
        TransportIdentity::new(ProductVersion::new("offline/1")?, None),
    )
    .with_crypto(AwsLcCrypto)
    .with_mtc(capability.clone());
    let tag = CorrelationToken::new("two-path-example")?;
    let op = |id| operation(&client, &tag, id, 2);

    let directory = client
        .directory(&op(1)?, client.scope().directory())
        .await?
        .value;
    let identity = AccountIdentity::new(&directory, &signer, inventory.as_ref(), &claim);
    let consent = TermsConsent::approve(&directory, "https://ca.example/terms", None)?;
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
    let profile = directory.select_profile(capability.profile(), client.limits())?;
    let names = DnsNames::parse(["leaf.test"], client.limits())?;
    let input = OrderInput::new(names).with_mtc(profile, &capability)?;
    let order = client.new_order(&op(3)?, &account, input).await?.value;
    // The local peer models authorization reuse. No DNS action is necessary in this transcript.
    let ready = order.ready().ok_or("order is not ready")?;
    let csr = request(order.identifiers(), client.limits())?;
    let issued = client
        .finalize_csr(&op(4)?, &account, &ready, csr.der())
        .await?
        .value;
    let certificate = issued
        .certificate()
        .ok_or("no current certificate reference")?;
    let budget = CollectionBudget::new(
        RecordId::new([5; 16])?,
        RecordId::new([6; 16])?,
        after(clock.utc(), Duration::from_mins(5))?,
        3,
        client.limits(),
    )?;
    let primary = client
        .download(
            &op(5)?,
            &account,
            certificate,
            &capability.formats(),
            &budget,
        )
        .await?
        .value;
    if primary.pem() != fixture::LEAF.as_bytes() || primary.properties().is_some() {
        return Err("unexpected primary representation".into());
    }
    // Preserve this independent candidate before initiating optional work.
    collect(&client.without_mtc(), &tag, &account, &primary, &clock).await
}

async fn collect(
    client: &Client<Script, VolatileObserver, DemoClock, AwsLcCrypto>,
    tag: &CorrelationToken,
    account: &Account<'_, AwsLcSigner, IsolatedRegistry>,
    primary: &certwright::Primary,
    clock: &DemoClock,
) -> Result<()> {
    // MTC draft 09 §9.1. No links is also a valid response outside this fixed script.
    let [path] = primary.paths() else {
        return Err("expected one optional path".into());
    };
    let visit = operation(client, tag, 6, 1)?;
    let MtcPath::Pending(pending) = client
        .download_mtc_path(&visit, account, path, None)
        .await?
        .value
    else {
        return Err("expected one pending response".into());
    };
    let schedule = pending.schedule();
    let due = schedule
        .next_poll()
        .ok_or("explicit fallback policy required")?;
    let approved = schedule.approve(due)?;
    // Advance a synthetic clock between operations. The client never sleeps on a 202.
    clock.advance_to(due)?;
    let poll = operation(client, tag, 7, 1)?;
    let MtcPath::Complete(alternate) = client
        .download_mtc_path(&poll, account, path, Some(&approved))
        .await?
        .value
    else {
        return Err("expected a complete path".into());
    };
    let hints = alternate.properties().ok_or("fixture properties missing")?;
    if hints.trust_anchor_id().is_none() || primary.observed_by() != alternate.primary_attempt() {
        return Err("unexpected path metadata".into());
    }
    // No installation. An optional link and a matching hint cannot prove one issuance.
    Ok(())
}
