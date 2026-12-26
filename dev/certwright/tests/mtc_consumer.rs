//! Exercise the public MTC order and download APIs against the packaged loopback peer.
//! Every scenario has its own temporary account, volatile observer and one ready order.
//! These are syntax candidates only. A deployment needs independent proof, cosigner, trust,
//! time, usage, name and reserved key checks (MTC draft 09 §7 and design §11.4).

#![cfg(all(test, feature = "mtc", feature = "https"))]
#![forbid(unsafe_code)]

use std::{
    error::Error,
    future::ready,
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    Account, AccountClaim, AccountId, AccountIdentity, AdapterError, AdapterResult, AwsLcCrypto,
    AwsLcSigner, CheckedCsr, Client, CollectionBudget, CorrelationToken, Deferral, DirectoryUrl,
    DnsNames, FailureKind, Formats, HttpsTransport, IsolatedRegistry, JournalId, KeyAlgorithm,
    Limits, MtcCapability, NeverCancel, OperationContext, OperationId, OrderInput, OrderStatus,
    PendingAccount, ProductVersion, ProviderId, Purpose, RecordId, Registration, RegistryId,
    ResolvedAddresses, Resolver, RoutingPolicy, Scope, Signer, TokioClock, TransportIdentity,
    VolatileObserver,
};
use certwright_mock::MockServer;
use tokio::runtime::Builder;

#[path = "../examples/mtc/fixture.rs"]
mod fixture;
#[path = "mtc_consumer/peer.rs"]
mod peer;

use peer::Representation;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const WAIT: Duration = Duration::from_secs(30);
const PROFILE: &str = "test-mtc";

#[test]
fn caller_signed_ml_dsa_44_order_preserves_the_explicit_format_policy() -> Result<()> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    for (formats, response) in [
        (Formats::MtcFlexible, Representation::Ordinary),
        (Formats::MtcFlexible, Representation::Extended),
        (Formats::MtcStrict, Representation::Extended),
        (Formats::MtcStrict, Representation::Ordinary),
        (Formats::PemChain, Representation::Ordinary),
    ] {
        let server = MockServer::start_with_group(certwright_mock::TlsGroup::X25519MlKem768)?;
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| "account key generation failed")?;
        let signer = AwsLcSigner::new(key)?;
        let body = response.body();
        peer::script(
            &server,
            signer.public()?.public_key().key_bytes(),
            formats,
            response,
            &body,
        )?;
        runtime.block_on(issue(&server, &signer, formats, response, &body))?;
        peer::finish(server)?;
    }
    Ok(())
}

struct Loopback(IpAddr);

impl Resolver for Loopback {
    fn resolve(
        &self,
        name: &str,
        limits: &Limits,
    ) -> impl Future<Output = AdapterResult<ResolvedAddresses>> + Send {
        ready(if name == "localhost" && self.0.is_loopback() {
            ResolvedAddresses::complete([self.0], limits)
        } else {
            Err(AdapterError::PolicyDenied)
        })
    }
}

fn routes(server: &MockServer, limits: &Limits) -> Result<RoutingPolicy> {
    let directory = DirectoryUrl::new(&format!("{}/directory", server.origin()), limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory.clone());
    let mut routes =
        RoutingPolicy::new(scope).with_tls_policy(certwright::TlsPolicy::RequireHybrid);
    for purpose in [
        Purpose::Directory,
        Purpose::NewNonce,
        Purpose::NewAccount,
        Purpose::ReadAccount,
        Purpose::ListOrders,
        Purpose::NewOrder,
        Purpose::ReadOrder,
        Purpose::ReadAuthorization,
        Purpose::Finalize,
        Purpose::Download,
    ] {
        routes = routes.with_address(purpose, directory.target(), server.addr().ip())?;
    }
    Ok(routes)
}

// Only this isolated run owns these IDs. No inventory or signing key survives a run.
fn account_inventory(
    scope: &Scope,
    signer: &AwsLcSigner,
) -> Result<(AccountClaim, Arc<IsolatedRegistry>)> {
    let claim = AccountClaim::new(
        RegistryId::new([2; 16])?,
        scope,
        AccountId::new([3; 16])?,
        signer.public()?.fingerprint(&AwsLcCrypto)?,
    );
    let inventory = Arc::new(IsolatedRegistry::new(
        scope.clone(),
        claim.clone(),
        JournalId::new([4; 16])?,
        Deferral::new(Duration::from_secs(1))?,
    )?);
    Ok((claim, inventory))
}

// RFC 8555 §7.4. Check the original pre-signed DER against this order's exact names.
fn request(names: &DnsNames, limits: &Limits) -> Result<CheckedCsr> {
    let mut buffer = vec![0; fixture::CSR.len()];
    let der = Base64UrlUnpadded::decode(fixture::CSR, &mut buffer)
        .map_err(|_| "invalid request fixture")?;
    let csr = CheckedCsr::from_der(der, names, &AwsLcCrypto, limits)?;
    assert!(csr.der() == der && csr.public_key().algorithm() == KeyAlgorithm::MlDsa44);
    Ok(csr)
}

// One path, one POST using the finalization nonce and at most one response body.
fn collection(limits: &Limits) -> Result<CollectionBudget> {
    Ok(CollectionBudget::new(
        RecordId::new([5; 16])?,
        RecordId::new([6; 16])?,
        SystemTime::now()
            .checked_add(WAIT)
            .ok_or("budget expiry overflow")?,
        1,
        limits,
    )?)
}

fn operation<'a>(
    client: &'a Client<HttpsTransport<Loopback>, VolatileObserver, TokioClock, AwsLcCrypto>,
    tag: &'a CorrelationToken,
    id: u8,
) -> Result<OperationContext<'a>> {
    Ok(OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16])?,
        correlation: tag,
        deadline: client.deadline_after(WAIT)?,
        cancellation: &NeverCancel,
        attempt_limit: 2,
        commit_timeout: WAIT,
    })
}

async fn issue(
    server: &MockServer,
    signer: &AwsLcSigner,
    formats: Formats,
    response: Representation,
    body: &str,
) -> Result<()> {
    let limits = Limits::new(WAIT, WAIT)?
        .with_collection_paths(1)?
        .with_collection_bytes(body.len())?;
    let routes = routes(server, &limits)?;
    let scope = routes.scope();
    let transport = HttpsTransport::new(
        routes.clone(),
        Loopback(server.addr().ip()),
        &[server.root_der()],
    )?;
    let (claim, inventory) = account_inventory(scope, signer)?;
    // Design §11.1. The caller explicitly approves this synthetic provider and leaf algorithm.
    let reviewed = if formats == Formats::PemChain {
        Formats::MtcFlexible
    } else {
        formats
    };
    let capability = MtcCapability::new(scope, PROFILE, KeyAlgorithm::MlDsa44, reviewed, &limits)?;
    let client = Client::new(
        transport,
        VolatileObserver::for_account(Arc::clone(&inventory))?,
        TokioClock::new(),
        limits,
        routes,
        TransportIdentity::new(ProductVersion::new("loopback/1")?, None),
    )
    .with_crypto(AwsLcCrypto)
    .with_mtc(capability.clone());
    let tag = CorrelationToken::new("synthetic-order")?;
    let op = |id| operation(&client, &tag, id);
    let directory = client
        .directory(&op(1)?, client.scope().directory())
        .await?
        .value;
    let identity = AccountIdentity::new(&directory, signer, inventory.as_ref(), &claim);
    let registration = client
        .register_account(
            &op(2)?,
            &PendingAccount::new(&identity),
            Registration::new(),
        )
        .await?
        .value;
    let confirmed = registration.usable().ok_or("account unavailable")?;
    inventory.record_confirmation(
        client.scope(),
        &claim,
        confirmed.as_unconfirmed().reference().url(),
    )?;
    let account = Account::new(&identity, confirmed);

    // ACME Profiles draft 03 §§3–4. Select the advertised profile for this order only.
    let names = DnsNames::parse(["leaf.test"], client.limits())?;
    let profile = directory.select_profile(PROFILE, client.limits())?;
    let input = OrderInput::new(names);
    let input = if formats == Formats::PemChain {
        // Classic control with the same advertised profile, enabled client and leaf algorithm.
        input.with_profile(profile)
    } else {
        input.with_mtc(profile, &capability)?
    };
    let order = client.new_order(&op(3)?, &account, input).await?.value;
    assert_eq!(order.reference().intent().formats(), formats);
    if order.observation().details().selected_profile() != Some(PROFILE) {
        return Err("unexpected profile echo".into());
    }
    let ready = order.ready().ok_or("expected authorization reuse")?;
    let csr = request(order.identifiers(), client.limits())?;
    assert_ne!(csr.fingerprint(), claim.fingerprint());
    let issued = client
        .finalize_csr(&op(4)?, &account, &ready, csr.der())
        .await?
        .value;
    assert_eq!(issued.status(), &OrderStatus::Valid);
    let certificate = issued.certificate().ok_or("no current certificate")?;
    let budget = collection(client.limits())?;
    let download = client
        .download(&op(5)?, &account, certificate, &formats, &budget)
        .await;
    if formats == Formats::MtcStrict && response == Representation::Ordinary {
        assert!(matches!(download, Err(failure) if failure.kind == FailureKind::InvalidResponse));
        assert!(issued.certificate().is_some());
        return Ok(());
    }
    let primary = download?.value;
    assert!(primary.source() == certificate.url() && primary.budget() == &budget);
    assert!(primary.formats() == formats && primary.pem() == body.as_bytes());
    response.check(&primary)
}
