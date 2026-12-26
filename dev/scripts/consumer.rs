//! External consumer of the extracted client. Only the public API and fixed public inputs are used.
#![forbid(unsafe_code)]

use std::{
    error::Error,
    future::{pending, ready},
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use certwright::{
    AccountClaim, AccountId, AccountKey, AdapterError, AdapterResult, BodyBytes, BodyLimits,
    CheckedCsr, Client, Clock, Crypto, Deferral, Digest, DirectoryUrl, Dispatched, DnsNames,
    FramingPolicy, IsolatedRegistry, JournalId, KeyAlgorithm, KeyFingerprint, Limits,
    ProductVersion, ProviderId, PublicKey, Received, Registry, RegistryError, RegistryId,
    RoutingPolicy, Scope, Signature, Transport, TransportIdentity, VolatileObserver,
};

// Public SPKIs and detached request from docs/vectors/{keys,flow}.json (design §§5.4 and 7.4).
const ACCOUNT: &[u8] = include_bytes!("account");
const LEAF: &[u8] = include_bytes!("leaf");
const CSR: &[u8] = include_bytes!("csr");
const ACCOUNT_DIGEST: [u8; 32] = *include_bytes!("account-digest");
const LEAF_DIGEST: [u8; 32] = *include_bytes!("leaf-digest");
const CSR_DIGEST: [u8; 32] = *include_bytes!("csr-digest");

// A caller can implement the portable contract without importing a provider or a parser.
// Recognize only the independently checked inputs. Refuse all other work.
struct FixedAnswers;

impl Crypto for FixedAnswers {
    fn sha256(&self, input: &[u8]) -> AdapterResult<Digest> {
        match input {
            ACCOUNT => Ok(Digest::new(ACCOUNT_DIGEST)),
            LEAF => Ok(Digest::new(LEAF_DIGEST)),
            CSR => Ok(Digest::new(CSR_DIGEST)),
            _ => Err(AdapterError::PolicyDenied),
        }
    }

    fn validate_key(&self, key: &PublicKey) -> AdapterResult<()> {
        match key.spki_der() {
            ACCOUNT | LEAF => Ok(()),
            _ => Err(AdapterError::PolicyDenied),
        }
    }

    fn verify_es256(&self, _: &AccountKey, _: &[u8], _: &Signature) -> AdapterResult<()> {
        Err(AdapterError::PolicyDenied)
    }
}

struct Offline;

impl Clock for Offline {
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

impl Transport for Offline {
    type Body = ();

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn supports(&self, _: &RoutingPolicy) -> bool {
        false
    }

    fn start(&self, _: Dispatched<'_>) -> impl Future<Output = AdapterResult<Received<()>>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }

    fn read(&self, (): (), _: BodyLimits) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

fn check_identities(provider: impl Crypto) -> Result<(), Box<dyn Error>> {
    let second = Duration::from_secs(1);
    let limits = Limits::new(second, Duration::from_secs(5))?;
    let directory = DirectoryUrl::new("https://ca.example/directory", &limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
    let journal = JournalId::new([2; 16])?;
    let client = Client::new(
        Offline,
        VolatileObserver::new(journal, scope.clone()),
        Offline,
        limits,
        RoutingPolicy::new(scope.clone()),
        TransportIdentity::new(ProductVersion::new("offline/1")?, None),
    );
    let deadline = client.deadline_after(second)?;
    let client = client.with_crypto(provider);
    assert_eq!(client.remaining(&deadline)?, second);
    let account = AccountKey::from_spki_der(ACCOUNT, client.crypto())?;
    assert_eq!(account.public_key().algorithm(), KeyAlgorithm::P256);
    let fingerprint = account.fingerprint(client.crypto())?;
    assert_eq!(fingerprint, KeyFingerprint::from_v1(ACCOUNT_DIGEST));
    let claim = AccountClaim::new(
        RegistryId::new([3; 16])?,
        &scope,
        AccountId::new([4; 16])?,
        fingerprint,
    );
    let registry = IsolatedRegistry::new(
        scope.clone(),
        claim.clone(),
        journal,
        Deferral::new(second)?,
    )?;
    assert_eq!(registry.namespace(), claim.registry());
    // Checking a fresh inventory cannot grant an account role (design §5.3).
    let mut role = pin!(registry.account_role(&scope, &claim));
    assert!(matches!(
        role.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(RegistryError::KeyConflict))
    ));
    let names = DnsNames::parse(["example.org", "*.EXAMPLE.ORG"], client.limits())?;
    let csr = CheckedCsr::from_der(CSR, &names, client.crypto(), client.limits())?;
    assert!(csr.der() == CSR && csr.public_key().spki_der() == LEAF);
    assert_eq!(csr.public_key().algorithm(), KeyAlgorithm::P384);
    assert_eq!(csr.names(), &names);
    assert_eq!(csr.digest(), Digest::new(CSR_DIGEST));
    assert_eq!(csr.fingerprint(), KeyFingerprint::from_v1(LEAF_DIGEST));
    assert_ne!(csr.fingerprint(), fingerprint);
    Ok(())
}

#[test]
fn caller_provider() -> Result<(), Box<dyn Error>> {
    check_identities(FixedAnswers)
}

#[cfg(any(feature = "aws-lc-rs", feature = "https"))]
#[test]
fn bundled_provider() -> Result<(), Box<dyn Error>> {
    use certwright::{AwsLcCrypto, AwsLcSigner, KeyError, Signer};

    // Check the external constructor and signer contract without provisioning a private key.
    fn constructor<K, S: Signer>(_: fn(K) -> Result<S, KeyError>) {}
    constructor(AwsLcSigner::new);
    check_identities(AwsLcCrypto)?;
    // RFC 7518 §3.4 and RFC 8555 §7.4. Verify the original, already signed public example.
    let account = AccountKey::from_jwk(include_str!("jwk"), &AwsLcCrypto)?;
    let signature = Signature::new(*include_bytes!("signature"));
    AwsLcCrypto.verify_es256(&account, include_bytes!("input"), &signature)?;
    assert!(
        AwsLcCrypto
            .verify_es256(&account, b"changed", &signature)
            .is_err()
    );
    Ok(())
}

#[cfg(feature = "https")]
impl certwright::Resolver for Offline {
    fn resolve(
        &self,
        _: &str,
        _: &Limits,
    ) -> impl Future<Output = AdapterResult<certwright::ResolvedAddresses>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

#[cfg(feature = "https")]
#[test]
fn explicit_roots_without_a_runtime() -> Result<(), Box<dyn Error>> {
    use certwright::{
        CorrelationToken, FailureKind, HttpsError, HttpsTransport, NeverCancel, OperationContext,
        OperationId, Purpose, Stage, TokioClock,
    };

    let limits = Limits::new(Duration::from_secs(1), Duration::from_secs(5))?;
    let directory = DirectoryUrl::new("https://ca.example/directory", &limits)?;
    let scope = Scope::new(ProviderId::new([1; 16])?, 1, directory);
    let routing = RoutingPolicy::new(scope).with_required_framing(FramingPolicy::NormalizedHttp1);
    assert!(matches!(
        HttpsTransport::new(routing.clone(), Offline, &[]),
        Err(HttpsError::EmptyRoots)
    ));
    let tls = HttpsTransport::new(routing.clone(), Offline, &[include_bytes!("issuer")])?;
    assert!(tls.supports(&routing));
    assert!(tls.preflight().is_err());
    assert_eq!(
        AdapterError::TlsCertificate.transport_kind(),
        certwright::FailureKind::TlsCertificate
    );
    let client = Client::new(
        tls,
        VolatileObserver::new(JournalId::new([2; 16])?, routing.scope().clone()),
        TokioClock::new(),
        limits,
        routing,
        TransportIdentity::new(ProductVersion::new("offline/1")?, None),
    );
    let op = OperationContext {
        scope: client.scope(),
        operation: OperationId::new([3; 16])?,
        correlation: &CorrelationToken::new("offline")?,
        deadline: client.deadline_after(Duration::from_secs(5))?,
        cancellation: &NeverCancel,
        attempt_limit: 1,
        commit_timeout: Duration::from_secs(1),
    };
    let mut probe = pin!(client.probe_tls(&op, Purpose::Directory, op.scope.directory().target()));
    assert!(matches!(
        probe.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(failure)) if failure.kind == FailureKind::Transport
            && failure.stage == Stage::Local && failure.evidence.attempts.is_empty()
    ));
    Ok(())
}
