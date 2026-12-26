//! A local TLS diagnosis does not settle the effect of a dispatched registration.
//! Contrast failure on the nonce child with failure on its parent (design §§4.2 and 5.2).

use std::{error::Error as _, sync::Arc, time::Duration};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use certwright::{
    AccountClaim, AccountId, AccountIdentity, AccountRole, AwsLcCrypto, AwsLcSigner, Certainty,
    Client, CorrelationToken, Deferral, Failure, FailureKind, HttpWrite, HttpsTransport,
    IsolatedRegistry, JournalId, NeverCancel, OperationContext, OperationId, PendingAccount,
    ProductVersion, Purpose, Registration, Registry, RegistryId, ReleaseKind, RoutingPolicy,
    Signer, Stage, Target, TokioClock, TransportIdentity, VolatileObserver,
};
use certwright_mock::{MockServer, Outcome, Step, TlsVersion};
use tokio::runtime::Builder;

use super::{LOOPBACK, Pinned, TARGET, TIMEOUT, fixed, limits, prepared, routes};

fn directory(peer: &MockServer, other: &MockServer, denied: Purpose) -> RoutingPolicy {
    let origin = peer.origin();
    let foreign = other.origin();
    let (nonce, post, method, path) = match denied {
        Purpose::NewNonce => (&foreign, &origin, "HEAD", "/nonce"),
        Purpose::NewAccount => (&origin, &foreign, "POST", "/account"),
        _ => panic!("expected a nonce or registration"),
    };
    let data = format!(
        r#"{{"newOrder":"{origin}/order","newNonce":"{nonce}/nonce","newAccount":"{post}/account"}}"#
    );
    let head = fixed(data.len());
    peer.enqueue(
        Step::new(
            "GET",
            &peer.authority(),
            TARGET,
            head.as_bytes(),
            data.as_bytes(),
        )
        .unwrap(),
    )
    .unwrap();
    if denied == Purpose::NewAccount {
        // RFC 8555 §7.2. Only the successful nonce response is available for signing.
        let head = b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReplay-Nonce: AQ\r\nContent-Length: 0\r\n\r\n";
        peer.enqueue(
            Step::new("HEAD", &peer.authority(), "/nonce", head, b"")
                .unwrap()
                .issue_nonce("AQ")
                .unwrap(),
        )
        .unwrap();
    }
    other
        .enqueue(Step::new(method, &other.authority(), path, b"", b"").unwrap())
        .unwrap();
    let endpoint = Target::parse(&foreign, &limits()).unwrap();
    routes(&origin, &limits())
        .with_origin(denied, &endpoint)
        .unwrap()
        .with_address(denied, &endpoint, LOOPBACK)
        .unwrap()
}

fn check_debits(failure: &Failure, denied: Purpose) {
    assert_eq!(
        (failure.kind, failure.stage),
        (FailureKind::TlsCertificate, Stage::PossibleWrite)
    );
    assert!(failure.source().is_none() && failure.problem.is_none());
    let [parent, child] = failure.evidence.attempts.as_slice() else {
        panic!("expected registration and its nonce")
    };
    assert_eq!(failure.evidence.decisive_attempt().unwrap().purpose, denied);
    assert_eq!(
        (parent.purpose, child.purpose),
        (Purpose::NewAccount, Purpose::NewNonce)
    );
    assert_eq!(child.parent, Some(parent.id));
    assert!(child.dispatched() && child.handed_off() && child.settled && child.pin.is_none());
    let sent = denied == Purpose::NewAccount;
    assert_eq!(child.headers_recorded, sent);
    assert_eq!(child.status, sent.then_some(200));
    assert_eq!(parent.dispatched(), sent);
    assert_eq!(parent.handed_off(), sent);
    assert_eq!(parent.http_write(), HttpWrite::NotStarted);
    assert_eq!(parent.settled, sent);
    assert!(!parent.headers_recorded && parent.status.is_none() && parent.rejection.is_none());
    let pin = parent.pin.as_ref().unwrap();
    assert!(pin.id.is_some());
    if sent {
        assert_eq!(child.http_write(), HttpWrite::Possible);
        assert_eq!((failure.effect, pin.released), (Certainty::Unknown, None));
    } else {
        assert_eq!(child.http_write(), HttpWrite::NotStarted);
        assert_eq!(
            (failure.effect, pin.released),
            (Certainty::Unsent, Some(ReleaseKind::Fenced))
        );
    }
}

async fn register(transport: HttpsTransport<Pinned>, policy: RoutingPolicy, denied: Purpose) {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let signer = AwsLcSigner::new(key).unwrap();
    let claim = AccountClaim::new(
        RegistryId::new([2; 16]).unwrap(),
        policy.scope(),
        AccountId::new([3; 16]).unwrap(),
        signer.public().unwrap().fingerprint(&AwsLcCrypto).unwrap(),
    );
    let registry = Arc::new(
        IsolatedRegistry::new(
            policy.scope().clone(),
            claim.clone(),
            JournalId::new([4; 16]).unwrap(),
            Deferral::new(Duration::from_secs(1)).unwrap(),
        )
        .unwrap(),
    );
    let observer = VolatileObserver::for_account(Arc::clone(&registry)).unwrap();
    let identity = TransportIdentity::new(ProductVersion::new("socket-tests/1").unwrap(), None);
    let client = Client::new(
        transport,
        observer,
        TokioClock::new(),
        limits(),
        policy,
        identity,
    )
    .with_crypto(AwsLcCrypto);
    let tag = CorrelationToken::new("offline").unwrap();
    let op = |id| OperationContext {
        scope: client.scope(),
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: &tag,
        deadline: client.deadline_after(TIMEOUT).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit: 2,
        commit_timeout: Duration::from_secs(1),
    };
    let snapshot = client
        .directory(&op(1), client.scope().directory())
        .await
        .unwrap()
        .value;
    let identity = AccountIdentity::new(&snapshot, &signer, registry.as_ref(), &claim);
    let pending = PendingAccount::new(&identity);
    let failure = client
        .register_account(&op(2), &pending, Registration::new())
        .await
        .unwrap_err();
    check_debits(&failure, denied);
    if denied == Purpose::NewAccount {
        let repeat = client
            .register_account(&op(3), &pending, Registration::new())
            .await
            .unwrap_err();
        assert_eq!(
            (repeat.kind, repeat.effect),
            (FailureKind::PolicyDenied, Certainty::Unsent)
        );
        assert!(repeat.evidence.attempts.is_empty());
    }
    assert_eq!(
        registry.account_role(client.scope(), &claim).await.unwrap(),
        AccountRole::Pending
    );
}

#[test]
fn certificate_rejection_preserves_the_nonce_or_registration_debit_and_pin_state() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for denied in [Purpose::NewNonce, Purpose::NewAccount] {
            for store in [false, true] {
                let peer = MockServer::start_with(version).unwrap();
                let other = MockServer::start_with(version).unwrap();
                let policy = directory(&peer, &other, denied);
                let pinned = Pinned::new(vec![LOOPBACK]);
                let transport = if store {
                    HttpsTransport::with_root_store(
                        policy.clone(),
                        pinned,
                        prepared(peer.root_der()),
                    )
                } else {
                    HttpsTransport::new(policy.clone(), pinned, &[peer.root_der()])
                }
                .unwrap();
                rt.block_on(register(transport, policy, denied));
                let expected = if denied == Purpose::NewNonce { 1 } else { 2 };
                let log = peer.shutdown().unwrap();
                assert_eq!(
                    (log.requests, log.connections, log.effects),
                    (expected, expected, 0)
                );
                let event = other.wait_done(1, TIMEOUT).unwrap();
                assert_eq!(
                    (event.outcome, event.request_bytes),
                    (Outcome::TlsFailed, 0)
                );
                let log = other.shutdown().unwrap();
                assert_eq!((log.requests, log.connections, log.effects), (0, 1, 0));
            }
        }
    }
}
