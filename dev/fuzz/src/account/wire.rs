//! One in-memory registration, optionally followed by a fixed list of issuance responses.

use std::{
    future::ready,
    pin::pin,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    task::{Context, Poll, Waker},
};

use certwright::{
    Account, AccountClaim, AccountIdentity, AccountKey, AccountOrigin, AccountRole,
    AccountSnapshot, AdapterResult, BodyBytes, BodyLimits, Certainty, Client, Clock, Contacts,
    CorrelationToken, Crypto, Deferral, Digest, Dispatched, ExternalAssociation, FailureKind,
    FramingPolicy, IsolatedRegistry, JournalId, Method, NeverCancel, OperationContext, OperationId,
    Outcome, PendingAccount, ProductVersion, PublicKey, Purpose, Received, Registration, Registry,
    RoutingPolicy, Signature, Signer, Stage, Transport, TransportIdentity, VolatileObserver,
};

#[cfg(feature = "mtc")]
use crate::issuance::extended;
use crate::{Counts, DIRECTORY as ENDPOINTS, Frozen, SECOND, issuance::Reply};

use super::{ACCOUNT, DIRECTORY, MAX_INPUT, Store};

// Only the public JWK from RFC 7515 Appendix A.3. All adapter answers are fixed
// placeholders for the one synthetic claim. No signing or verification takes place.
const PUBLIC: &str = concat!(
    r#"{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","#,
    r#""y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
);

pub(crate) struct Inert<'a>(Option<&'a DigestInputs<'a>>);

struct DigestInputs<'a> {
    spki: &'a [u8],
    final_input: Mutex<Option<Vec<u8>>>,
}

impl Crypto for Inert<'_> {
    fn sha256(&self, bytes: &[u8]) -> AdapterResult<Digest> {
        // Distinguish the claim, JWK thumbprint and final DNS, DER or PEM digest.
        // Record only the latter input for byte comparisons, never for diagnostics.
        let Some(inputs) = self.0 else {
            return Ok(Digest::new([0xf9; 32]));
        };
        let marker = if bytes == inputs.spki {
            0xf9
        } else if bytes == PUBLIC.as_bytes() {
            0
        } else {
            let previous = inputs.final_input.lock().unwrap().replace(bytes.to_vec());
            assert!(previous.is_none(), "unexpected second digest input");
            0xff
        };
        Ok(Digest::new([marker; 32]))
    }

    fn validate_key(&self, _: &PublicKey) -> AdapterResult<()> {
        Ok(())
    }

    fn verify_es256(&self, key: &AccountKey, _: &[u8], signature: &Signature) -> AdapterResult<()> {
        assert!(key.jwk() == PUBLIC && signature.as_bytes() == &[0; 64]);
        Ok(())
    }
}

pub(crate) struct Key(AccountKey);

impl Signer for Key {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(&self.0)
    }

    fn sign(&self, _: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(Ok(Signature::new([0; 64])))
    }
}

pub(crate) struct Peer<'a> {
    routes: &'a RoutingPolicy,
    counts: &'a Counts,
    status: u16,
    body: &'a [u8],
    replies: &'a [Reply<'a>],
}

impl Peer<'_> {
    fn endpoints(&self) -> &'static [u8] {
        #[cfg(feature = "mtc")]
        if extended::selected(self.replies) {
            return extended::DIRECTORY;
        }
        // RFC 9773 §§3 and 5. Only explicit replacement scripts advertise renewalInfo.
        if self
            .replies
            .first()
            .is_some_and(|reply| reply.replaces.is_some())
        {
            br#"{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a","newOrder":"https://ca.example/o","renewalInfo":"https://ca.example/ari"}"#
        } else {
            ENDPOINTS
        }
    }
}

impl<'a> Transport for Peer<'a> {
    type Body = &'a [u8];

    fn supports(&self, routes: &RoutingPolicy) -> bool {
        self.routes == routes
    }

    fn framing_policy(&self) -> FramingPolicy {
        FramingPolicy::RawHttp1
    }

    fn start(
        &self,
        request: Dispatched<'_>,
    ) -> impl Future<Output = AdapterResult<Received<Self::Body>>> + Send {
        // RFC 8555 §§6.5, 7.1.1, 7.2 and 7.3. Never follow a returned reference.
        request.check().unwrap();
        let target = request.target().clone();
        let json = ("Content-Type", b"application/json".as_slice());
        let step = self.counts.calls.fetch_add(1, Relaxed);
        let reply = match (step, request.method(), request.purpose()) {
            (0, Method::Get, Purpose::Directory) => {
                assert!(target.as_str().eq(DIRECTORY));
                request.respond(&target, 200, [json], self.endpoints())
            }
            // The confirmed account has its own nonce partition (design §5.2).
            (1 | 3, Method::Head, Purpose::NewNonce) => {
                assert!(
                    target.as_str().eq("https://ca.example/n"),
                    "wrong nonce target"
                );
                let fields = [
                    (
                        "Replay-Nonce",
                        if step == 1 { b"AA".as_slice() } else { b"BQ" },
                    ),
                    ("Cache-Control", b"no-store"),
                ];
                request.respond(&target, 204, fields, b"".as_slice())
            }
            (2, Method::Post, Purpose::NewAccount) => {
                assert!(
                    target.as_str().eq("https://ca.example/a"),
                    "wrong registration target"
                );
                assert_eq!(request.body_limit(), MAX_INPUT);
                let length = self.body.len().to_string();
                let fields = [
                    json,
                    ("Location", ACCOUNT.as_bytes()),
                    ("Content-Length", length.as_bytes()),
                    ("Replay-Nonce", b"AQ"),
                ];
                request.respond(&target, self.status, fields, self.body)
            }
            (4.., Method::Post, _) => self.replies[step - 4].respond(request, step - 4),
            (_, method, purpose) => {
                panic!("unexpected account exchange {step} {method:?} {purpose:?}")
            }
        };
        ready(reply)
    }

    fn read(
        &self,
        body: Self::Body,
        grant: BodyLimits,
    ) -> impl Future<Output = AdapterResult<BodyBytes>> + Send {
        assert!(body.len() <= grant.max_bytes() && grant.max_bytes() <= MAX_INPUT);
        match self.counts.reads.fetch_add(1, Relaxed) {
            0 => assert!(body.eq(self.endpoints())),
            1 => assert_eq!(grant.declared_length(), Some(self.body.len())),
            n => {
                let expected = self.replies[n - 2].body;
                assert!(body == expected);
                assert_eq!(grant.declared_length(), Some(expected.len()));
            }
        }
        ready(grant.finish(body.to_vec()))
    }
}

pub(crate) fn run<T>(future: impl Future<Output = T>) -> T {
    let Poll::Ready(value) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("in-memory account operation blocked");
    };
    value
}

pub(super) fn register(
    store: &Store,
    status: u16,
    body: &[u8],
    require_association: bool,
) -> Option<AccountSnapshot> {
    exchange(store, status, body, require_association, &[], |_| {})
}

/// Fresh, explicitly confirmed account for a short script of local responses.
pub(crate) struct Session<'a> {
    pub(crate) client: &'a Client<Peer<'a>, VolatileObserver, Frozen, Inert<'a>>,
    pub(crate) account: Account<'a, Key, IsolatedRegistry>,
    pub(crate) key: &'a AccountKey,
    pub(crate) snapshot: &'a AccountSnapshot,
    pub(crate) routes: &'a RoutingPolicy,
    inputs: &'a DigestInputs<'a>,
    tag: &'a CorrelationToken,
}

impl Session<'_> {
    pub(crate) fn check_digest(&self, expected: Option<&[u8]>) {
        // Each measured operation can supply at most one final digest input.
        let captured = self.inputs.final_input.lock().unwrap().take();
        assert!(
            captured.as_deref() == expected,
            "different digest input or presence"
        );
    }

    pub(crate) fn op(&self, id: u8, attempt_limit: u32) -> OperationContext<'_> {
        OperationContext {
            scope: self.client.scope(),
            operation: OperationId::new([id; 16]).unwrap(),
            correlation: self.tag,
            deadline: self.client.deadline_after(SECOND).unwrap(),
            cancellation: &NeverCancel,
            attempt_limit,
            commit_timeout: SECOND,
        }
    }
}

pub(crate) fn issuance<R>(replies: &[Reply<'_>], check: impl FnOnce(&Session<'_>) -> R) -> R {
    // RFC 8555 §§7.1.2 and 7.3. Never confirm an account supplied by the input.
    assert!(!replies.is_empty());
    let mut result = None;
    exchange(
        &Store::new(),
        201,
        br#"{"status":"valid"}"#,
        false,
        replies,
        |session| {
            result = Some(check(&session));
        },
    )
    .expect("fixed registration refused");
    result.unwrap()
}

fn exchange(
    store: &Store,
    status: u16,
    body: &[u8],
    require_association: bool,
    replies: &[Reply<'_>],
    check: impl FnOnce(Session<'_>),
) -> Option<AccountSnapshot> {
    let counts = Counts::default();
    let peer = Peer {
        routes: &store.routes,
        counts: &counts,
        status,
        body,
        replies,
    };
    let scope = store.routes.scope();
    let claim = store.reference.claim();
    let journal = JournalId::new([3; 16]).unwrap();
    let registry = Arc::new(
        IsolatedRegistry::new(
            scope.clone(),
            claim.clone(),
            journal,
            Deferral::new(SECOND).unwrap(),
        )
        .unwrap(),
    );
    let key = Key(AccountKey::from_jwk(PUBLIC, &Inert(None)).unwrap());
    let inputs = DigestInputs {
        spki: key.0.public_key().spki_der(),
        final_input: Mutex::new(None),
    };
    let client = Client::new(
        peer,
        VolatileObserver::for_account(Arc::clone(&registry)).unwrap(),
        Frozen,
        store.limits.clone().with_body_bytes(MAX_INPUT).unwrap(),
        store.routes.clone(),
        TransportIdentity::new(ProductVersion::new("fuzz/1").unwrap(), None),
    )
    .with_crypto(Inert((!replies.is_empty()).then_some(&inputs)));
    #[cfg(feature = "mtc")]
    let client = if extended::selected(replies) {
        let capability = extended::capability(scope, client.limits());
        client.with_mtc(capability)
    } else {
        client
    };
    let tag = CorrelationToken::new("offline").unwrap();
    let op = |id, attempt_limit| OperationContext {
        scope,
        operation: OperationId::new([id; 16]).unwrap(),
        correlation: &tag,
        deadline: client.deadline_after(SECOND).unwrap(),
        cancellation: &NeverCancel,
        attempt_limit,
        commit_timeout: SECOND,
    };
    let directory = run(client.directory(&op(1, 1), scope.directory()))
        .unwrap()
        .value;
    let mut identity = AccountIdentity::new(&directory, &key, registry.as_ref(), claim);
    if require_association {
        identity = identity.require_external_association();
    }
    let caller = Contacts::new(&["mailto:caller@unit.example"], client.limits()).unwrap();
    let reply = run(client.register_account(
        &op(2, 2),
        &PendingAccount::new(&identity),
        Registration::new().with_contacts(caller),
    ));

    // Design §§4.1 and 6.2. No body read on an excessive declared length. A complete
    // account alone never activates the inventory role on behalf of the caller.
    let delivered = body.len() <= MAX_INPUT;
    assert_eq!(counts.calls.load(Relaxed), 3);
    assert_eq!(counts.reads.load(Relaxed), 1 + usize::from(delivered));
    assert_eq!(
        run(registry.account_role(scope, claim)).unwrap(),
        AccountRole::Pending
    );
    check_attempts(&reply, claim, status, body.len());
    let snapshot = reply.ok()?.value;
    check_snapshot(store, &snapshot, status, require_association);
    if !replies.is_empty() {
        registry
            .record_confirmation(scope, claim, snapshot.reference().reference().url())
            .unwrap();
        check(Session {
            client: &client,
            account: Account::new(&identity, snapshot.usable().unwrap()),
            key: &key.0,
            snapshot: &snapshot,
            routes: &store.routes,
            inputs: &inputs,
            tag: &tag,
        });
        assert_eq!(counts.calls.load(Relaxed), 4 + replies.len());
        let reads = replies
            .iter()
            .filter(|reply| reply.body.len() <= MAX_INPUT)
            .count();
        assert_eq!(counts.reads.load(Relaxed), 2 + reads);
    }
    Some(snapshot)
}

fn check_snapshot(
    store: &Store,
    snapshot: &AccountSnapshot,
    status: u16,
    require_association: bool,
) {
    let scope = store.routes.scope();
    let claim = store.reference.claim();
    let origin = if status == 201 {
        AccountOrigin::Created
    } else {
        AccountOrigin::Existing
    };
    assert_eq!(snapshot.origin(), origin);
    assert_eq!(snapshot.observed_at(), Frozen.utc());
    let reference = snapshot.reference().reference();
    assert_eq!(reference.scope(), scope);
    assert_eq!(reference.claim(), claim);
    assert!(reference.url().as_str().eq(ACCOUNT));
    assert_eq!(reference.association(), ExternalAssociation::Unproven);
    // Confirmations are live only while the issuing client still owns the binding.
    assert_eq!(
        snapshot.usable().is_some(),
        snapshot.status().as_str() == "valid" && !require_association
    );
    if let Some(active) = snapshot.usable() {
        assert_eq!(active.listing(), snapshot.listing());
        assert_eq!(active.as_unconfirmed().reference().url(), reference.url());
    }
}

fn check_attempts(reply: &Outcome<AccountSnapshot>, claim: &AccountClaim, status: u16, len: usize) {
    let delivered = len <= MAX_INPUT;
    let evidence = match reply {
        Ok(observed) => &observed.evidence,
        Err(failure) => &*failure.evidence,
    };
    let [post, nonce] = evidence.attempts.as_slice() else {
        panic!("expected registration and its nonce attempt");
    };
    assert_eq!(evidence.decisive, Some(post.id));
    assert_eq!(nonce.parent, Some(post.id));
    assert_eq!(
        (nonce.method, nonce.purpose),
        (Method::Head, Purpose::NewNonce)
    );
    assert_eq!(
        (post.method, post.purpose),
        (Method::Post, Purpose::NewAccount)
    );
    assert!(nonce.settled && nonce.headers_recorded && nonce.stage == Stage::Validated);
    assert!(post.settled && post.headers_recorded && post.handed_off());
    assert_eq!(post.status, Some(status));
    assert_eq!(post.body_bytes, delivered.then_some(len));
    if let Err(failure) = reply {
        assert_eq!(failure.kind, FailureKind::InvalidResponse);
        assert_eq!(failure.effect, Certainty::Unknown);
        assert_eq!(post.effect, failure.effect);
        assert_eq!(
            failure.stage,
            if delivered {
                Stage::BodyComplete
            } else {
                Stage::Headers
            }
        );
        let provisional = evidence.provisional_account.as_ref().unwrap();
        assert!(provisional.as_str().eq(ACCOUNT));
        assert_eq!(provisional.claim(), claim);
        assert_eq!(provisional.attempt(), post.id);
        assert_eq!(provisional.operation(), evidence.operation);
        assert_eq!(Some(provisional.journal()), evidence.journal);
    } else {
        assert!(delivered && evidence.provisional_account.is_none());
        assert_eq!(post.stage, Stage::Validated);
        assert_eq!(post.effect, Certainty::Confirmed);
    }
}
