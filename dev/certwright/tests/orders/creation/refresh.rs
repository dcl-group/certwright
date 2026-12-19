//! Design §§4.1, 6.1 and 8.1. Replace an observation while the same client's dispatch
//! is pending. Keep the executable map, advertised profile, fixture terms and UTC identical.

use std::{
    fmt::Debug,
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    Account, AwsLcSigner, Certainty, CertificateRef, CollectionBudget, Confirmed, CreationAction,
    DirectorySnapshot, Evidence, Failure, FailureKind, Formats, IsolatedRegistry, MediaType,
    Method, NonceStatus, Observed, OperationContext, OrderStatus, Outcome, Purpose, RecordId,
    Stage,
};
use certwright_mock::{Step, TlsVersion};

use crate::{
    CERTIFICATE, EXPIRY, FINALIZE, PROFILE, cold, head,
    peer::masked,
    pki::{NAMES, chain, leaf, payload, pem, signed},
    post,
};

use self::{fixture::Peer, journal::Cut};

#[path = "refresh/fixture.rs"]
mod fixture;
#[path = "refresh/journal.rs"]
mod journal;

type Bound<'a> = Account<'a, AwsLcSigner, IsolatedRegistry>;

struct Case<'a> {
    peer: &'a Peer,
    directory: &'a DirectorySnapshot,
    confirmed: &'a Confirmed,
    cut: Cut,
    purpose: Purpose,
    strict: bool,
}

fn cases(purpose: Purpose, strict: bool, test: impl Fn(&Case<'_>)) {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        for method in [Method::Head, Method::Get, Method::Post] {
            for cut in [Cut::Before(method), Cut::After(method)] {
                let peer = Peer::new(version);
                let directory = peer.run(peer.discover());
                let confirmed = peer.register(&directory);
                test(&Case {
                    peer: &peer,
                    directory: &directory,
                    confirmed: &confirmed,
                    cut,
                    purpose,
                    strict,
                });

                // One refresh plus a new HEAD and POST after a stop, or one complete
                // HEAD, GET, POST sequence for the unchanged-map controls.
                let calls = if strict {
                    cut.completed().checked_add(3).unwrap()
                } else {
                    4
                };
                // Registration is effect 3. Downloads also create and finalize at 5 and 6.
                // A stale debit is settled without sending its request to the TLS peer.
                let withheld = strict && cut.debited();
                if purpose == Purpose::NewOrder {
                    let total = calls.checked_add(3).unwrap();
                    peer.finish(version, total, &[3, total], withheld);
                } else {
                    peer.finish(version, calls.checked_add(6).unwrap(), &[3, 5, 6], withheld);
                }
            }
        }
    }
}

impl Case<'_> {
    fn exercise<T: Debug>(
        &self,
        bytes: usize,
        reply: impl Fn(&str) -> Step,
        call: &impl AsyncFn(&OperationContext<'_>, &Bound<'_>, &DirectorySnapshot) -> Outcome<T>,
    ) -> Observed<T> {
        let p = self.peer;
        let identity = p.identity(self.directory);
        let account = Account::new(&identity, self.confirmed);
        let op = p.op();
        let result = p.refresh(
            self.cut,
            call(&op, &account, self.directory),
            (!self.strict).then(|| reply("BQ")),
        );
        let get_grant = bytes.min(p.client.limits().nonce_error_bytes());
        if !self.strict {
            let original = result.unwrap();
            assert_eq!(original.evidence.operation, op.operation);
            assert_eq!(original.evidence.attempts.len(), 3);
            children(&original.evidence, 2, get_grant);
            return original;
        }
        let failure = result.unwrap_err();
        assert_eq!(failure.evidence.operation, op.operation);
        stopped(&failure, self.cut, self.purpose, get_grant, bytes);

        // Only a new caller decision can bind the inputs to the latest observation.
        // The script demands a fresh nonce even if the earlier GET delivered one.
        let fresh = p.client.cached_directory().unwrap().unwrap();
        let identity = p.identity(&fresh);
        let account = Account::new(&identity, self.confirmed);
        p.nonce("Bg");
        p.queue(reply("Bg"));
        let next = p.run(call(&p.op(), &account, &fresh)).unwrap();
        assert_ne!(next.evidence.operation, op.operation);
        cold(&next.evidence);
        next
    }
}

fn children(evidence: &Evidence, completed: usize, get_grant: usize) {
    let [parent, children @ ..] = &evidence.attempts[..] else {
        panic!("missing signed parent")
    };
    assert!(parent.parent.is_none() && parent.pin.is_none() && parent.retry_of.is_none());
    for (i, child) in children.iter().enumerate() {
        let (method, status) = [(Method::Head, 405), (Method::Get, 204)][i];
        assert_eq!((child.method, child.purpose), (method, Purpose::NewNonce));
        assert_eq!(child.parent, Some(parent.id));
        assert_ne!(child.id, parent.id);
        assert_eq!(child.effect, Certainty::NotApplicable);
        assert!(child.pin.is_none() && child.retry_of.is_none());
        if i < completed {
            assert_eq!(
                (child.status, child.stage),
                (Some(status), Stage::Validated)
            );
            assert!(child.handed_off() && child.headers_recorded && child.settled);
            assert_eq!(child.body_bytes, Some(0));
            if method == Method::Get {
                assert_eq!(child.body_grant, Some(get_grant));
                assert_eq!(head(child).nonce_status(), NonceStatus::Valid);
                assert!(head(child).no_store());
            } else {
                assert_eq!(child.body_grant, Some(0));
            }
        }
    }
}

fn stopped(failure: &Failure, cut: Cut, purpose: Purpose, get_grant: usize, post_grant: usize) {
    masked(failure);
    let evidence = &failure.evidence;
    let effect = if purpose == Purpose::NewOrder {
        assert_eq!(failure.creation_action(), CreationAction::Stop);
        Certainty::Unsent
    } else {
        Certainty::NotApplicable
    };
    assert_eq!(
        (failure.kind, failure.effect),
        (FailureKind::BindingMismatch, effect)
    );
    assert!(failure.problem.is_none() && evidence.binding_conflict.is_none());
    assert!(evidence.provisional_order.is_none() && evidence.journal.is_some());
    let parent = &evidence.attempts[0];
    assert_eq!(
        (parent.purpose, parent.method, parent.effect),
        (purpose, Method::Post, effect)
    );
    assert!(parent.issuance.order().is_none() && parent.issuance.primary().is_none());
    assert!(!parent.handed_off() && parent.status.is_none() && parent.metadata.is_none());
    children(evidence, cut.completed(), get_grant);
    let row = evidence.decisive_attempt().unwrap();
    assert_eq!(row.method, cut.method());
    let before = if cut.method() == Method::Post {
        assert_eq!(evidence.attempts.len(), 3);
        assert_eq!(row.id, parent.id);
        Stage::Signed
    } else {
        assert_eq!(
            evidence.attempts.len(),
            cut.completed().checked_add(2).unwrap()
        );
        assert_eq!(parent.stage, Stage::Admitted);
        assert!(!parent.dispatched() && !parent.settled && parent.body_grant.is_none());
        assert_eq!(row.parent, Some(parent.id));
        Stage::Admitted
    };
    let expected = if cut.debited() {
        Stage::Dispatched
    } else {
        before
    };
    assert_eq!((failure.stage, row.stage), (expected, expected));
    assert_eq!(row.dispatched(), cut.debited());
    let grant = match cut.method() {
        Method::Head => 0,
        Method::Get => get_grant,
        Method::Post => post_grant,
        _ => panic!("unexpected method"),
    };
    assert_eq!(row.body_grant, cut.debited().then_some(grant));
    assert_eq!(row.settled, cut.debited());
    assert!(!row.handed_off() && !row.headers_recorded);
    assert!(row.metadata.is_none() && row.status.is_none() && row.body_bytes.is_none());
}

fn order(profiled: bool) {
    cases(Purpose::NewOrder, profiled, |case| {
        let p = case.peer;
        let observed = case.exercise(
            p.client.limits().body_bytes(),
            |nonce| p.creation(nonce, profiled),
            &async |op, account, directory| {
                let mut input = p.input();
                if profiled {
                    let selection = directory
                        .select_profile(PROFILE, p.client.limits())
                        .unwrap();
                    input = input.with_profile(selection);
                }
                p.client.new_order(op, account, input).await
            },
        );
        let row = post(
            &observed.evidence,
            Purpose::NewOrder,
            201,
            Certainty::Confirmed,
        );
        assert_eq!(row.stage, Stage::Validated);
        assert_eq!(observed.value.status(), &OrderStatus::Ready);
        let expected = profiled.then_some(PROFILE);
        let intent = observed.value.reference().intent();
        let details = observed.value.observation().details();
        assert!(intent.requested_profile().eq(&expected));
        assert!(details.selected_profile().eq(&expected));
    });
}

#[test]
fn same_map_refresh_stops_profiled_creation_and_its_nonce_children() {
    order(true);
}

#[test]
fn same_map_refresh_preserves_unprofiled_creation_and_its_nonce_children() {
    order(false);
}

#[test]
fn same_map_refresh_stops_replacement_creation_and_both_nonce_methods() {
    // RFC 9773 §§3 and 5. Even the same ARI URL requires a current publication for creation.
    use crate::{CREATE, peer::NOW, pki::issued_chain};
    use certwright::{AwsLcCrypto, Crypto, IssuanceRecord, Predecessor};
    const ECHO: &str = r#","replaces":"AQID.AIA""#;
    cases(Purpose::NewOrder, true, |case| {
        let p = case.peer;
        let [der, _] = issued_chain(&leaf(), NAMES, &[0, 0x80], Some(&[1, 2, 3]));
        let record = IssuanceRecord::from_trusted_classic(
            case.confirmed.as_unconfirmed().reference(),
            RecordId::new([62; 16]).unwrap(),
            AwsLcCrypto.sha256(&der).unwrap(),
        );
        let previous = Predecessor::from_trusted(
            &record,
            &der,
            p.input().names().clone(),
            UNIX_EPOCH
                .checked_add(Duration::from_secs(NOW + 31 * 86_400))
                .unwrap(),
            &AwsLcCrypto,
            p.client.limits(),
        )
        .unwrap()
        .unwrap()
        .approve()
        .unwrap();
        let body = format!("{}{ECHO}}}", CREATE.strip_suffix('}').unwrap());
        let observed = case.exercise(
            p.client.limits().body_bytes(),
            |nonce| p.created(nonce, &body, ECHO),
            &async |op, account, _| {
                p.client
                    .new_order(op, account, p.input().replacing(&previous))
                    .await
            },
        );
        let intent = observed.value.reference().intent();
        assert_eq!(intent.predecessor().unwrap().issuance(), record.issuance());
        assert_eq!(observed.value.status(), &OrderStatus::Ready);
    });
}

// RFC 8555 §§7.4 and 7.4.2. Only a valid order after the signed CSR supplies this URL.
fn issued(p: &Peer, account: &Bound<'_>) -> (CertificateRef, String) {
    let key = leaf();
    p.nonce("Aw");
    p.queue(p.creation("Aw", false));
    let created = p
        .run(p.client.new_order(&p.op(), account, p.input()))
        .unwrap();
    let ready = created.value.ready().unwrap();
    let der = signed(&key, NAMES);
    p.queue(
        p.signed(
            FINALIZE,
            "BA",
            &payload(&der),
            200,
            "Content-Type: application/json\r\n",
            &p.order("valid", ""),
        )
        .effect(),
    );
    let valid = p
        .run(p.client.finalize_csr(&p.op(), account, &ready, &der))
        .unwrap();
    let [first, second] = chain(&key);
    (
        valid.value.certificate().unwrap().clone(),
        pem(&first) + &pem(&second),
    )
}

// RFC 8555 §§7.4.2 and 9.1, design §§8.1 and 8.3. Never change media policy within a collection.
fn primary(formats: Formats) {
    let strict = formats == Formats::LocalPebble;
    cases(Purpose::Download, strict, |case| {
        let p = case.peer;
        let cut = case.cut;
        let identity = p.identity(case.directory);
        let account = Account::new(&identity, case.confirmed);
        let (certificate, body) = issued(p, &account);
        // Each earlier debit spends one attempt. A separate fresh call needs two more
        // and must still receive the entire body allowance on the same collection.
        let attempts = if strict {
            u32::try_from(cut.completed())
                .unwrap()
                .checked_add(if cut.debited() { 3 } else { 2 })
                .unwrap()
        } else {
            3
        };
        let limits = p
            .client
            .limits()
            .clone()
            .with_collection_paths(1)
            .unwrap()
            .with_collection_bytes(body.len())
            .unwrap();
        let budget = CollectionBudget::new(
            RecordId::new([71; 16]).unwrap(),
            RecordId::new([72; 16]).unwrap(),
            UNIX_EPOCH.checked_add(Duration::from_secs(EXPIRY)).unwrap(),
            attempts,
            &limits,
        )
        .unwrap();
        let (fields, media) = if strict {
            (
                "Content-Type: application/pem-certificate-chain; charset=utf-8\r\n",
                MediaType::PebblePemChain,
            )
        } else {
            (
                "Content-Type: application/pem-certificate-chain\r\n",
                MediaType::PemChain,
            )
        };
        let observed = case.exercise(
            body.len(),
            |nonce| {
                p.signed(CERTIFICATE, nonce, "", 200, fields, &body)
                    .expect_header("accept", b"application/pem-certificate-chain")
                    .unwrap()
            },
            &async |op, account, _| {
                p.client
                    .download(op, account, &certificate, &formats, &budget)
                    .await
            },
        );
        let row = post(
            &observed.evidence,
            Purpose::Download,
            200,
            Certainty::NotApplicable,
        );
        assert_eq!(
            (row.stage, row.body_grant, row.body_bytes),
            (Stage::Validated, Some(body.len()), Some(body.len()))
        );
        assert_eq!(observed.value.source(), certificate.url());
        assert_eq!(observed.value.formats(), formats);
        assert_eq!(observed.value.media_type(), media);
        assert_eq!(observed.value.budget(), &budget);
        assert!(observed.value.pem().eq(body.as_bytes()));
        assert_eq!(
            row.issuance.primary().unwrap().digest(),
            observed.value.digest()
        );
    });
}

#[test]
fn same_map_refresh_stops_local_pebble_download_and_its_nonce_children() {
    primary(Formats::LocalPebble);
}

#[test]
fn same_map_refresh_preserves_ordinary_download_and_its_nonce_children() {
    primary(Formats::PemChain);
}
