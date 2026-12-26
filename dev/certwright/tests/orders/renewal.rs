//! RFC 9773 §§3–5. Verify the observed GET and protected POST separately on both TLS versions.

use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, UNIX_EPOCH},
};

use certwright::{
    AccountReference, AwsLcCrypto, Certainty, Crypto, DnsNames, EligiblePredecessor, FailureKind,
    IssuanceRecord, Method, Predecessor, Purpose, RecordId, RetryStatus, Stage, Target,
};

use super::{
    ACCOUNT, CREATE, NEW_ORDER, Peer, Reply, both, cold, head, located,
    peer::{DIRECTORY, NOW, WAIT, delay, local, masked, reader, renewal},
    pki::{issued_chain, leaf},
};

#[path = "renewal/replace.rs"]
mod replace;

// RFC 5280 §§4.1.2.2, 4.2.1.1 and RFC 9773 §4.1. The serial's sign byte is significant.
const SERIAL: &[u8] = &[0, 0x80];
const KEY_ID: &[u8] = &[1, 2, 3];
const CERT_ID: &str = "AQID.AIA";
const BASE: &str = "/renewal/%61/";
const PATH: &str = "/renewal/%61//AQID.AIA";
// The fixture's original notAfter is 2030-02-01T00:00:00Z.
const END: u64 = NOW + 31 * 86_400;

// RFC 9773 §4.2. No HTTP request to the display reference is expected.
const WINDOW: &str = r#"{"suggestedWindow":{"start":"2029-12-31T23:59:59Z","end":"2030-01-01T00:00:01Z"},"explanationURL":"https://display.invalid/private-explanation"}"#;

fn issuer(p: &Peer, path: &str) -> AccountReference {
    let limits = p.client.limits();
    AccountReference::from_trusted(
        &p.routes,
        &p.claim,
        &Target::parse(&p.url(path), limits).unwrap(),
        limits,
    )
    .unwrap()
}

fn evidence(account: &AccountReference, der: &[u8]) -> IssuanceRecord {
    IssuanceRecord::from_trusted_classic(
        account,
        RecordId::new([74; 16]).unwrap(),
        AwsLcCrypto.sha256(der).unwrap(),
    )
}

fn previous(p: &Peer, who: &AccountReference, names: &[&str]) -> Predecessor {
    let caps = p.client.limits();
    let [der, _] = issued_chain(&leaf(), names, SERIAL, Some(KEY_ID));
    let record = evidence(who, &der);
    let predecessor = Predecessor::from_trusted(
        &record,
        &der,
        DnsNames::parse(names.iter().copied(), caps).unwrap(),
        UNIX_EPOCH.checked_add(Duration::from_secs(END)).unwrap(),
        &AwsLcCrypto,
        caps,
    )
    .unwrap()
    .unwrap();
    assert_eq!(predecessor.identifier().as_str(), CERT_ID);
    assert_eq!(predecessor.issuance(), record.issuance());
    assert_eq!(predecessor.digest(), record.digest());
    masked(&predecessor);
    assert!(!format!("{predecessor:?}").contains(CERT_ID));
    predecessor
}

fn approved(p: &Peer) -> EligiblePredecessor {
    previous(p, &issuer(p, ACCOUNT), &["leaf.test"])
        .approve()
        .unwrap()
}

// A waiting task can finish the original certificate's lifecycle as the sole
// connection slot is returned, after the GET and its settlement have completed.
enum Retire {
    Withdraw(Predecessor),
    Expire(Arc<AtomicU64>),
}

impl Retire {
    fn apply(&self) {
        match self {
            Self::Withdraw(prior) => prior.withdraw(),
            Self::Expire(utc) => utc.store(END, Ordering::SeqCst),
        }
    }
}

// The signal itself never cancels. Its callback can run concurrently with
// inventory updates or a UTC adjustment before returning to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cut {
    Idle,
    Register,
    BeforePoll,
    OnWake,
    AfterWake,
    Check,
    Done,
}

struct Change {
    action: Retire,
    cut: Mutex<Cut>,
}

impl Wake for Change {
    fn wake(self: Arc<Self>) {
        let mut cut = self.cut.lock().unwrap();
        if *cut == Cut::OnWake {
            self.action.apply();
            *cut = Cut::Done;
        } else if *cut == Cut::AfterWake {
            *cut = Cut::Check;
        }
    }
}

impl certwright::CancelSignal for Change {
    fn is_cancelled(&self) -> bool {
        let mut cut = self.cut.lock().unwrap();
        match *cut {
            Cut::BeforePoll => *cut = Cut::Check,
            Cut::Check => {
                self.action.apply();
                *cut = Cut::Done;
            }
            _ => {}
        }
        false
    }

    fn poll_cancelled(&self, _: &mut Context<'_>) -> Poll<()> {
        let mut cut = self.cut.lock().unwrap();
        if *cut == Cut::Register {
            // The first sample follows waker registration. The second is
            // the handoff guard after the adapter's local preflight.
            *cut = Cut::BeforePoll;
        }
        Poll::Pending
    }
}

#[test]
fn a_non_canceling_signal_can_retire_the_predecessor_at_handoff() {
    for expire in [true, false] {
        renewal(BASE, 3, &[3], |p, _| {
            let directory = p.client.cached_directory().unwrap().unwrap();
            let prior = approved(p);
            let change = Arc::new(Change {
                cut: Mutex::new(Cut::Idle),
                action: if expire {
                    Retire::Expire(Arc::clone(&p.utc))
                } else {
                    Retire::Withdraw(prior.certificate().clone())
                },
            });
            let armed = Arc::clone(&change);
            p.after_dispatch(Purpose::RenewalInfo, move || {
                *armed.cut.lock().unwrap() = Cut::Register;
            });
            p.expect_no_request();
            let mut op = p.op();
            op.cancellation = &*change;
            let failure = p
                .run(p.client.renewal_info(&op, &directory, &prior))
                .unwrap_err();
            assert_eq!(*change.cut.lock().unwrap(), Cut::Done);
            assert!(!failure.evidence.cancellation_requested);
            let row = failure.evidence.decisive_attempt().unwrap();
            assert_eq!(row.stage, Stage::Dispatched);
            assert!(row.settled && !row.handed_off() && row.tls.is_none());
            assert_eq!(
                failure.kind,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::PolicyDenied
                }
            );
        });
    }
}

#[test]
fn a_waiter_can_retire_the_predecessor_before_window_delivery() {
    use certwright_mock::Barrier;

    for (expire, cut) in [
        (true, Cut::OnWake),
        (false, Cut::OnWake),
        (true, Cut::AfterWake),
        (false, Cut::AfterWake),
    ] {
        reader(2, |p, client| {
            let origin = p.server.origin();
            let body = format!(
                r#"{{"newNonce":"{origin}/nonce","newAccount":"{origin}/account","newOrder":"{origin}/order","renewalInfo":"{origin}{BASE}"}}"#
            );
            p.queue(p.step("GET", DIRECTORY, &Reply::json(200, &body)));
            let op = || {
                let mut op = p.op();
                op.deadline = client.deadline_after(WAIT).unwrap();
                op
            };
            let directory = client.scope().directory();
            let snapshot = p
                .runtime
                .block_on(client.directory(&op(), directory))
                .unwrap()
                .value;
            let approved = approved(p);
            let retirement = if expire {
                Retire::Expire(Arc::clone(&p.utc))
            } else {
                Retire::Withdraw(approved.certificate().clone())
            };
            let change = Arc::new(Change {
                action: retirement,
                cut: Mutex::new(cut),
            });
            let at = Barrier::BeforeHandshake;
            let id = p
                .server
                .enqueue(
                    p.step("GET", PATH, &Reply::json(200, WINDOW))
                        .expect_header("accept", b"application/json")
                        .unwrap()
                        .pause_at(at)
                        .unwrap(),
                )
                .unwrap();
            let result = p.runtime.block_on(async {
                let mut active = op();
                active.cancellation = &*change;
                let waiting = op();
                let mut call = Box::pin(client.renewal_info(&active, &snapshot, &approved));
                poll_fn(|cx| {
                    assert!(call.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                p.server.wait_paused(id, at, WAIT).unwrap();
                let waker = Waker::from(Arc::clone(&change));
                let mut waiter = pin!(client.directory(&waiting, directory));
                assert!(
                    waiter
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                assert!(!approved.certificate().is_withdrawn());
                assert!(p.utc.load(Ordering::SeqCst) < END);
                p.server.release(id, at).unwrap();
                call.await
            });
            assert_eq!(*change.cut.lock().unwrap(), Cut::Done);
            assert!(approved.certificate().is_withdrawn() || p.utc.load(Ordering::SeqCst) == END);
            let failed = result.unwrap_err();
            assert!(!failed.evidence.cancellation_requested);
            assert_eq!(
                failed.kind,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::PolicyDenied
                }
            );
            let row = failed.evidence.decisive_attempt().unwrap();
            assert_eq!((row.stage, row.status), (Stage::Validated, Some(200)));
            assert!(row.settled && row.headers_recorded && row.tls.is_some());
            assert_eq!(row.body_bytes, Some(WINDOW.len()));
        });
    }
}

fn get(p: &Peer, path: &str, reply: &Reply<'_>) {
    let mut step = p
        .step("GET", path, reply)
        .expect_body(&[])
        .unwrap()
        .expect_header("accept", b"application/json")
        .unwrap();
    for field in [
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Content-Type",
        "Replay-Nonce",
    ] {
        step = step.expect_no_header(field).unwrap();
    }
    p.queue(step);
}

#[test]
fn an_unsigned_check_preserves_the_path_and_does_not_supply_a_nonce_or_hold() {
    renewal(BASE, 6, &[3, 6], |p, account| {
        let directory = p.client.cached_directory().unwrap().unwrap();
        let prior = approved(p);
        let before = p.signatures();
        get(
            p,
            PATH,
            &Reply::json(200, WINDOW)
                .field("Retry-After", "3600")
                .nonce("BQ"),
        );
        let checked = p
            .run(p.client.renewal_info(&p.op(), &directory, &prior))
            .unwrap();
        let [row] = checked.evidence.attempts.as_slice() else {
            panic!("expected one unsigned GET")
        };
        assert_eq!(
            (row.method, row.purpose, row.effect, row.stage),
            (
                Method::Get,
                Purpose::RenewalInfo,
                Certainty::NotApplicable,
                Stage::Validated
            )
        );
        assert!(row.settled && row.headers_recorded && row.pin.is_none());
        assert_eq!(row.body_bytes, Some(WINDOW.len()));
        assert_eq!(head(row).target().as_str(), p.url(PATH));
        assert_eq!(
            checked.value.start(),
            UNIX_EPOCH
                .checked_add(Duration::from_secs(NOW - 1))
                .unwrap()
        );
        assert_eq!(
            checked.value.end(),
            UNIX_EPOCH
                .checked_add(Duration::from_secs(NOW + 1))
                .unwrap()
        );
        assert_eq!(
            checked.value.explanation_url().unwrap().display_url(),
            Some("https://display.invalid/private-explanation")
        );
        delay(row, 3600);
        assert_eq!(p.signatures(), before);
        assert!(!format!("{:?}", checked.value).contains("display.invalid"));
        // A successful ARI interval is local to this resource. The ordinary order still
        // needs a separate nonce, even though the GET received a syntactically valid one.
        p.nonce("Aw");
        p.queue(
            p.kid(NEW_ORDER, "Aw", CREATE, &located(&p.order("ready", "")))
                .effect(),
        );
        let result = p
            .run(p.client.new_order(&p.op(), account, p.input()))
            .unwrap();
        cold(&result.evidence);
    });
}

#[test]
fn a_separate_unsigned_client_needs_no_registry_or_signer_and_retires_stale_endpoints() {
    reader(3, |p, client| {
        let prior = approved(p);
        let origin = p.server.origin();
        let discover = |base: &str| {
            let body = format!(
                r#"{{"newNonce":"{origin}/nonce","newAccount":"{origin}/account","newOrder":"{origin}/order","renewalInfo":"{origin}{base}"}}"#
            );
            p.queue(
                p.step("GET", DIRECTORY, &Reply::json(200, &body))
                    .expect_body(&[])
                    .unwrap(),
            );
            let mut op = p.op();
            op.deadline = client.deadline_after(WAIT).unwrap();
            p.runtime
                .block_on(client.directory(&op, client.scope().directory()))
                .unwrap()
                .value
        };
        let original = discover(BASE);
        get(p, PATH, &Reply::json(200, WINDOW));
        let fetch = |directory: &certwright::DirectorySnapshot| {
            let mut op = p.op();
            op.deadline = client.deadline_after(WAIT).unwrap();
            p.runtime
                .block_on(client.renewal_info(&op, directory, &prior))
        };
        let observed = fetch(&original).unwrap();
        assert_eq!(observed.evidence.attempts.len(), 1);
        assert_eq!(observed.evidence.attempts[0].purpose, Purpose::RenewalInfo);
        let updated = discover("/other");
        assert_ne!(original.endpoint_revision(), updated.endpoint_revision());
        local(
            &fetch(&original).unwrap_err(),
            FailureKind::BindingMismatch,
            Certainty::NotApplicable,
        );
        prior.certificate().withdraw();
        local(
            &fetch(&updated).unwrap_err(),
            FailureKind::PolicyDenied,
            Certainty::NotApplicable,
        );
    });
}

#[test]
fn unusable_polling_advice_preserves_the_valid_urgent_window() {
    // RFC 9773 §§4.2–4.3.3 and RFC 9110 §10.2.3. Keep all occurrences.
    for (fields, status) in [
        (vec![], RetryStatus::Missing),
        (vec!["tomorrow"], RetryStatus::Invalid),
        (vec!["60", "60"], RetryStatus::Ambiguous),
        (vec!["18446744073709551616"], RetryStatus::Overflow),
    ] {
        renewal("/renewal", 4, &[3], |p, _| {
            let mut reply = Reply::json(200, WINDOW);
            for value in &fields {
                reply = reply.field("Retry-After", value);
            }
            get(p, "/renewal/AQID.AIA", &reply);
            let directory = p.client.cached_directory().unwrap().unwrap();
            let observed = p
                .run(p.client.renewal_info(&p.op(), &directory, &approved(p)))
                .unwrap();
            let row = observed.evidence.decisive_attempt().unwrap();
            assert_eq!(head(row).advice().status(), status);
            assert!(head(row).advice().delay().is_none());
            assert!(observed.value.start() < head(row).observed_at());
            assert!(observed.value.end() > head(row).observed_at());
            assert_eq!(row.stage, Stage::Validated);
        });
    }
}

#[test]
fn a_redirect_error_or_invalid_window_never_polls_or_changes_the_directory() {
    for (reply, kind) in [
        (
            Reply::json(302, "").field("Location", "/elsewhere"),
            FailureKind::InvalidResponse,
        ),
        (Reply::json(202, WINDOW), FailureKind::InvalidResponse),
        (
            Reply::json(200, WINDOW).media("text/plain"),
            FailureKind::InvalidResponse,
        ),
        (
            Reply::json(
                200,
                r#"{"suggestedWindow":{"start":"2030-01-01T00:00:01Z","end":"2030-01-01T00:00:01Z"}}"#,
            ),
            FailureKind::InvalidResponse,
        ),
        (
            Reply::problem(400, r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#).nonce("Aw"),
            FailureKind::Acme,
        ),
    ] {
        renewal(BASE, 4, &[3], |p, _| {
            get(p, PATH, &reply);
            let directory = p.client.cached_directory().unwrap().unwrap();
            let failure = p
                .run(p.client.renewal_info(&p.op(), &directory, &approved(p)))
                .unwrap_err();
            assert_eq!(
                (failure.kind, failure.effect),
                (kind, Certainty::NotApplicable)
            );
            let [row] = failure.evidence.attempts.as_slice() else {
                panic!("unexpected auxiliary work")
            };
            assert!(row.settled && row.rejection.is_none() && row.pin.is_none());
            let current = p.client.cached_directory().unwrap().unwrap();
            assert_eq!(current.endpoint_revision(), directory.endpoint_revision());
            assert_eq!(
                current.data().renewal_info(),
                directory.data().renewal_info()
            );
        });
    }
}

#[test]
fn missing_endpoint_or_aki_stops_before_admission() {
    both(3, &[3], |p, account| {
        let directory = p.client.cached_directory().unwrap().unwrap();
        let prior = approved(p);
        let failed = p
            .run(p.client.renewal_info(&p.op(), &directory, &prior))
            .unwrap_err();
        local(&failed, FailureKind::Unsupported, Certainty::NotApplicable);
        let failed = p
            .run(
                p.client
                    .new_order(&p.op(), account, p.input().replacing(&prior)),
            )
            .unwrap_err();
        local(&failed, FailureKind::Unsupported, Certainty::Unsent);
        let [der, _] = issued_chain(&leaf(), &["leaf.test"], SERIAL, None);
        let record = evidence(&issuer(p, ACCOUNT), &der);
        let from = |input: &[u8]| {
            Predecessor::from_trusted(
                &record,
                input,
                p.input().names().clone(),
                prior.certificate().expires(),
                &AwsLcCrypto,
                p.client.limits(),
            )
        };
        assert!(from(&der).unwrap().is_none());
        let [other, _] = issued_chain(&leaf(), &["leaf.test"], SERIAL, Some(KEY_ID));
        assert_eq!(from(&other).unwrap_err(), FailureKind::BindingMismatch);
    });
}

#[test]
fn a_prior_provider_generation_cannot_renew_through_an_identical_directory_url() {
    use certwright::{RoutingPolicy, Scope};
    renewal(BASE, 3, &[3], |p, account| {
        let here = p.client.scope();
        let other = Scope::new(
            here.provider(),
            here.generation().checked_add(1).unwrap(),
            here.directory().clone(),
        );
        let routes = RoutingPolicy::new(other)
            .with_address(
                Purpose::ReadAccount,
                here.directory().target(),
                std::net::Ipv4Addr::LOCALHOST.into(),
            )
            .unwrap();
        let foreign = AccountReference::from_trusted(
            &routes,
            &p.claim,
            issuer(p, ACCOUNT).url(),
            p.client.limits(),
        )
        .unwrap();
        let prior = previous(p, &foreign, &["leaf.test"]).approve().unwrap();
        let directory = p.client.cached_directory().unwrap().unwrap();
        let before = p.identities();
        let get = p
            .run(p.client.renewal_info(&p.op(), &directory, &prior))
            .unwrap_err();
        local(&get, FailureKind::BindingMismatch, Certainty::NotApplicable);
        let create = p
            .run(
                p.client
                    .new_order(&p.op(), account, p.input().replacing(&prior)),
            )
            .unwrap_err();
        local(&create, FailureKind::BindingMismatch, Certainty::Unsent);
        assert_eq!(p.identities(), before);
    });
}

#[test]
fn the_authenticated_expiration_must_equal_the_leaf_not_after() {
    both(3, &[3], |p, _| {
        let [der, _] = issued_chain(&leaf(), &["leaf.test"], SERIAL, Some(KEY_ID));
        let account = issuer(p, ACCOUNT);
        let record = evidence(&account, &der);
        for seconds in [END - 1, END + 1] {
            let result = Predecessor::from_trusted(
                &record,
                &der,
                DnsNames::parse(["leaf.test"], p.client.limits()).unwrap(),
                UNIX_EPOCH
                    .checked_add(Duration::from_secs(seconds))
                    .unwrap(),
                &AwsLcCrypto,
                p.client.limits(),
            );
            assert_eq!(result.unwrap_err(), FailureKind::BindingMismatch);
        }
    });
}

#[test]
fn a_withdrawn_or_expired_certificate_prevents_the_get_at_dispatch() {
    for expire in [true, false] {
        renewal(BASE, 3, &[3], |p, _| {
            let directory = p.client.cached_directory().unwrap().unwrap();
            let prior = approved(p);
            let utc = p.utc.clone();
            let other = prior.certificate().clone();
            p.before_dispatch(Purpose::RenewalInfo, move || {
                if expire {
                    utc.store(END, Ordering::SeqCst);
                } else {
                    other.withdraw();
                }
            });
            let failure = p
                .run(p.client.renewal_info(&p.op(), &directory, &prior))
                .unwrap_err();
            assert_eq!(failure.effect, Certainty::NotApplicable);
            assert_eq!(
                failure.kind,
                if expire {
                    FailureKind::Deadline
                } else {
                    // The unsigned journal checks withdrawal before recording the debit.
                    FailureKind::PolicyDenied
                }
            );
            let [row] = failure.evidence.attempts.as_slice() else {
                panic!("expected one attempt")
            };
            assert!(!row.dispatched() && !row.handed_off() && row.pin.is_none());
            let refused = p
                .run(p.client.renewal_info(&p.op(), &directory, &prior))
                .unwrap_err();
            local(
                &refused,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::PolicyDenied
                },
                Certainty::NotApplicable,
            );
            if !expire {
                assert_eq!(
                    prior.certificate().approve().unwrap_err(),
                    FailureKind::PolicyDenied
                );
            }
        });
    }
}

#[test]
fn a_delayed_dispatch_receipt_keeps_the_debit_without_handing_over_the_get() {
    for expire in [true, false] {
        renewal(BASE, 3, &[3], |p, _| {
            let directory = p.client.cached_directory().unwrap().unwrap();
            let prior = approved(p);
            let utc = p.utc.clone();
            let other = prior.certificate().clone();
            p.expect_no_request();
            p.after_dispatch(Purpose::RenewalInfo, move || {
                if expire {
                    utc.store(END, Ordering::SeqCst);
                } else {
                    other.withdraw();
                }
            });
            let failure = p
                .run(p.client.renewal_info(&p.op(), &directory, &prior))
                .unwrap_err();
            let [row] = failure.evidence.attempts.as_slice() else {
                panic!("unexpected auxiliary work")
            };
            assert_eq!(failure.effect, Certainty::NotApplicable);
            assert_eq!(
                failure.kind,
                if expire {
                    FailureKind::Deadline
                } else {
                    FailureKind::BindingMismatch
                }
            );
            assert_eq!(row.stage, Stage::Dispatched);
            assert!(
                row.settled && row.dispatched() && !row.handed_off() && row.body_grant.is_some()
            );
            assert_eq!(p.debits.get(), 4);
        });
    }
}
