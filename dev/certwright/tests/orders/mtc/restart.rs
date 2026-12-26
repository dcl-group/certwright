//! Restart with no live path or creation capability (MTC-09 §9.1, TAI-08 §7.4,
//! RFC 8555 §§6.3 and 7.4.2, design §§8.2–8.3 and 10.1). The test supervisor
//! authenticates a synthetic in-memory journal. No result establishes trust.

use std::future::ready;

use base64ct::{Base64UrlUnpadded, Encoding};
use certwright::{
    Account, AccountKey, AccountSnapshot, AdapterError, AdapterResult, CollectionCharge,
    CollectionRecord, DirectorySnapshot, DnsNames, OperationContext, RecordId, Signature, Signer,
};

use crate::{
    ACCOUNT, FINALIZE, ORDER, cold, mtc_fixture,
    peer::{DIRECTORY, PROFILES},
};

use super::*;

#[path = "restart/journal.rs"]
mod journal;
#[path = "restart/rebind.rs"]
mod rebind;
#[path = "restart/retry.rs"]
mod retry;
#[path = "restart/state.rs"]
mod state;
#[path = "restart/timers.rs"]
mod timers;

use journal::{Host, restart};
use state::{Completion, Saved};

const DISCARDED: &str = "scheduled for later";

#[derive(Clone, Copy)]
struct Pair<'a> {
    csr: &'a str,
    media: &'static str,
    primary: &'a str,
    extra: &'a str,
}

fn synthetic(extra: &str) -> Pair<'_> {
    Pair {
        csr: mtc_fixture::CSR,
        media: ORDINARY,
        primary: mtc_fixture::LEAF,
        extra,
    }
}

// Fixed verifier clock for the offline profile, 2026-12-26 12:00:00 UTC.
const NOW: u64 = 1_798_286_400;

fn at(after: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(NOW.checked_add(after).unwrap()))
        .unwrap()
}

// RFC 8555 §§7.1.3 and 7.4, ACME Profiles draft 03 §4. Use only the DNS name
// covered by the caller-signed ML-DSA-44 request in the paired consumer.
fn order_body(p: &Peer, issued: bool) -> String {
    let status = if issued { "valid" } else { "ready" };
    let certificate = if issued {
        format!(r#","certificate":"{}""#, p.url(CERTIFICATE))
    } else {
        String::new()
    };
    format!(
        r#"{{"status":"{status}","identifiers":[{{"type":"dns","value":"leaf.test"}}],
             "authorizations":["{}"],"finalize":"{}","expires":"2026-12-27T00:00:00Z"{ECHO}{certificate}}}"#,
        p.url(crate::APEX),
        p.url(FINALIZE),
    )
}

fn selected_input(p: &Peer, capability: &MtcCapability) -> OrderInput {
    let limits = p.client.limits();
    let directory = p.client.cached_directory().unwrap().unwrap();
    let names = DnsNames::parse(["leaf.test"], limits).unwrap();
    let selected = directory.select_profile(PROFILE, limits).unwrap();
    OrderInput::new(names)
        .with_mtc(selected, capability)
        .unwrap()
}

const ORDER_REQUEST: &str =
    r#"{"identifiers":[{"type":"dns","value":"leaf.test"}],"profile":"private-\"TLS\\β"}"#;

fn select(p: &Peer, account: &Bound<'_>, capability: &MtcCapability) -> OrderSnapshot {
    p.nonce("Aw");
    p.queue(
        p.kid(
            NEW_ORDER,
            "Aw",
            ORDER_REQUEST,
            &located(&order_body(p, false)).nonce("BA"),
        )
        .effect(),
    );
    p.run(
        p.client
            .new_order(&p.op(), account, selected_input(p, capability)),
    )
    .unwrap()
    .value
}

#[test]
fn invalid_profile_stops_mtc_creation_and_finalization_without_downgrade() {
    let problem = r#"{"type":"urn:ietf:params:acme:error:invalidProfile"}"#;
    for (finalize, count, effects) in [(false, 5, &[3][..]), (true, 6, &[3, 5][..])] {
        crate::peer::mtc_script(
            Formats::MtcFlexible,
            count,
            effects,
            NOW,
            |p, account, capability| {
                let reply = Reply::problem(400, problem);
                let (purpose, failure) = if finalize {
                    let ready = select(p, account, &capability).ready().unwrap();
                    let csr = mtc_fixture::CSR;
                    let mut bytes = vec![0; csr.len()];
                    let der = Base64UrlUnpadded::decode(csr, &mut bytes).unwrap();
                    p.queue(p.kid(FINALIZE, "BA", &format!(r#"{{"csr":"{csr}"}}"#), &reply));
                    (
                        Purpose::Finalize,
                        p.run(p.client.finalize_csr(&p.op(), account, &ready, der))
                            .unwrap_err(),
                    )
                } else {
                    p.nonce("Aw");
                    p.queue(p.kid(NEW_ORDER, "Aw", ORDER_REQUEST, &reply));
                    let input = selected_input(p, &capability);
                    (
                        Purpose::NewOrder,
                        p.run(p.client.new_order(&p.op(), account, input))
                            .unwrap_err(),
                    )
                };
                let row = post(
                    &failure.evidence,
                    purpose,
                    400,
                    certwright::Certainty::Rejected,
                );
                let refusal = row.rejection.unwrap();
                assert!(refusal.acknowledged && row.settled);
                assert_eq!(refusal.reason, certwright::Rejection::InvalidProfile);
                assert_eq!(failure.creation_action(), certwright::CreationAction::Stop);
                assert!(failure.evidence.provisional_order.is_none());
                if finalize {
                    assert_eq!(
                        row.pin.as_ref().unwrap().released,
                        Some(certwright::ReleaseKind::Settled)
                    );
                }
            },
        );
    }
}

fn issue(p: &Peer, account: &Bound<'_>, capability: &MtcCapability, csr: &str) -> OrderSnapshot {
    let created = select(p, account, capability);
    let ready = created.ready().unwrap();
    let mut buffer = vec![0; csr.len()];
    let der = Base64UrlUnpadded::decode(csr, &mut buffer).unwrap();
    let request = format!(r#"{{"csr":"{csr}"}}"#);
    p.queue(
        p.kid(
            FINALIZE,
            "BA",
            &request,
            &Reply::json(200, &order_body(p, true)).nonce("DA"),
        )
        .effect(),
    );
    let issued = p
        .run(p.client.finalize_csr(&p.op(), account, &ready, der))
        .unwrap()
        .value;
    assert_eq!(issued.reference().intent().mtc(), Some(capability));
    assert_eq!(
        created.reference().intent().creation(),
        issued.reference().intent().creation()
    );
    issued
}

// The first client owns all live issuance handles. Only authenticated inert rows leave this function.
fn original(
    p: &Peer,
    account: &Bound<'_>,
    capability: &MtcCapability,
    budget: CollectionBudget,
    pair: Pair<'_>,
) -> Saved {
    let bytes = pair.primary;
    let order = issue(p, account, capability, pair.csr);
    let reply = Reply::json(200, bytes)
        .media(pair.media)
        .field("Link", OPTIONAL)
        .nonce("BQ");
    queue(p, CERTIFICATE, "DA", FLEXIBLE, &reply);
    p.expect_collection(budget);
    let primary = p
        .run(p.client.download(
            &p.op(),
            account,
            order.certificate().unwrap(),
            &Formats::MtcFlexible,
            &budget,
        ))
        .unwrap();
    let [path] = primary.value.paths() else {
        panic!("one optional edge")
    };
    assert!(primary.value.pem() == bytes.as_bytes());
    assert_eq!(path.relations(), &[Relation::OptionalAlternate]);
    queue(
        p,
        LATER,
        "BQ",
        FLEXIBLE,
        &Reply::json(202, DISCARDED)
            .field("Retry-After", "90")
            .media("text/plain"),
    );
    let later = get(p, account, path, None).unwrap();
    let row = post(&later.evidence, Purpose::Download, 202, NotApplicable);
    assert_eq!(row.body_bytes, Some(DISCARDED.len()));
    let MtcPath::Pending(pending) = &later.value else {
        panic!("expected 202")
    };
    assert_eq!(pending.advertised_by(), primary.value.observed_by());
    assert_eq!(pending.schedule().next_poll(), Some(at(90)));
    assert_eq!(pending.schedule().observed_at(), at(0));
    assert_eq!(pending.schedule().observed_by().attempt(), row.id);
    Saved::capture(p, &order, &primary, &later)
}

struct Preflight<'a>(&'a AccountKey);

impl Signer for Preflight<'_> {
    fn public(&self) -> AdapterResult<&AccountKey> {
        Ok(self.0)
    }

    fn sign(&self, _: &[u8]) -> impl Future<Output = AdapterResult<Signature>> + Send {
        ready(Err(AdapterError::PolicyDenied))
    }
}

fn op<'a>(p: &'a Peer, client: &Host<'_>) -> OperationContext<'a> {
    let mut op = p.op();
    op.deadline = client.deadline_after(Duration::from_secs(30)).unwrap();
    op
}

fn read(
    p: &Peer,
    client: &Host<'_>,
    saved: &Saved,
) -> (DirectorySnapshot, AccountSnapshot, OrderSnapshot) {
    read_with_nonces(p, client, saved, ("Cg", "Cw"))
}

fn read_with_nonces(
    p: &Peer,
    client: &Host<'_>,
    saved: &Saved,
    (first, second): (&'static str, &'static str),
) -> (DirectorySnapshot, AccountSnapshot, OrderSnapshot) {
    let reference = saved.order.reference();
    let local = client
        .resume_account(
            &op(p, client),
            &Preflight(p.account_key()),
            reference.intent().account(),
        )
        .unwrap();
    // RFC 8555 §7.1.1. Script independent discovery without borrowing the old cache.
    let body = format!(
        r#"{{"newNonce":"{}","newAccount":"{}","newOrder":"{}","meta":{{{PROFILES}}}}}"#,
        p.url(crate::peer::NONCE),
        p.url("/register"),
        p.url(NEW_ORDER),
    );
    let url = client.scope().directory();
    p.queue(p.step("GET", DIRECTORY, &Reply::json(200, &body)));
    let directory = p
        .runtime
        .block_on(client.directory(&op(p, client), url))
        .unwrap()
        .value;
    let identity = p.identity(&directory);
    p.nonce(first);
    p.queue(p.kid(
        ACCOUNT,
        first,
        "",
        &Reply::json(200, r#"{"status":"valid"}"#).nonce(second),
    ));
    let account = p
        .runtime
        .block_on(client.read_account(&op(p, client), &Account::new(&identity, &local.value)))
        .unwrap()
        .value;
    let active = Account::new(&identity, account.usable().unwrap());
    // No nonce on this head. The eventual poll needs a new, separately charged HEAD.
    p.queue(p.kid(ORDER, second, "", &Reply::json(200, &order_body(p, true))));
    let order = p
        .runtime
        .block_on(client.read_order(&op(p, client), &active, reference))
        .unwrap()
        .value;
    assert_eq!(
        order.reference().intent().creation(),
        reference.intent().creation()
    );
    assert_eq!(order.reference().intent().mtc(), reference.intent().mtc());
    (directory, account, order)
}

fn check_wait(
    p: &Peer,
    client: &Host<'_>,
    account: &Bound<'_>,
    path: &PathRef,
    prior: &CollectionRecord,
) -> PollApproval {
    let before = p.signatures();
    let timer = path.pending().unwrap().unwrap();
    assert_eq!(timer.observed_by(), prior.pending()[0].observed_by());
    assert_eq!(timer.observed_at(), at(0));
    assert_eq!(timer.next_poll(), Some(at(90)));
    assert_eq!(timer.budget(), prior.budget());
    assert_eq!(
        timer.approve(at(89)).unwrap_err(),
        FailureKind::PolicyDenied
    );
    assert_eq!(timer.approve(at(3600)).unwrap_err(), FailureKind::Deadline);
    let poll = timer.approve(at(90)).unwrap();
    let attempt = |approval| {
        p.runtime
            .block_on(client.download_mtc_path(&op(p, client), account, path, approval))
            .unwrap_err()
    };
    local(&attempt(None), FailureKind::PolicyDenied, NotApplicable);
    let early = attempt(Some(&poll));
    let FailureKind::Deferred(delay) = early.kind else {
        panic!("original delay required")
    };
    assert_eq!(delay.delay(), Duration::from_secs(60));
    assert!(early.evidence.attempts.is_empty());
    assert_eq!(p.signatures(), before);
    poll
}

#[test]
fn fresh_client_recovers_the_original_timer_and_polls_once_on_the_same_slot() {
    let next = format!("{EMPTY}{}", mtc_fixture::LEAF);
    replay_pair(synthetic(&next), |after| {
        assert!(after.alternates()[0].properties().unwrap().is_empty());
        assert!(
            after
                .primary()
                .unwrap()
                .certificates()
                .eq(after.alternates()[0].certificates())
        );
    });
}

fn checkpoint(
    p: &Peer,
    account: &Bound<'_>,
    capability: &MtcCapability,
    pair: Pair<'_>,
) -> (Saved, CollectionRecord) {
    grant_for_replay(p, account, capability, pair, false)
}

fn grant_for_replay(
    p: &Peer,
    account: &Bound<'_>,
    capability: &MtcCapability,
    pair: Pair<'_>,
    spare: bool,
) -> (Saved, CollectionRecord) {
    let (bytes, next) = (pair.primary, pair.extra);
    let spent = bytes.len().checked_add(DISCARDED.len()).unwrap();
    let limits = p
        .client
        .limits()
        .clone()
        .with_collection_paths(2)
        .unwrap()
        .with_collection_bytes(
            spent
                .checked_add(next.len())
                .unwrap()
                .checked_add(usize::from(spare))
                .unwrap(),
        )
        .unwrap();
    let budget = CollectionBudget::new(
        RecordId::new([81; 16]).unwrap(),
        RecordId::new([82; 16]).unwrap(),
        at(3600),
        if spare { 5 } else { 4 },
        &limits,
    )
    .unwrap();
    let saved = original(p, account, capability, budget, pair);
    let prior = saved.recover(p);
    assert_eq!(prior.attempts_used(), 2);
    assert_eq!(prior.spent_bytes(), spent);
    assert_eq!(prior.targets().len(), budget.path_limit());
    assert_eq!(prior.budget().expires(), at(3600));
    assert!(prior.primary().unwrap().pem() == bytes.as_bytes());
    (saved, prior)
}

fn reject_cross_rebind(
    p: &Peer,
    client: &Host<'_>,
    account: &Bound<'_>,
    path: &PathRef,
    poll: &PollApproval,
) {
    let mismatch = p
        .runtime
        .block_on(client.download_mtc_path(&op(p, client), account, path, Some(poll)))
        .unwrap_err();
    local(&mismatch, FailureKind::BindingMismatch, NotApplicable);
}

#[test]
fn an_empty_rebind_retires_both_the_old_approval_and_a_queued_poll() {
    crate::peer::mtc_script(
        Formats::MtcFlexible,
        12,
        &[3, 5, 6],
        NOW,
        |p, account, capability| {
            let pair = synthetic(mtc_fixture::LEAF);
            let (saved, prior) = checkpoint(p, account, &capability, pair);
            let (client, log) = restart(p, &prior);
            p.utc.store(NOW + 30, Relaxed);
            let (directory, user, order) = read(p, &client, &saved);
            let cert = order.certificate().unwrap();
            let (parent, edge) = saved.refresh(p, &user, &order);
            let current = saved.project(p, &parent, &edge, None);
            let paths = client.resume_paths(&user, cert, &current).unwrap();
            let [path] = paths.as_slice() else {
                panic!("one restored path")
            };
            let identity = p.identity(&directory);
            let active = Account::new(&identity, user.usable().unwrap());
            let poll = check_wait(p, &client, &active, path, &prior);
            p.utc.store(NOW + 90, Relaxed);
            p.ticks.store(60, Relaxed);
            let held = saved.reservation(p, &parent, &edge, pair.extra.len(), false);
            assert_eq!(held.attempts_used(), 3);
            assert_eq!(held.outstanding(), 1);
            assert_eq!(held.pending().len(), 1);
            assert_eq!(
                held.pending()[0].observed_by(),
                poll.schedule().observed_by()
            );
            assert_eq!(held.pending()[0].next_poll(), poll.schedule().next_poll());
            assert_eq!(held.reserved_bytes(), pair.extra.len());
            assert_eq!(
                held.spent_bytes() + held.reserved_bytes(),
                held.budget().byte_limit()
            );

            // A rejected snapshot must leave the current generation usable.
            assert_eq!(
                client.resume_paths(&user, cert, &prior).unwrap_err(),
                FailureKind::BindingMismatch
            );
            let signatures = p.signatures();
            log.lock().unwrap().pause_allocation = true;
            let request = op(p, &client);
            let queued = p.runtime.block_on(async {
                let mut work =
                    std::pin::pin!(client.download_mtc_path(&request, &active, path, Some(&poll)));
                std::future::poll_fn(|cx| {
                    assert!(work.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                assert!(!log.lock().unwrap().pause_allocation);
                assert!(client.resume_paths(&user, cert, &held).unwrap().is_empty());
                log.lock().unwrap().admission_closed = true;
                work.await.unwrap_err()
            });
            assert_eq!(queued.kind, FailureKind::BindingMismatch);
            assert_eq!(queued.stage, Stage::Allocated);
            assert_eq!(queued.evidence.attempts.len(), 1);
            assert!(queued.evidence.attempts.iter().all(|row| !row.dispatched()));
            reject_cross_rebind(p, &client, &active, path, &poll);
            // The dispatch eventually committed a second 202. Only its new timer survives.
            let settled = saved.reservation(p, &parent, &edge, pair.extra.len(), true);
            assert_eq!(settled.outstanding(), 0);
            let paths = client.resume_paths(&user, cert, &settled).unwrap();
            let [renewed] = paths.as_slice() else {
                panic!("one reconciled path")
            };
            let timer = renewed.pending().unwrap().unwrap();
            assert_eq!(timer.observed_by(), settled.pending()[0].observed_by());
            assert_ne!(timer.observed_by(), poll.schedule().observed_by());
            assert_eq!(timer.next_poll(), Some(at(180)));
            reject_cross_rebind(p, &client, &active, renewed, &poll);
            assert_eq!(p.signatures(), signatures);
            let journal = log.lock().unwrap();
            assert!(journal.debits.is_empty());
            assert_eq!(journal.completed, 4);
            p.debits
                .set(p.debits.get().checked_add(journal.completed).unwrap());
        },
    );
}

fn check_rebound_floor(p: &Peer, client: &Host<'_>, account: &Bound<'_>, path: &PathRef) {
    let approval = path.pending().unwrap().unwrap().approve(at(90)).unwrap();
    let before = p.signatures();
    let failure = p
        .runtime
        .block_on(client.download_mtc_path(&op(p, client), account, path, Some(&approval)))
        .unwrap_err();
    let FailureKind::Deferred(delay) = failure.kind else {
        panic!("same client must preserve its monotonic wait")
    };
    assert_eq!(delay.delay(), Duration::from_secs(60));
    assert!(failure.evidence.attempts.is_empty());
    assert_eq!(p.signatures(), before);
}

fn check_completed(
    prior: &CollectionRecord,
    after: &CollectionRecord,
    pair: Pair<'_>,
    spare: bool,
) {
    let budget = prior.budget();
    assert_eq!(after.budget(), budget);
    assert_eq!(
        after.spent_bytes().checked_add(usize::from(spare)),
        Some(budget.byte_limit())
    );
    assert_eq!(
        after.attempts_used().checked_add(u32::from(spare)),
        Some(budget.attempt_limit())
    );
    assert_eq!(after.targets(), prior.targets());
    assert!(after.pending().is_empty());
    assert!(after.alternates()[0].properties().is_some());
    assert!(after.primary().unwrap().pem() == pair.primary.as_bytes());
    assert!(after.alternates()[0].pem() == pair.extra.as_bytes());
}

fn replay_pair(pair: Pair<'_>, check: impl Fn(&CollectionRecord)) {
    replay(pair, false, check);
}

#[test]
fn a_fresh_client_recovers_both_completed_artifacts_without_refetching() {
    let extra = format!("{EMPTY}{}", mtc_fixture::LEAF);
    replay(synthetic(&extra), true, |record| {
        assert_eq!(record.parent().revision(), 3);
        assert_eq!(record.attempts_used(), 4);
    });
}

fn committed_debits(
    p: &Peer,
    log: &std::sync::Mutex<journal::Log>,
    size: usize,
) -> Vec<certwright::CollectionDebit> {
    let journal = log.lock().unwrap();
    assert_eq!(journal.completed, 6);
    assert_eq!(journal.debits.len(), 2);
    assert_eq!(journal.debits[0].charge, CollectionCharge::Settled(0));
    assert_eq!(journal.debits[1].charge, CollectionCharge::Settled(size));
    p.debits
        .set(p.debits.get().checked_add(journal.completed).unwrap());
    journal.debits.clone()
}

fn replay(pair: Pair<'_>, spare: bool, check: impl Fn(&CollectionRecord)) {
    let next = pair.extra;
    // Exactly one registration, creation and finalization. Eight original exchanges,
    // four fresh reads (including the account nonce), then HEAD and one due poll.
    // With spare credit a third client spends four fresh reads on revalidation.
    crate::peer::mtc_script(
        Formats::MtcFlexible,
        if spare { 18 } else { 14 },
        &[3, 5, 6],
        NOW,
        |p, account, capability| {
            let (saved, prior) = grant_for_replay(p, account, &capability, pair, spare);
            let (client, log) = restart(p, &prior);
            p.utc.store(NOW + 30, Relaxed);
            let (directory, user, order) = read(p, &client, &saved);
            let cert = order.certificate().unwrap();
            assert_eq!(
                client.resume_paths(&user, cert, &prior).unwrap_err(),
                FailureKind::BindingMismatch
            );
            let (parent, edge) = saved.refresh(p, &user, &order);
            let current = saved.project(p, &parent, &edge, None);
            assert_eq!(current.budget(), prior.budget());
            assert_eq!(current.ledger(), prior.ledger());
            assert_eq!(current.targets(), prior.targets());
            assert_eq!(current.spent_bytes(), prior.spent_bytes());
            let paths = client.resume_paths(&user, cert, &current).unwrap();
            let [path] = paths.as_slice() else {
                panic!("one restored path")
            };
            assert_eq!(path.url(), edge.url());
            assert!(path.optional_only().unwrap());
            let identity = p.identity(&directory);
            let active = Account::new(&identity, user.usable().unwrap());
            let poll = check_wait(p, &client, &active, path, &prior);
            // Same authenticated data and both clocks unchanged. A second rebind still
            // needs its own scheduler decision, even if the old approval is now due.
            let rebound = client.resume_paths(&user, cert, &current).unwrap();
            assert_eq!(log.lock().unwrap().completed, 4);
            p.utc.store(NOW + 90, Relaxed);
            let jumped = client.resume_paths(&user, cert, &current).unwrap();
            check_rebound_floor(p, &client, &active, &jumped[0]);
            // The new client started its own monotonic wait on rebind at t=30.
            p.ticks.store(60, Relaxed);
            reject_cross_rebind(p, &client, &active, path, &poll);
            reject_cross_rebind(p, &client, &active, &rebound[0], &poll);
            let path = &jumped[0];
            reject_cross_rebind(p, &client, &active, path, &poll);
            let poll = path.pending().unwrap().unwrap().approve(at(90)).unwrap();
            p.nonce("DQ");
            queue(
                p,
                LATER,
                "DQ",
                FLEXIBLE,
                &Reply::json(200, next).media(EXTENDED),
            );
            let result = p
                .runtime
                .block_on(client.download_mtc_path(&op(p, &client), &active, path, Some(&poll)))
                .unwrap();
            cold(&result.evidence);
            let row = post(&result.evidence, Purpose::Download, 200, NotApplicable);
            assert_eq!(row.body_grant, next.len().checked_add(usize::from(spare)));
            let MtcPath::Complete(alternate) = &result.value else {
                panic!("expected completion")
            };
            assert!(alternate.pem() == next.as_bytes());
            assert!(alternate.properties().is_some());
            assert_eq!(path.fetched_by().unwrap(), Some(alternate.observed_by()));
            assert!(path.pending().unwrap().is_none());
            let debits = committed_debits(p, &log, next.len());
            let owner = if spare {
                drop(client);
                None
            } else {
                Some(client)
            };
            let after = saved.project(
                p,
                &parent,
                &edge,
                Some(Completion {
                    result: &result,
                    debits: &debits,
                    restart: spare,
                }),
            );
            check_completed(&prior, &after, pair, spare);
            check(&after);
            let Some(client) = owner else { return };
            assert_eq!(
                client.resume_paths(&user, cert, &after).unwrap_err(),
                FailureKind::BudgetExhausted
            );
            p.utc.store(NOW + 3600, Relaxed);
            assert_eq!(
                client.resume_paths(&user, cert, &current).unwrap_err(),
                FailureKind::Deadline
            );
        },
    );
}

// Design §11.4. Exercise journal binding with synthetic verifier outputs. The controlled
// test values are comparison inputs only, independent of the envelope parser.
#[test]
fn restored_verification_requires_both_original_artifacts() {
    use certwright::{Digest, KeyFingerprint, MtcIdentity, MtcProof, MtcVerification};

    let next = format!("{EMPTY}{}", mtc_fixture::LEAF);
    replay_pair(synthetic(&next), |record| {
        let root = record.primary().unwrap().artifact();
        let other = record.alternates()[0].artifact();
        let identity = MtcIdentity::new(
            &[1],
            1,
            0,
            Digest::new([2; 32]),
            Digest::new([3; 32]),
            KeyFingerprint::from_v1([4; 32]),
        )
        .unwrap();
        let primary = MtcVerification::new(
            root.fetch,
            root.digest,
            MtcProof::Standalone,
            identity.clone(),
        );
        let next = MtcVerification::new(
            other.fetch,
            other.digest,
            MtcProof::Standalone,
            identity.clone(),
        );
        assert_eq!(record.compare_mtc(&primary, &next), Ok(()));
        let changed =
            MtcVerification::new(other.fetch, root.digest, MtcProof::Standalone, identity);
        assert_eq!(
            record.compare_mtc(&primary, &changed),
            Err(FailureKind::BindingMismatch)
        );
        assert_eq!(
            record.compare_mtc(&primary, &primary),
            Err(FailureKind::BindingMismatch)
        );
        assert_eq!(
            record.compare_mtc(&next, &primary),
            Err(FailureKind::BindingMismatch)
        );
    });
}
