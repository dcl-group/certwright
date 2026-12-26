//! RFC 8555 §§6.3, 6.5 and 7.4.2, MTC-09 §9.1, design §§5.2, 8.3 and 10.1.
//! One scheduled poll can spend two signed dispatches. A transaction that commits
//! without returning its acknowledgment cannot authorize a retry or publish a path.

use aws_lc_rs::{
    hmac::{self, HMAC_SHA256},
    rand::SystemRandom,
};
use certwright::{
    AwsLcCrypto, Crypto, Evidence, Method, MtcIdentity, NonceStatus, PrimaryArtifact,
    RecordVersion, RecoveredPrimary, Rejection, Scope,
};

use crate::{head, records::version};

use super::*;

// RFC 8555 §§6.5 and 6.7. A complete, definitive top-level rejection.
const REFUSAL: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Case {
    Complete,
    NoAttempts,
    NoBytes,
    LostRefusal,
    LostSuccess,
}

impl Case {
    fn sends_retry(self) -> bool {
        matches!(self, Self::Complete | Self::LostSuccess)
    }

    fn grant(self, p: &Peer, pair: Pair<'_>) -> CollectionBudget {
        let extra = if self == Self::NoBytes {
            0
        } else {
            pair.extra.len()
        };
        let bytes = [pair.primary.len(), DISCARDED.len(), REFUSAL.len(), extra]
            .into_iter()
            .try_fold(0usize, usize::checked_add)
            .unwrap();
        let limits = p
            .client
            .limits()
            .clone()
            .with_collection_paths(2)
            .unwrap()
            .with_collection_bytes(bytes)
            .unwrap();
        CollectionBudget::new(
            RecordId::new([81; 16]).unwrap(),
            RecordId::new([82; 16]).unwrap(),
            at(3600),
            if self == Self::NoAttempts { 4 } else { 5 },
            &limits,
        )
        .unwrap()
    }
}

fn check_attempts(
    case: Case,
    path: &PathRef,
    evidence: &Evidence,
    log: &journal::Log,
    size: usize,
) {
    // Evidence follows allocation order. The ledger follows dispatch order.
    let [first, nonce, rest @ ..] = evidence.attempts.as_slice() else {
        panic!("missing cold poll")
    };
    for row in &evidence.attempts {
        assert_eq!(row.effect, NotApplicable);
        if row.dispatched() {
            assert!(row.tls.is_some());
            assert_eq!(row.tls, head(row).tls());
            assert_eq!(head(row).observed_at(), at(90));
        }
    }
    assert_eq!(
        (nonce.method, nonce.purpose),
        (Method::Head, Purpose::NewNonce)
    );
    assert_eq!(nonce.parent, Some(first.id));
    assert!(nonce.retry_of.is_none() && nonce.settled && nonce.headers_recorded);
    assert_eq!(head(nonce).nonce_status(), NonceStatus::Valid);
    assert_eq!(log.debits[0].attempt, nonce.id);
    assert_eq!(log.debits[0].charge, CollectionCharge::Settled(0));
    assert_eq!(log.debits[0].reserved, 0);
    assert_eq!(log.debits[1].attempt, first.id);
    assert_eq!(
        log.debits[1].charge,
        CollectionCharge::Settled(REFUSAL.len())
    );
    assert_eq!(
        (first.method, first.purpose),
        (Method::Post, Purpose::Download)
    );
    assert!(first.parent.is_none() && first.retry_of.is_none());
    assert_eq!(first.status, Some(400));
    assert_eq!(first.body_bytes, Some(REFUSAL.len()));
    assert_eq!(first.body_grant, Some(log.debits[1].reserved));
    assert_eq!(first.settled, case != Case::LostRefusal);
    assert!(first.headers_recorded && first.handed_off());
    assert_eq!(head(first).target(), path.url());
    assert_eq!(head(first).nonce_status(), NonceStatus::Valid);
    let rejection = first.rejection.unwrap();
    assert!(rejection.acknowledged && rejection.reason == Rejection::BadNonce);
    if case == Case::LostRefusal {
        assert!(rest.is_empty());
        assert_eq!(evidence.decisive, Some(first.id));
        return;
    }
    let [next] = rest else {
        panic!("expected exactly one successor")
    };
    assert_eq!(evidence.decisive, Some(next.id));
    assert_eq!(next.retry_of, Some(first.id));
    assert!(next.parent.is_none() && next.id != first.id && next.id != nonce.id);
    assert_eq!(
        (next.method, next.purpose),
        (Method::Post, Purpose::Download)
    );
    if !case.sends_retry() {
        assert_eq!(next.stage, Stage::Allocated);
        assert!(!next.dispatched() && next.body_grant.is_none());
        return;
    }
    assert!(next.headers_recorded && next.handed_off());
    assert_eq!(next.settled, case == Case::Complete);
    assert_eq!(next.status, Some(200));
    assert_eq!(head(next).target(), path.url());
    assert_eq!(log.debits[2].attempt, next.id);
    assert_eq!(log.debits[2].target, log.debits[1].target);
    assert_eq!(log.debits[2].charge, CollectionCharge::Settled(size));
    assert_eq!((next.body_grant, next.body_bytes), (Some(size), Some(size)));
    assert_eq!(first.body_grant, REFUSAL.len().checked_add(size));
    let candidate = next.issuance.alternate().unwrap();
    assert_eq!(candidate.observed_by().attempt(), next.id);
    assert_eq!(candidate.advertised_by(), path.source_attempt());
    assert_eq!(candidate.primary_attempt(), path.primary_attempt());
}

fn script(p: &Peer, case: Case, extra: &str) {
    // Each queue entry verifies the exact target, KID, signature, empty payload,
    // nonce and single ordered Accept field. No second HEAD may intervene.
    p.nonce("DQ");
    queue(
        p,
        LATER,
        "DQ",
        FLEXIBLE,
        &Reply::problem(400, REFUSAL).nonce("Dg"),
    );
    if case.sends_retry() {
        queue(
            p,
            LATER,
            "Dg",
            FLEXIBLE,
            &Reply::json(200, extra).media(EXTENDED),
        );
    }
}

// Design §§10.1 and 11.4. The supervisor keeps this decision outside the artifact.
// Bind the immutable fetch and verifier inputs across certificate revision changes.
struct Approval {
    reference: RecordVersion,
    key: hmac::Key,
    tag: Vec<u8>,
}

impl Approval {
    fn binding(
        reference: RecordVersion,
        row: &PrimaryArtifact<'_>,
        identity: &MtcIdentity,
        policy: &Scope,
    ) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "standalone": [reference.id().as_bytes(), reference.revision()],
            "policy": [policy.provider().as_bytes(), policy.directory().as_str(), policy.generation()],
            "artifact": [row.issuance.as_bytes(), row.collection.as_bytes(), row.version.id().as_bytes()],
            "fetch": [row.fetch.journal().as_bytes(), row.fetch.attempt().as_bytes(), row.target.as_bytes()],
            "body": [row.body.id().as_bytes(), row.body.revision(), row.digest.as_bytes(), row.media_type],
            "entry": [identity.ca_id(), identity.log_number(), identity.entry_index(),
                      identity.entry_hash().as_bytes()],
            "subject": [identity.contents_digest().as_bytes(), identity.key().as_bytes()],
        })).unwrap()
    }

    fn issue(
        primary: &RecoveredPrimary,
        pair: Pair<'_>,
        identity: &MtcIdentity,
        policy: &Scope,
    ) -> Self {
        let row = primary.artifact();
        assert!(row.acceptance.is_none() && primary.pem() == pair.primary.as_bytes());
        assert_eq!(
            row.digest,
            AwsLcCrypto.sha256(pair.primary.as_bytes()).unwrap()
        );
        assert_eq!(row.media_type, pair.media);
        let reference = version(102, 1);
        let key = hmac::Key::generate(HMAC_SHA256, &SystemRandom::new()).unwrap();
        let tag = hmac::sign(&key, &Self::binding(reference, row, identity, policy));
        Self {
            reference,
            key,
            tag: tag.as_ref().to_vec(),
        }
    }

    fn select<'a>(
        &self,
        record: &'a CollectionRecord,
        identity: &MtcIdentity,
        current_policy: &Scope,
    ) -> Option<&'a RecoveredPrimary> {
        let primary = record.primary()?;
        let row = primary.artifact();
        let reference = row.acceptance.filter(|r| *r == self.reference)?;
        let binding = Self::binding(reference, row, identity, current_policy);
        hmac::verify(&self.key, &binding, &self.tag).ok()?;
        Some(primary)
    }

    fn check_fallback(
        &self,
        after: &CollectionRecord,
        identity: &MtcIdentity,
        policy: &Scope,
        pair: Pair<'_>,
    ) {
        // Changing only the policy generation must invalidate the same approval.
        let changed = Scope::new(
            policy.provider(),
            policy.generation().checked_add(1).unwrap(),
            policy.directory().clone(),
        );
        assert!(self.select(after, identity, &changed).is_none());
        let selected = self.select(after, identity, policy).unwrap();
        assert!(selected.pem() == pair.primary.as_bytes());
    }
}

fn replay(
    p: &Peer,
    account: &Bound<'_>,
    capability: &MtcCapability,
    case: Case,
    pair: Pair<'_>,
    verify: &impl Fn(&RecoveredPrimary) -> Option<MtcIdentity>,
) {
    let budget = case.grant(p, pair);
    let mut saved = original(p, account, capability, budget, pair);
    let mut prior = saved.recover(p);
    let root = prior.primary().unwrap();
    let approval = verify(root).map(|identity| {
        assert_eq!(case, Case::NoAttempts);
        Approval::issue(root, pair, &identity, p.client.scope())
    });
    if let Some(decision) = &approval {
        saved.acceptance = Some(decision.reference);
        prior = saved.recover(p);
        assert_eq!(
            prior.primary().unwrap().artifact().acceptance,
            saved.acceptance
        );
    }
    let (client, log) = restart(p, &prior);
    p.utc.store(NOW + 30, Relaxed);
    let (directory, user, order) = read(p, &client, &saved);
    let cert = order.certificate().unwrap();
    let (parent, edge) = saved.refresh(p, &user, &order);
    let current = saved.project(p, &parent, &edge, None);
    let paths = client.resume_paths(&user, cert, &current).unwrap();
    let [path] = paths.as_slice() else {
        panic!("expected the original optional path")
    };
    let identity = p.identity(&directory);
    let active = Account::new(&identity, user.usable().unwrap());
    let poll = check_wait(p, &client, &active, path, &prior);
    p.utc.store(NOW + 90, Relaxed);
    p.ticks.store(60, Relaxed);
    log.lock().unwrap().lose_settlement = match case {
        Case::LostRefusal => Some(400),
        Case::LostSuccess => Some(200),
        _ => None,
    };
    script(p, case, pair.extra);
    let before = p.signatures();
    let operation = op(p, &client);
    let result =
        p.runtime
            .block_on(client.download_mtc_path(&operation, &active, path, Some(&poll)));
    let (evidence, published) = match &result {
        Ok(done) => {
            assert_eq!(case, Case::Complete);
            let MtcPath::Complete(candidate) = &done.value else {
                panic!("expected a completed alternate")
            };
            assert_eq!(path.fetched_by().unwrap(), Some(candidate.observed_by()));
            assert!(path.pending().unwrap().is_none());
            (&done.evidence, Some(candidate))
        }
        Err(failure) => {
            let expected = match case {
                Case::Complete => panic!("retry did not complete"),
                Case::NoAttempts | Case::NoBytes => FailureKind::BudgetExhausted,
                Case::LostRefusal | Case::LostSuccess => FailureKind::Observer,
            };
            assert_eq!(failure.kind, expected);
            assert_eq!(path.fetched_by().unwrap(), None);
            assert_eq!(path.pending().unwrap().as_ref(), Some(poll.schedule()));
            (failure.evidence.as_ref(), None)
        }
    };
    let journal = log.lock().unwrap();
    let posts = if case.sends_retry() { 2 } else { 1 };
    assert_eq!(p.signatures(), before.checked_add(posts).unwrap());
    assert_eq!(journal.debits.len(), 1usize.checked_add(posts).unwrap());
    assert_eq!(journal.completed, 5usize.checked_add(posts).unwrap());
    assert_eq!(evidence.operation, operation.operation);
    check_attempts(case, path, evidence, &journal, pair.extra.len());
    let after = saved.project_poll(
        p,
        &parent,
        &edge,
        &journal.committed,
        &journal.debits,
        published,
    );
    p.debits
        .set(p.debits.get().checked_add(journal.completed).unwrap());
    drop(journal);
    check_projection(case, &prior, &after, pair);
    let restored = client.resume_paths(&user, cert, &after);
    if case == Case::LostRefusal {
        // After reconciling the recorded debit, one credit remains. A new graph
        // recovers the timer but still cannot use the previous graph's approval.
        let paths = restored.unwrap();
        let [again] = paths.as_slice() else {
            panic!("expected the same pending path")
        };
        reject_cross_rebind(p, &client, &active, again, &poll);
    } else {
        assert_eq!(restored.unwrap_err(), FailureKind::BudgetExhausted);
    }
    if let Some(decision) = approval {
        let identity = verify(after.primary().unwrap()).unwrap();
        decision.check_fallback(&after, &identity, client.scope(), pair);
    }
}

fn check_projection(
    case: Case,
    prior: &CollectionRecord,
    after: &CollectionRecord,
    pair: Pair<'_>,
) {
    let extra = if case.sends_retry() {
        pair.extra.len()
    } else {
        0
    };
    assert_eq!(after.budget(), prior.budget());
    assert_eq!(after.budget().expires(), at(3600));
    assert_eq!(after.targets(), prior.targets());
    assert_eq!(
        after.attempts_used(),
        if case.sends_retry() { 5 } else { 4 }
    );
    assert_eq!(
        after.spent_bytes(),
        prior
            .spent_bytes()
            .checked_add(REFUSAL.len())
            .unwrap()
            .checked_add(extra)
            .unwrap()
    );
    assert_eq!(after.reserved_bytes(), 0);
    assert_eq!(after.outstanding(), 0);
    let original = prior.primary().unwrap();
    let primary = after.primary().unwrap();
    // Neither an interrupted poll nor a later path can change a caller decision.
    assert_eq!(
        primary.artifact().acceptance,
        original.artifact().acceptance
    );
    assert_eq!(primary.artifact().issuance, original.artifact().issuance);
    assert_eq!(primary.artifact().digest, original.artifact().digest);
    assert_eq!(primary.artifact().media_type, pair.media);
    assert!(primary.certificates().eq(original.certificates()));
    assert_eq!(primary.properties(), original.properties());
    assert_eq!(primary.artifact().fetch, original.artifact().fetch);
    assert!(primary.pem() == pair.primary.as_bytes());
    if case == Case::Complete {
        assert!(after.pending().is_empty());
        let [alternate] = after.alternates() else {
            panic!("expected one published alternate")
        };
        assert!(alternate.pem() == pair.extra.as_bytes());
    } else {
        assert!(after.alternates().is_empty());
        let [timer] = after.pending() else {
            panic!("the original timer must survive")
        };
        assert_eq!(timer.observed_by(), prior.pending()[0].observed_by());
        assert_eq!(timer.next_poll(), Some(at(90)));
    }
}

#[test]
fn one_due_poll_retries_only_after_acknowledged_rejection_and_settlement() {
    for case in [
        Case::Complete,
        Case::NoAttempts,
        Case::NoBytes,
        Case::LostRefusal,
        Case::LostSuccess,
    ] {
        let extra = format!("{EMPTY}{}", mtc_fixture::LEAF);
        with_pair(case, synthetic(&extra), |_| None);
    }
}

pub(super) fn with_pair(
    case: Case,
    pair: Pair<'_>,
    verify: impl Fn(&RecoveredPrimary) -> Option<MtcIdentity>,
) {
    // Exactly the original registration, new order and finalization have effects.
    crate::peer::mtc_script(
        Formats::MtcFlexible,
        if case.sends_retry() { 15 } else { 14 },
        &[3, 5, 6],
        NOW,
        |p, account, capability| replay(p, account, &capability, case, pair, &verify),
    );
}
