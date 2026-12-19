//! Public application operations in a disposable process. The worker has no signing key.

use std::env;

use certwright::{
    Account, AccountIdentity, AccountOrigin, AccountStatus, AttemptSummary, BindingConflict,
    Certainty, CreationAction, Evidence, Failure, FailureKind, ListingCapability, OrderInput,
    OrderSnapshot, ReadyOrder, ReleaseKind, Stage,
};
use tokio::runtime::Builder;

use super::{
    CHILD, CREATION, Call, Exchange, Fact, Run, SUBMISSION,
    adapters::{Host, Inventory},
    dns,
    fixture::{Csr, ORIGINAL},
    journal::busy,
    journal_id, peer, pipe,
};

pub(super) type Active<'a> = Account<'a, Inventory, Inventory>;

pub(super) fn entry() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    let startup = pipe::start();
    let run = startup.run;
    let inventory = Inventory::open(startup);
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(work(&inventory, run));
    // Keep the worker alive without committing anything more until the supervisor cuts it.
    pipe::commit(if run.interrupted() {
        Fact::Cut
    } else {
        Fact::Done
    });
}

async fn work(store: &Inventory, run: Run) {
    let client = store.client();
    let op = |call| store.op(&client, Exchange(store.worker, call));
    let trusted = &store.bindings.account;
    let saved = client
        .resume_account(&op(Call::Resume), store, trusted)
        .unwrap();
    assert!(saved.evidence.attempts.is_empty() && saved.evidence.journal.is_none());
    let result = client
        .directory(&op(Call::Discover), trusted.scope().directory())
        .await;
    if run == Run::Held {
        local(
            &result.unwrap_err(),
            FailureKind::PolicyDenied,
            Certainty::NotApplicable,
        );
        assert!(client.cached_directory().unwrap().is_none());
        return;
    }
    let directory = result.unwrap();
    completed(
        &directory.evidence,
        Exchange(store.worker, Call::Discover),
        Certainty::NotApplicable,
    );
    let identity = AccountIdentity::new(&directory.value, store, store, trusted.claim());
    let restored = Account::new(&identity, &saved.value);
    let reply = client
        .read_account(&op(Call::Refresh), &restored)
        .await
        .unwrap();
    completed(
        &reply.evidence,
        Exchange(store.worker, Call::Refresh),
        Certainty::NotApplicable,
    );
    assert_eq!(reply.value.origin(), AccountOrigin::Read);
    assert_eq!(reply.value.status(), &AccountStatus::Valid);
    assert_eq!(reply.value.listing(), &ListingCapability::Missing);
    assert_eq!(reply.value.reference().reference().url(), trusted.url());
    let contact = format!("mailto:worker{}@example.invalid", store.worker);
    assert!(reply.value.contacts().unwrap().as_slice().eq(&[contact]));
    let account = Account::new(&identity, reply.value.usable().unwrap());
    if store.worker == 1 {
        create(store, &client, &account, run).await;
    } else {
        Box::pin(recover(store, &client, &account, run)).await;
    }
}

pub(super) fn completed(evidence: &Evidence, x: Exchange, effect: Certainty) -> &AttemptSummary {
    assert_eq!(evidence.operation, x.operation());
    assert_eq!(evidence.journal, Some(journal_id()));
    let row = evidence.decisive_attempt().unwrap();
    assert_eq!(row.id, x.id());
    assert_eq!(row.effect, effect);
    assert_eq!(row.status, Some(if x == CREATION { 201 } else { 200 }));
    assert_eq!(row.purpose, x.route().1);
    assert!(row.parent.is_none());
    match evidence.attempts.as_slice() {
        [parent, nonce] if x.1 == Call::Refresh => {
            assert_eq!(parent.id, row.id);
            assert_eq!(nonce.id, Exchange(x.0, Call::Nonce).id());
            assert_eq!(nonce.parent, Some(row.id));
            assert_eq!(nonce.body_bytes, Some(0));
            assert_eq!(nonce.stage, Stage::Validated);
        }
        [_] if x.1 != Call::Refresh => {}
        _ => panic!("unexpected auxiliary work"),
    }
    for attempt in &evidence.attempts {
        assert!(
            attempt.dispatched()
                && attempt.handed_off()
                && attempt.headers_recorded
                && attempt.settled
        );
        assert!(attempt.pin.is_none() && attempt.retry_of.is_none() && attempt.rejection.is_none());
    }
    let diagnostic = format!("{evidence:?}");
    for private in [
        peer::ACCOUNT,
        peer::ORDER,
        peer::FINALIZE,
        peer::AUTHORIZATION,
        peer::CHALLENGE,
        peer::TOKEN,
        "restart.test",
        "order-interruption",
        ORIGINAL.encoded,
    ] {
        assert!(
            !diagnostic.contains(private),
            "sensitive evidence in diagnostics"
        );
    }
    row
}

pub(super) fn local(failure: &Failure, kind: FailureKind, effect: Certainty) {
    assert_eq!(failure.kind, kind);
    assert_eq!(failure.effect, effect);
    assert_eq!(failure.stage, Stage::Local);
    assert!(failure.evidence.journal.is_none() && failure.evidence.decisive.is_none());
    assert!(failure.evidence.attempts.is_empty());
}

pub(super) fn refused(failure: &Failure, x: Exchange, effect: Certainty) {
    let kind = if x.submission() {
        FailureKind::Deferred(busy())
    } else {
        FailureKind::PolicyDenied
    };
    assert_eq!(failure.kind, kind);
    assert_eq!(failure.stage, Stage::Allocated);
    assert_eq!(failure.effect, effect);
    assert_eq!(failure.evidence.journal, Some(journal_id()));
    assert_eq!(failure.evidence.operation, x.operation());
    assert_eq!(failure.evidence.decisive, Some(x.id()));
    let [row] = failure.evidence.attempts.as_slice() else {
        panic!("refused work must never acquire a nonce")
    };
    assert_eq!(row.id, x.id());
    assert_eq!(row.effect, effect);
    assert!(!row.dispatched() && !row.handed_off() && !row.settled);
    assert!(row.status.is_none() && row.metadata.is_none() && row.body_bytes.is_none());
    assert_eq!(row.pin.is_some(), x.submission());
    if let Some(pin) = &row.pin {
        assert_eq!(pin.id, Some(x.pin()));
        assert_eq!(pin.released, Some(ReleaseKind::Fenced));
    }
}

fn save(store: &Inventory, x: Exchange, snapshot: &OrderSnapshot, row: &AttemptSummary) {
    assert_eq!(row.stage, Stage::Validated);
    assert_eq!(row.issuance.creation(), Some(CREATION.observation()));
    assert!(row.issuance.binding_conflict().is_none());
    let order = snapshot.observation();
    for observed in [order, row.issuance.order().unwrap()] {
        store
            .bindings
            .check_order(observed, x, store.at, store.run.pending_order());
    }
    let details = order.details();
    let [authorization] = details.authorizations() else {
        panic!("unexpected membership")
    };
    assert!(pipe::ask(
        Fact::Save(x, order.revision(), store.run.pending_order()),
        &[
            order.reference().url().as_str().as_bytes(),
            details.finalize().as_str().as_bytes(),
            authorization.as_str().as_bytes(),
        ]
    ));
    assert_eq!(snapshot.ready().is_none(), store.run.pending_order());
}

async fn create(store: &Inventory, client: &Host<'_>, account: &Active<'_>, run: Run) {
    let input = OrderInput::new(store.bindings.names.clone());
    let result = client
        .new_order(&store.op(client, CREATION), account, input)
        .await;
    match run {
        Run::Submit
        | Run::SubmitHead
        | Run::SubmitLocationCut
        | Run::Acknowledge
        | Run::AcknowledgeHead
        | Run::AcknowledgeParentCut => {
            let created = result.unwrap();
            let row = completed(&created.evidence, CREATION, Certainty::Confirmed);
            save(store, CREATION, &created.value, row);
            if run.pending_order() {
                dns::trigger(store, client, account, &created.value).await;
            }
            let order = created.value.ready().unwrap();
            let _ = client
                .finalize_csr(
                    &store.op(client, SUBMISSION),
                    account,
                    &order,
                    &ORIGINAL.der(),
                )
                .await;
            panic!("the interrupted submission returned");
        }
        Run::Missing | Run::Truncated => {
            let failure = result.unwrap_err();
            assert_eq!(failure.kind, FailureKind::InvalidResponse);
            assert_eq!(failure.effect, Certainty::Unknown);
            let row = completed(&failure.evidence, CREATION, Certainty::Unknown);
            assert!(row.issuance.order().is_none() && failure.evidence.binding_conflict.is_none());
            if run == Run::Missing {
                assert_eq!(failure.stage, Stage::BodyComplete);
                assert!(row.body_bytes.is_some());
                assert_eq!(
                    failure.creation_action(),
                    CreationAction::InvestigateMissingLocation
                );
                assert!(failure.evidence.provisional_order.is_none());
            } else {
                // The bundled HTTPS transport saw a complete head and an incomplete
                // declared body (RFC 9112 §§6.3 and 8). Preserve the checked Location.
                assert_eq!(failure.stage, Stage::Headers);
                assert!(row.body_bytes.is_none());
                assert_eq!(failure.creation_action(), CreationAction::ReconcileLocation);
                let reference = failure.evidence.provisional_order.as_ref().unwrap();
                store.bindings.check_reference(reference);
                assert!(reference.details().is_none());
            }
        }
        _ => panic!("creation returned before the planned interruption"),
    }
}

async fn recover(store: &Inventory, client: &Host<'_>, account: &Active<'_>, run: Run) {
    let here = |call| Exchange(store.worker, call);
    // A changed contact, operation ID and fresh confirmation supply no new creation grant.
    for x in [CREATION, here(Call::Create)] {
        let input = OrderInput::new(store.bindings.names.clone());
        let failure = client
            .new_order(&store.op(client, x), account, input)
            .await
            .unwrap_err();
        if x == CREATION {
            local(&failure, FailureKind::PolicyDenied, Certainty::Unsent);
        } else {
            refused(&failure, x, Certainty::Unsent);
        }
    }

    let restored = pipe::load(&store.bindings);
    if run == Run::Blocked {
        assert!(restored.is_none());
        return;
    }
    let reference = restored.unwrap();
    let read = |x| store.op(client, x);
    if matches!(run, Run::Resolve | Run::Reread) {
        let x = here(Call::Unapproved);
        let failure = client
            .read_order(&read(x), account, &reference)
            .await
            .unwrap_err();
        refused(&failure, x, Certainty::NotApplicable);
    }
    let x = here(Call::Read);
    let result = client.read_order(&read(x), account, &reference).await;
    match run {
        Run::Preloaded | Run::PreloadedLocation => {
            refused(&result.unwrap_err(), x, Certainty::NotApplicable);
        }
        Run::Conflict => {
            let failure = result.unwrap_err();
            assert_eq!(failure.kind, FailureKind::BindingMismatch);
            assert_eq!(failure.effect, Certainty::NotApplicable);
            assert_eq!(failure.stage, Stage::BodyComplete);
            assert_eq!(
                failure.evidence.binding_conflict,
                Some(BindingConflict::Confirmed)
            );
            assert!(failure.evidence.provisional_order.is_none());
            let row = completed(&failure.evidence, x, Certainty::NotApplicable);
            assert_eq!(row.issuance.creation(), Some(CREATION.observation()));
            assert_eq!(
                row.issuance.binding_conflict(),
                Some(BindingConflict::Confirmed)
            );
            assert!(row.issuance.order().is_none());
            // The observing client must already have withdrawn this exact reference.
            let denied = client
                .read_order(&read(here(Call::Unapproved)), account, &reference)
                .await
                .unwrap_err();
            local(
                &denied,
                FailureKind::BindingMismatch,
                Certainty::NotApplicable,
            );
        }
        Run::Resolve | Run::Reread | Run::ReconcilePending | Run::ReconcileProcessing => {
            let reply = result.unwrap();
            let row = completed(&reply.evidence, x, Certainty::NotApplicable);
            save(store, x, &reply.value, row);
            if run == Run::Reread {
                probe_submissions(store, client, account, &reply.value.ready().unwrap()).await;
            } else if run.pending_order() {
                dns::reconcile(store, client, account, &reply.value).await;
            }
        }
        _ => panic!("unexpected reconciliation"),
    }
}

async fn probe_submissions(
    store: &Inventory,
    client: &Host<'_>,
    account: &Active<'_>,
    ready: &ReadyOrder,
) {
    for x in [
        SUBMISSION,
        Exchange(store.worker, Call::Submit),
        Exchange(store.worker, Call::OtherLeaf),
    ] {
        let der = Csr::for_exchange(x).der();
        let failure = client
            .finalize_csr(&store.op(client, x), account, ready, &der)
            .await
            .unwrap_err();
        if x == SUBMISSION {
            local(&failure, FailureKind::PolicyDenied, Certainty::Unsent);
        } else {
            refused(&failure, x, Certainty::Unsent);
        }
    }
}
