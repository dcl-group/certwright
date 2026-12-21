//! Application trust changes on a shared URL (design §§2.3, 4.2, 15.2 and 15.3).
//!
//! A connector holds its explicit roots. The caller binds them to a generation, replaces
//! the client, drops cached permissions, and fences stale work in its shared journal.
//! Creating another client alone cannot revoke an old client's permits or stop a debit
//! already committed. These tests keep the old client alive to exercise both boundaries.
#![cfg(test)]
#![cfg(feature = "https")]

use std::pin::pin;

use certwright::{
    Account, AccountIdentity, Certainty, ContactUpdate, Failure, FailureKind, HttpsError,
    HttpsTransport, Method, OperationContext, Purpose, Stage,
};

#[path = "trust_rotation/application.rs"]
mod application;
#[path = "trust_rotation/peer.rs"]
mod peer;

use application::{Access, Cut, Stop};
use peer::{NoDns, Peer, Session, both};

fn local(failure: &Failure, kind: FailureKind, effect: Certainty) {
    assert_eq!(
        (failure.kind, failure.stage, failure.effect),
        (kind, Stage::Local, effect)
    );
    let evidence = &failure.evidence;
    assert!(
        evidence.attempts.is_empty() && evidence.decisive.is_none() && evidence.journal.is_none()
    );
    assert!(!evidence.cancellation_requested);
}

async fn reject_connector(p: &Peer, intended: &Session<'_>, foreign: &Session<'_>, root: &[u8]) {
    let foreign_policy = foreign.owner.policy(foreign.client.scope().generation());
    let connector = p.connector(foreign_policy, &[root]);
    let policy = intended.owner.policy(intended.client.scope().generation());
    let crossed = p.client(policy, connector);
    let before = intended.owner.counts();
    let failure = crossed
        .resume_account(&p.op(&crossed), intended.owner, &intended.saved)
        .unwrap_err();
    local(&failure, FailureKind::Unsupported, Certainty::NotApplicable);
    let failure = crossed
        .directory(&p.op(&crossed), crossed.scope().directory())
        .await
        .unwrap_err();
    local(&failure, FailureKind::Unsupported, Certainty::NotApplicable);
    assert_eq!(intended.owner.counts(), before);
}

#[test]
fn explicit_roots_and_connector_policies_are_scoped_at_one_directory() {
    both(2, &[2], &[], &async |p| {
        let a = p.owner(1);
        let b = p.owner(2);
        let trusted = p.server.root_der();
        let other = p.other.root_der();
        assert_eq!(
            HttpsTransport::new(a.policy(1), NoDns, &[]).unwrap_err(),
            HttpsError::EmptyRoots
        );
        assert_eq!(
            HttpsTransport::with_root_store(a.policy(1), NoDns, rustls::RootCertStore::empty())
                .unwrap_err(),
            HttpsError::EmptyRoots
        );
        let left = p.activate(&a, 1, &[trusted]);
        let right = p.activate(&b, 1, &[other]);
        assert_eq!(
            left.client.scope().directory(),
            right.client.scope().directory()
        );
        assert_ne!(
            left.client.scope().provider(),
            right.client.scope().provider()
        );

        // Only the providers differ in these policies. Cross both scoped root sets.
        reject_connector(p, &left, &right, other).await;
        reject_connector(p, &right, &left, trusted).await;
        assert_eq!(p.app.counts(), (0, 0, 0));
        assert_eq!(p.server.journal().connections, 0);

        // A correctly scoped but unrelated issuer can be rejected only during the handshake.
        // The successful connection must not install its issuer in the other connector.
        left.discover().await;
        right.untrusted().await;
        assert_eq!(p.app.counts(), (2, 2, 2));
        assert_eq!((a.counts(), b.counts()), ((0, 0), (0, 0)));
    });
}

async fn reject_foreign_access(current: &Session<'_>, live: &Access, stale: &Access) {
    let own = &live.directory;
    let limits = current.client.limits();
    let scope = current.client.scope();
    assert_eq!(own.observed_at(), stale.directory.observed_at());
    assert_eq!(own.endpoint_revision(), stale.directory.endpoint_revision());
    assert_eq!(own.data().new_nonce(), stale.directory.data().new_nonce());
    assert_eq!(
        stale.profile.check(own, limits),
        Err(FailureKind::BindingMismatch)
    );
    let before = current.owner.counts();
    let previous = stale.confirmed.as_unconfirmed().reference();
    let failure = current
        .client
        .resume_account(&current.op(), current.owner, previous)
        .unwrap_err();
    local(
        &failure,
        FailureKind::BindingMismatch,
        Certainty::NotApplicable,
    );

    // Probe the old observation and the old confirmation independently.
    let identity = current.identity(&stale.directory);
    let account = Account::new(&identity, live.confirmed.as_unconfirmed());
    let failure = current
        .client
        .read_account(&current.op(), &account)
        .await
        .unwrap_err();
    local(
        &failure,
        FailureKind::BindingMismatch,
        Certainty::NotApplicable,
    );
    let identity = current.identity(own);
    let account = Account::new(&identity, &stale.confirmed);
    let failure = current
        .client
        .update_contacts(&current.op(), &account, ContactUpdate::clear(scope))
        .await
        .unwrap_err();
    local(&failure, FailureKind::BindingMismatch, Certainty::Unsent);
    // Keep the correct deadline domain and swap only the operation's scope.
    let account = Account::new(&identity, &live.confirmed);
    let mut op = current.op();
    op.scope = stale.directory.scope();
    let failure = current
        .client
        .update_contacts(&op, &account, ContactUpdate::clear(scope))
        .await
        .unwrap_err();
    local(&failure, FailureKind::BindingMismatch, Certainty::Unsent);
    assert_eq!(current.owner.counts(), before);
}

#[test]
fn providers_at_one_url_keep_confirmations_keys_and_nonces_separate() {
    both(9, &[8], &[7, 9], &async |p| {
        let a = p.owner(1);
        let b = p.owner(2);
        let root = p.server.root_der();
        let other = p.other.root_der();
        let left = p.activate(&a, 1, &[root]);
        let right = p.activate(&b, 1, &[other, root]);
        assert_ne!(a.claim.fingerprint(), b.claim.fingerprint());
        assert_eq!(left.saved.url(), right.saved.url());
        let first = left.refresh("AQ", "Ag").await;
        let second = right.refresh("Aw", "BA").await;
        for (session, own, foreign) in [(&left, &first, &second), (&right, &second, &first)] {
            reject_foreign_access(session, own, foreign).await;
            let before = session.owner.counts();
            let claim = foreign.confirmed.as_unconfirmed().reference().claim();
            let identity = AccountIdentity::new(&own.directory, session.owner, &p.app, claim);
            let failure = session
                .client
                .lookup_account(&session.op(), &identity)
                .await
                .unwrap_err();
            local(&failure, FailureKind::KeyConflict, Certainty::NotApplicable);
            assert_eq!(session.owner.counts(), before);
        }
        assert_eq!(p.app.counts(), (6, 6, 6));
        assert_eq!(p.server.journal().requests, 6);
        left.expect_clear("Ag");
        left.clear(&left.op()).await;

        // A's issuer is removed while B's signed update awaits dispatch. Only A loses
        // access. B keeps its grant, its original KID nonce and its own signing key.
        let op = right.op();
        let mut pending = pin!(right.clear(&op));
        p.app
            .suspend(op.operation, Cut::BeforeDebit, pending.as_mut())
            .await;
        assert_eq!(b.counts().1, 2);
        assert_eq!(p.app.counts(), (8, 7, 7));
        let changed = p.activate(&a, 2, &[other]);
        changed.untrusted().await;
        assert!(p.app.cached(left.client.scope()).is_none());
        assert!(p.app.cached(right.client.scope()).is_some());
        assert_eq!(p.app.counts(), (9, 8, 8));
        right.expect_clear("BA");
        pending.await;
        assert_eq!((a.counts().1, b.counts().1), (2, 2));
        assert_eq!(p.app.counts(), (9, 9, 9));
    });
}

async fn retired_client(old: &Session<'_>, access: &Access) {
    // The old client still owns a live observation. The application's inventory and
    // observer must fence further key use and unsigned discovery on that client.
    assert!(old.client.cached_directory().unwrap().is_some());
    access
        .profile
        .check(&access.directory, old.client.limits())
        .unwrap();
    let before = old.owner.counts();
    let identity = old.identity(&access.directory);
    let account = Account::new(&identity, &access.confirmed);
    let scope = old.client.scope();
    let failure = old
        .client
        .update_contacts(&old.op(), &account, ContactUpdate::clear(scope))
        .await
        .unwrap_err();
    local(&failure, FailureKind::KeyConflict, Certainty::Unsent);
    let failure = old
        .client
        .directory(&old.op(), scope.directory())
        .await
        .unwrap_err();
    local(
        &failure,
        FailureKind::PolicyDenied,
        Certainty::NotApplicable,
    );
    assert_eq!(old.owner.counts(), before);
}

fn stopped(p: &Peer, failure: &Failure, op: &OperationContext<'_>, cut: Cut) {
    let debited = cut == Cut::AfterDebit;
    let (kind, stage) = if debited {
        (FailureKind::Cancelled, Stage::Dispatched)
    } else {
        (FailureKind::PolicyDenied, Stage::Signed)
    };
    assert_eq!(
        (failure.kind, failure.stage, failure.effect),
        (kind, stage, Certainty::Unsent)
    );
    let evidence = &failure.evidence;
    p.app.check(op, evidence);
    assert_eq!(evidence.cancellation_requested, debited);
    let [row] = &evidence.attempts[..] else {
        panic!("expected the signed update alone")
    };
    assert_eq!(evidence.decisive, Some(row.id));
    assert_eq!(
        (row.purpose, row.method),
        (Purpose::UpdateContacts, Method::Post)
    );
    assert_eq!((row.stage, row.effect), (stage, Certainty::Unsent));
    assert_eq!((row.dispatched(), row.settled), (debited, debited));
    assert_eq!(
        row.body_grant,
        debited.then_some(peer::limits().body_bytes())
    );
    assert!(!row.handed_off() && !row.headers_recorded && row.status.is_none());
    assert!(row.body_bytes.is_none() && row.metadata.is_none() && row.parent.is_none());
}

fn rotate(cut: Cut) {
    both(10, &[], &[10], &async |p| {
        let owner = p.owner(1);
        let root = p.server.root_der();
        let old = p.activate(&owner, 1, &[root]);
        let first = old.refresh("AQ", "Ag").await;
        let identity = old.identity(&first.directory);
        let account = Account::new(&identity, &first.confirmed);
        let stop = Stop::default();
        let mut op = old.op();
        op.cancellation = &stop;
        let mut pending = pin!(old.client.update_contacts(
            &op,
            &account,
            ContactUpdate::clear(op.scope),
        ));
        p.app.suspend(op.operation, cut, pending.as_mut()).await;
        let debited = cut == Cut::AfterDebit;
        assert_eq!(owner.counts().1, 2);
        assert_eq!(p.app.counts(), (4, if debited { 4 } else { 3 }, 3));
        assert_eq!(p.server.journal().connections, 3);

        let changed = p.activate(&owner, 2, &[p.other.root_der(), root]);
        assert!(p.app.cached(op.scope).is_none());
        assert!(!p.app.publish(first.clone()));
        if debited {
            // The generation check already passed. Cancel before the wrapper receives
            // its dispatch acknowledgment. The acknowledged settlement retains the debit.
            stop.request();
            stopped(p, &pending.as_mut().await.unwrap_err(), &op, cut);
            assert_eq!(p.app.counts(), (4, 4, 4));
        }
        retired_client(&old, &first).await;
        let second = changed.refresh("Aw", "BA").await;
        reject_foreign_access(&changed, &second, &first).await;

        // Leave the second generation's KID nonce unused. Identical origins, metadata,
        // revision, timestamps and restored roots still require a new observation and HEAD.
        let restored = p.activate(&owner, 3, &[root]);
        assert!(p.app.cached(changed.client.scope()).is_none());
        assert!(p.app.cached(old.client.scope()).is_none());
        assert!(!p.app.publish(first.clone()));
        assert!(!p.app.publish(second.clone()));
        // Reinstalling an earlier connector would reuse the right issuer under the wrong generation.
        reject_connector(p, &restored, &old, root).await;
        let third = restored.refresh("BQ", "Bg").await;
        reject_foreign_access(&restored, &third, &first).await;
        reject_foreign_access(&restored, &third, &second).await;
        if !debited {
            // The old permit and nonce have not expired and the signal is still clear.
            // Only the shared current-generation decision can withhold this signed POST.
            stopped(p, &pending.await.unwrap_err(), &op, cut);
            assert_eq!(p.app.counts(), (10, 9, 9));
        }
        assert_eq!(p.server.journal().connections, 9);
        assert_eq!(p.server.journal().effects, 0);
        assert_eq!(owner.counts().1, 4);
        restored.expect_clear("Bg");
        restored.clear(&restored.op()).await;
        assert_eq!(owner.counts().1, 5);
        let debits = if debited { 11 } else { 10 };
        assert_eq!(p.app.counts(), (11, debits, debits));
    });
}

#[test]
fn rotating_back_to_the_original_roots_cannot_revive_a_signed_permit() {
    rotate(Cut::BeforeDebit);
}

#[test]
fn rotation_cancels_a_recorded_update_before_handoff_and_keeps_its_debit() {
    rotate(Cut::AfterDebit);
}
