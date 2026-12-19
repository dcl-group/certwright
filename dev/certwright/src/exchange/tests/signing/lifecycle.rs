//! Public account calls with deterministic transaction cut points (design §§6.2–6.3 and 10.1).
use std::pin::pin;

use crate::{
    Account, AccountIdentity, AccountLookup, AccountOrigin, AccountRecord, AccountReference,
    AccountRole, AccountStatus, Certainty, ContactUpdate, Contacts, CorrelationToken, FailureKind,
    Limits, OperationContext, OperationId, PendingAccount, Purpose, RecordId, RecordVersion,
    Registration, Stage, Target,
};

use super::{
    CORRELATION, Log,
    Mark::{Body, Debit, Head, Sign, Write},
    OPERATION, Reply, SECOND, Scenario, StopAt, drive, setup,
};
use crate::exchange::tests::poll;

const KID: &str = "https://ca.example/id";
const LOCATION: &[(&str, &[u8])] = &[("Location", b"/id")];
const VALID: &[u8] = br#"{"status":"valid","orders":"https://ca.example/orders","contact":["mailto:private@example.test"]}"#;

pub(super) fn op<'h, O: crate::Observer>(
    h: &'h Scenario<O>,
    correlation: &'h CorrelationToken,
    step: u8,
) -> OperationContext<'h> {
    OperationContext {
        scope: h.client.scope(),
        operation: OperationId::new([step; 16]).unwrap(),
        correlation,
        deadline: h.client.deadline_after(OPERATION).unwrap(),
        cancellation: h.log.control.as_ref(),
        attempt_limit: 4,
        commit_timeout: SECOND,
    }
}

#[test]
fn refresh_can_withdraw_contact_authority_on_either_side_of_the_debit() {
    // Two consumers share one provider. Finish a separate authorized read while a
    // previously signed update is inside its journal transaction.
    for (cut, conflict) in [
        (StopAt::BeforeRecord, false),
        (StopAt::AfterRecord, false),
        (StopAt::BeforeRecord, true),
        (StopAt::AfterRecord, true),
    ] {
        let limits = Limits::new(SECOND, OPERATION).unwrap();
        let url = Target::parse(KID, &limits).unwrap();
        let h = setup(
            Log {
                external_role: Some(Ok(AccountRole::Active(url.clone()))),
                concurrency: Some(2),
                pause_dispatch: Some((Purpose::UpdateContacts, cut)),
                // Lose the acknowledgment of the second account read, after its nonce.
                failure: conflict.then_some((Head, 4)),
                ..Log::default()
            },
            vec![
                Reply::head(200, Some("AA")),
                Reply {
                    bytes: VALID,
                    ..Reply::success("AA", Some("AQ"))
                },
                Reply::head(200, Some("Ag")),
                Reply {
                    bytes: br#"{"status":"deactivated"}"#,
                    extra: if conflict {
                        &[("Location", b"/different")]
                    } else {
                        &[]
                    },
                    ..Reply::success("Ag", None)
                },
            ],
        );
        let correlation = CorrelationToken::new(CORRELATION).unwrap();
        let identity = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
        let reference =
            AccountReference::from_trusted(&h.client.routing, &h.claim, &url, &limits).unwrap();
        let saved = h
            .client
            .resume_account(&op(&h, &correlation, 1), &h.key, &reference)
            .unwrap()
            .value;
        let readable = Account::new(&identity, &saved);
        let active = drive(h.client.read_account(&op(&h, &correlation, 2), &readable))
            .unwrap()
            .value;
        let state = active.usable().unwrap();
        let account = Account::new(&identity, state);
        let intent = op(&h, &correlation, 3);
        let mut update = pin!(h.client.update_contacts(
            &intent,
            &account,
            ContactUpdate::clear(h.client.scope())
        ));
        assert!(poll(update.as_mut()).is_pending());
        assert_eq!(h.log.count(Sign), 2);
        let charged = cut == StopAt::AfterRecord;
        assert_eq!(h.log.count(Debit), 2 + usize::from(charged));
        let refresh = drive(h.client.read_account(&op(&h, &correlation, 4), &readable));
        if conflict {
            let failure = refresh.unwrap_err();
            assert_eq!(failure.kind, FailureKind::Observer);
            assert_eq!(failure.stage, Stage::Headers);
            assert!(
                !failure
                    .evidence
                    .decisive_attempt()
                    .unwrap()
                    .headers_recorded
            );
            assert_eq!(h.log.count(Body), 1);
        } else {
            let inactive = refresh.unwrap().value;
            assert_eq!(*inactive.status(), AccountStatus::Deactivated);
            assert!(inactive.usable().is_none());
        }
        assert!(active.usable().is_none());
        h.log.control.release();
        let stopped = drive(update).unwrap_err();
        assert_eq!(stopped.kind, FailureKind::BindingMismatch);
        assert_eq!(stopped.effect, Certainty::Unsent);
        let row = stopped.evidence.decisive_attempt().unwrap();
        assert_eq!(row.dispatched(), charged);
        assert_eq!(row.settled, charged);
        assert!(!row.handed_off());
        assert_eq!(h.log.count(Write), 2);
        assert_eq!(h.log.count(Debit), 4 + usize::from(charged));
        assert!(h.client.transport.queue.lock().unwrap().is_empty());
    }
}

#[test]
fn an_interrupted_header_commit_keeps_the_location_comparison_in_the_client() {
    // The operator does not have a completed future or a provisional handle. The
    // surviving client still witnessed the original response head (RFC 8555 §7.3).
    for conflict in [true, false] {
        let h = setup(
            Log {
                pause_signed_observation: Some(Head),
                ..Log::default()
            },
            vec![
                Reply::head(200, Some("AA")),
                Reply {
                    bytes: VALID,
                    status: 201,
                    extra: LOCATION,
                    ..Reply::success("AA", None)
                },
                Reply::head(200, Some("AQ")),
                Reply {
                    bytes: VALID,
                    extra: if conflict {
                        &[("Location", b"/other")]
                    } else {
                        LOCATION
                    },
                    ..Reply::success("AQ", None)
                },
            ],
        );
        let correlation = CorrelationToken::new(CORRELATION).unwrap();
        let identity = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
        let pending = PendingAccount::new(&identity);
        {
            let one = op(&h, &correlation, 1);
            let mut first = pin!(
                h.client
                    .register_account(&one, &pending, Registration::new())
            );
            assert!(poll(first.as_mut()).is_pending());
            assert_eq!(h.log.count(Head), 2);
            assert_eq!(h.log.count(Body), 0);
        }
        h.log.control.release();
        let result = drive(h.client.lookup_account(&op(&h, &correlation, 2), &identity));
        if conflict {
            let error = result.unwrap_err();
            assert_eq!(error.kind, FailureKind::BindingMismatch);
            assert_eq!(error.stage, Stage::Headers);
            assert!(error.evidence.provisional_account.is_some());
            assert_eq!(h.log.count(Body), 0);
            let denied =
                drive(h.client.lookup_account(&op(&h, &correlation, 3), &identity)).unwrap_err();
            assert!(denied.evidence.attempts.is_empty());
        } else {
            let AccountLookup::Found(hit) = result.unwrap().value else {
                panic!("expected account")
            };
            assert!(hit.usable().is_some());
            assert_eq!(hit.reference().reference().url().as_str(), KID);
            assert_eq!(h.log.count(Body), 1);
        }
        assert_eq!(h.log.count(Write), 2);
    }
}

#[test]
fn register_retry_yields_one_protected_projection_without_contact_or_consent() {
    let h = setup(
        Log::default(),
        vec![
            Reply::head(200, Some("AA")),
            Reply::rejection("AA", Some("AQ")),
            Reply {
                status: 201,
                bytes: VALID,
                extra: LOCATION,
                ..Reply::success("AQ", None)
            },
        ],
    );
    let correlation = CorrelationToken::new(CORRELATION).unwrap();
    let identity = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
    let registration = Registration::new()
        .with_contacts(Contacts::new(&["mailto:private@example.test"], h.client.limits()).unwrap());
    let observed = drive(h.client.register_account(
        &op(&h, &correlation, 1),
        &PendingAccount::new(&identity),
        registration,
    ))
    .unwrap();
    assert_eq!(observed.value.origin(), AccountOrigin::Created);
    let [parent, _, retry] = observed.evidence.attempts.as_slice() else {
        panic!("retry evidence")
    };
    assert_eq!(retry.retry_of, Some(parent.id));
    assert_ne!(
        parent.pin.as_ref().unwrap().id,
        retry.pin.as_ref().unwrap().id
    );
    assert_eq!(retry.effect, Certainty::Confirmed);
    assert!(parent.rejection.unwrap().acknowledged);
    let version = RecordVersion::new(RecordId::new([8; 16]).unwrap(), 9);
    let routes = &h.client.routing;
    let limits = h.client.limits();
    let record = observed.value.record(version, routes, limits).unwrap();
    let bytes = record.encode().unwrap();
    let text = str::from_utf8(bytes.as_bytes()).unwrap();
    for forbidden in [
        "contact",
        "mailto:",
        "private@example.test",
        "Agreed",
        "externalAccountBinding",
        "Replay-Nonce",
    ] {
        assert!(!text.contains(forbidden));
    }
    let decoded = AccountRecord::decode(
        bytes.as_bytes(),
        version,
        observed.value.reference().reference(),
        routes,
        limits,
    )
    .unwrap();
    assert_eq!(decoded.observed_at(), observed.value.observed_at());
    assert_eq!(decoded.reference().url().as_str(), KID);
    assert_eq!(
        decoded.orders().unwrap().as_str(),
        "https://ca.example/orders"
    );
    assert_eq!(decoded.status(), "valid");
    assert_eq!(h.log.count(Write), 2);
}

// Design §§6.2 and 10.1. A restarted client has no account in memory. Carry the
// protected comparison into the first lookup even if the body is never usable.
#[test]
fn restored_locations_constrain_the_first_lookup_head() {
    use crate::{AttemptId, ProvisionalAccountLocation};

    let limits = Limits::new(SECOND, OPERATION).unwrap();
    let url = Target::parse(KID, &limits).unwrap();
    for active in [true, false] {
        let role = if active {
            AccountRole::Active(url.clone())
        } else {
            AccountRole::Pending
        };
        let h = setup(
            Log {
                external_role: Some(Ok(role)),
                ..Log::default()
            },
            vec![
                Reply::head(200, Some("AA")),
                Reply {
                    extra: &[("Location", b"/different")],
                    bytes: b"{",
                    ..Reply::success("AA", None)
                },
            ],
        );
        let correlation = CorrelationToken::new(CORRELATION).unwrap();
        let original = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
        let comparison = ProvisionalAccountLocation::restore(
            &h.client.routing,
            &h.claim,
            OperationId::new([71; 16]).unwrap(),
            super::journal_id(),
            AttemptId::new([72; 16]).unwrap(),
            KID,
            &limits,
        )
        .unwrap();
        let identity = if active {
            original
        } else {
            original.with_provisional(&comparison)
        };
        let one = op(&h, &correlation, 1);
        let failed = drive(h.client.lookup_account(&one, &identity)).unwrap_err();
        assert_eq!(failed.kind, FailureKind::BindingMismatch);
        assert_eq!(failed.stage, Stage::Headers);
        assert!(failed.evidence.provisional_account.is_some());
        assert_eq!(h.log.count(Body), 0);
        let fresh = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
        let denied = drive(h.client.lookup_account(&op(&h, &correlation, 2), &fresh)).unwrap_err();
        assert_eq!(denied.kind, FailureKind::BindingMismatch);
        assert!(denied.evidence.attempts.is_empty());
        assert_eq!(h.log.count(Write), 1);
    }
}

// Design §§6.2 and 10.1. Inconsistent protected evidence needs no key or remote check.
#[test]
fn an_inventory_disagreement_with_a_restored_location_precedes_key_access() {
    use crate::{AttemptId, ProvisionalAccountLocation};

    let limits = Limits::new(SECOND, OPERATION).unwrap();
    let url = Target::parse(KID, &limits).unwrap();
    let h = setup(
        Log {
            external_role: Some(Ok(AccountRole::Active(url))),
            ..Log::default()
        },
        vec![],
    );
    let value = ProvisionalAccountLocation::restore(
        &h.client.routing,
        &h.claim,
        OperationId::new([71; 16]).unwrap(),
        super::journal_id(),
        AttemptId::new([72; 16]).unwrap(),
        "https://ca.example/different",
        &limits,
    )
    .unwrap();
    let tag = CorrelationToken::new(CORRELATION).unwrap();
    for step in [1, 2] {
        let identity = AccountIdentity::new(&h.directory, &h.key, &h.registry, &h.claim);
        let identity = if step == 1 {
            identity.with_provisional(&value)
        } else {
            identity
        };
        let failure = drive(h.client.lookup_account(&op(&h, &tag, step), &identity)).unwrap_err();
        assert_eq!(failure.kind, FailureKind::BindingMismatch);
        assert!(failure.evidence.attempts.is_empty());
    }
    assert_eq!(h.log.public.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(h.log.count(Sign), 0);
    assert_eq!(h.log.count(Debit), 0);
}
