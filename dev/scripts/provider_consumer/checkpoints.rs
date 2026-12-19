//! Design §10.1. Model protected rows in memory for this one volatile session.
//! A persistent caller authenticates the complete snapshot and guards against rollback.

use std::{error::Error, time::SystemTime};

use certwright::{
    AccountRecord, AuthorizationRecord, AuthorizationSnapshot, CertificateRecord, CertificateRef,
    ChallengeRecord, ChallengeRef, CollectionBudget, CollectionCharge, CollectionDebit,
    CollectionDispatch, CollectionOperation, CollectionRecord, CollectionSnapshot, Digest, Formats,
    IdError, ListCursorRecord, ListedCandidate, ListingBudget, ObservationId, Observed,
    OperationContext, OrderObservation, OrderPage, OrderRecord, Primary, PrimaryArtifact, Receipt,
    RecordId, RecordVersion, ResumeError, Target,
};

use super::{Caller, replies};

fn version(tag: u8, revision: u64) -> Result<RecordVersion, IdError> {
    Ok(RecordVersion::new(RecordId::new([tag; 16])?, revision))
}

pub(super) fn order(
    caller: &Caller,
    account: &AccountRecord,
    observation: &OrderObservation,
) -> Result<OrderRecord, Box<dyn Error>> {
    let routes = &caller.routing;
    let limits = caller.client.limits();
    let id = version(41, observation.revision())?;
    let record = OrderRecord::from_observation(id, account, observation, routes, limits)?;
    let bytes = record.encode()?;
    let saved = OrderRecord::decode(
        bytes.as_bytes(),
        id,
        account,
        observation.reference(),
        routes,
        limits,
    )?;
    assert_eq!(saved.parent(), account.version());
    assert_eq!(saved.observed_at(), observation.observed_at());
    assert_eq!(saved.reference().details(), Some(observation.details()));
    // Keep the in-memory attempt association for subsequent child projections.
    Ok(record)
}

// RFC 8555 §§7.1.4, 7.1.5 and 8.4. The later authorization has the same URL
// and wildcard name, but it did not supply the selected challenge.
pub(super) fn validation(
    caller: &Caller,
    order: &OrderRecord,
    pending: &AuthorizationSnapshot,
    validated: &ChallengeRef,
    confirmed: &AuthorizationSnapshot,
) -> Result<(), Box<dyn Error>> {
    let routes = &caller.routing;
    let limits = caller.client.limits();
    let original =
        AuthorizationRecord::from_snapshot(version(42, 1)?, order, pending, routes, limits)?;
    let later =
        AuthorizationRecord::from_snapshot(version(42, 2)?, order, confirmed, routes, limits)?;
    assert_eq!(original.parent(), order.version());
    assert!(original.wildcard() && original.name() == later.name());
    assert_eq!(original.url(), later.url());
    assert!(original.status() == "pending" && later.status() == "valid");
    let id = version(43, 1)?;
    let project = |parent| ChallengeRecord::from_reference(id, parent, validated, routes, limits);
    assert!(matches!(project(&later), Err(ResumeError::BindingMismatch)));
    let bytes = project(&original)?.encode()?;
    assert!(!str::from_utf8(bytes.as_bytes())?.contains("\"token\""));
    let restored = AuthorizationRecord::decode(
        original.encode()?.as_bytes(),
        version(42, 1)?,
        order,
        pending.observation().url(),
        pending.observation().name(),
        routes,
        limits,
    )?;
    let read = |parent| {
        ChallengeRecord::decode(
            bytes.as_bytes(),
            id,
            parent,
            validated.url(),
            routes,
            limits,
        )
    };
    assert!(matches!(read(&later), Err(ResumeError::VersionMismatch)));
    let saved = read(&restored)?;
    assert_eq!(saved.parent(), original.version());
    assert_eq!(saved.observed_at(), validated.observed_at());
    assert!(saved.challenge_type() == "dns-01" && saved.status() == "valid");
    Ok(())
}

pub(super) fn certificate(
    caller: &Caller,
    order: &OrderRecord,
    reference: &CertificateRef,
    issuance: RecordId,
) -> Result<CertificateRecord, Box<dyn Error>> {
    let routes = &caller.routing;
    let limits = caller.client.limits();
    let id = version(44, 1)?;
    let record = CertificateRecord::from_reference(id, order, reference, issuance, routes, limits)?;
    let bytes = record.encode()?;
    let saved = CertificateRecord::decode(
        bytes.as_bytes(),
        id,
        order,
        reference.url(),
        issuance,
        routes,
        limits,
    )?;
    assert_eq!(saved.parent(), order.version());
    assert_eq!(saved.observed_at(), order.observed_at());
    assert_eq!(saved.formats(), &[replies::PEM]);
    Ok(saved)
}

// RFC 8555 §7.1.2.1 and design §10.4. Retain the protected candidate URL outside JSON.
pub(super) fn candidate(
    caller: &Caller,
    account: &AccountRecord,
    budget: &ListingBudget,
    observed: Observed<OrderPage>,
) -> Result<ListedCandidate, Box<dyn Error>> {
    let routes = &caller.routing;
    let limits = caller.client.limits();
    let crypto = caller.client.crypto();
    let page = &observed.value;
    let [listed] = page.candidates() else {
        return Err("unexpected candidate count".into());
    };
    assert_eq!(
        Some(page.observed_by().journal()),
        observed.evidence.journal
    );
    assert_eq!(
        Some(page.observed_by().attempt()),
        observed.evidence.decisive
    );
    let cursor = page.cursor();
    assert!(cursor.next().is_none() && !cursor.incomplete());
    assert_eq!((cursor.pages_left(), cursor.candidates_left()), (0, 0));
    assert_eq!(cursor.candidates(), &[listed.digest()]);
    let url = listed.url().clone();
    let id = RecordVersion::new(budget.search(), 1);
    let bytes = ListCursorRecord::new(id, account, page, routes, limits)?.encode()?;
    assert!(!str::from_utf8(bytes.as_bytes())?.contains(url.as_str()));
    let read = |revision| {
        ListCursorRecord::decode(
            bytes.as_bytes(),
            revision,
            account,
            budget,
            routes,
            limits,
            crypto,
        )
    };
    assert!(matches!(
        read(RecordVersion::new(budget.search(), 2)),
        Err(ResumeError::VersionMismatch)
    ));
    let saved = read(id)?;
    assert_eq!(saved.parent(), account.version());
    assert_eq!(saved.observed_at(), page.observed_at());
    assert_eq!(saved.cursor().pages(), cursor.pages());
    assert_eq!(saved.cursor().candidates(), cursor.candidates());
    assert_eq!(saved.cursor().budget(), budget);
    assert!(saved.encode()?.as_bytes() == bytes.as_bytes());
    drop(observed);
    // The unescaped spelling is routable but absent from this search.
    let other = Target::parse("https://127.0.0.1/prior/2", limits)?;
    assert!(matches!(
        saved.candidate(&other, routes, limits, crypto),
        Err(ResumeError::BindingMismatch)
    ));
    let hit = saved.candidate(&url, routes, limits, crypto)?;
    assert_eq!(hit.url(), &url);
    assert_eq!(hit.source().candidates(), &[hit.digest()]);
    Ok(hit)
}

// Design §§8.3 and 10.1. Join the observed dispatch with a separate synthetic ledger
// expectation. The transcript reserves and spends the entire grant in one POST.
pub(super) fn collection(
    caller: &Caller,
    certificate: &CertificateRecord,
    budget: CollectionBudget,
    op: &OperationContext<'_>,
    observed: &Observed<Primary>,
) -> Result<CollectionRecord, Box<dyn Error>> {
    let crypto = caller.client.crypto();
    let primary = &observed.value;
    let evidence = &observed.evidence;
    let journal = evidence.journal.ok_or("missing fetch journal")?;
    let [attempt] = evidence.attempts.as_slice() else {
        return Err("unexpected collection dispatch count".into());
    };
    let Some(Receipt::Headers(head)) = &attempt.metadata else {
        return Err("missing fetch headers".into());
    };
    assert_eq!(evidence.operation, op.operation);
    let body = version(45, 1)?;
    let row = version(46, 1)?;
    let (artifact, receipt) =
        PrimaryArtifact::from_primary(row, certificate, body, primary, crypto)?;
    assert_eq!(receipt.artifact, row);
    assert_eq!(Some(receipt.status), attempt.status);
    assert_eq!(receipt.observed_at, head.observed_at());
    assert_eq!(receipt.media_type, head.info().media_type());
    assert_eq!(receipt.digest, primary.digest());
    let dispatch = CollectionDispatch {
        id: ObservationId::new(journal, attempt.id),
        operation: evidence.operation,
        attempt_limit: op.attempt_limit,
        account: primary.order().intent().account(),
        certificate: certificate.version(),
        collection: budget.collection(),
        method: attempt.method,
        purpose: attempt.purpose,
        target: head.target(),
        reserved: attempt.body_grant.ok_or("missing reservation")?,
        charge: CollectionCharge::Settled(attempt.body_bytes.ok_or("missing body charge")?),
        primary: Some(receipt),
    };
    let debit = CollectionDebit {
        attempt: primary.observed_by().attempt(),
        collection: budget.collection(),
        target: Digest::new(*include_bytes!("inputs/target-digest")),
        reserved: budget.byte_limit(),
        charge: CollectionCharge::Settled(replies::CHAIN.len()),
    };
    let snapshot = CollectionSnapshot {
        budget,
        formats: Formats::PemChain,
        ledger: version(47, 2)?,
        journal,
        nonce: None,
        attempts: &[dispatch],
        debits: &[debit],
        artifact: Some(artifact),
        body: Some((body, primary.pem())),
    };
    let saved = restore(caller, certificate, &snapshot, head.observed_at())?;
    check_history(caller, certificate, &snapshot, &saved, op)?;
    assert_eq!(saved.budget(), &budget);
    assert_eq!(saved.ledger(), snapshot.ledger);
    assert_eq!(saved.target(), Some(debit.target));
    assert_eq!(saved.attempts_used(), budget.attempt_limit());
    assert_eq!(saved.spent_bytes(), budget.byte_limit());
    assert_eq!((saved.reserved_bytes(), saved.outstanding()), (0, 0));
    let history = saved.primary().ok_or("missing historical primary")?;
    assert_eq!(history.artifact().version, row);
    assert_eq!(history.artifact().certificate, certificate.version());
    assert_eq!(history.artifact().size, replies::CHAIN.len());
    assert_eq!(history.artifact().media_type, replies::PEM);
    assert_eq!(history.artifact().fetch, primary.observed_by());
    assert_eq!(history.artifact().digest, primary.digest());
    assert_eq!(history.artifact().body, body);
    assert!(history.artifact().acceptance.is_none());
    assert!(history.certificates().eq(primary.certificates()));
    Ok(saved)
}

fn restore(
    caller: &Caller,
    certificate: &CertificateRecord,
    snapshot: &CollectionSnapshot<'_>,
    at: SystemTime,
) -> Result<CollectionRecord, Box<dyn Error>> {
    let routes = &caller.routing;
    let limits = caller.client.limits();
    let crypto = caller.client.crypto();
    let id = RecordVersion::new(snapshot.budget.collection(), 1);
    let record = CollectionRecord::new(id, certificate, snapshot, at, routes, limits, crypto)?;
    let bytes = record.encode()?;
    let read = |rows: &CollectionSnapshot<'_>| {
        CollectionRecord::decode(
            bytes.as_bytes(),
            id,
            certificate,
            rows,
            routes,
            limits,
            crypto,
        )
    };
    assert!(matches!(
        read(&CollectionSnapshot {
            ledger: version(47, 1)?,
            ..*snapshot
        }),
        Err(ResumeError::VersionMismatch)
    ));
    // The local compatibility profile is never a portable ordinary collection (§8.1).
    assert!(matches!(
        read(&CollectionSnapshot {
            formats: Formats::LocalPebble,
            ..*snapshot
        }),
        Err(ResumeError::Unsupported)
    ));
    let [debit] = snapshot.debits else {
        return Err("unexpected ledger length".into());
    };
    for charge in [CollectionCharge::Reserved, CollectionCharge::Forfeited] {
        assert!(matches!(
            read(&CollectionSnapshot {
                debits: &[CollectionDebit { charge, ..*debit }],
                ..*snapshot
            }),
            Err(ResumeError::BindingMismatch)
        ));
    }
    // RFC 7468 §3. A different valid line ending is still a different immutable blob.
    let (body, pem) = snapshot.body.ok_or("missing primary body")?;
    let mut changed = pem.to_vec();
    *changed.last_mut().ok_or("empty primary")? = b'\r';
    assert!(matches!(
        read(&CollectionSnapshot {
            body: Some((body, &changed)),
            ..*snapshot
        }),
        Err(ResumeError::BindingMismatch)
    ));
    let saved = read(snapshot)?;
    assert_eq!(saved.parent(), certificate.version());
    assert_eq!(saved.observed_at(), at);
    assert!(saved.encode()?.as_bytes() == bytes.as_bytes());
    Ok(saved)
}

// Design §10.1. Supply the actual approved operation separately from both ledger tables.
fn check_history(
    caller: &Caller,
    certificate: &CertificateRecord,
    snapshot: &CollectionSnapshot<'_>,
    original: &CollectionRecord,
    op: &OperationContext<'_>,
) -> Result<(), Box<dyn Error>> {
    let history = [CollectionOperation {
        operation: op.operation,
        attempt_limit: op.attempt_limit,
        certificate,
        nonce: None,
    }];
    let routes = &caller.routing;
    let limits = caller.client.limits();
    let crypto = caller.client.crypto();
    let version = original.version();
    let projected = CollectionRecord::new_with_history(
        version,
        certificate,
        snapshot,
        &history,
        original.observed_at(),
        routes,
        limits,
        crypto,
    )?;
    let encoded = projected.encode()?;
    assert!(encoded.as_bytes() == original.encode()?.as_bytes());
    let decode = |rows: &[CollectionOperation<'_>]| {
        CollectionRecord::decode_with_history(
            encoded.as_bytes(),
            version,
            certificate,
            snapshot,
            rows,
            routes,
            limits,
            crypto,
        )
    };
    let restored = decode(&history)?;
    assert_eq!(restored.attempts_used(), original.attempts_used());
    assert_eq!(restored.spent_bytes(), original.spent_bytes());
    assert!(matches!(decode(&[]), Err(ResumeError::BindingMismatch)));
    let changed = [CollectionOperation {
        attempt_limit: 0,
        ..history[0]
    }];
    assert!(matches!(decode(&changed), Err(ResumeError::LimitExceeded)));
    Ok(())
}
