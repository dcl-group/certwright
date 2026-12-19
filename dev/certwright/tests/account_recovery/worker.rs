//! An ordinary application process. Only this module requests ACME operations.

use std::env;

use certwright::{
    Account, AccountIdentity, AccountLookup, AccountOrigin, AccountRecord, AccountReference,
    AccountRole, AccountSnapshot, AccountStatus, AttemptSummary, Certainty, ContactDiscrepancy,
    ContactUpdate, Contacts, DirectorySnapshot, Evidence, ExternalAssociation, FailureKind,
    ListingCapability, Method, PendingAccount, PinId, ProvisionalAccountLocation, Purpose,
    RecordId, RecordVersion, Registration, Registry, ReleaseKind, Stage, TermsConsent, Unconfirmed,
};
use tokio::runtime::Builder;

use super::{
    CHILD, Call, Fact, Run,
    adapters::{Host, Inventory},
    journal_id, peer,
    pipe::{self, Role},
};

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
}

fn version() -> RecordVersion {
    // One protected record with one committed revision throughout this fixture.
    RecordVersion::new(RecordId::new([6; 16]).unwrap(), 1)
}

fn restore(client: &Host<'_>, inventory: &Inventory) -> Unconfirmed {
    assert_eq!(inventory.initial, Role::Active);
    let trusted = AccountReference::from_trusted(
        &inventory.routing,
        &inventory.claim,
        &inventory.account,
        client.limits(),
    )
    .unwrap();
    let saved = AccountRecord::decode(
        &inventory.record,
        version(),
        &trusted,
        &inventory.routing,
        client.limits(),
    )
    .unwrap();
    assert_eq!(saved.version(), version());
    assert!(saved.status().eq("valid"));
    assert!(saved.observed_at() < inventory.at);
    assert!(
        saved
            .orders()
            .unwrap()
            .as_str()
            .eq(&format!("{}{}", inventory.origin, peer::ORDERS))
    );
    let local = client
        .resume_account(
            &inventory.op(client, Call::Resume),
            inventory,
            saved.reference(),
        )
        .unwrap();
    assert_eq!(local.evidence.operation, Call::Resume.operation());
    assert!(local.evidence.attempts.is_empty() && local.evidence.journal.is_none());
    assert!(client.cached_directory().unwrap().is_none());
    local.value
}

async fn work(inventory: &Inventory, run: Run) {
    let client = inventory.client();
    let saved = (run == Run::Read).then(|| restore(&client, inventory));
    let discover = inventory.op(&client, run.directory());
    let result = client
        .directory(&discover, inventory.scope.directory())
        .await
        .unwrap();
    let [get] = result.evidence.attempts.as_slice() else {
        panic!("expected only discovery")
    };
    assert_eq!(get.id, run.directory().primary().id());
    assert!(get.headers_recorded && get.settled && get.handed_off());
    assert_eq!(get.effect, Certainty::NotApplicable);
    let directory = result.value;
    if let Some(saved) = saved {
        let identity = AccountIdentity::new(&directory, inventory, inventory, &inventory.claim);
        let account = Account::new(&identity, &saved);
        let reply = client
            .read_account(&inventory.op(&client, Call::Read), &account)
            .await
            .unwrap();
        signed(
            &reply.evidence,
            Call::Read,
            Some(200),
            Certainty::NotApplicable,
        );
        snapshot(inventory, &reply.value, AccountOrigin::Read);
        let contacts = reply.value.contacts().unwrap();
        assert!(contacts.as_slice().eq(&[peer::CONTACT]));
        assert!(!format!("{contacts:?}").contains(peer::CONTACT));
        pipe::commit(Fact::Refreshed);
    } else if matches!(run, Run::Lookup | Run::Miss | Run::Conflict) {
        lookup(&client, inventory, &directory, run).await;
    } else {
        register(&client, inventory, &directory, run).await;
        // The parent kills this process while it is waiting for its reply. A returned
        // account is still uncommitted unless the caller sent the distinct confirmation.
        pipe::commit(Fact::Cut);
    }
}

fn registration(inventory: &Inventory, directory: &DirectorySnapshot) -> Registration {
    // RFC 8555 §7.3. The approval is for this exact, pre-reviewed local fixture.
    let reviewed = format!("{}{}", inventory.origin, peer::TERMS);
    let consent = TermsConsent::approve(directory, &reviewed, Some("one")).unwrap();
    Registration::new().with_consent(consent)
}

async fn register(
    client: &Host<'_>,
    inventory: &Inventory,
    directory: &DirectorySnapshot,
    run: Run,
) {
    let identity = AccountIdentity::new(directory, inventory, inventory, &inventory.claim);
    let pending = PendingAccount::new(&identity);
    let op = inventory.op(client, Call::Register);
    let result = client
        .register_account(&op, &pending, registration(inventory, directory))
        .await;
    if matches!(run, Run::Queued | Run::Truncated) {
        let failure = result.unwrap_err();
        assert_eq!(failure.effect, Certainty::Unknown);
        assert!(matches!(
            failure.kind,
            FailureKind::Transport | FailureKind::InvalidResponse
        ));
        let truncated = run == Run::Truncated;
        assert_eq!(
            failure.stage,
            if truncated {
                Stage::Headers
            } else {
                Stage::PossibleWrite
            }
        );
        let primary = signed(
            &failure.evidence,
            Call::Register,
            truncated.then_some(201),
            Certainty::Unknown,
        );
        assert!(primary.body_bytes.is_none());
        assert_eq!(primary.pin.as_ref().unwrap().released, None);
        let location = failure.evidence.provisional_account.as_ref();
        assert_eq!(location.is_some(), truncated);
        if let Some(location) = location {
            assert_eq!(location.claim(), &inventory.claim);
            assert_eq!(location.journal(), journal_id());
            assert_eq!(location.operation(), op.operation);
            assert_eq!(location.attempt(), primary.id);
            assert!(location.as_str().eq(inventory.account.as_str()));
        }
        return;
    }
    let reply = result.unwrap();
    let primary = signed(
        &reply.evidence,
        Call::Register,
        Some(201),
        Certainty::Confirmed,
    );
    assert_eq!(
        primary.pin.as_ref().unwrap().released,
        Some(ReleaseKind::Settled)
    );
    snapshot(inventory, &reply.value, AccountOrigin::Created);
    if run == Run::Uncommitted {
        return;
    }
    assert_eq!(run, Run::Update);
    commit(client, inventory, Call::Register, &reply.value);
    let account = Account::new(&identity, reply.value.usable().unwrap());
    let contacts = Contacts::new(&[peer::CONTACT], client.limits()).unwrap();
    let update = ContactUpdate::replace(contacts).unwrap();
    let reply = client
        .update_contacts(&inventory.op(client, Call::Update), &account, update)
        .await
        .unwrap();
    signed(&reply.evidence, Call::Update, Some(200), Certainty::Unknown);
    snapshot(
        inventory,
        &reply.value,
        AccountOrigin::UpdateUnconfirmed(ContactDiscrepancy::Missing),
    );
    assert!(reply.value.contacts().is_none());
}

async fn refuse_replay(
    client: &Host<'_>,
    inventory: &Inventory,
    directory: &DirectorySnapshot,
    run: Run,
) {
    // Supply otherwise valid inputs and a fresh approval even for the new ID. Only the
    // supervisor's retained enrollment fence can refuse both before another allocation.
    let identity = AccountIdentity::new(directory, inventory, inventory, &inventory.claim);
    let pending = PendingAccount::new(&identity);
    for call in run.probes() {
        let failure = client
            .register_account(
                &inventory.op(client, call),
                &pending,
                registration(inventory, directory),
            )
            .await
            .unwrap_err();
        assert_eq!(failure.kind, FailureKind::PolicyDenied);
        assert_eq!(failure.effect, Certainty::Unsent);
        assert_eq!(failure.stage, Stage::Local);
        assert!(failure.evidence.attempts.is_empty());
    }
}

async fn lookup(client: &Host<'_>, inventory: &Inventory, directory: &DirectorySnapshot, run: Run) {
    assert_eq!(
        inventory
            .account_role(&inventory.scope, &inventory.claim)
            .await
            .unwrap(),
        AccountRole::Pending
    );
    let call = if run == Run::Miss {
        Call::EarlyLookup
    } else {
        refuse_replay(client, inventory, directory, run).await;
        Call::Lookup
    };
    let identity = AccountIdentity::new(directory, inventory, inventory, &inventory.claim);
    // An observed 201 location has exactly one use here. No account read is authorized.
    let retained;
    let identity = if inventory.initial == Role::Located {
        retained = ProvisionalAccountLocation::restore(
            &inventory.routing,
            &inventory.claim,
            Call::Register.operation(),
            journal_id(),
            Call::Register.primary().id(),
            inventory.account.as_str(),
            client.limits(),
        )
        .unwrap();
        identity.with_provisional(&retained)
    } else {
        identity
    };
    let result = client
        .lookup_account(&inventory.op(client, call), &identity)
        .await;
    if run == Run::Conflict {
        let failure = result.unwrap_err();
        assert_eq!(failure.kind, FailureKind::BindingMismatch);
        assert_eq!(failure.stage, Stage::Headers);
        assert_eq!(failure.effect, Certainty::NotApplicable);
        let row = signed(&failure.evidence, call, Some(200), Certainty::NotApplicable);
        assert!(row.body_bytes.is_none());
        assert!(failure.evidence.provisional_account.is_some());
        pipe::commit(Fact::Conflict);
        return;
    }
    let reply = result.unwrap();
    match (run, reply.value) {
        (Run::Miss, AccountLookup::Absent) => {
            // RFC 8555 §7.3.1. Absence describes this instant only.
            let primary = signed(&reply.evidence, call, Some(400), Certainty::NotApplicable);
            let problem = primary.problem.as_deref().unwrap();
            assert!(problem.problem_type().eq(peer::ABSENT));
            assert_eq!(problem.status(), Some(400));
            assert_eq!(
                inventory
                    .account_role(&inventory.scope, &inventory.claim)
                    .await
                    .unwrap(),
                AccountRole::Pending
            );
            pipe::commit(Fact::Absent);
            refuse_replay(client, inventory, directory, run).await;
        }
        (Run::Lookup, AccountLookup::Found(account)) => {
            signed(&reply.evidence, call, Some(200), Certainty::NotApplicable);
            snapshot(inventory, &account, AccountOrigin::Lookup);
            commit(client, inventory, call, &account);
        }
        _ => panic!("unexpected lookup result"),
    }
}

fn snapshot(inventory: &Inventory, account: &AccountSnapshot, origin: AccountOrigin) {
    assert_eq!(account.origin(), origin);
    assert_eq!(account.status(), &AccountStatus::Valid);
    assert_eq!(account.observed_at(), inventory.at);
    assert!(account.usable().is_some());
    let binding = account.reference().reference();
    assert_eq!(binding.scope(), &inventory.scope);
    assert_eq!(binding.claim(), &inventory.claim);
    assert_eq!(binding.url(), &inventory.account);
    assert_eq!(binding.association(), ExternalAssociation::Unproven);
    let ListingCapability::Available(listing) = account.listing() else {
        panic!("missing listing")
    };
    assert!(
        listing
            .as_str()
            .eq(&format!("{}{}", inventory.origin, peer::ORDERS))
    );
}

fn commit(client: &Host<'_>, inventory: &Inventory, call: Call, account: &AccountSnapshot) {
    let record = account
        .record(version(), &inventory.routing, client.limits())
        .unwrap();
    inventory.confirm(
        call,
        account.reference().reference().url(),
        record.encode().unwrap().as_bytes(),
    );
}

fn signed(
    evidence: &Evidence,
    call: Call,
    status: Option<u16>,
    effect: Certainty,
) -> &AttemptSummary {
    assert_eq!(evidence.operation, call.operation());
    assert_eq!(evidence.journal, Some(journal_id()));
    let diagnostic = format!("{evidence:?}");
    for private in [
        peer::ENROLL,
        peer::ACCOUNT,
        peer::DIFFERENT,
        peer::ABSENT,
        peer::CONTACT,
        "account-interruption",
    ] {
        assert!(
            !diagnostic.contains(private),
            "private evidence in diagnostics"
        );
    }
    let [primary, child] = evidence.attempts.as_slice() else {
        panic!("expected POST and nonce HEAD")
    };
    assert_eq!(evidence.decisive_attempt().unwrap().id, primary.id);
    assert_eq!(primary.id, call.primary().id());
    assert_eq!(child.id, call.nonce().id());
    assert_eq!(child.stage, Stage::Validated);
    assert_eq!(child.parent, Some(primary.id));
    assert!(child.pin.is_none() && child.problem.is_none() && child.headers_recorded);
    assert_eq!(
        (child.method, child.purpose),
        (Method::Head, Purpose::NewNonce)
    );
    assert_eq!(
        (child.status, child.effect, child.body_bytes),
        (Some(200), Certainty::NotApplicable, Some(0))
    );
    for row in [primary, child] {
        assert!(row.dispatched() && row.handed_off() && row.settled);
        assert!(row.retry_of.is_none() && row.rejection.is_none());
    }
    assert!(primary.parent.is_none());
    assert_eq!(primary.method, Method::Post);
    assert_eq!(primary.purpose, call.primary().route().1);
    assert_eq!(primary.effect, effect);
    assert_eq!(primary.status, status);
    assert_eq!(primary.headers_recorded, status.is_some());
    assert_eq!(primary.pin.is_some(), call == Call::Register);
    if let Some(pin) = &primary.pin {
        assert_eq!(pin.id, Some(PinId::new([5; 16]).unwrap()));
    }
    primary
}
