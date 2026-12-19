//! Public, one-operation-at-a-time issuance with the same volatile journal as the account.

use std::{
    error::Error,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certwright::{
    Account, AccountKey, AccountRecord, AuthorizationSnapshot, AuthorizationStatus, AwsLcSigner,
    Certainty, ChallengeStatus, CheckedCsr, CollectionBudget, Digest, DirectorySnapshot,
    Dns01Material, DnsApproval, DnsNames, FailureKind, Formats, IsolatedRegistry, KeyFingerprint,
    ListingBudget, MediaType, OperationId, OrderInput, OrderOrigin, OrderRecord, OrderSnapshot,
    OrderStatus, Purpose, RecordId,
};

use super::{Caller, accepted, accepted_observation, checkpoints, denied, replies};

type Active<'a> = Account<'a, AwsLcSigner, IsolatedRegistry>;

fn budget_expiry() -> Result<SystemTime, &'static str> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(60))
        .ok_or("unrepresentable budget expiry")
}

// RFC 8555 §§7.5.1 and 8.4. Simulate a DNS operator reporting a particular published value.
fn propagation(
    caller: &Caller,
    key: &AccountKey,
    order: &OrderSnapshot,
    authorization: &AuthorizationSnapshot,
) -> Result<(Dns01Material, DnsApproval), Box<dyn Error>> {
    let client = &caller.client;
    let other = AccountKey::from_spki_der(include_bytes!("inputs/account"), client.crypto())?;
    assert!(matches!(
        client.dns01(&caller.op(23)?, &other, order, authorization),
        Err(f) if f.kind == FailureKind::BindingMismatch && f.evidence.attempts.is_empty()
    ));

    let derive = |id| -> Result<Dns01Material, Box<dyn Error>> {
        let local = client.dns01(&caller.op(id)?, key, order, authorization)?;
        assert!(local.evidence.attempts.is_empty());
        Ok(local.value)
    };
    let published = derive(24)?;
    let owner = published.owner();
    if owner != "_acme-challenge.example.org" {
        return Err("unexpected DNS-01 owner".into());
    }
    assert!(
        published.value().len() == 43
            && published
                .value()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    );
    assert!(matches!(
        derive(25)?.approve(owner, "another-value-at-the-same-owner"),
        Err(FailureKind::BindingMismatch)
    ));
    let checked = derive(26)?;
    assert_eq!(
        checked
            .challenge()
            .authorization_observation()
            .observed_by(),
        authorization.observation().observed_by()
    );
    let proof = checked.approve(owner, published.value())?;
    Ok((published, proof))
}

async fn authorize(
    caller: &Caller,
    account: &Active<'_>,
    key: &AccountKey,
    order: &OrderSnapshot,
    parent: &OrderRecord,
) -> Result<(), Box<dyn Error>> {
    let client = &caller.client;
    let [apex, wildcard] = order.authorizations() else {
        return Err("unexpected authorization inventory".into());
    };
    let reused = accepted(
        client
            .read_authorization(&caller.op(21)?, account, apex)
            .await,
        Purpose::ReadAuthorization,
        Certainty::NotApplicable,
    )?;
    assert_eq!(reused.status(), &AuthorizationStatus::Valid);
    assert!(
        reused
            .observation()
            .expires()
            .is_some_and(|end| end > UNIX_EPOCH)
    );
    assert!(!reused.observation().name().is_wildcard() && reused.challenge().is_none());
    let pending = accepted(
        client
            .read_authorization(&caller.op(22)?, account, wildcard)
            .await,
        Purpose::ReadAuthorization,
        Certainty::NotApplicable,
    )?;
    assert_eq!(pending.status(), &AuthorizationStatus::Pending);
    assert!(pending.observation().name().is_wildcard());
    assert_eq!(
        pending.observation().creation(),
        order.reference().intent().creation()
    );
    let (published, proof) = propagation(caller, key, order, &pending)?;
    let submitted = accepted(
        client.acknowledge(&caller.op(27)?, account, proof).await,
        Purpose::Acknowledge,
        Certainty::Confirmed,
    )?;
    assert_eq!(submitted.status(), &ChallengeStatus::Processing);
    assert!(matches!(
        client.dns01(&caller.op(28)?, key, order, &pending),
        Err(f) if f.kind == FailureKind::BindingMismatch && f.evidence.attempts.is_empty()
    ));
    let validated = accepted(
        client
            .read_challenge(&caller.op(29)?, account, submitted.reference())
            .await,
        Purpose::ReadChallenge,
        Certainty::NotApplicable,
    )?;
    assert_eq!(validated.status(), &ChallengeStatus::Valid);
    assert_eq!(
        validated.observation().authorization(),
        pending.observation().observed_by()
    );
    let confirmed = accepted(
        client
            .read_authorization(&caller.op(30)?, account, wildcard)
            .await,
        Purpose::ReadAuthorization,
        Certainty::NotApplicable,
    )?;
    assert_eq!(confirmed.status(), &AuthorizationStatus::Valid);
    assert!(
        confirmed
            .observation()
            .expires()
            .is_some_and(|end| end > UNIX_EPOCH)
    );
    assert!(confirmed.challenge().is_none());
    // Keep the protected publication through both reads. No separate TXT copy is needed.
    assert_eq!(published.challenge().url(), validated.reference().url());
    checkpoints::validation(caller, parent, &pending, validated.reference(), &confirmed)
}

// RFC 2986 §4, RFC 5758 §3.2 and RFC 3279 §2.2.3. Syntax-only negative control:
// two common names, the account's public SPKI and inert signature integers. The account
// key never signs a CSR. The checked syntax must reach the key exclusion check locally.
fn conflicting_request(key: &AccountKey) -> Vec<u8> {
    let header = b"\x30\x81\xaa\x30\x81\x90\x02\x01\x00\x30\x2e\
        \x31\x14\x30\x12\x06\x03\x55\x04\x03\x0c\x0bexample.org\
        \x31\x16\x30\x14\x06\x03\x55\x04\x03\x0c\x0d*.example.org";
    let trailer = b"\xa0\x00\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\
        \x03\x09\x00\x30\x06\x02\x01\x01\x02\x01\x01";
    [header.as_slice(), key.public_key().spki_der(), trailer].concat()
}

async fn finalize(
    caller: &Caller,
    account: &Active<'_>,
    key: &AccountKey,
    order: &OrderSnapshot,
) -> Result<OrderSnapshot, Box<dyn Error>> {
    let client = &caller.client;
    let ready = order.ready().ok_or("missing ready authority")?;
    let collision = conflicting_request(key);
    denied(
        client
            .finalize_csr(&caller.op(32)?, account, &ready, &collision)
            .await,
        FailureKind::KeyConflict,
    );
    // RFC 8555 §§7.4 and 11.1. The separately signed P-384 request comes from flow.json.
    // Its signature and matching issued leaf are checked independently by docs/vectors/der.mjs.
    let csr = CheckedCsr::from_der(
        include_bytes!("inputs/csr"),
        order.identifiers(),
        client.crypto(),
        client.limits(),
    )?;
    assert!(csr.public_key().spki_der() == include_bytes!("inputs/leaf"));
    assert_eq!(
        csr.digest(),
        Digest::new(*include_bytes!("inputs/csr-digest"))
    );
    assert_eq!(
        csr.fingerprint(),
        KeyFingerprint::from_v1(*include_bytes!("inputs/leaf-digest"))
    );
    assert_ne!(csr.fingerprint(), caller.claim.fingerprint());
    let processing = accepted(
        client
            .finalize_csr(&caller.op(33)?, account, &ready, csr.der())
            .await,
        Purpose::Finalize,
        Certainty::Confirmed,
    )?;
    assert_eq!(processing.observation().origin(), OrderOrigin::Finalized);
    assert_eq!(processing.status(), &OrderStatus::Processing);
    assert!(processing.certificate().is_none() && order.ready().is_none());
    let issued = accepted(
        client
            .read_order(&caller.op(34)?, account, processing.reference())
            .await,
        Purpose::ReadOrder,
        Certainty::NotApplicable,
    )?;
    assert_eq!(issued.status(), &OrderStatus::Valid);
    assert_eq!(
        issued.reference().intent().creation(),
        order.reference().intent().creation()
    );
    Ok(issued)
}

// RFC 8555 §7.4.2 and design §§8.1 and 8.3. Keep the primary unverified.
async fn download(
    caller: &Caller,
    account: &Active<'_>,
    order: &OrderSnapshot,
    parent: &OrderRecord,
) -> Result<(), Box<dyn Error>> {
    let client = &caller.client;
    let certificate = order.certificate().ok_or("missing certificate reference")?;
    let budget = CollectionBudget::new(
        RecordId::new([6; 16])?,
        RecordId::new([7; 16])?,
        budget_expiry()?,
        1,
        client.limits(),
    )?;
    assert_eq!(budget.path_limit(), 1);
    assert_eq!(budget.byte_limit(), replies::CHAIN.len());
    let saved = checkpoints::certificate(caller, parent, certificate, budget.issuance())?;
    let op = caller.op(35)?;
    let observed = accepted_observation(
        client
            .download(&op, account, certificate, &Formats::PemChain, &budget)
            .await,
        Purpose::Download,
        Certainty::NotApplicable,
    )?;
    let primary = &observed.value;
    assert_eq!(primary.budget(), &budget);
    assert_eq!(primary.source(), certificate.url());
    assert_eq!(primary.order().url(), order.reference().url());
    assert_eq!(primary.media_type(), MediaType::PemChain);
    assert_eq!(primary.formats(), Formats::PemChain);
    assert!(primary.pem() == replies::CHAIN);
    assert_eq!(
        primary.digest(),
        Digest::new(*include_bytes!("inputs/chain-digest"))
    );
    let leaf = include_bytes!("inputs/issued").as_slice();
    let issuer = include_bytes!("inputs/issuer").as_slice();
    assert!(primary.leaf_der() == leaf && primary.certificates().eq([leaf, issuer]));
    let history = checkpoints::collection(caller, &saved, budget, &op, &observed)?;
    // Even the rechecked grant cannot reopen a completed collection.
    let repeat = client
        .download(
            &caller.op(36)?,
            account,
            certificate,
            &Formats::PemChain,
            history.budget(),
        )
        .await;
    assert!(
        matches!(repeat, Err(f) if f.kind == FailureKind::PolicyDenied
        && f.evidence.attempts.iter().all(|a| !a.dispatched()))
    );
    Ok(())
}

// RFC 8555 §7.1.2.1 and design §10.4. Investigate a separate missing intent without adoption.
async fn investigate(
    caller: &Caller,
    account: &Active<'_>,
    parent: &AccountRecord,
    names: &DnsNames,
) -> Result<(), Box<dyn Error>> {
    let client = &caller.client;
    let budget = ListingBudget::new(
        RecordId::new([8; 16])?,
        OperationId::new([9; 16])?,
        budget_expiry()?,
        2,
        client.limits(),
    )?;
    let page = accepted_observation(
        client
            .list_orders(&caller.op(37)?, account, None, &budget)
            .await,
        Purpose::ListOrders,
        Certainty::NotApplicable,
    )?;
    let candidate = checkpoints::candidate(caller, parent, &budget, page)?;
    // Even the same search and intent cannot authorize an inflated HTTP grant.
    let inflated = ListingBudget::new(
        budget.search(),
        budget.intent(),
        budget.expires(),
        budget
            .attempt_limit()
            .checked_add(1)
            .ok_or("attempt overflow")?,
        client.limits(),
    )?;
    assert!(matches!(
        client.inspect_order(&caller.op(38)?, account, &candidate, &inflated).await,
        Err(f) if f.kind == FailureKind::BindingMismatch && f.evidence.attempts.is_empty()
    ));
    let observed = accepted(
        client
            .inspect_order(&caller.op(39)?, account, &candidate, &budget)
            .await,
        Purpose::ReadOrder,
        Certainty::NotApplicable,
    )?;
    assert_eq!(observed.candidate().url(), candidate.url());
    assert_eq!(observed.identifiers(), names);
    assert_eq!(observed.details().status(), &OrderStatus::Ready);
    let repeat = client
        .inspect_order(
            &caller.op(40)?,
            account,
            &candidate,
            candidate.source().budget(),
        )
        .await;
    assert!(
        matches!(repeat, Err(f) if f.kind == FailureKind::BudgetExhausted
        && f.evidence.attempts.iter().all(|a| !a.dispatched()))
    );
    Ok(())
}

pub(super) async fn exercise(
    caller: &Caller,
    account: &Active<'_>,
    parent: &AccountRecord,
    directory: &DirectorySnapshot,
    key: &AccountKey,
) -> Result<(), Box<dyn Error>> {
    let client = &caller.client;
    let names = DnsNames::parse(["example.org", "*.EXAMPLE.ORG"], client.limits())?;
    let profile = directory.select_profile("test", client.limits())?;
    let input = OrderInput::new(names.clone()).with_profile(profile);
    let creation = caller.op(20)?;
    let pending = accepted(
        client.new_order(&creation, account, input).await,
        Purpose::NewOrder,
        Certainty::Confirmed,
    )?;
    assert_eq!(pending.status(), &OrderStatus::Pending);
    assert_eq!(pending.observation().origin(), OrderOrigin::Created);
    assert_eq!(pending.reference().intent().operation(), creation.operation);
    if pending.reference().url().as_str() != replies::LOCATION
        || pending.observation().details().selected_profile() != Some("test")
    {
        return Err("unexpected order location or profile".into());
    }
    assert!(pending.ready().is_none() && pending.certificate().is_none());
    let initial = checkpoints::order(caller, parent, pending.observation())?;
    authorize(caller, account, key, &pending, &initial).await?;
    let ready = accepted(
        client
            .read_order(&caller.op(31)?, account, pending.reference())
            .await,
        Purpose::ReadOrder,
        Certainty::NotApplicable,
    )?;
    assert_eq!(ready.observation().origin(), OrderOrigin::Read);
    assert_eq!(
        ready.reference().intent().creation(),
        pending.observation().observed_by()
    );
    assert_eq!(ready.status(), &OrderStatus::Ready);
    let issued = finalize(caller, account, key, &ready).await?;
    let valid = checkpoints::order(caller, parent, issued.observation())?;
    assert_eq!(valid.version().id(), initial.version().id());
    assert!(valid.version().revision() > initial.version().revision());
    download(caller, account, &issued, &valid).await?;
    investigate(caller, account, parent, &names).await
}
