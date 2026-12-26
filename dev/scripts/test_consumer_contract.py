"""Type-check valid and invalid Rust consumers of the packaged minimal client offline."""

import argparse
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple

DEV = Path(__file__).resolve().parents[1]
OPERATION_SIGNATURE = (
    "fn invalid<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>("
    "client: &Client<T, O, C, K>, op: &OperationContext<'_>, "
)
CONTROL = """
fn thumb(k: &AccountKey, c: &impl Crypto) -> AdapterResult<JwkThumbprint> { k.thumbprint(c) }
fn identity(k: &PublicKey, c: &impl Crypto) -> AdapterResult<KeyFingerprint> { k.fingerprint(c) }
fn associate(b: &PinBinding, p: PinId) -> ExclusionWitness { b.witness(p) }
fn pkcs10(data: &[u8], n: &DnsNames, c: &impl Crypto, l: &Limits) -> Result<CheckedCsr, CsrError> {
    CheckedCsr::from_der(data, n, c, l)
}
fn fixed() -> Signature { Signature::new([1; 64]) }
fn body(b: BodyLimits) -> AdapterResult<BodyBytes> { b.finish(Vec::new()) }
fn issue(req: AdmissionRequest<'_>) -> Admission<'_> { req.grant() }
fn charge(req: DispatchRequest<'_>) -> Dispatch { req.record(1) }
fn close(req: CloseRequest<'_>) -> UnsentProof { req.closed() }
fn start<T: Transport>(t: &T, req: Dispatched<'_>) { let _future = t.start(req); }
fn consume_safely(req: Dispatched<'_>) -> AdapterResult<Received<()>> { req.refuse_local(503, []) }
fn redacted(s: DirectorySnapshot) -> String { format!("{s:?}") }
fn parse_setting(name: &str) -> Result<TlsPolicy, FailureKind> { name.parse() }
fn transport_policy(route: RoutingPolicy, request: &Dispatched<'_>, observed: NegotiatedTls,
                    attempt: &AttemptSummary, head: &Receipt) -> AdapterResult<()> {
    let strict = route.with_tls_policy(TlsPolicy::RequireHybrid);
    let _: TlsPolicy = strict.tls_policy();
    let _: (TlsVersion, u16) = (observed.version(), observed.group().iana_id());
    let _: Option<NegotiatedTls> = attempt.tls.or_else(|| head.tls());
    request.record_tls(observed)
}

// Check each borrowed future and its owned outcome without starting a runtime.
fn send<R: Send + 'static>(_: impl Future<Output = R> + Send) {}
fn composed<L: Transport, R: Transport, O: Observer, C: Clock>(
    selected: Result<L, R>, client: &Client<EitherTransport<L, R>, O, C>,
    op: &OperationContext<'_>,
) {
    let adapter = match selected {
        Ok(left) => EitherTransport::left(left),
        Err(right) => EitherTransport::right(right),
    };
    fn body_type<B: Send>(_: &impl Transport<Body = B>) {}
    body_type::<EitherBody<L::Body, R::Body>>(&adapter);
    send::<Outcome<DirectorySnapshot>>(Box::pin(client.directory(op, op.scope.directory())));
}
fn accounts<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>, op: &OperationContext<'_>, directory: &DirectorySnapshot,
    signer: &S, registry: &G, claim: &AccountClaim, credential: &EabHandle,
    consent: TermsConsent, contacts: Contacts, saved: &AccountRecord, confirmed: &Confirmed,
) {
    send::<Outcome<DirectorySnapshot>>(client.directory(op, op.scope.directory()));
    send::<RegistryResult<AccountRole>>(registry.account_role(op.scope, claim));
    let identity = AccountIdentity::new(directory, signer, registry, claim);
    let pending = PendingAccount::new(&identity).with_eab(credential);
    let input = Registration::new().with_contacts(contacts).with_consent(consent);
    send::<Outcome<AccountSnapshot>>(client.register_account(op, &pending, input));
    send::<Outcome<AccountLookup>>(client.lookup_account(op, &identity));
    let local: Outcome<Unconfirmed> = client.resume_account(op, signer, saved.reference());
    if let Ok(restored) = local {
        let refresh = Account::new(&identity, &restored.value);
        send::<Outcome<AccountSnapshot>>(client.read_account(op, &refresh));
    }
    let active = Account::new(&identity, confirmed);
    let update = ContactUpdate::clear(op.scope);
    send::<Outcome<AccountSnapshot>>(client.update_contacts(op, &active, update));
}
fn compare<'a, S, G>(identity: AccountIdentity<'a, S, G>, prior: &'a ProvisionalAccountLocation)
    -> AccountIdentity<'a, S, G> {
    identity.with_provisional(prior).require_external_association()
}
fn consent(directory: &DirectorySnapshot, reviewed: &str, revision: &str)
    -> Result<TermsConsent, FailureKind> {
    TermsConsent::approve(directory, reviewed, Some(revision))
}
fn journal(observer: &impl Observer, event: Observation<'_>, settlement: Settlement<'_>) {
    let plan = event.plan();
    let _: (JournalId, AttemptId, Option<&AccountClaim>) =
        (plan.journal(), plan.attempt(), plan.claim());
    let _: (Option<&TermsConsent>, bool) = (plan.terms_consent(), plan.uses_external_binding());
    let _: Certainty = settlement.attempt().effect;
    let _: HttpWrite = settlement.attempt().http_write();
    let _: bool = settlement.may_have_lost_hold();
    let _: Option<&AccountStatus> = settlement.attempt().account_status.as_deref();
    send::<AdapterResult<()>>(observer.observe(event));
    send::<AdapterResult<()>>(observer.settle(settlement));
}
fn activate(inventory: &IsolatedRegistry, account: &Confirmed) -> RegistryResult<()> {
    let binding = account.as_unconfirmed().reference();
    inventory.record_confirmation(binding.scope(), binding.claim(), binding.url())
}
fn save(snapshot: &AccountSnapshot, id: RecordId, revision: u64, routing: &RoutingPolicy, limits: &Limits)
    -> Result<AccountRecord, ResumeError> {
    snapshot.record(RecordVersion::new(id, revision), routing, limits)
}
fn protect(value: &AccountRecord) -> Result<EncodedRecord, ResumeError> {
    let encoded = value.encode()?;
    let _: &[u8] = encoded.as_bytes();
    Ok(encoded)
}
fn restore(bytes: &[u8], expected: RecordVersion, trusted: &AccountReference,
           routing: &RoutingPolicy, limits: &Limits) -> Result<AccountRecord, ResumeError> {
    AccountRecord::decode(bytes, expected, trusted, routing, limits)
}

// RFC 8555 §§7.4, 7.5 and 8.4. Type-check each step independently, without a poller.
fn issuance<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>, op: &OperationContext<'_>, account: &Account<'_, S, G>,
    names: DnsNames, profile: ProfileSelection, order: &OrderSnapshot, key: &AccountKey,
    authorization: &AuthorizationSnapshot, approved: DnsApproval, csr: &CheckedCsr,
    collection: &CollectionBudget,
) {
    let input = OrderInput::new(names).with_profile(profile);
    send::<Outcome<OrderSnapshot>>(client.new_order(op, account, input));
    send::<Outcome<OrderSnapshot>>(client.read_order(op, account, order.reference()));
    for member in order.authorizations() {
        send::<Outcome<AuthorizationSnapshot>>(client.read_authorization(op, account, member));
        send::<Outcome<AuthorizationObservation>>(client.inspect_authorization(op, account, member));
    }
    let _: Outcome<Dns01Material> = client.dns01(op, key, order, authorization);
    if let Some(challenge) = authorization.challenge() {
        send::<Outcome<ChallengeSnapshot>>(client.read_challenge(op, account, challenge));
    }
    send::<Outcome<ChallengeSnapshot>>(client.acknowledge(op, account, approved));
    if let Some(ready) = order.ready() {
        send::<Outcome<OrderSnapshot>>(client.finalize_csr(op, account, &ready, csr.der()));
    }
    if let Some(certificate) = order.certificate() {
        send::<Outcome<Primary>>(client.download(op, account, certificate, &Formats::PemChain, collection));
    }
}
fn propagated(material: Dns01Material, owner: &str, observed: &str) -> Result<DnsApproval, FailureKind> {
    let _: (&str, &str, &ChallengeRef) = (material.owner(), material.value(), material.challenge());
    material.approve(owner, observed)
}
fn reconcile(failure: &Failure) -> (CreationAction, Option<&OrderReference>, Option<BindingConflict>) {
    (failure.creation_action(), failure.evidence.provisional_order.as_ref(), failure.evidence.binding_conflict)
}
// RFC 8555 §7.1.2.1 and design §10.4. A listing supplies comparison evidence only.
fn investigation<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>, op: &OperationContext<'_>, account: &Account<'_, S, G>,
    cursor: Option<&ListCursor>, page: &OrderPage, budget: &ListingBudget, evidence: &CandidateEvidence,
) {
    send::<Outcome<OrderPage>>(client.list_orders(op, account, cursor, budget));
    for candidate in page.candidates() {
        send::<Outcome<CandidateEvidence>>(client.inspect_order(op, account, candidate, budget));
    }
    let _: (&ListCursor, Option<&Target>) = (page.cursor(), page.cursor().next());
    let _: (&ListedCandidate, &DnsNames, &OrderDetails) =
        (evidence.candidate(), evidence.identifiers(), evidence.details());
}
fn spending(observer: &impl Observer, plan: &Plan, settlement: &Settlement<'_>) {
    send::<AdapterResult<BudgetStatus>>(observer.check_budget(plan));
    let _: (Option<&ListingBudget>, Option<&Download>) = (plan.listing(), plan.download());
    let _: (usize, usize) = (settlement.body_limit(), settlement.body_charge());
    let facts: &IssuanceEvidence = &settlement.attempt().issuance;
    let _: Option<&OrderDetails> = facts.superseded_order();
    let _: (Option<&OrderPage>, Option<&CandidateEvidence>, Option<&Primary>) =
        (facts.page(), facts.candidate(), facts.primary());
    match plan.issuance() {
        Some(Issuance::Finalize { order, csr }) => {
            let _: (&OrderObservation, KeyFingerprint, Digest) =
                (order.observation(), csr.fingerprint(), csr.digest());
        }
        Some(Issuance::Acknowledge(binding)) => { let _: &ChallengeRef = binding.challenge(); }
        _ => {}
    }
}
// RFC 8555 §7.4.2 and design §8.1. Verification is the application's responsibility.
fn inspect_unverified(primary: &Primary) {
    let _: (&OrderReference, &Target, &CollectionBudget) =
        (primary.order(), primary.source(), primary.budget());
    let _: (Formats, MediaType, Digest) = (primary.formats(), primary.media_type(), primary.digest());
    let _: (&[u8], &[u8]) = (primary.pem(), primary.leaf_der());
    for certificate in primary.certificates() { let _: &[u8] = certificate; }
}
// Design §10.1. Only a restored order reference can be passed to a reconciliation read.
fn order_records(bytes: &[u8], version: RecordVersion, account: &AccountRecord,
                 trusted: &OrderReference, routes: &RoutingPolicy, limits: &Limits,
                 provisional: bool) -> Result<EncodedRecord, ResumeError> {
    if provisional {
        let record = ProvisionalOrderRecord::decode(bytes, version, account, trusted, routes, limits)?;
        let _: &OrderReference = record.reference();
        record.encode()
    } else {
        let record = OrderRecord::decode(bytes, version, account, trusted, routes, limits)?;
        let _: &OrderReference = record.reference();
        record.encode()
    }
}
fn authorization_record(bytes: &[u8], version: RecordVersion, parent: &OrderRecord,
                        url: &Target, name: &DnsName, routes: &RoutingPolicy, limits: &Limits)
    -> Result<EncodedRecord, ResumeError> {
    let record = AuthorizationRecord::decode(bytes, version, parent, url, name, routes, limits)?;
    let _: (&Target, &DnsName, RecordVersion) = (record.url(), record.name(), record.parent());
    record.encode()
}
fn challenge_record(bytes: &[u8], version: RecordVersion, parent: &AuthorizationRecord,
                    url: &Target, routes: &RoutingPolicy, limits: &Limits)
    -> Result<EncodedRecord, ResumeError> {
    let record = ChallengeRecord::decode(bytes, version, parent, url, routes, limits)?;
    let _: (&Target, &str, &str) = (record.url(), record.challenge_type(), record.status());
    record.encode()
}
fn certificate_record(bytes: &[u8], version: RecordVersion, parent: &OrderRecord,
                      url: &Target, issuance: RecordId, routes: &RoutingPolicy, limits: &Limits)
    -> Result<EncodedRecord, ResumeError> {
    let record = CertificateRecord::decode(bytes, version, parent, url, issuance, routes, limits)?;
    let _: (&Target, RecordId, &[&str]) = (record.url(), record.issuance(), record.formats());
    record.encode()
}

// Design §10.1. Project the observation that actually supplied each child reference.
fn validation_history(account: &AccountRecord, order: &OrderObservation,
                      auth: &AuthorizationSnapshot, challenge: &ChallengeRef,
                      versions: [RecordVersion; 3], routes: &RoutingPolicy, limits: &Limits)
    -> Result<ChallengeRecord, ResumeError> {
    let [o, a, c] = versions;
    let parent = OrderRecord::from_observation(o, account, order, routes, limits)?;
    let saved = AuthorizationRecord::from_snapshot(a, &parent, auth, routes, limits)?;
    ChallengeRecord::from_reference(c, &saved, challenge, routes, limits)
}
fn primary_history(parent: &OrderRecord, certificate: &CertificateRef, issuance: RecordId,
                   primary: &Primary, versions: [RecordVersion; 3],
                   routes: &RoutingPolicy, limits: &Limits, crypto: &impl Crypto)
    -> Result<(PrimaryArtifact<'static>, PrimaryReceipt), ResumeError> {
    let [c, artifact, body] = versions;
    let saved = CertificateRecord::from_reference(c, parent, certificate, issuance, routes, limits)?;
    PrimaryArtifact::from_primary(artifact, &saved, body, primary, crypto)
}
// Design §10.4. The protected URL and original grant come from the caller's search ledger.
fn recovered_search<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>, op: &OperationContext<'_>, account: &Account<'_, S, G>,
    parent: &AccountRecord, version: RecordVersion, page: &OrderPage, budget: &ListingBudget,
    url: &Target, routes: &RoutingPolicy,
) -> Result<(), ResumeError> {
    let (limits, crypto) = (client.limits(), client.crypto());
    let bytes = ListCursorRecord::new(version, parent, page, routes, limits)?.encode()?;
    let saved = ListCursorRecord::decode(bytes.as_bytes(), version, parent, budget, routes, limits, crypto)?;
    let cursor: &ListCursor = saved.cursor();
    let _: (&[Digest], &[Digest]) = (cursor.pages(), cursor.candidates());
    if cursor.next().is_some() && cursor.pages_left() > 0 {
        send::<Outcome<OrderPage>>(client.list_orders(op, account, Some(cursor), budget));
    }
    let hit: ListedCandidate = saved.candidate(url, routes, limits, crypto)?;
    send::<Outcome<CandidateEvidence>>(client.inspect_order(op, account, &hit, budget));
    Ok(())
}
// Design §§8.3 and 10.1. Debit and dispatch rows are separate inputs to the same check.
fn collection_history(version: RecordVersion, parent: &CertificateRecord, rows: &CollectionSnapshot<'_>,
                      operations: &[CollectionOperation<'_>],
                      at: std::time::SystemTime, routes: &RoutingPolicy, limits: &Limits, crypto: &impl Crypto)
    -> Result<CollectionRecord, ResumeError> {
    let _: (&[CollectionDispatch<'_>], &[CollectionDebit]) = (rows.attempts, rows.debits);
    for debit in rows.debits {
        let _: Option<usize> = match debit.charge {
            CollectionCharge::Reserved => None,
            CollectionCharge::Forfeited => Some(debit.reserved),
            CollectionCharge::Settled(bytes) => Some(bytes),
            _ => return Err(ResumeError::Unsupported),
        };
    }
    let explicit = CollectionRecord::new_with_history(version, parent, rows, operations, at, routes, limits, crypto)?;
    let _ = CollectionRecord::decode_with_history(
        explicit.encode()?.as_bytes(), version, parent, rows, operations, routes, limits, crypto)?;
    let bytes = CollectionRecord::new(version, parent, rows, at, routes, limits, crypto)?.encode()?;
    let saved = CollectionRecord::decode(bytes.as_bytes(), version, parent, rows, routes, limits, crypto)?;
    let _: (&CollectionBudget, RecordVersion, Option<Digest>) = (saved.budget(), saved.ledger(), saved.target());
    let _: (u32, u32, usize, usize) =
        (saved.attempts_used(), saved.outstanding(), saved.spent_bytes(), saved.reserved_bytes());
    if let Some(history) = saved.primary() {
        let _: &RecoveredPrimary = history;
        let _: &PrimaryArtifact<'static> = history.artifact();
        for der in history.certificates() { let _: &[u8] = der; }
    }
    Ok(saved)
}
// RFC 9773 §§4 and 5. Historical identity and current approval have distinct roles.
fn predecessor(issuance: &IssuanceRecord, der: &[u8], names: DnsNames,
               expires: std::time::SystemTime, crypto: &impl Crypto, limits: &Limits)
    -> Result<Option<Predecessor>, FailureKind> {
    let _: Result<Option<AriIdentifier>, AriInputError> = AriIdentifier::from_leaf_der(der);
    Predecessor::from_trusted(issuance, der, names, expires, crypto, limits)
}
fn renewal<T: Transport, O: Observer, C: Clock>(
    client: &Client<T, O, C>, op: &OperationContext<'_>, directory: &DirectorySnapshot,
    previous: &Predecessor, plan: &Plan, window: &RenewalInfo, intent: OrderIntent, input: OrderInput,
) -> Result<OrderInput, FailureKind> {
    let _: (&AccountReference, RecordId, Digest) =
        (previous.account(), previous.issuance(), previous.digest());
    let _: (&str, &DnsNames, std::time::SystemTime) =
        (previous.identifier().as_str(), previous.names(), previous.expires());
    let history = intent.with_replacement(previous)?;
    let _: (Option<&Predecessor>, Option<&Predecessor>) = (history.predecessor(), plan.predecessor());
    let approved: EligiblePredecessor = previous.approve()?;
    let _: &Predecessor = approved.certificate();
    send::<Outcome<RenewalInfo>>(client.renewal_info(op, directory, &approved));
    let _: (std::time::SystemTime, std::time::SystemTime, Option<&DisplayReference>) =
        (window.start(), window.end(), window.explanation_url());
    let selected = input.replacing(&approved);
    let _: Option<&EligiblePredecessor> = selected.predecessor();
    Ok(selected)
}
fn stop(previous: &Predecessor) -> bool {
    previous.withdraw();
    previous.is_withdrawn()
}
// RFC 8555 §7.6. Only a narrowed issuing account or an authorized retired refresh can revoke.
fn revocation<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>, op: &OperationContext<'_>, identity: &AccountIdentity<'_, S, G>,
    active: &Confirmed, historical: &AccountReference, issuance: RecordId, digest: Digest,
    retired: &RevocationOnly, der: &[u8], code: u8,
) -> Result<(), FailureKind> {
    let verified = IssuanceRecord::from_trusted_classic(historical, issuance, digest);
    let _: (&AccountReference, RecordId, Digest) = (verified.account(), verified.issuance(), verified.digest());
    let narrow: &RevocationOnly = active.as_revocation_only();
    let issuer = Account::new(identity, narrow);
    send::<Outcome<RevocationOutcome>>(client.revoke(op, &issuer, &verified, der, None));
    let refresh = Account::new(identity, retired.as_unconfirmed());
    send::<Outcome<RevocationOnly>>(client.read_account_for_revocation(op, &refresh, &verified));
    let previous = Account::new(identity, retired);
    let reason = RevocationReason::try_from(code)?;
    let _: u8 = reason.code();
    send::<Outcome<RevocationOutcome>>(client.revoke(op, &previous, &verified, der, Some(reason)));
    Ok(())
}
fn approve_revocation(observer: &impl Observer, plan: &Plan) {
    if let Some(intent) = plan.revocation() {
        let _: (&IssuanceRecord, RevocationAccess, Purpose, &Target, Option<RevocationReason>) =
            (intent.record(), intent.access(), intent.purpose(), intent.target(), intent.reason());
        let _: bool = observer.supports_revocation();
        send::<AdapterResult<bool>>(observer.check_revocation(plan));
    }
}
// Design §10.1. Project a complete, authenticated graph and recover the original material.
fn stored_paths<T: Transport, O: Observer, C: Clock, K: Crypto>(
    client: &Client<T,O,C,K>, bytes: &[u8], current: &CertificateRef, account: &AccountSnapshot,
    parent: &CertificateRecord, fields: PathRecordFields<'_>, snapshot: &PathSnapshot<'_>,
    routes: &RoutingPolicy, limits: &Limits, path: RecordVersion, collection: RecordVersion,
    now: std::time::SystemTime,
) -> Result<(), ResumeError> {
    let edge = PathRecord::new(path, parent, fields, routes, limits)?;
    let saved = edge.encode()?;
    let rebuilt = PathRecord::decode(saved.as_bytes(), path, parent, fields, routes, limits)?;
    let _: (&Target, &[Relation], ObservationId, RecordId, RecordId) =
        (rebuilt.url(), rebuilt.relations(), rebuilt.source_attempt(), rebuilt.collection(), rebuilt.issuance());
    let _: Link = Link::from_stored(rebuilt.url(), rebuilt.relations())?;
    let proof = CollectionRecord::new_with_paths(collection, parent, snapshot, now, routes, limits, client.crypto())?;
    let _: EncodedRecord = proof.encode()?;
    let history = CollectionRecord::decode_with_paths(bytes, collection, parent, snapshot, routes, limits, client.crypto())?;
    let _: (&[Digest], &[PathRecord], &[RecoveredAlternate]) =
        (history.targets(), history.paths(), history.alternates());
    for candidate in history.alternates() {
        let _: (&Target, ObservationId, &[u8], &PrimaryArtifact<'_>) =
            (candidate.source(), candidate.advertised_by(), candidate.pem(), candidate.artifact());
        for der in candidate.certificates() { let _: &[u8] = der; }
    }
    let _: Result<Vec<PathRef>, FailureKind> = client.resume_paths(account, current, &history);
    Ok(())
}
// RFC 8555 §7.4.2 and design §8. An alternate is a separate, unverified observation.
fn visit<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>, op: &OperationContext<'_>, account: &Account<'_, S, G>,
    primary: &Primary, alternate: &Alternate, request: &Download, facts: &IssuanceEvidence,
) -> Result<(), FailureKind> {
    let _: (&Target, Option<&PathRef>) = (request.target(), request.path());
    let _: Option<&Alternate> = facts.alternate();
    for selected in primary.paths().iter().chain(alternate.paths()) {
        let _: (&Target, &[Relation], &ReceiptMetadata) =
            (selected.url(), selected.relations(), selected.source_metadata());
        let _: (ObservationId, ObservationId, Digest) =
            (selected.primary_attempt(), selected.source_attempt(), selected.source_digest());
        let _: (Vec<ObservationId>, Option<ObservationId>) =
            (selected.incoming_sources()?, selected.fetched_by()?);
        send::<Outcome<Alternate>>(client.download_alternate(
            op, account, selected, &Formats::PemChain, selected.budget()));
    }
    let _: (ObservationId, ObservationId) = (alternate.advertised_by(), alternate.observed_by());
    let _: (&OrderReference, &Target, &CollectionBudget) =
        (alternate.order(), alternate.source(), alternate.budget());
    let _: (Formats, MediaType, Digest) = (alternate.formats(), alternate.media_type(), alternate.digest());
    let _: (&[u8], &[u8]) = (alternate.pem(), alternate.leaf_der());
    for certificate in alternate.certificates() { let _: &[u8] = certificate; }
    Ok(())
}
"""


class Case(NamedTuple):
    source: str
    code: str | None
    detail: str
    optional_code: str | None = None
    uses_serde: bool = False

    def matches(self, diagnostics):
        if self.optional_code and len(diagnostics) == 2:
            diagnostics = [d for d in diagnostics if d[0] != self.optional_code]
        if len(diagnostics) != 1:
            return False
        code, message = diagnostics[0]
        return code == self.code and self.detail in message


def no_display(kind):
    return Case(
        f'fn invalid(value: {kind}) {{ let _ = format!("{{value}}"); }}',
        "E0277",
        "std::fmt::Display",
    )


def no_serde(kind):
    for bound in ("serde::Serialize", "serde::de::DeserializeOwned"):
        yield Case(
            f"fn invalid() {{ fn require<T: {bound}>() {{}} require::<{kind}>(); }}",
            "E0277",
            f"certwright::{kind}: {bound}",
            uses_serde=True,
        )


def exhaustive_match(kind, variants):
    pattern = " | ".join(f"{kind}::{variant}" for variant in variants)
    return Case(
        f"fn invalid(v: {kind}) {{ match v {{ {pattern} => () }} }}",
        "E0004",
        "`_` not covered",
    )


def invalid_examples():
    """Each snippet is a separate crate so one failure cannot mask another."""
    for kind in ("Permit", "DispatchRequest", "Dispatched"):
        yield Case(
            f"fn reject<'a>() -> {kind}<'a> {{ {kind} {{}} }}", None, "private fields"
        )
    for kind in ("Plan", "Allocation", "DispatchReceipt", "UnsentProof"):
        yield Case(f"fn reject() -> {kind} {{ {kind} {{}} }}", None, "private fields")
    for kind in (
        "BodyBytes",
        "Received<()>",
        "Deadline",
        "DirectorySnapshot",
        "DnsName",
        "DnsNames",
        "CheckedCsr",
        "PublicKey",
        "AccountKey",
        "KeyFingerprint",
        "JwkThumbprint",
        "PinBinding",
        "ExclusionWitness",
        "ReleaseProof",
        "AccountClaim",
        "EabHandle",
    ):
        name = kind.partition("<")[0]
        yield Case(f"fn invalid() -> {kind} {{ {name} {{}} }}", None, "private fields")

    for source in (
        "fn reject(req: AllocationRequest<'_>, id: AttemptId) { req.allocated(id); req.allocated(id); }",
        "fn reject(req: AdmissionRequest<'_>) { req.grant(); req.grant(); }",
        "fn reject(p: Permit<'_>) { let _a = Admission::Grant(p); let _b = Admission::Grant(p); }",
        "fn reject(req: DispatchRequest<'_>) { req.deny(); req.record(1); }",
        "fn reject(req: DispatchRequest<'_>, delay: Deferral) { req.defer(delay); req.record(1); }",
        "fn reject(req: DispatchRequest<'_>) { req.record(1); req.record(1); }",
        "fn reject(req: CloseRequest<'_>) { req.closed(); req.closed(); }",
        "fn reject(r: DispatchReceipt) { let _a = Dispatch::Recorded(r); let _b = Dispatch::Recorded(r); }",
        (
            "fn check(mut plan: ApprovedAddresses, peer: std::net::SocketAddr) "
            "{ let _ = plan.verify_peer(peer); let _ = plan.next_address(); }"
        ),
        "fn invalid(b: BodyLimits) { let _ = b.finish(vec![]); let _ = b.finish(vec![]); }",
        "fn invalid(g: Dispatched<'_>) { let _ = g.refuse::<()>(503); let _ = g.refuse_local::<()>(503, []); }",
        "fn invalid<T: Transport>(t: &T, g: Dispatched<'_>) { drop(t.start(g)); drop(t.start(g)); }",
        "fn invalid(b: EitherBody<(), ()>) { drop(b); drop(b); }",
    ):
        yield Case(source, "E0382", "moved value")

    for kind in ("Permit", "DispatchRequest", "CloseRequest", "Dispatched"):
        yield Case(
            f"fn reject(p: {kind}<'_>) -> {kind}<'static> {{ p }}",
            None,
            "lifetime may not live long enough",
        )
    yield Case(
        "fn reject(p: AdmissionRequest<'_>) -> Admission<'static> { p.grant() }",
        None,
        "lifetime may not live long enough",
    )
    for source in (
        "fn reject(p: Permit<'_>) { let _ = p.clone(); }",
        "fn reject(p: DispatchReceipt) { let _ = p.clone(); }",
        "fn check(plan: ApprovedAddresses) { let _ = plan.clone(); }",
        "fn invalid(g: BodyLimits) { let _ = g.clone(); }",
        "fn invalid(g: BodyBytes) { let _ = g.clone(); }",
        "fn invalid(g: Received<()>) { let _ = g.clone(); }",
        "fn invalid(g: EitherBody<(), ()>) { let _ = g.clone(); }",
    ):
        yield Case(source, "E0599", "no method named `clone`")

    for source in (
        'fn check(t: Target) { let _ = format!("{t}"); }',
        'fn check(t: DirectoryUrl) { let _ = format!("{t}"); }',
        'fn invalid(s: DirectorySnapshot) { let _ = format!("{s}"); }',
    ):
        yield Case(source, "E0277", "std::fmt::Display")
    for kind in (
        "AccountKey",
        "Signature",
        "EabHandle",
        "PublicKey",
        "CheckedCsr",
        "KeyFingerprint",
        "PinBinding",
        "DnsName",
        "DnsNames",
    ):
        yield no_display(kind)

    def mismatch(given, expected, arg="v"):
        return Case(
            f"fn invalid({arg}: {given}) -> {expected} {{ {arg} }}",
            "E0308",
            f"expected `{expected}`, found `{given}`",
        )

    yield mismatch("OperationId", "AttemptId", "id")
    yield mismatch("ProviderId", "JournalId", "id")
    for given, expected in (
        ("JwkThumbprint", "KeyFingerprint"),
        ("KeyFingerprint", "JwkThumbprint"),
        ("Digest", "KeyFingerprint"),
        ("Signature", "Digest"),
        ("AccountKey", "PublicKey"),
        ("PublicKey", "AccountKey"),
        ("DnsName", "String"),
        ("DnsNames", "DnsName"),
        ("CheckedCsr", "PublicKey"),
        ("AccountClaim", "AccountRole"),
        ("PinId", "AttemptId"),
        ("JournalId", "RegistryId"),
        ("ExclusionWitness", "ReleaseProof"),
        ("AccountId", "ProviderId"),
    ):
        yield mismatch(given, expected)
    yield Case(
        "fn reject<T: Transport>(t: &T, p: Permit<'_>) { let _future = t.start(p); }",
        "E0308",
        "expected `Dispatched<'_>`, found `Permit<'_>`",
    )
    yield Case(
        "fn reject<T: Transport>(t: &T, r: DispatchReceipt) { let _future = t.start(r); }",
        "E0308",
        "expected `Dispatched<'_>`, found `DispatchReceipt`",
    )
    yield Case(
        "fn reject<T: Transport>(t: &T, b: T::Body) { let _future = t.read(b, 123); }",
        "E0308",
        "expected `BodyLimits`, found integer",
    )
    yield Case(
        "fn invalid() -> Signature { Signature::new([1; 63]) }",
        "E0308",
        "expected an array with a size of 64, found one with a size of 63",
    )

    for module in ("jose", "nonce", "exchange"):
        yield Case(
            f"use certwright::{module};", "E0603", f"module `{module}` is private"
        )
    yield Case(
        "fn reject() { let _ = certwright::transport::prepare; }",
        "E0603",
        "module `transport` is private",
        # Naming the private generic function can also leave its type argument unknown.
        optional_code="E0283",
    )
    for kind in ("AwsLcCrypto", "AwsLcSigner"):
        yield Case(
            f"use certwright::{kind};",
            "E0432",
            f"unresolved import `certwright::{kind}`",
        )
    for method in ("fenced", "settled"):
        yield Case(
            f"fn invalid(b: PinBinding) -> ReleaseProof {{ ReleaseProof::{method}(b) }}",
            "E0624",
            f"associated function `{method}` is private",
        )
    yield Case(
        "fn invalid() -> BodyLimits { BodyLimits::new(1, None) }",
        "E0624",
        "associated function `new` is private",
    )
    yield Case("fn invalid(mut g: BodyLimits) { g.cap += 1; }", "E0616", "field `cap`")
    yield Case(
        "fn invalid(mut a: AttemptSummary) { a.http_write = HttpWrite::NotStarted; }",
        "E0616",
        "field `http_write`",
    )
    # This consumer has no enabled features. Only the HTTPS build can start a TLS check.
    yield Case(
        "fn invalid<T: Transport, O: Observer, C: Clock>(client: &Client<T,O,C>, "
        "op: &OperationContext<'_>) { drop(client.probe_tls(op, Purpose::Directory, "
        "op.scope.directory().target())); }",
        "E0599",
        "no method named `probe_tls`",
    )
    for kind in ("EitherTransport", "EitherBody"):
        yield Case(
            f"fn invalid(g: {kind}<(), ()>) {{ let _ = g.0; }}",
            "E0616",
            "field `0`",
        )
    yield Case(
        "fn invalid(g: Received<EitherBody<(), ()>>) { let _ = g.head; }",
        "E0616",
        "field `head`",
    )
    yield Case(
        "fn invalid(g: Received<()>) { let _ = g.map_body(Some); }",
        "E0599",
        "no method named `map_body`",
    )
    yield Case(
        "fn check(mut policy: RoutingPolicy) { policy.framing = FramingPolicy::RawHttp1; }",
        "E0616",
        "field `framing`",
    )
    yield Case(
        "fn check() -> ResolvedAddresses { ResolvedAddresses(vec![]) }",
        "E0423",
        "private fields",
    )
    yield Case(
        "fn check(t: Target) -> DirectoryUrl { DirectoryUrl(t) }",
        "E0423",
        "private fields",
    )
    yield Case(
        "fn check() -> ApprovedAddresses "
        "{ ApprovedAddresses { candidates: vec![].into_iter(), selected: None } }",
        "E0451",
        "fields `candidates` and `selected`",
    )
    yield Case(
        """struct R;
        impl Resolver for R {
            async fn resolve(&self, _: &str, _: &Limits) -> AdapterResult<ResolvedAddresses> {
                let value = std::rc::Rc::new(1);
                std::future::pending::<()>().await;
                drop(value);
                Err(AdapterError::Failed)
            }
        }""",
        None,
        "future cannot be sent between threads safely",
    )
    for kind, variants in (
        ("NonceStatus", ("Missing", "Multiple", "Invalid", "Valid")),
        ("KeyAlgorithm", ("P256", "P384", "MlDsa44", "MlDsa65", "MlDsa87")),
    ):
        yield exhaustive_match(kind, variants)


def account_examples():
    """Keep live authority, observations and caller-approved inputs distinct."""
    for kind in (
        "AccountIdentity<'a, (), ()>",
        "PendingAccount<'a, (), ()>",
        "Account<'a, (), ()>",
        "Registration",
        "TermsConsent",
        "ProfileSelection",
        "ContactUpdate",
        "AccountSnapshot",
        "Confirmed",
        "ProvisionalAccountLocation",
        "Observation<'a>",
        "Settlement<'a>",
        "AccountRecord",
        "RecordVersion",
    ):
        name = kind.partition("<")[0]
        yield Case(
            f"fn forge<'a>() -> {kind} {{ {name} {{}} }}", None, "private fields"
        )
    yield Case(
        "fn forge(r: AccountReference) -> Unconfirmed { Unconfirmed(r) }",
        "E0423",
        "private fields",
    )
    yield Case(
        "fn implicit(v: &EncodedRecord) -> &[u8] { v }",
        "E0308",
        "expected `&[u8]`, found `&EncodedRecord`",
    )
    for kind in ("Contacts", "ObservedContacts", "EncodedRecord"):
        yield Case(
            f"fn forge() -> {kind} {{ {kind}(Default::default()) }}",
            "E0423",
            "private fields",
        )
    for kind, field, value in (
        ("Plan", "consent", "None"),
        ("Plan", "external", "false"),
        ("Confirmed", "revocation", "v.as_revocation_only().clone()"),
        ("RecordVersion", "revision", "42"),
        ("AccountRecord", "observed_at", "std::time::UNIX_EPOCH"),
    ):
        yield Case(
            f"fn change(v: &mut {kind}) {{ v.{field} = {value}; }}",
            "E0616",
            f"field `{field}`",
        )

    for given, expected, expression in (
        ("bool", "TermsConsent", "Registration::new().with_consent(v)"),
        ("OperatorAction", "TermsConsent", "Registration::new().with_consent(v)"),
        ("ProfileSelection", "TermsConsent", "Registration::new().with_consent(v)"),
        ("ObservedContacts", "Contacts", "Registration::new().with_contacts(v)"),
        ("ContactUpdate", "Contacts", "Registration::new().with_contacts(v)"),
        ("ObservedContacts", "Contacts", "ContactUpdate::replace(v)"),
        ("&ProviderId", "&Scope", "ContactUpdate::clear(v)"),
        ("AccountId", "RecordId", "RecordVersion::new(v, 1)"),
    ):
        yield Case(
            f"fn invalid(v: {given}) {{ let _ = {expression}; }}",
            "E0308",
            f"expected `{expected}`, found `{given}`",
        )
    yield Case(
        "fn invalid(bytes: &[u8], id: RecordId, trusted: &AccountReference, "
        "routing: &RoutingPolicy, limits: &Limits) "
        "{ let _ = AccountRecord::decode(bytes, id, trusted, routing, limits); }",
        "E0308",
        "expected `RecordVersion`, found `RecordId`",
    )
    yield Case(
        "fn invalid(r: &RoutingPolicy, c: &AccountClaim, o: OperationId, g: RegistryId, "
        "a: AttemptId, url: &str, l: &Limits) "
        "{ let _ = ProvisionalAccountLocation::restore(r, c, o, g, a, url, l); }",
        "E0308",
        "expected `JournalId`, found `RegistryId`",
    )
    for given, expected in (
        ("PinEvidence", "ReleaseProof"),
        ("ProvisionalAccountLocation", "AccountReference"),
        ("AccountReference", "Unconfirmed"),
        ("Unconfirmed", "Confirmed"),
        ("AccountRole", "Confirmed"),
        ("AccountRecord", "Unconfirmed"),
    ):
        yield Case(
            f"fn invalid(v: {given}) -> {expected} {{ v.into() }}",
            "E0277",
            f"certwright::{expected}: From<certwright::{given}>",
        )
    yield Case(
        "fn invalid(v: &AccountRecord) -> &Unconfirmed { v.reference() }",
        "E0308",
        "expected `&Unconfirmed`, found `&AccountReference`",
    )

    # Test the operation signatures. A generic Account can borrow any state.
    signature = OPERATION_SIGNATURE
    yield Case(
        signature + "a: &AccountIdentity<'_, S, G>, r: Registration) "
        "{ drop(client.register_account(op, a, r)); }",
        "E0308",
        "expected `&PendingAccount<'_, _, _>`",
    )
    yield Case(
        signature
        + "a: &PendingAccount<'_, S, G>) { drop(client.lookup_account(op, a)); }",
        "E0308",
        "expected `&AccountIdentity<'_, _, _>`",
    )
    for state in ("AccountRecord", "ProvisionalAccountLocation", "Confirmed"):
        yield Case(
            signature
            + f"a: &Account<'_, S, G, {state}>) {{ drop(client.read_account(op, a)); }}",
            "E0308",
            "expected `&Account<'_, _, _, Unconfirmed>`",
        )
    for state in ("Unconfirmed", "AccountReference", "AccountRecord"):
        yield Case(
            signature + f"a: &Account<'_, S, G, {state}>, u: ContactUpdate) "
            "{ drop(client.update_contacts(op, a, u)); }",
            "E0308",
            f"expected `&Account<'_, _, _>`, found `&Account<'_, S, G, {state}>`",
        )
    for state in ("AccountRecord", "ProvisionalAccountLocation"):
        yield Case(
            signature
            + f"s: &S, v: &{state}) {{ let _ = client.resume_account(op, s, v); }}",
            "E0308",
            f"expected `&AccountReference`, found `&{state}`",
        )
    for method, account, input_type in (
        ("register_account", "PendingAccount", "Registration"),
        ("update_contacts", "Account", "ContactUpdate"),
    ):
        call = f"drop(client.{method}(op, a, input));"
        yield Case(
            signature
            + f"a: &{account}<'_, S, G>, input: {input_type}) {{ {call} {call} }}",
            "E0382",
            "moved value: `input`",
        )
    yield Case(
        "fn invalid(g: &IsolatedRegistry, s: &Scope, c: &AccountClaim, v: &ProvisionalAccountLocation) "
        "{ let _ = g.record_confirmation(s, c, v); }",
        "E0308",
        "expected `&Target`, found `&ProvisionalAccountLocation`",
    )
    yield Case(
        "fn escape(p: &Plan) -> Option<&'static TermsConsent> { p.terms_consent() }",
        None,
        "lifetime may not live long enough",
    )
    for kind in ("AccountIdentity", "PendingAccount", "Account"):
        yield Case(
            f"fn escape<S, G>(v: {kind}<'_, S, G>) -> {kind}<'static, S, G> {{ v }}",
            None,
            "lifetime may not live long enough",
        )
    for kind in ("AccountRecord", "Confirmed", "EncodedRecord"):
        yield from no_serde(kind)
    for kind in (
        "TermsConsent",
        "Contacts",
        "ObservedContacts",
        "ProvisionalAccountLocation",
        "AccountReference",
        "AccountRecord",
        "EncodedRecord",
    ):
        yield no_display(kind)
    for kind, variants in (
        ("AccountLookup", ("Found(_)", "Absent")),
        ("AccountStatus", ("Valid", "Deactivated", "Revoked", "Unknown(_)")),
        ("ExternalAssociation", ("Unproven", "Reflected", "Attested")),
        ("ListingCapability", ("Available(_)", "Missing", "Malformed")),
    ):
        yield exhaustive_match(kind, variants)


def wrong_argument(given, expected, call, extra=""):
    """Keep the other arguments valid so the primary span identifies the wrong input."""
    return Case(
        OPERATION_SIGNATURE
        + f"a: &Account<'_, S, G>, v: {given}{extra}) {{ drop(client.{call}); }}",
        "E0308",
        f"expected `{expected}`, found `{given}`",
    )


def issuance_examples():
    """Separate an authenticated observation from permission to perform the next step."""
    for kind in (
        "OrderInput",
        "OrderReference",
        "OrderDetails",
        "OrderObservation",
        "OrderSnapshot",
        "AuthorizationRef",
        "AuthorizationObservation",
        "AuthorizationSnapshot",
        "ChallengeRef",
        "ChallengeDetails",
        "ChallengeObservation",
        "ChallengeSnapshot",
        "CertificateRef",
        "ListingBudget",
        "PageRequest",
        "OrderPage",
        "ListedCandidate",
        "CandidateEvidence",
        "Finalization",
        "CollectionBudget",
        "Download",
    ):
        yield Case(f"fn forge() -> {kind} {{ {kind} {{}} }}", None, "private fields")
    for kind in (
        "OrderIntent",
        "ReadyOrder",
        "ListCursor",
        "Dns01Material",
        "DnsApproval",
        "Acknowledgment",
        "Primary",
    ):
        yield Case(
            f"fn forge() -> {kind} {{ {kind}(Default::default()) }}",
            "E0423",
            "private fields",
        )
    for kind, field, value in (
        ("OrderReference", "url", "target"),
        ("AuthorizationRef", "url", "target"),
        ("ChallengeRef", "token", "Default::default()"),
        ("CertificateRef", "url", "target"),
        ("ListedCandidate", "url", "target"),
        ("Finalization", "leaf_fingerprint", "key"),
        ("ListingBudget", "attempts", "42"),
        ("CollectionBudget", "bytes", "42"),
    ):
        yield Case(
            f"fn change(v: &mut {kind}, target: Target, key: KeyFingerprint) "
            f"{{ v.{field} = {value}; }}",
            "E0616",
            f"field `{field}`",
        )

    # RFC 8555 §§7.1.2.1 and 7.4. No automatic adoption or promotion after a search.
    for method in ("reference", "ready", "authorizations", "certificate"):
        yield Case(
            f"fn invalid(v: CandidateEvidence) {{ let _ = v.{method}(); }}",
            "E0599",
            f"no method named `{method}`",
        )
    for given, expected in (
        ("ListedCandidate", "OrderReference"),
        ("CandidateEvidence", "OrderSnapshot"),
        ("AuthorizationObservation", "AuthorizationSnapshot"),
        ("OrderObservation", "ReadyOrder"),
        ("Acknowledgment", "DnsApproval"),
        ("Primary", "CertificateRef"),
    ):
        yield Case(
            f"fn invalid(v: {given}) -> {expected} {{ v.into() }}",
            "E0277",
            f"certwright::{expected}: From<certwright::{given}>",
        )
    yield Case(
        OPERATION_SIGNATURE + "a: &Account<'_, S, G, Unconfirmed>, input: OrderInput) "
        "{ drop(client.new_order(op, a, input)); }",
        "E0308",
        "expected `&Account<'_, _, _>`, found `&Account<'_, S, G, Unconfirmed>`",
    )
    yield Case(
        "fn invalid(names: DnsNames, v: &str) { let _ = OrderInput::new(names).with_profile(v); }",
        "E0308",
        "expected `ProfileSelection`, found `&str`",
    )
    yield wrong_argument("DnsNames", "OrderInput", "new_order(op, a, v)")
    for given in ("&Target", "&ListedCandidate", "&CandidateEvidence", "&OrderIntent"):
        yield wrong_argument(given, "&OrderReference", "read_order(op, a, v)")
    for given in ("&Target", "&OrderReference"):
        yield wrong_argument(
            given,
            "&ListedCandidate",
            "inspect_order(op, a, v, b)",
            ", b: &ListingBudget",
        )
    yield wrong_argument(
        "&CollectionBudget", "&ListingBudget", "list_orders(op, a, None, v)"
    )
    yield wrong_argument(
        "&CollectionBudget",
        "&ListingBudget",
        "inspect_order(op, a, c, v)",
        ", c: &ListedCandidate",
    )

    # RFC 8555 §§7.5.1 and 8.4. Only a fresh propagation decision may trigger validation.
    for given in ("&Target", "&AuthorizationObservation"):
        yield wrong_argument(given, "&AuthorizationRef", "read_authorization(op, a, v)")
        yield wrong_argument(given, "&AuthorizationRef", "inspect_authorization(op, a, v)")
    yield Case(
        "fn invalid(v: AuthorizationObservation) { let _ = v.challenge(); }",
        "E0599",
        "no method named `challenge`",
    )
    yield wrong_argument("AuthorizationObservation", "DnsApproval", "acknowledge(op, a, v)")
    for given in ("&Target", "&ChallengeDetails", "&ChallengeObservation"):
        yield wrong_argument(given, "&ChallengeRef", "read_challenge(op, a, v)")
    for given in ("&PublicKey", "&JwkThumbprint", "&KeyFingerprint"):
        yield wrong_argument(
            given,
            "&AccountKey",
            "dns01(op, v, order, auth)",
            ", order: &OrderSnapshot, auth: &AuthorizationSnapshot",
        )
    yield wrong_argument(
        "&CandidateEvidence",
        "&OrderSnapshot",
        "dns01(op, key, v, auth)",
        ", key: &AccountKey, auth: &AuthorizationSnapshot",
    )
    yield wrong_argument(
        "&AuthorizationObservation",
        "&AuthorizationSnapshot",
        "dns01(op, key, order, v)",
        ", key: &AccountKey, order: &OrderSnapshot",
    )
    for given in ("Dns01Material", "ChallengeRef", "Acknowledgment", "&DnsApproval"):
        yield wrong_argument(given, "DnsApproval", "acknowledge(op, a, v)")
    for kind in ("Dns01Material", "DnsApproval"):
        yield Case(
            f"fn invalid(v: {kind}) {{ let _ = v.clone(); }}",
            "E0599",
            "no method named `clone`",
        )
    yield Case(
        "fn invalid(v: Dns01Material, owner: &str, value: &str) "
        "{ let _ = v.approve(owner, value); let _ = v.approve(owner, value); }",
        "E0382",
        "moved value: `v`",
    )
    yield Case(
        OPERATION_SIGNATURE + "a: &Account<'_, S, G>, proof: DnsApproval) "
        "{ drop(client.acknowledge(op, a, proof)); drop(client.acknowledge(op, a, proof)); }",
        "E0382",
        "moved value: `proof`",
    )

    # RFC 8555 §§7.4, 7.4.2 and 11.1. A pin, a URL and signed DER are distinct inputs.
    for given in ("&OrderSnapshot", "&OrderReference", "&CandidateEvidence", "&Target"):
        yield wrong_argument(
            given, "&ReadyOrder", "finalize_csr(op, a, v, der)", ", der: &[u8]"
        )
    for given in ("&AccountKey", "&Signature", "&CheckedCsr", "&ExclusionWitness"):
        yield wrong_argument(
            given, "&[u8]", "finalize_csr(op, a, ready, v)", ", ready: &ReadyOrder"
        )
    yield Case(
        "fn invalid(s: Scope, op: OperationId, claim: AccountClaim, request: Finalization) "
        "{ let _ = PinIntent::finalization(s, op, claim, request); }",
        "E0624",
        "associated function `finalization` is private",
    )
    for given in ("&Target", "&OrderReference", "&CandidateEvidence", "&Primary"):
        yield wrong_argument(
            given,
            "&CertificateRef",
            "download(op, a, v, &Formats::PemChain, b)",
            ", b: &CollectionBudget",
        )
    yield wrong_argument(
        "&ListingBudget",
        "&CollectionBudget",
        "download(op, a, cert, &Formats::PemChain, v)",
        ", cert: &CertificateRef",
    )
    yield wrong_argument(
        "&MediaType",
        "&Formats",
        "download(op, a, cert, v, b)",
        ", cert: &CertificateRef, b: &CollectionBudget",
    )
    yield Case(
        "fn implicit(v: &Primary) -> &[u8] { v }",
        "E0308",
        "expected `&[u8]`, found `&Primary`",
    )
    for kind in (
        "OrderReference",
        "OrderSnapshot",
        "ReadyOrder",
        "AuthorizationObservation",
        "AuthorizationSnapshot",
        "ChallengeRef",
        "ChallengeSnapshot",
        "Dns01Material",
        "DnsApproval",
        "Acknowledgment",
        "ListCursor",
        "ListedCandidate",
        "CandidateEvidence",
        "CertificateRef",
        "Primary",
    ):
        yield no_display(kind)
        yield from no_serde(kind)

    for kind, variants in (
        (
            "OrderStatus",
            ("Pending", "Ready", "Processing", "Valid", "Invalid", "Unknown(_)"),
        ),
        ("OrderOrigin", ("Created", "Read", "Finalized")),
        (
            "ValidationProblemKind",
            ("Caa", "Connection", "Dns", "IncorrectResponse", "RejectedIdentifier",
             "Tls", "Unauthorized", "Other"),
        ),
        ("BindingConflict", ("Provisional", "Confirmed")),
        (
            "CreationAction",
            ("Quarantine", "ReconcileLocation", "InvestigateMissingLocation", "Stop"),
        ),
        (
            "AuthorizationStatus",
            (
                "Pending",
                "Valid",
                "Invalid",
                "Expired",
                "Deactivated",
                "Revoked",
                "Unknown(_)",
            ),
        ),
        (
            "ChallengeStatus",
            ("Pending", "Processing", "Valid", "Invalid", "Unknown(_)"),
        ),
        ("Formats", ("PemChain",)),
    ):
        yield exhaustive_match(kind, variants)


def record_examples():
    """Design §10.1. A v1 projection preserves evidence without restoring live permissions."""
    for kind in (
        "ProvisionalOrderRecord",
        "OrderRecord",
        "AuthorizationRecord",
        "ChallengeRecord",
        "CertificateRecord",
    ):
        yield Case(f"fn forge() -> {kind} {{ {kind} {{}} }}", None, "private fields")
        yield no_display(kind)
        yield from no_serde(kind)
    for given in ("&ProvisionalOrderRecord", "&OrderRecord"):
        yield wrong_argument(given, "&OrderReference", "read_order(op, a, v)")
    yield wrong_argument(
        "&OrderRecord", "&ReadyOrder", "finalize_csr(op, a, v, der)", ", der: &[u8]"
    )
    yield wrong_argument(
        "&AuthorizationRecord", "&AuthorizationRef", "read_authorization(op, a, v)"
    )
    yield wrong_argument(
        "&AuthorizationRecord", "&AuthorizationRef", "inspect_authorization(op, a, v)"
    )
    yield wrong_argument(
        "&ChallengeRecord", "&ChallengeRef", "read_challenge(op, a, v)"
    )
    yield wrong_argument("ChallengeRecord", "DnsApproval", "acknowledge(op, a, v)")
    yield wrong_argument(
        "&CertificateRecord",
        "&CertificateRef",
        "download(op, a, v, &Formats::PemChain, b)",
        ", b: &CollectionBudget",
    )


def checkpoint_examples():
    """Design §§8.3, 10.1 and 10.4. History cannot issue a permit or promote a candidate."""
    for kind in ("ListCursorRecord", "CollectionRecord", "RecoveredPrimary"):
        yield Case(f"fn forge() -> {kind} {{ {kind} {{}} }}", None, "private fields")
    for kind in (
        "ListCursorRecord",
        "CollectionRecord",
        "RecoveredPrimary",
        "CollectionDispatch<'_>",
        "CollectionOperation<'_>",
        "CollectionDebit",
        "CollectionSnapshot<'_>",
        "PrimaryArtifact<'_>",
        "PrimaryReceipt",
    ):
        yield no_display(kind)
        yield from no_serde(kind)
    for kind in (
        "CollectionDispatch",
        "CollectionOperation",
        "CollectionSnapshot",
        "PrimaryArtifact",
    ):
        yield Case(
            f"fn escape(v: {kind}<'_>) -> {kind}<'static> {{ v }}",
            None,
            "lifetime may not live long enough",
        )
    yield exhaustive_match(
        "BudgetStatus", ("Available", "Exhausted", "Deferred(_)", "Stale", "Denied")
    )
    yield exhaustive_match("CollectionCharge", ("Reserved", "Forfeited", "Settled(_)"))
    yield exhaustive_match("Formats", ("PemChain", "LocalPebble"))

    # Even with a checked resource, an account record or a local preflight cannot sign.
    for state in ("AccountRecord", "Unconfirmed"):
        for inputs, call in (
            ("v: &AuthorizationRef", "inspect_authorization(op, a, v)"),
            ("c: &ListCursor, b: &ListingBudget", "list_orders(op, a, Some(c), b)"),
            ("v: &ListedCandidate, b: &ListingBudget", "inspect_order(op, a, v, b)"),
            (
                "v: &CertificateRef, b: &CollectionBudget",
                "download(op, a, v, &Formats::PemChain, b)",
            ),
        ):
            yield Case(
                OPERATION_SIGNATURE + f"a: &Account<'_, S, G, {state}>, {inputs}) "
                f"{{ drop(client.{call}); }}",
                "E0308",
                f"expected `&Account<'_, _, _>`, found `&Account<'_, S, G, {state}>`",
            )

    # Read a checked cursor with a confirmed account. A digest alone cannot recover a URL.
    yield wrong_argument(
        "&ListCursorRecord",
        "&ListCursor",
        "list_orders(op, a, Some(v), b)",
        ", b: &ListingBudget",
    )
    yield wrong_argument(
        "&ListCursorRecord", "&ListingBudget", "list_orders(op, a, None, v)"
    )
    for given in ("&ListCursorRecord", "&ListCursor", "&Digest"):
        yield wrong_argument(
            given,
            "&ListedCandidate",
            "inspect_order(op, a, v, b)",
            ", b: &ListingBudget",
        )
    yield Case(
        "fn invalid(saved: &ListCursorRecord, hash: &Digest, routes: &RoutingPolicy, "
        "limits: &Limits, crypto: &impl Crypto) { let _ = saved.candidate(hash, routes, limits, crypto); }",
        "E0308",
        "expected `&Target`, found `&Digest`",
    )
    for given in ("&CollectionRecord", "&CollectionSnapshot<'_>"):
        yield wrong_argument(
            given,
            "&CollectionBudget",
            "download(op, a, cert, &Formats::PemChain, v)",
            ", cert: &CertificateRef",
        )
    for given in (
        "&CollectionRecord",
        "&RecoveredPrimary",
        "&PrimaryArtifact<'_>",
        "&PrimaryReceipt",
    ):
        yield wrong_argument(
            given,
            "&CertificateRef",
            "download(op, a, v, &Formats::PemChain, b)",
            ", b: &CollectionBudget",
        )
    yield Case(
        "fn invalid(req: DispatchRequest<'_>, charge: CollectionCharge) { req.record(charge); }",
        "E0308",
        "expected `usize`, found `CollectionCharge`",
    )
    yield Case(
        "fn invalid(snapshot: &mut CollectionSnapshot<'_>) { snapshot.attempts = snapshot.debits; }",
        "E0308",
        "expected `&[CollectionDispatch<'_>]`, found `&[CollectionDebit]`",
    )
    yield Case(
        "fn invalid(saved: &CollectionRecord) -> Option<&Primary> { saved.primary() }",
        "E0308",
        "expected `Option<&Primary>`, found `Option<&RecoveredPrimary>`",
    )
    yield Case(
        "fn implicit(v: &RecoveredPrimary) -> &[u8] { v }",
        "E0308",
        "expected `&[u8]`, found `&RecoveredPrimary`",
    )

    # Existing records or a listed order with matching names cannot supply a new observation.
    for bridge, parent, given, expected in (
        (
            "OrderRecord::from_observation",
            "AccountRecord",
            "CandidateEvidence",
            "OrderObservation",
        ),
        (
            "AuthorizationRecord::from_snapshot",
            "OrderRecord",
            "AuthorizationRecord",
            "AuthorizationSnapshot",
        ),
        (
            "ChallengeRecord::from_reference",
            "AuthorizationRecord",
            "ChallengeRecord",
            "ChallengeRef",
        ),
    ):
        yield Case(
            f"fn invalid(id: RecordVersion, parent: &{parent}, v: &{given}, "
            "routes: &RoutingPolicy, limits: &Limits) "
            f"{{ let _ = {bridge}(id, parent, v, routes, limits); }}",
            "E0308",
            f"expected `&{expected}`, found `&{given}`",
        )
    yield Case(
        "fn invalid(id: RecordVersion, parent: &OrderRecord, v: &CertificateRecord, "
        "issuance: RecordId, routes: &RoutingPolicy, limits: &Limits) "
        "{ let _ = CertificateRecord::from_reference(id, parent, v, issuance, routes, limits); }",
        "E0308",
        "expected `&CertificateRef`, found `&CertificateRecord`",
    )
    yield Case(
        "fn invalid(id: RecordVersion, cert: &CertificateRecord, body: RecordVersion, "
        "v: &RecoveredPrimary, crypto: &impl Crypto) "
        "{ let _ = PrimaryArtifact::from_primary(id, cert, body, v, crypto); }",
        "E0308",
        "expected `&Primary`, found `&RecoveredPrimary`",
    )
    for given, expected in (
        ("ListCursorRecord", "OrderReference"),
        ("CollectionRecord", "CertificateRef"),
        ("RecoveredPrimary", "Primary"),
        ("RecoveredPrimary", "CertificateRef"),
        ("CollectionDebit", "DispatchReceipt"),
    ):
        yield Case(
            f"fn invalid(v: {given}) -> {expected} {{ v.into() }}",
            "E0277",
            f"certwright::{expected}: From<certwright::{given}>",
        )


def renewal_examples():
    """Keep local parsing, historical identity and current eligibility distinct."""
    for kind in ("AriIdentifier", "Predecessor", "EligiblePredecessor"):
        yield Case(
            f"fn forge() -> {kind} {{ {kind}(Default::default()) }}",
            "E0423",
            "private fields",
        )
    yield Case("fn forge() -> RenewalInfo { RenewalInfo {} }", None, "private fields")
    for kind in ("AriIdentifier", "Predecessor", "EligiblePredecessor", "RenewalInfo"):
        yield no_display(kind)
        yield from no_serde(kind)
    yield exhaustive_match(
        "AriInputError",
        ("TooLarge", "InvalidCertificate", "InvalidAuthorityKeyIdentifier", "InvalidSerial"),
    )
    yield Case(
        "fn invalid(value: &str) { let _ = AriIdentifier::from_canonical(value); }",
        "E0624",
        "associated function `from_canonical` is private",
    )
    for given in ("&AriIdentifier", "&Predecessor", "&IssuanceRecord", "&Target", "&str"):
        yield wrong_argument(
            given,
            "&EligiblePredecessor",
            "renewal_info(op, directory, v)",
            ", directory: &DirectorySnapshot",
        )
        yield Case(
            f"fn invalid(v: {given}, input: OrderInput) {{ let _ = input.replacing(v); }}",
            "E0308",
            f"expected `&EligiblePredecessor`, found `{given}`",
        )
    for given in ("&AriIdentifier", "&EligiblePredecessor", "&IssuanceRecord", "&str"):
        yield Case(
            f"fn invalid(v: {given}, intent: OrderIntent) {{ let _ = intent.with_replacement(v); }}",
            "E0308",
            f"expected `&Predecessor`, found `{given}`",
        )
    for given in ("AriIdentifier", "Predecessor", "IssuanceRecord"):
        yield Case(
            f"fn invalid(v: {given}) -> EligiblePredecessor {{ v.into() }}",
            "E0277",
            f"certwright::EligiblePredecessor: From<certwright::{given}>",
        )


def revocation_examples():
    """Keep revocation-only accounts and approved classic issuances out of other operations."""
    for kind in ("IssuanceRecord", "RevocationOnly", "RevocationIntent"):
        yield Case(f"fn forge() -> {kind} {{ {kind} {{}} }}", None, "private fields")
        yield no_display(kind)
        yield from no_serde(kind)
    yield Case(
        "fn change(v: &mut RevocationOnly) { v.reference = v.as_unconfirmed().clone(); }",
        "E0616",
        "field `reference`",
    )
    for kind, variants in (
        ("RevocationAccess", ("Active", "Retired")),
        ("RevocationOutcome", ("Revoked", "AlreadyRevoked")),
        (
            "RevocationReason",
            (
                "Unspecified", "KeyCompromise", "CaCompromise", "AffiliationChanged",
                "Superseded", "CessationOfOperation", "CertificateHold", "PrivilegeWithdrawn",
                "AaCompromise",
            ),
        ),
    ):
        yield exhaustive_match(kind, variants)
    restricted = OPERATION_SIGNATURE + "a: &Account<'_, S, G, RevocationOnly>"
    for extra, call in (
        ("v: OrderInput", "new_order(op, a, v)"),
        ("v: ContactUpdate", "update_contacts(op, a, v)"),
        ("v: DnsApproval", "acknowledge(op, a, v)"),
        ("v: &ReadyOrder, der: &[u8]", "finalize_csr(op, a, v, der)"),
        ("v: &OrderReference", "read_order(op, a, v)"),
        ("v: &ChallengeRef", "read_challenge(op, a, v)"),
        ("v: &AuthorizationRef", "read_authorization(op, a, v)"),
        ("v: &AuthorizationRef", "inspect_authorization(op, a, v)"),
        ("v: &CertificateRef, b: &CollectionBudget", "download(op, a, v, &Formats::PemChain, b)"),
        ("v: &ListingBudget", "list_orders(op, a, None, v)"),
    ):
        yield Case(
            restricted + f", {extra}) {{ drop(client.{call}); }}",
            "E0308",
            "expected `&Account<'_, _, _>`, found `&Account<'_, S, G, RevocationOnly>`",
        )
    yield Case(
        restricted + ") { drop(client.read_account(op, a)); }",
        "E0308",
        "expected `&Account<'_, _, _, Unconfirmed>`",
    )
    for state in ("Confirmed", "Unconfirmed", "AccountReference", "IssuanceRecord"):
        yield Case(
            OPERATION_SIGNATURE
            + f"a: &Account<'_, S, G, {state}>, v: &IssuanceRecord, der: &[u8]) "
            "{ drop(client.revoke(op, a, v, der, None)); }",
            "E0308",
            "expected `&Account<'_, _, _, RevocationOnly>`",
        )
    for kind in ("&Digest", "&Primary", "&CertificateRef", "&Predecessor", "&AccountReference"):
        yield Case(
            restricted + f", v: {kind}, der: &[u8]) "
            "{ drop(client.revoke(op, a, v, der, None)); }",
            "E0308",
            f"expected `&IssuanceRecord`, found `{kind}`",
        )
        yield Case(
            OPERATION_SIGNATURE + f"a: &Account<'_, S, G, Unconfirmed>, v: {kind}) "
            "{ drop(client.read_account_for_revocation(op, a, v)); }",
            "E0308",
            f"expected `&IssuanceRecord`, found `{kind}`",
        )
    for kind in ("u8", "Option<u8>", "RevocationReason"):
        yield Case(
            restricted + f", r: &IssuanceRecord, der: &[u8], v: {kind}) "
            "{ drop(client.revoke(op, a, r, der, v)); }",
            "E0308",
            f"expected `Option<RevocationReason>`, found `{kind}`",
        )
    for given, expected in (
        ("RevocationOnly", "Confirmed"),
        ("IssuanceRecord", "RevocationOnly"),
        ("Primary", "IssuanceRecord"),
        ("RecoveredPrimary", "IssuanceRecord"),
        ("CertificateRecord", "IssuanceRecord"),
    ):
        yield Case(
            f"fn invalid(v: {given}) -> {expected} {{ v.into() }}",
            "E0277",
            f"certwright::{expected}: From<certwright::{given}>",
        )


def alternate_examples():
    """Only a live advertising edge can request a destination under its collection grant."""
    yield Case("fn forge() -> PathRef { PathRef {} }", None, "private fields")
    yield Case(
        "fn forge(id: ObservationId) -> Alternate { Alternate(Default::default(), id) }",
        "E0423",
        "private fields",
    )
    for kind in ("PathRef", "Alternate"):
        yield no_display(kind)
        yield from no_serde(kind)
        yield wrong_argument(
            f"&{kind}", "&CertificateRef", "download(op, a, v, &Formats::PemChain, b)",
            ", b: &CollectionBudget",
        )
    for kind in ("Target", "Link", "Primary", "Alternate", "CertificateRef", "RecoveredPrimary", "Download"):
        yield wrong_argument(
            f"&{kind}", "&PathRef", "download_alternate(op, a, v, &Formats::PemChain, b)",
            ", b: &CollectionBudget",
        )
    yield wrong_argument(
        "&ListingBudget", "&CollectionBudget",
        "download_alternate(op, a, selected, &Formats::PemChain, v)", ", selected: &PathRef",
    )
    yield wrong_argument(
        "&MediaType", "&Formats", "download_alternate(op, a, selected, v, b)",
        ", selected: &PathRef, b: &CollectionBudget",
    )
    yield Case(
        OPERATION_SIGNATURE + "a: &Account<'_, S, G, RevocationOnly>, v: &PathRef) "
        "{ drop(client.download_alternate(op, a, v, &Formats::PemChain, v.budget())); }",
        "E0308",
        "expected `&Account<'_, _, _>`, found `&Account<'_, S, G, RevocationOnly>`",
    )
    for given, expected in (("Alternate", "Primary"), ("Target", "PathRef"), ("Link", "PathRef")):
        yield Case(
            f"fn invalid(v: {given}) -> {expected} {{ v.into() }}",
            "E0277",
            f"certwright::{expected}: From<certwright::{given}>",
        )


def path_record_examples():
    """A portable edge or completed representation is never a live request permission."""
    for kind in ("PathRecord", "RecoveredAlternate"):
        yield Case(f"fn forge() -> {kind} {{ {kind} {{}} }}", None, "private fields")
        yield no_display(kind)
        yield from no_serde(kind)
        yield wrong_argument(
            f"&{kind}", "&PathRef", "download_alternate(op, a, v, &Formats::PemChain, b)",
            ", b: &CollectionBudget",
        )
        yield Case(
            f"fn invalid(v: {kind}) -> PathRef {{ v.into() }}",
            "E0277",
            f"certwright::PathRef: From<certwright::{kind}>",
        )
    for kind in (
        "PathRecordFields", "PathOperation", "PathSelection", "PathAttempt",
        "DownloadHead", "PathReceipt", "AlternateArtifact", "PathSnapshot",
    ):
        yield no_display(f"{kind}<'_>")
        yield from no_serde(f"{kind}<'_>")
        yield Case(
            f"fn escape(v: {kind}<'_>) -> {kind}<'static> {{ v }}",
            None,
            "lifetime may not live long enough",
        )
    for kind in ("AccountRecord", "Unconfirmed", "Confirmed", "RevocationOnly"):
        yield wrong_argument(
            f"&{kind}", "&AccountSnapshot", "resume_paths(v, cert, stored)",
            ", cert: &CertificateRef, stored: &CollectionRecord",
        )
    for kind in ("PathRecord", "RecoveredAlternate", "CertificateRecord"):
        yield wrong_argument(
            f"&{kind}", "&CertificateRef", "resume_paths(live, v, stored)",
            ", live: &AccountSnapshot, stored: &CollectionRecord",
        )


def packaged_client(root, toolchain, env):
    """Build the archive under its own lock and return rustc's dependency flags."""
    cargo = ["cargo", f"+{toolchain}"]
    subprocess.run(
        [*cargo, "package", "--quiet", "--frozen", "--no-verify", "-p", "certwright"],
        cwd=DEV,
        env=env,
        check=True,
    )
    (archive,) = (root / "target/package").glob("certwright-*.crate")
    with tarfile.open(archive) as package:
        package.extractall(root, filter="data")
    client = root / archive.stem

    # Keep even a nested temporary directory independent of the enclosing workspace.
    (root / "Cargo.toml").write_text(
        f'[workspace]\nmembers = ["{client.name}"]\nresolver = "3"\n', encoding="utf-8"
    )
    shutil.copyfile(client / "Cargo.lock", root / "Cargo.lock")
    output = subprocess.check_output(
        [
            *cargo,
            "check",
            "--quiet",
            "--frozen",
            "--lib",
            "--no-default-features",
            "--message-format=json-render-diagnostics",
        ],
        cwd=root,
        env=env,
    )
    artifacts = [
        event
        for event in map(json.loads, output.splitlines())
        if event["reason"] == "compiler-artifact"
        and "custom-build" not in event["target"]["kind"]
    ]
    (library,) = (a for a in artifacts if a["target"]["name"] == "certwright")
    (metadata,) = map(Path, library["filenames"])
    (serde,) = (a for a in artifacts if a["target"]["name"] == "serde")
    (serde_metadata,) = map(Path, serde["filenames"])
    # Cargo can use a separate output directory for each dependency.
    paths = {Path(file).parent for a in artifacts for file in a["filenames"]}
    if (
        library["features"]
        or Path(library["manifest_path"]) != client / "Cargo.toml"
        or metadata.suffix != ".rmeta"
        or serde_metadata.suffix != ".rmeta"
        or not all(path.resolve().is_relative_to(root) for path in paths)
    ):
        raise SystemExit("Expected an isolated client with no enabled features")
    dependencies = [
        f"--extern=certwright={metadata}",
        *(f"-Ldependency={p}" for p in sorted(paths)),
    ]
    return dependencies, f"--extern=serde={serde_metadata}"


def errors(stderr):
    """Use only primary diagnostics, never rendered snippets, notes or summaries."""
    for error in map(json.loads, stderr.splitlines()):
        primary = [span for span in error["spans"] if span["is_primary"]]
        if error["level"] != "error" or not primary:
            continue
        code = error["code"]["code"] if error["code"] else None
        labels = [span["label"] for span in primary if span["label"]]
        yield code, " ".join([error["message"], *labels])


def check_consumers(root, toolchain, env, dependencies, serde, examples):
    # Only the serialization probes can name the client's already locked Serde.
    # The control and all other crates see just the client. No example is executed.
    def compile_source(source, *extra):
        return subprocess.run(
            [
                "rustc",
                f"+{toolchain}",
                "--edition=2024",
                "--crate-type=lib",
                "--emit=metadata",
                "--crate-name=consumer",
                "--error-format=json",
                *dependencies,
                *extra,
                "-",
            ],
            input=f"#![allow(dead_code, unused_imports)]\nuse certwright::*;\n{source}\n",
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    control = compile_source(CONTROL, "-Dwarnings")
    if control.returncode or not (root / "libconsumer.rmeta").is_file():
        raise SystemExit(f"Positive control failed with {list(errors(control.stderr))}")
    print(f"{toolchain} accepted the positive control", flush=True)

    for case in examples:
        extra = [serde] if case.uses_serde else []
        result = compile_source(case.source, *extra)
        actual = list(errors(result.stderr))
        if result.returncode != 1 or not case.matches(actual):
            raise SystemExit(
                f"Expected {case.code or ''} {case.detail} for {case.source}\n"
                f"rustc exited with {result.returncode} and reported {actual}"
            )
    print(f"{toolchain} rejected all {len(examples)} examples for the expected reasons")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain", choices=("1.99.0", "1.101.0", "stable"))
    args = parser.parse_args()
    legacy = list(invalid_examples())
    accounts = list(account_examples())
    issuance = list(issuance_examples())
    records = list(record_examples())
    checkpoints = list(checkpoint_examples())
    renewals = list(renewal_examples())
    revocations = list(revocation_examples())
    alternates = list(alternate_examples())
    paths = list(path_record_examples())
    groups = (legacy, accounts, issuance, records, checkpoints, renewals, revocations, alternates, paths)
    examples = [case for group in groups for case in group]
    sources = {"".join(case.source.split()) for case in examples}
    counts = tuple(map(len, groups))
    if counts != (102, 75, 148, 28, 71, 35, 49, 23, 51) or len(sources) != len(examples):
        raise SystemExit(
            "Expected 102 core, 75 account, 148 issuance, 28 record, 71 checkpoint, "
            "35 renewal, 49 revocation, 23 alternate and 51 path recovery cases, all distinct"
        )
    with tempfile.TemporaryDirectory(prefix="certwright-contract-") as work:
        root = Path(work).resolve()
        env = dict(
            os.environ,
            CARGO_NET_OFFLINE="true",
            CARGO_BUILD_JOBS="1",
            CARGO_TARGET_DIR=str(root / "target"),
            CARGO_BUILD_BUILD_DIR=str(root / "build"),
            RUSTUP_AUTO_INSTALL="0",
        )
        dependencies, serde = packaged_client(root, args.toolchain, env)
        check_consumers(root, args.toolchain, env, dependencies, serde, examples)


if __name__ == "__main__":
    main()
