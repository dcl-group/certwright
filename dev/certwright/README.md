# certwright

An asynchronous Rust ACME client for DNS identifiers. Discover issuer capabilities, manage an
account, order certificates, handle DNS-01 challenges, submit a signed request and retrieve one
ordinary certificate chain at a time. Request renewal information, specify an explicit predecessor
and revoke with the issuing account. Account keys, DNS, scheduling, storage and certificate
verification belong to your application.

## Add the client

For the unpublished 0.2.0 candidate, point Cargo at a local checkout. This example assumes a sibling
directory named `certwright`. Enable `https` for the bundled connector.

```toml
[dependencies]
certwright = { path = "../certwright/dev/certwright", version = "=0.2.0", features = ["https"] }
```

The `https` feature includes the `aws-lc-rs` provider. Supply a Tokio runtime, a resolver and
explicitly approved roots. The connector does not load system roots. See
[Bundled HTTPS](#bundled-https) before sending a request.

The default configuration has no optional features. Supply your own transport and, for signed
operations, a cryptography provider. Enable only `aws-lc-rs` to use the bundled provider with your
transport. Applications do not need the test server.

## Read a directory

Run `cargo run --example directory` in this package. The [example](examples/directory.rs) implements
a synthetic transport and clock and supplies an in-memory observer. No network access or account key
is needed. A real application awaits the same call.

```rust
let result = client.directory(&operation, client.scope().directory()).await;
match result {
    Ok(observed) => {
        let revision = observed.value.endpoint_revision();
        let directory = observed.value.data();
        // Inspect capabilities and save the observation in protected caller state.
    }
    Err(failure) => {
        let attempt = failure.evidence.decisive_attempt();
        // Inspect committed holds and reconcile any missing acknowledgment before proceeding.
    }
}
```

Use a fresh operation ID for each discovery, a deadline issued by the same client and a finite
timeout for each observer commit. The client accepts only a complete HTTP 200 with a validated
directory. A stale completion cannot replace a newer snapshot. A change to an executable endpoint
advances the revision even if the previous address returns. Descriptions and terms remain inert.
Read the last published value with `client.cached_directory()?`. A missing snapshot returns
`Ok(None)` without I/O. Both `FailureKind` from this getter and `Failure` from a request implement
`std::error::Error`. Only the request failure carries exchange evidence.

`VolatileObserver::new` permits discovery and unsigned renewal checks. To link one fresh account
inventory, create an `Arc<IsolatedRegistry>` and call
`VolatileObserver::for_account(Arc::clone(&inventory))?` once. Retain that same inventory for every
worker. The journal and registry check the current key role and any parent pin together when
committing a debit. The inventory cannot be linked again after dropping the journal.

The limit of 1,024 attempts counts each nonce request separately. No debit is evicted. This journal
cannot recover after exit or authorize an automatic retry. Missing delay evidence on a required
hold, a lost response head or an abandoned dispatch can block the instance. A service that must
survive restart needs a durable `Observer`. Persist each debit, head and applicable hold before
acknowledging the corresponding callback. Never replay a request because a future was dropped.

A failed body can leave a committed hold even when the primary failure is `InvalidResponse` or
`Deadline`. On the decisive attempt, inspect `status`, `metadata` and its retry advice,
`headers_recorded` and `body_limit_recorded`. Reconcile them with the journal before scheduling more
work. An accepted head provides its original provider binding through `ReceiptMetadata::scope`. Keep
the directory and resource addresses out of ordinary logs.

## Work with one account

Run `cargo run --features aws-lc-rs --example account`. The
[offline example](examples/account/main.rs) recovers a lost registration, clears a contact and
handles a separate registration refusal with external account binding (EAB). Its
[in-memory adapter](examples/account/offline.rs) checks the scripted exchanges. A network
application must additionally configure routing, TLS, durable accounting and key custody.

1. Provision a dedicated signer. Bind the account claim to its versioned key fingerprint and
   inventory. Use `AccountIdentity::new` to borrow the current directory and these collaborators.
   Use `lookup_account` only with a key already recognized by the inventory. It never registers.
2. For a new key, use `PendingAccount` and an explicit `Registration`. Review advertised terms
   independently and pass `TermsConsent::approve` the exact reference. A refresh requires fresh
   approval. Use `with_eab` for a provisioned external credential. A 200 for an existing account
   cannot prove the external association. Call `require_external_association` if your policy
   requires it, and enforce the same policy across workers.
3. On success check `snapshot.usable()` and commit the exact account URL under the original claim.
   The isolated inventory provides `record_confirmation`. A saved `AccountRecord` contains sensitive
   plaintext observations. Borrow the exact bytes with `encoded.as_bytes()` on the `EncodedRecord`
   returned by `encode()`. Authenticate and encrypt those bytes. Keep an independent authoritative
   revision. Use `resume_account` to check the actual key, then `read_account` with an unconfirmed
   binding to obtain a new authenticated view.
4. Send only an explicit `ContactUpdate::replace` or provider-approved `ContactUpdate::clear`. Check
   `AccountOrigin` on success. A missing or different echo leaves the effect unknown. Reconcile with
   a new read. If the read also omits `contact`, keep the requested change open and retain the last
   confirmed list separately, as in the example's `PendingClear`. No contact URI or terms link is
   followed automatically.

A failed registration can still create an account. Retain its charge, original key and any
`evidence.provisional_account` for comparison using `with_provisional`. A caller-approved lookup may
recover a binding. Only an acknowledged HTTP 400 with a matching top-level `accountDoesNotExist`
problem on that POST yields `AccountLookup::Absent`. A delayed creation can still take effect. Never
treat a miss as permission to repeat the registration.

For HS256, verify at least 32 original decoded key bytes before provisioning an `EabHandle`
([RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2)). Resolve short or unknown
lengths with the provider before a new binding. This local requirement does not revoke an existing
account. A generic HTTP 403 cannot establish whether the provider consumed the credential. The
example's `OperatorReview` preserves both the refusal and the original-key lookup miss. Keep the
reservation. A new submission requires provider assurance about the request and credential, an
audited operator decision, the same pending key, current consent and a new admission. The volatile
observer has no override.

If `evidence.operator_action()` returns a challenge, stop changes such as registration and contact
updates across this client's provider scope. You can still perform authorized reads. Resolve the
challenge out of band. For a complete challenge, fetch the directory again, review the HTTPS terms
and supply the latest original challenge and a fresh approval to `confirm_operator_action`. An
incomplete challenge cannot be approved through this method. Record withdrawal and resolution in
your shared policy. Start any newly approved operation with a fresh admission.

## Choose a transport

Use a generic function when each client can keep its own transport type. When configuration must
select one of two adapters for a single client type, use `EitherTransport<L, R>`. Construct only the
chosen adapter with `EitherTransport::left(local)` or `EitherTransport::right(https)`. Use that
adapter's routing policy and connector identity. A failure ends the exchange. There is no fallback.
To switch adapters, construct a new client and fence any change in policy or trust with a new
generation.

The adapter and suspended body are stored inline. Measure the future in your application with its
actual adapters, target and build profile. If a nested operation makes its caller too large,
consider boxing just that operation. For example, the following function borrows any configured
client and returns all evidence to its caller.

```rust
use certwright::{
    Account, Client, Clock, Crypto, Observer, OperationContext, OrderInput, OrderSnapshot,
    Outcome, Registry, Signer, Transport,
};

async fn submit<T: Transport, O: Observer, C: Clock, K: Crypto, S: Signer, G: Registry>(
    client: &Client<T, O, C, K>,
    op: &OperationContext<'_>,
    account: &Account<'_, S, G>,
    input: OrderInput,
) -> Outcome<OrderSnapshot> {
    Box::pin(client.new_order(op, account, input)).await
}
```

Boxing adds a heap allocation. It does not start a task or change cancellation. If the future is
dropped, reconcile the original operation through the journal before authorizing more work.

## Address policy

Construct a `DirectoryUrl` with the active `Limits` and bind it to a provider ID and generation with
`Scope::new`. A `RoutingPolicy` starts with that exact directory, its origin for advertised
endpoints and conservative public address ranges. A second origin needs explicit approval per
purpose. Address pins replace the public range for that origin and purpose. Even a loopback test
needs an explicit pin.

Supply a bounded `Resolver` that returns a complete candidate set and stops on drop. The client
ships no implicit system resolver. A connector must check the actual peer against the selected
address before TLS. The application remains responsible for blocking routes or network address
translation that conceal the ultimate destination.

## Bundled HTTPS

Enable `https` and supply a bounded resolver. Validate and approve the trust source before use.

- Use `HttpsTransport::new(policy.clone(), resolver, roots)` with a nonempty slice of trusted DER
  certificates. If any anchor cannot be imported, construction fails. Import only extracts anchor
  fields and does not establish that a certificate is trustworthy.
- Use `HttpsTransport::with_root_store(policy.clone(), resolver, store)` with a nonempty
  `rustls::RootCertStore` from a compatible rustls 0.23 dependency. Supply a complete, validated set
  of anchors. The connector checks that the store is nonempty and preserves the supplied subjects,
  public keys and name constraints. It adds no system roots.

For example, if the application has approved the complete
[webpki-roots](https://docs.rs/webpki-roots/latest/webpki_roots/) catalog, it can pass the prepared
anchors directly. The application supplies and updates this dependency.

```rust
let store = rustls::RootCertStore {
    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
};
let transport = HttpsTransport::with_root_store(policy.clone(), resolver, store)?;
```

Fence earlier work and use a new scope generation, connector and client on every trust change, even
when returning to an earlier set of roots. Pass the transport, observer, `TokioClock::new()`,
limits, original policy and checked product identity to the client. A wrapper around
`HttpsTransport` must forward `Transport::tls_policy` and `Transport::preflight`. A missing runtime
then fails locally before allocation. Use the actual connector and version in `ProductVersion`. The
[directory example](examples/directory.rs) illustrates the argument order for `Client::new`.

Poll the operation on a Tokio runtime with I/O and time enabled. Use `Builder::enable_all` when
constructing the runtime. Disabling a required driver can cause Tokio to panic. Each dispatch uses a
fresh HTTP/1.1 connection and explicit TLS 1.2 or 1.3 trust. The endpoint must select `http/1.1`
with ALPN. No proxies, redirects, pooling, early data or hidden retry. Hyper exposes normalized
framing and can remove a conflicting Content-Length. Require `FramingPolicy::RawHttp1` and an
appropriate custom adapter when you need proof about the original fields.

`FailureKind::TlsCertificate` identifies a local rejection of the HTTPS peer's certificate or name.
Check the configured identity and trust policy. A TCP refusal or interrupted handshake without that
evidence yields `FailureKind::Transport`. A certificate error during address resolution concerns the
resolver and also yields `FailureKind::Transport`. Check the stage, effect and committed debit.
Neither category authorizes replay. A remote ACME problem classified as `ValidationProblemKind::Tls`
describes the issuer's validation of an identifier.

### Choose the TLS policy

Parse a configuration value with `name.parse::<TlsPolicy>()?`. The names below are case-sensitive.
Use the default only when the setting is absent. Propagate errors on empty or unknown values so a
typo cannot weaken the requested policy.

The default `TlsPolicy::PreferHybrid` (`prefer_hybrid`) puts X25519MLKEM768 first when available.
The server can select another supported group or TLS 1.2 in the same handshake. To require TLS 1.3
with X25519MLKEM768 (`require_hybrid`), configure the route **before** building either trust
constructor. Pass the same route to the client.

```rust
use certwright::{HttpsTransport, TlsPolicy};

let policy = policy.with_tls_policy(TlsPolicy::RequireHybrid);
let transport = HttpsTransport::new(policy.clone(), resolver, roots)?;
```

The policy covers discovery, auxiliary nonce requests, accounts, orders, authorization and challenge
operations, all download paths including MTC, renewal information and revocation. It also applies to
every approved secondary origin and authorized retry. The required mode offers only the selected
pair. If unavailable locally, construction fails. An incompatible peer cannot receive HTTP, and the
connector never retries with weaker settings. Changing the policy requires a new scope generation.
Server identity, trust, address checks and limits still apply. This setting is independent of the
leaf and account algorithms.

Inspect `evidence.attempts` on success or failure. Each attempt owns its own selection. The observer
can also read `Receipt::tls()` when committing a response head.

```rust
let negotiated = evidence.decisive_attempt().and_then(|attempt| attempt.tls);
let selected = negotiated.map(|tls| (tls.version(), tls.group().iana_id()));
```

An unfinished handshake has no selection. A completed handshake can be visible even when HTTP
failed. A custom adapter is responsible for constraining its own TLS implementation. To support the
required mode, declare it in `Transport::tls_policy` and call `Dispatched::record_tls` after
authentication and before writing HTTP. Stop on any error.

### Check a route without sending HTTP

With `https`, call `Client::probe_tls` to check a provider before saving a connection policy. Use a
fresh operation context. To check the configured directory, pass `Purpose::Directory` and
`client.scope().directory().target()`. If a directory advertises a separate renewal information
origin, approve it for `Purpose::RenewalInfo` when constructing the route. You can check that base
directly, without a certificate identifier. A renewal information target must have no query,
including an empty one.

```rust
use certwright::Purpose;

if let Some(base) = directory.data().renewal_info() {
    let checked = client.probe_tls(&op, Purpose::RenewalInfo, base).await?;
    let version = checked.value.version();
    let group = checked.value.group().iana_id();
}
```

The connector applies its normal address, trust, server name, TLS and HTTP/1.1 ALPN checks, then
closes the stream. It sends no HTTP request or account credentials. There is no nonce lookup,
signature or change to the cached directory. The result describes only that connection. It grants no
authority for another operation, which will negotiate its own connection.

The observer must recognize `Method::TlsProbe` at admission and dispatch. The purpose selects the
route. Charge one attempt with zero body bytes. Expect settlement without a response observation.
Keep any existing hold and reconcile a missing acknowledgment. Check
`failure.evidence.decisive_attempt().and_then(|a| a.tls)` if an authenticated handshake preceded a
failure such as missing ALPN. A generic transport failure does not establish which TLS groups the
peer supports.

Use the built-in connector directly or through `EitherTransport`. A selected custom adapter returns
`FailureKind::Unsupported` before allocation, even if it wraps the built-in connector.

### Distinguish an early connection failure from a missing response

Use `attempt.http_write()` for each attempt, including separate nonce requests. A TLS refusal can
leave `attempt.handed_off()` true and the stage at `Stage::PossibleWrite`. The built-in connector
can still report `HttpWrite::NotStarted` because the request never reached its HTTP driver. A
completed handshake without an acceptable application protocol can produce the same result. Neither
a missing TLS report nor a missing status proves that HTTP stopped early.

In `Observer::settle`, commit `settlement.may_have_lost_hold()` with the attempt. A proven pre-HTTP
stop cannot hide a server response. Keep existing holds, the dispatch debit, body charge, pin and
mutation certainty. Reconcile any missing commit by attempt ID. No observation here authorizes a
retry.

`EitherTransport` preserves the selected connector's behavior. A custom adapter, including a wrapper
around the built-in connector, reports `HttpWrite::Possible` after handoff. This result also covers
a request with a known response.

## Local cryptography

The default build accepts a caller's `Crypto` implementation. Enable `aws-lc-rs` for `AwsLcCrypto`
and `AwsLcSigner` without the HTTP connector. Attach the provider once with
`let client = client.with_crypto(AwsLcCrypto);`. Existing deadlines, accounting and cached
observations still belong to this client.

Use `AccountKey::from_jwk` for a public P-256 JWK or `AccountKey::from_spki_der` for the DER public
key. Validate using the attached provider. The JWK thumbprint used for DNS-01 and the versioned SPKI
fingerprint used for key separation have distinct types. Supply an already provisioned, dedicated
ES256 key to the signer. An `EabHandle` binds an external account ID and opaque MAC key reference to
one registration target, scope and pending key. The provisioner must check the original decoded
secret length before constructing the handle.

To call `AwsLcSigner::new` or supply the bundled provider's HMAC key, declare `aws-lc-rs` as a
direct dependency of the application. Resolve the same version as this crate. This build uses
`1.20.0` with default features disabled and `aws-lc-sys` enabled. Pass a `signature::EcdsaKeyPair`
for `ECDSA_P256_SHA256_FIXED_SIGNING` and an `Arc<aws_lc_rs::hmac::Key>` for `HMAC_SHA256`,
respectively. Provision the keys outside this library.

## Check a certificate request locally

Parse the approved names with `DnsNames::parse`. Require ASCII input and use the exact same checked
set for the order. Call `CheckedCsr::from_der(der, &names, client.crypto(), client.limits())` with
the caller-signed PKCS #10 request. This checks the DNS set, the supported public key and signature
syntax without traffic. The caller must verify the signature and prove key possession. Keep the DER
and the resulting fingerprints out of routine logs.

## Issue a certificate

Run `cargo run --features aws-lc-rs --example minimal` to follow the
[offline issuance example](examples/minimal/main.rs). It uses a fresh in-memory inventory and
synthetic DNS observations. It has no persistent authority after exit.

Start with the current directory and a confirmed account. Retain one checked `Account` and the same
authoritative observer and registry for the workflow. Use a fresh `OperationContext` per explicit
call. Poll only after checking time, cancellation, retry advice, provider holds and remaining
credit. A custom observer must implement `supports_issuance` and coordinate the actions in
`Plan::issuance`. The default refuses issuance. `VolatileObserver::for_account` can serve one
isolated process. For order searches and downloads implement `Observer::check_budget` as well. Its
default denies these operations. The client can cancel this read before a nonce exchange or
signature. Recheck the remaining grant and all outstanding reservations atomically at dispatch.

1. Prepare `OrderInput::new(names)`. Optionally add an explicit `with_profile` selection from the
   current directory. Call `client.new_order(&op, &account, input).await`. Retain the successful
   `OrderSnapshot` and its exact `reference()`. Inspect `observation().requires_reconciliation()`
   before acting on an unexpected early processing or valid status. If the order arrives `Ready`, go
   to step 4. The issuer may already have the required authorizations.
2. On `Pending`, call `read_authorization` for the listed references. Reuse an unexpired valid
   authorization. When a DNS-01 choice is missing, ambiguous or denied by routing policy, the
   operation fails. Keep the checked name and any shorter deadline in the attempt's
   `issuance.authorization()`. Only a current, resolved active read at `Stage::Validated` can lift
   an earlier suspension or establish a later explicit deadline. For a pending selection call
   `client.dns01(&op, key, &order, &auth)` with the public account key from `Signer::public`. This
   local calculation returns an observed `Dns01Material`. Check every known member's name and
   wildcard flag against the requested set, including names learned on other orders. Publish the TXT
   value and verify propagation independently.
3. Pass the observed owner and exact value to `material.approve(owner, value)`. Supply the returned
   single-use approval to `acknowledge`. The base name and wildcard can require two values at one
   owner. Preserve each sibling during cleanup. `read_challenge` and `read_authorization` never
   trigger a validation. A direct challenge read remains subject to the selected member's earlier
   deadline even when a pending reply omits it. A processing challenge can include a diagnostic
   while validation continues. Stop on a failed authorization or selected DNS-01 challenge, even
   when a direct route is unavailable. Reconcile unknown states. If a sibling shortens the
   validation window, obtain fresh material and confirm propagation again before acting.
4. If the order was pending, call `read_order` on the original reference. Only `ready()` supplies a
   current `ReadyOrder`. You may skip unread authorizations on a ready order. Every known member
   must be valid and unexpired, including any shared with another order. Reconcile interrupted reads
   before submitting. Submit the exact checked request through `finalize_csr` after verifying the
   CSR signature yourself. The observer checks the current order revision and serializes submission.
   A later ready read cannot release an unresolved attempt. On `Processing` schedule another read.
   Stop on invalid or unknown states. Keep an earlier expiry when a ready response omits it. A
   competing profile selection can withdraw an earlier ready view until a separate read confirms the
   selection.
5. On a reconciled valid order use `certificate()`, `Formats::PemChain` and a finite
   `CollectionBudget` with `download`. The result is one **unverified** `Primary`. Inspect `pem()`,
   `certificates()` and `metadata()` explicitly. Independently check the leaf key, all names, path,
   purpose, validity and revocation before use. Only the isolated test server may use
   `Formats::LocalPebble`.

An unambiguous HTTP 400 `invalidProfile` problem on a profiled creation or finalization yields
`Rejection::InvalidProfile`. Record the refusal and check both acknowledgment and settlement. Keep
the selected profile. A new submission needs a fresh ready read and a separate decision on the
identical CSR. No fallback or automatic retry occurs.

When migrating from 0.1.0, update any handler for a profiled creation that previously treated this
complete refusal as an unknown outcome. It now yields `Certainty::Rejected` and
`CreationAction::Stop`. A nested problem, a contradictory status or an unsolicited profile refusal
cannot establish this result.

### Diagnose an invalid order

An order can fail while its last observed authorizations are still pending. Stop issuance and check
`order.error()`. To learn which names failed, take the members from the current invalid
`OrderSnapshot`. For each separately approved read, call
`client.inspect_authorization(&op, &account, member).await` under the original account. On restart,
refresh the account and reread the saved order first.

Check `observed.value.name()` and `observed.value.name().is_wildcard()` together. Read `status()`,
`expires()` and `challenges()` on the observation. Use `problem.validation_kind()` on a challenge's
`error()` to recognize a reported cause without logging its text. A processing challenge can include
an earlier error. A CAA refusal, an expired member or a failed read alone cannot establish a DNS
validation failure. Keep unresolved cases separate. Deduplicate confirmed failures according to your
policy, even when you repeat the read.

The observer sees `Issuance::InspectAuthorization` under `Purpose::ReadAuthorization`. Charge each
exchange and check the same account, creation, current order revision and membership at admission
and dispatch. The returned `AuthorizationObservation` contains no challenge token or approval.
Refresh a shared member under a live order before using it again. A pending member with no DNS-01,
several DNS-01 entries or a DNS-01 URL shared with another type requires a fresh read started after
that observation. Keep those results unresolved. An invalid authorization or a single unambiguous
failed DNS-01 on a pending authorization continues to block that member.

A journal can receive the earlier result after a newer refresh has already completed. Apply a
shorter deadline or suspension to outstanding work as well. Use each nonce request's parent ID to
check the original operation at admission and dispatch. The nonce request itself has no issuance
action. Keep a recorded debit if the operation stops before handoff. Discard earlier DNS material
and propagation approvals whenever a required member is suspended or its deadline shortens the
decision window. Even after a successful refresh, derive new material and check propagation again
before approving the challenge.

The client checks any UTC expiry on the plan again before handing a request to the transport,
including on a nonce request. The original monotonic deadline still applies. In a custom transport,
call `Dispatched::check` after resolution, after TLS and before writing. A stop after handoff can
leave a mutation unresolved.

### Select an alternate chain

For `Formats::PemChain`, inspect `primary.paths()` and choose a `PathRef`. Each `download_alternate`
takes the confirmed account, selected path, original format and original collection grant. It sends
a separate POST-as-GET. The returned `Alternate` has the same exact leaf DER and may have different
intermediates. Recheck trust independently for every path. Preserve the primary even if an alternate
fails.

Record `advertised_by()` separately from `observed_by()`. When two sources advertise the same
target, consult `incoming_sources()` and use `fetched_by()` to find the original fetch. A repeated
visit cannot replenish credits. Nonce requests spend HTTP credit. An interrupted read can retain the
entire byte allowance. Only a successful operation result carries outgoing path references. Keep the
original PEM and the response's actual media type in protected storage.

### Retrieve Merkle Tree Certificates

Enable `mtc` alongside your chosen transport and provider. Use the
[offline example](examples/mtc/main.rs) to follow an ES256 account, a caller-signed ML-DSA-44
request and two representations of an issuance. It uses synthetic inputs and demonstrates retrieval
only.

1. Review the issuer's exact profile, leaf key algorithm and support for MTC draft 09 and Trust
   Anchor IDs draft 08. Create `MtcCapability::new` with that scope, profile, algorithm, format
   policy and limits. Use `Formats::MtcFlexible` to offer extended PEM first and allow ordinary PEM,
   or `Formats::MtcStrict` to require extended PEM. The choice holds for every path.
2. Enable creation with `client.with_mtc(capability.clone())`. Select the advertised profile on the
   current directory and call `OrderInput::new(names).with_mtc(profile, &capability)`. Submit the
   matching signed CSR when ready. An algorithm or profile alone never opts in. Call
   `client.without_mtc()` to stop new MTC orders while retaining the decoder for existing work.
3. Use `download` with the original formats and collection grant. Keep the primary available
   independently of later visits. Inspect `properties()` on each candidate. `None` means ordinary
   PEM. An encoded empty list is present. Preserve the exact response bytes with their fetch ID.
4. For one selected `PathRef`, call `download_mtc_path(&op, &account, path, None)`. A 202 on an
   exclusively optional path yields `MtcPath::Pending`. Persist the attempt, byte charge and
   schedule. Get the current schedule from `path.pending()`, check provider holds and call
   `schedule.approve(not_before)`. Choose a positive delay if usable advice is missing. Approval
   commits the earliest permitted time for that response within this client. You may extend it but
   cannot move it earlier. An extension invalidates prior approvals. When due, start a new operation
   with `Some(&approval)`. The original collection still limits attempts, bytes, paths and expiry.
   The library never sleeps or polls on your behalf.
5. Treat every `MtcPath::Complete` as unverified. Independently check the issuer, trust data, log
   consistency, cosigners, inclusion, time, names, usage and reserved key. Bind each result with
   `MtcVerification` to its fetch and response digest. `Primary::compare_mtc` checks your supplied
   issuance identities. It cannot verify the proofs or authenticate your evidence.

For restart, use `AccountRecord::new_mtc` or `AccountSnapshot::mtc_record` and an authenticated
`OrderIntent::with_mtc` binding. Store the complete `PathSnapshot`, each alternate POST in
publication order and the latest pending rows. Supply these as an `MtcSnapshot` to
`CollectionRecord::new_mtc` or `decode_mtc`. Revalidate before `resume_paths`. Approve restored
timers again using the saved caller decision and compare fresh verification results with
`CollectionRecord::compare_mtc`. Use only the latest returned handles. A successful MTC rebind
supersedes earlier paths on the same order in this client. Keep MTC renewal and revocation disabled
until issuer-specific support has been established.

### Recover an interrupted order

Always preserve the operation evidence, including on failure. After a failed `new_order` use
`failure.creation_action()` to distinguish a confirmed conflict, a provisional Location, a missing
Location and other stops. Quarantine a confirmed conflict even if the response supplied a URL.
Reconcile an eligible provisional reference with a separate authorized `read_order` after resolving
journal uncertainty. Never retry a creation automatically.

Without a usable Location, a separate `ListingBudget` can fund `list_orders` and `inspect_order` if
the account supports listing. Each call reads one page or one candidate. A matching candidate has no
order permissions. Even a complete list cannot exclude delayed creation.

Protect each v1 record and its parent revision. `OrderRecord::from_observation`,
`AuthorizationRecord::from_snapshot`, `ChallengeRecord::from_reference` and
`CertificateRecord::from_reference` capture observations without retaining the DNS token.
Authenticate the original intent, current revision, caller records and ledger separately. On
restart, revalidate the directory and account and reread the saved order before taking action.
Obtain fresh authorization and propagation evidence. A restored `CollectionRecord` compares
independent dispatch and debit rows and reparses the protected primary without granting trust.

Use `CollectionRecord::new` and `decode` when all operations share the same certificate revision and
nonce endpoint. If either changed, use `new_with_history` and `decode_with_history`. Supply one
authenticated `CollectionOperation` for each operation that reached dispatch, including one that
only fetched a nonce. Sort by operation ID. The caller retains the original grants, endpoint history
and any earlier order deadline outside the portable v1 record.

### Resume alternative visits

Use `PathRecord::from_reference` to preserve an accepted edge. Save each original publication with
`PathReceipt::from_primary` or `PathReceipt::from_alternate`, its body, checked head and exact
outgoing edge versions. Authenticate the latest store revision as well as the original grants,
operation bindings, dispatches, debits and representation history.

Use `CollectionRecord::new_with_paths` and `decode_with_paths` with the complete `PathSnapshot`. The
resulting `paths()`, `primary()` and `alternates()` describe historical facts. They grant no
requests. Reconcile interrupted visits and holds. Read the directory, account and order on the new
client and commit revalidated parent and child revisions together. Keep the original receipts and
byte charges.

Call `client.resume_paths(&account_snapshot, certificate, &collection)` with those fresh
observations and a durable observer. Select an unfinished edge from the returned list for an
explicit `download_alternate` operation. A completed destination stays attached, including when
another source also links to it.

### Run a supervised recovery

Run `cargo run --features aws-lc-rs --example restart`. The
[supervisor](examples/restart/service.rs) opens a new local store and keeps the account and storage
keys outside each worker. The [worker](examples/restart/session.rs) starts with one known account,
the exact order Location and a prior submission. It can read that order and collect a candidate. It
cannot register, create orders or submit another CSR.

The example interrupts the first worker after the primary response headers. A new process rechecks
the protected records, charges the full outstanding allowance, then reads the account and order
again and completes the download. The third worker restores the primary locally. A fourth,
explicitly authorized worker refreshes the account and order, commits the new parent and artifact
revisions and retrieves one alternate. The last worker restores both chains locally. These five
starts produce 15 debits, 14 settlements and two representations of one issuance. The program exits
successfully only if its checks pass. No certificate is deployed.

The [example store](examples/restart/session/records/artifacts.rs) accepts only the demonstration's
two known download response shapes and exact destinations. Use a complete protected receipt schema
and preserve every approved relation when adapting it to other issuers.

The standalone script leaves the representations unverified. A caller can separately record an
independent decision about the primary. Keep its exact fetch, leaf and representation digests and
issuer with the new artifact revision. A past decision cannot establish current trust or authorize
revocation.

The [journal](examples/restart/service/vault.rs) uses a private temporary file, an ephemeral key,
encrypted authenticated records and a committed boundary retained by the supervisor. It serializes
one worker at a time. The scripted callbacks use blocking pipes and a watchdog. Use bounded
asynchronous storage in a network service. To recover from loss of the supervisor or machine,
protect the keys and latest revision in independent persistent storage. The example discards them
when it exits.

## Check renewal eligibility

Authenticate the original accepted leaf, its canonical DNS names, issuer, expiration and issuance ID
in your inventory. Use `IssuanceRecord::from_trusted_classic` with the original account and leaf DER
digest. Keep that digest separate from the digest of the complete PEM representation.
`Predecessor::from_trusted` checks the digest and certificate expiration. It returns `Ok(None)` when
the certificate has no authority key identifier for
[ARI](https://www.rfc-editor.org/rfc/rfc9773#section-4.1).

The [scheduler example](examples/scheduler/main.rs) advances a test clock through three explicit
GETs. Run `cargo run --features aws-lc-rs --example scheduler`. Supply fresh uniform draws and store
the chosen instant in a real scheduler. The example fixes two offsets for repeatability.

Call `approve` after checking that the certificate still needs renewal. A client with no signer can
use that approval and a current directory for one `renewal_info` GET. A missing endpoint yields
`Unsupported`. If the approval expires or is withdrawn before delivery, the operation returns the
evidence of any settled response without publishing a renewal window. Select a randomized instant
between `start()` and `end()` using your own scheduler. Inspect the decisive receipt's retry advice
separately. A usable window survives missing or invalid advice. Back off polling and still act on
urgent renewal, subject to holds. Keep the explanation URL inert. At replacement persist the
decision and call `withdraw` on the shared predecessor. Recheck that decision across workers and
after restart.

To request a replacement, pass `OrderInput::new(names).replacing(&approved)` to `new_order`. Use the
same account and at least one identical identifier, including its wildcard marker. Preserve the
expected echo with the original intent on all later reads. A definite refusal requires a separate
decision and budget before trying an ordinary order. An uncertain reply requires reconciliation.

## Revoke an issued certificate

Before retiring an account, stop new work in the shared observer. While the account is still active,
admit only explicitly approved operations for known outstanding orders. Check ownership and the
allowlist across all workers at admission and dispatch, including each nonce request. Reconcile
uncertain effects under the original account. Retirement closes ordinary recovery.

Authorize the exact issuance and optional `RevocationReason`. Narrow an active account with
`as_revocation_only()`. For a locally retired account, separately authorize
`read_account_for_revocation` using an unconfirmed binding and the approved issuance. Only a
matching, CA-valid issuer grants a view for that issuance. No ordinary operations accept it. An
application observer must opt in with `supports_revocation`, implement `check_revocation` and
recheck the protected decision atomically at every dispatch, including nonce acquisitions.

Compare a checked account Location to the bound URL before acknowledging a successful account read.
Keep any conflict in the shared store. At settlement retain `AttemptSummary::account_status` even
when the caller receives no usable account. A terminal account status blocks later use of the
issuer. An unknown status requires fresh confirmation.

Use the original primary leaf DER with `revoke`. Distinguish `Revoked` from `AlreadyRevoked`. The
latter requires a complete, acknowledged HTTP 400 problem. On uncertain delivery, preserve the debit
and the attempt and stop for reconciliation. The local deployment decision is separate.

## Scope

The first profile targets [ACME](https://www.rfc-editor.org/rfc/rfc8555) with ES256 accounts and
HS256 external account binding. Leaf requests are limited to uncompressed P-256/P-384 and
ML-DSA-44/65/87. RSA, Ed25519 and P-521 leaf requests, other challenge solvers and automatic terms
acceptance are outside this scope.

## Build status

Rust 2024, MSRV 1.99.0. The `https` feature includes `aws-lc-rs`. Both require native build tools.
The `mtc` feature adds no dependencies. Tracing is planned separately. No public CA has been
qualified for the MTC dialect.

Review API and recovery format changes before adopting a new minor version. The default client
requires no bundled runtime or TLS stack. See `docs/design/README.md` at the repository root for
proposed operations. The design is outside the crate archive.

Licensed under MIT OR Apache-2.0.
