# 16. Design decisions and release gates

| Decision                                                                                                     | Reason and consequence                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Offer one operation at a time                                                                                | A scheduler can commit a location before another request. A script needs an explicit loop.                                                                                                                                                                                  |
| Separate admission, dispatch and header acknowledgment                                                       | A reservation can expire while signing. A response body can be lost after a durable hold.                                                                                                                                                                                   |
| Preserve exact target and separately compare origin                                                          | A normalized URL can authorize the same host yet change the JWS input.                                                                                                                                                                                                      |
| Use [Hyper on one HTTP/1.1 connection](#163-http-connector) per exchange                                     | Bound input at the TLS and HTTP interfaces. Each request pays for its own handshake. Normalized framing limits the evidence available.                                                                                                                                      |
| Keep signer, crypto and registry separate                                                                    | A nonexportable account key cannot establish global key separation alone.                                                                                                                                                                                                   |
| Keep the [registration or finalization pin](05-crypto-jose.md#55-reservation-lifetime) on the signed attempt | Nonce acquisition leaves the parent pin intact. An eligible badNonce retry incurs a new reservation and admission after closing its predecessor.                                                                                                                            |
| Apply [one profile name limit](06-directory-accounts.md#61-discovery) at every boundary                      | The 256-byte cap keeps selected names representable in resume v1. Reject over-limit input and retain the original evidence for reconciliation.                                                                                                                              |
| Validate [restored budgets](10-recovery.md#restoring-budgets) against current grants                         | A wider storage integer cannot raise a limit. Under tighter policy existing work may require explicit reconciliation before it can continue.                                                                                                                                |
| Check [existing account roles](05-crypto-jose.md#account-key-preflight) even for lookup                      | A negative search for a leaf can race a new reservation. Imports require trustworthy inventory history and a stable claim.                                                                                                                                                  |
| Preserve [completed representations by reference](10-recovery.md#completed-downloads)                        | A DER leaf omits the PEM properties block. Keep one protected original per target and revision-linked decisions. Stores must commit references atomically and revalidate on restore.                                                                                        |
| Allow [larger local order records](10-recovery.md#resume-v1)                                                 | Location and local bindings can make a stored order larger than its wire body. Budget up to 128 KiB more per order. Keep the existing HTTP and URL limits.                                                                                                                  |
| Serialize [finalization by order](07-orders-dns01.md#order-finalization-fence)                               | Operation IDs and CSR pins alone cannot arbitrate different keys. Persist a common fence. When a delayed effect cannot be excluded, this can leave the order blocked until expiry.                                                                                          |
| Bind [release proofs](05-crypto-jose.md#pin-state-transitions) to both stores                                | Local counters can coincide. Authenticate the full allocation across stores and preserve namespace history on migration.                                                                                                                                                    |
| Issue [deadlines per client](02-public-api.md#25-time-cancellation-and-adapter-coordination)                 | Equal durations can have different origins. Recreate deadlines on restore or client replacement.                                                                                                                                                                            |
| Pass connector identity at construction                                                                      | A custom transport cannot append product information after admission. Each adapter needs validated configuration.                                                                                                                                                           |
| Separate a [refused head](04-transport.md#framing-and-recovery) from a decoder failure                       | Preserve conservative backoff when a status is observable without exposing a stream or signing target.                                                                                                                                                                      |
| Compare [verified issuance](11-mtc.md#issuance-identity-and-path-selection) separately from the TLS path     | The CA and log must match even when path-specific anchor IDs differ. Store both kinds of evidence.                                                                                                                                                                          |
| Bind a [badNonce successor](10-recovery.md#closing-a-finalization-retry) to a specific rejected attempt      | No durable nonce. A stopped worker can relinquish its reservation without releasing a successor's fence.                                                                                                                                                                    |
| Separate [revocation-only access](09-renewal-revocation.md#93-revocation)                                    | A retired issuing account needs a dedicated refresh and gives no access to issuance.                                                                                                                                                                                        |
| Resolve retry advice with the wrapper's injected clock                                                       | Custom transports need only preserve the bounded field evidence. The same clock governs accepted and refused heads.                                                                                                                                                         |
| Handle unsupported account listing                                                                           | [Boulder documents this divergence](https://github.com/letsencrypt/boulder/blob/v0.20261214.0/docs/acme-divergences.md). An omitted orders URL makes listing Unsupported. Known orders remain readable. Only the original creation with a lost Location remains unresolved. |
| Keep classic and MTC evidence separate                                                                       | An unverified draft can be disabled without losing conventional operations.                                                                                                                                                                                                 |

## 16.1 Delivery order

1. Record the design, threat model, transport contract and independent vectors in the repository.
   Implement exchange hooks and failure tests before building mutations. Freeze the conventional API
   only after a minimal consumer, a scheduler and a process-restart example compile and run.
2. Qualify classic DNS-01 with EAB, profiles, ARI, revocation and observable failures. Consumers
   qualify their own storage, policy and rollout independently.
3. Qualify the versioned extension with the two-path consumer example and independent proof
   verification. Rehearse disabling new requests without abandoning pending work.

Plan separate crates.io packages for `certwright` and `certwright-mock`. The mock is test tooling.
Its release requires a documented API,
[independent consumer tests](14-layout.md#143-independent-mock-server), isolation checks,
compatibility review and its own authorization. The client must build and run its minimal example
without a published mock.

Use unsigned [directory discovery](06-directory-accounts.md#61-discovery) as the first public
operation. It exercises the complete admission, routing, HTTP and observation path without a signing
capability or an account. A public raw request function would let callers bypass operation
validation. Keep the low-level handoff private and supply one checked request to the transport
adapter. [Attach cryptography](#164-attaching-a-cryptography-provider) to that same client before
using a signed operation. The [four-adapter design](02-public-api.md#21-construction) is
provisional.

The opt-in connector requires positive HTTP/1.1 negotiation. Accepting a missing ALPN extension
would support more legacy endpoints. It would also require relying on an implicit protocol choice.
Use a caller-supplied transport for endpoints with different requirements. If this restriction
changes, test both negotiation and the response version over new handshakes. Never retry a failed
negotiation on another route.

Use a caller-owned runtime. Creating a runtime inside a call could mask missing drivers, break an
enclosing executor and complicate cancellation. A custom clock and transport keep the default graph
independent of Tokio.
[Document the runtime preconditions](13-features-dependencies.md#132-candidates-for-the-first-implementation)
alongside the bundled adapters. The local preflight uses
[`Handle::try_current`](https://docs.rs/tokio/1.54.2/tokio/runtime/struct.Handle.html#method.try_current)
to identify a missing runtime before spending an attempt. A handle cannot certify that its
individual drivers are enabled. Catching a panic to probe a driver could invoke the application's
panic hook and would fail on builds that abort on panic. Require `enable_all` or equivalent during
runtime construction. A transport wrapper must forward `preflight` so that a known local failure
stays local.

A task wake cannot certify which response bytes are ready. Polling a generic transport again after a
stop could start more I/O. Preserve results already delivered and flag an interrupted problem body
at settlement. A durable observer must handle the
[possible missing hold](10-recovery.md#102-crash-boundaries) before admitting more work. The
volatile implementation blocks the affected scope. This can delay a harmless request when a body
never arrived.

The exchange wrapper owns the transport until header observation finishes. Granting body access is a
separate decision. Tying the socket to an optional grant could release a bodyless connection before
the journal acknowledged its status. The bundled connector uses
[`poll_without_shutdown`](https://docs.rs/hyper/1.13.1/hyper/client/conn/http1/struct.Connection.html#method.poll_without_shutdown)
and retains the completed driver without polling it again. The cost is one live transport owner and
slot for the bounded observation interval. A refused head can still close immediately. A custom
connector must hold the same boundary during migration.

## 16.2 Version and release discipline

Both packages inherit the repository URL for `dcl-group/certwright` on GitHub. The intended
crates.io owners for each are the user `dmitrybikman` and the team `github:dcl-group:crates`.
Recheck the intended accounts before registration and verify both owner lists after assignment.
Repository metadata alone provides no evidence of hosting, registration or ownership.

Use GitHub Private Vulnerability Reporting for the public repository. A single
[policy](../../SECURITY.md) and form let a reporter name either crate or a shared component. Verify
the
[repository setting, reporter access and notification delivery](../../TESTING.md#private-reporting-check)
separately. Keep vulnerability details out of public issues and CI logs.

The first release used version 0.1.0 for both packages. Version 0.2.0 keeps the pair synchronized.
The number alone does not establish a release line. Review the client and test server independently.
Neither needs the other at runtime. For published versions use
[Cargo SemVer](https://doc.rust-lang.org/cargo/reference/semver.html). Before 1.0 reserve minor
increments for breaking changes and preserve compatibility within a minor line. Review public types,
feature implications, MSRV and resume schemas separately. Synchronize package versions while the
mock and client share a release. Record behavior changes in the changelog.

Before release recheck standards, errata, CA documentation, dependencies, licenses, provenance and
advisories. Record feature and CA evidence, toolchains and limits. Run formatting, strict Clippy,
tests, rustdoc with examples, dependency checks and clean package verification. Check the private
reporting channel. Confirm both package names and ownership immediately before registration. Remove
the development publication block only for an authorized release. Restrict both release packages to
crates.io and keep the isolated test workspace unpublished. Registration, publication, pushing and
tagging each require explicit authorization.

## 16.3 HTTP connector

Keep the wire path opaque for signing. As an additional local check, reject adjacent escaped bytes
starting with C0, C1, F8 or FC followed by a continuation byte, E0 followed by 80–9F, or F0 followed
by 80–8F. These prefixes can lead to ambiguous decoding including the
[non-shortest forms discussed in RFC 3629 §10](https://www.rfc-editor.org/rfc/rfc3629#section-10).
Reject them before merging paths, even when incomplete. A legacy provider using the same byte pairs
as binary data needs different endpoint spellings. Requiring UTF-8 text throughout would also
exclude unrelated opaque octets. This check never decodes query bytes or changes the signing target.

Use `hyper::client::conn::http1` for the first bundled connector. The
[exchange contract](04-transport.md#45-http1-response-processing) requires a caller-owned driver, an
exact request target and a bounded stream between TLS and the HTTP decoder. A connection per
exchange costs a DNS decision, TCP connection and TLS handshake. It removes the next request on that
socket as a destination for surplus response bytes. It cannot establish how an upstream service
parsed a message.

| Choice                                                                                            | Consequence                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Low-level Hyper                                                                                   | Own the peer, TLS session, driver and byte counters. Reuse an existing framing decoder. Accept the limits of normalized headers.                                                                                                                                                               |
| reqwest                                                                                           | [Redirect, proxy and retry policies](https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html) are configurable. Its high-level URL and connection interfaces do not provide the required direct control over each driver poll, exact origin-form bytes and pre-head plaintext credit. |
| Direct Tokio/rustls and [httparse](https://docs.rs/httparse/1.10.1/httparse/struct.Response.html) | Preserve field occurrences with fewer packages. Own HTTP serialization, framing precedence, informational responses, chunk extensions, trailers, EOF, cancellation, fuzzing and maintenance.                                                                                                   |
| Raw header scanner in front of Hyper                                                              | Two implementations can disagree on boundaries. A substring search can also match body bytes. Exclude both approaches.                                                                                                                                                                         |

[RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3) gives transfer coding priority
and recommends treating both fields together as an error. Accepting normalized chunked responses
trades that diagnostic for a single maintained decoder. Restrict this choice to a direct,
authenticated, single-use connection. Never interpret hidden fields through debug output or private
extensions. Where a caller requires raw conflict rejection, use a qualified single-decoder custom
transport or refuse the configuration before admission. Reopen this decision before adding proxy
support, connection reuse or a different HTTP version. HTTP/2 needs its own admission, stream reset,
retry, compression and header limit analysis.

A synthetic plaintext study of Hyper 1.13.1 on both supported toolchains confirmed that either field
order hides the length, per-head limits alone let an 80 KiB sequence pass, and a cumulative input
gate can accept 65,536 bytes while refusing the next byte. In separate synthetic 429 and 503
responses, identical duplicate lengths exposed status and retry advice for local refusal.
Conflicting lengths failed decoding before any head was available. A callback recorded nine
coalesced interim responses before control returned. A sticky refusal prevented use of the final
response. An isolated Hyper and tokio-rustls experiment over an in-memory pipe repeated the boundary
checks under TLS 1.2 and 1.3. A close-delimited response without
[authenticated closure](https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html) could
deliver data before failing at EOF. Require successful end of message before acceptance, even if a
parser already has enough data for a complete object. A 1 MiB response passed within credit.
One-byte TLS records exhausted the configured ciphertext budgets during either headers or body. This
study supports the resource policy. [Connector qualification](17-open-points.md) still requires the
actual adapter, operating-system sockets, resolver, observer, cancellation and accounting paths.

## 16.4 Attaching a cryptography provider

Keep the six-argument discovery constructor. `Client<T, O, C>` uses the default provider type `()`.
The consuming `with_crypto` method moves the transport, journal, directory, limits and clock domain
into `Client<T, O, C, K>`. A single client owns the state before and after the move. An outstanding
borrow prevents attachment. Attach the provider before sharing the client across workers.

A required seventh argument would force discovery-only callers to supply an unused adapter. Separate
independently constructed clients would split budgets, publication order and deadline domains. A
borrowing view would require additional lifetime parameters in stored clients. The consuming design
preserves discovery call sites. Consumers of the original signature proposal must move the adapter
argument to `with_crypto`. Provider replacement requires a fresh client and the usual scope and
restoration checks.

## 16.5 Reading a caller-signed request

Use RustCrypto `der` with object identifiers and borrowed readers for PKCS #10. Preserve the
original slices for ordering, SPKI validation and the digest. The typed SET OF decoder sorts its
members on import. Relying on its decoded form would lose evidence of incorrect order. A full X.509
object model would also add an additional SPKI interpretation. The narrower reader requires explicit
schema checks for the subject, attributes, extensions and signature.

For schema identifiers such as subject attribute types and extension IDs, use the typed
`ObjectIdentifier` from the pinned reader. The pinned
[storage](https://github.com/RustCrypto/formats/blob/3c35e972cd4bbaf72c947364fdb964f8f95c3e9a/const-oid/src/lib.rs#L48-L68)
uses up to 39 content octets. Its
[arc representation](https://github.com/RustCrypto/formats/blob/3c35e972cd4bbaf72c947364fdb964f8f95c3e9a/const-oid/src/arcs.rs#L114-L168)
limits the second arc to 39 even under root 2. This can exclude a valid custom extension ID. For a
value inside an unrelated extension, the client only needs
[structural checks](07-orders-dns01.md#open-values-in-a-request). Checking minimal encodings there
avoids imposing the typed representation's size and arc limits on opaque data.

A general schema registry would need a separate policy and tests for each accepted extension.
Preserving structural values keeps the caller responsible for unknown semantics. Before extending
the typed profile, recheck duplicate detection and all identifier comparisons on the original
octets. An unsupported request needs an explicit caller decision. Never remove an extension or
reencode a signed request to make it fit.

Resolve `idna` with compiled Unicode data and process the complete base name before an exact ASCII
round trip. A simple LDH check would accept false A-labels. The data adds Unicode-3.0 notices and
version-specific checks in both Cargo workspaces. Requalify the name corpus after data changes.
Applications converting Unicode input must keep that conversion separate from ACME identity checks.

## 16.6 Reserving the exact retry nonce

The original attempt receives and acknowledges a definitive
[badNonce rejection](05-crypto-jose.md#52-replay-protection) even when the response cannot support a
retry. In an eligible durable operation, the executor reserves the response nonce before waiting for
settlement. Waiting until after settlement and pin release would let a concurrent consumer take a
duplicate grant during either storage call. Publishing the value to the shared cache would also lose
its association with the rejected request.

Hold the replacement and all earlier checkouts for the lifetime of the operation. This costs up to
six live entries per operation, with an independent hard client ceiling. Capacity exhaustion stops
the retry and leaves the acknowledged rejection visible. Settlement and release still run. Never
persist those nonce bytes. A process restart invalidates all checkouts.

## 16.7 Exercising a private signing path

The first end-to-end wire check uses a [repository test](../../dev/scripts/test_signed_peer.py) in a
temporary copy. It adds a test module declaration to the private unit test tree. Exporting an
untyped signing function would bypass operation-specific controls. Adding a regular dependency on
the mock would bring test infrastructure into client builds. The temporary test has a maintenance
cost because its module path and exact test inventory must follow the executor. Replace it with
public operation tests when they cover the same grants, signatures, transport and recovery cases.

## 16.8 Coordinating the volatile journal and registry

Select one process-local journal for the lifetime of a fresh
[isolated inventory](05-crypto-jose.md#55-reservation-lifetime). Supplying the claim alone left a
gap between the last check and the debit. Confirmation or retirement in that gap could invalidate
the use. Pass a shared `Arc<IsolatedRegistry>` to `VolatileObserver::for_account` and retain the
same inventory for every operation. This changes the provisional constructor. Adapters using another
inventory must coordinate the two stores themselves.

The built-in journal takes a single time sample for each proposed debit. It tries the ledger and
inventory locks in a fixed order. A busy lock discards the sample and yields to the executor.
Blocking for either lock could preserve a stale decision. Calling a host clock or cancellation
signal inside a critical section could instead reenter the journal. Both locks cover only short
synchronous checks and the ledger update. No storage guard survives a wakeup or a return to the
executor. The original commit timeout still applies.

At debit, sample cancellation before reading the resource window. At handoff, check that window
before and after sampling cancellation and the monotonic clock. A callback can overlap a UTC
adjustment or withdrawal while reporting no cancellation. Use one monotonic tick for the deadline
and nonce. Keep the original cap because rebuilding it after a backward adjustment could extend a
grant. Only time-bound requests incur the extra UTC read. The last directory check follows the host
callbacks. These bounded samples cannot make independent clocks and a stop signal atomic. Repeating
them until nothing changes would permit unbounded work.

Store one optional timestamp in the private request binding. Each transport check can then enforce
the same expiry without retaining the issuance plan or changing the adapter interface. A clock
sample cannot guarantee that time stands still through a write. Preserve the distinction between an
acknowledged stop before transfer and an uncertain send after it.

Check closed and changed attempt bindings before role conflicts. A caller then has an unambiguous
signal to reconcile the old attempt, even if the role has changed. A fresh incompatible claim
continues to return `KeyConflict`.

## 16.9 Preserving the owner of a problem

Keep a validated [problem](03-semantics.md#32-result-contract) on the HTTP attempt that received it.
A single mutable problem on the operation could lose a nonce child's evidence when the parent failed
cleanup. Reassigning it to the parent could suggest the CA rejected a mutation that was never sent.
Share the decisive attempt's immutable problem through `Failure::problem`. Consumers that used
`as_deref()` keep the same access pattern. Explicit ownership annotations must use `Arc<Problem>` in
place of `Box<Problem>`. Consumers retaining the history must protect every attempt's problem,
including on success.

Keep an embedded order problem on the attempt's issuance evidence. Share the immutable diagnostic
with the delivered order snapshot. A snapshot alone would lose the reason for an invalid order if
cancellation won during settlement. Using the top-level HTTP problem field would conflate an
embedded error with a rejection. The provisional `OrderSnapshot::error()` accessor now borrows
through shared storage. Call it at runtime, outside a `const fn`. Its return type stays the same.

## 16.10 Account references before discovery

The client already has the provider, generation, routing policy and exact directory URL. Use that
configuration in `resume_account` to recheck the directory and account routes, including pins and
URL limits, before consulting the signer. `AccountReference::from_trusted` can check the account URL
when the caller loads it. That does not establish a later client's authority over the directory.
Requiring a fetched directory for this local check would force a network operation before rejecting
a stale record or changed key. The resulting `Unconfirmed` still needs current discovery, the active
inventory role and a successful account read. Consumers of the design sketch omit its directory
argument at local resume and pass a directory observation when assembling the account identity for
the read.

An accepted account Location can survive a failed delivery as comparison evidence. Keep it separate
from a complete, validated account binding. A generic URL-to-account conversion on this path would
let an incomplete response bypass original-key lookup. Persist a provisional observation only with
its authenticated operation, journal, attempt and key claim. A caller constructing an
`AccountReference` from trusted storage vouches for the independent confirmation of the account.

## 16.11 Withdrawing consent

A verified [terms challenge](06-directory-accounts.md#63-consent-and-external-binding) invalidates
the current observation before the observer acknowledges the rejection. Exclude every discovery
already in flight from publication. It may have observed the old terms. Preserve the endpoint map
for original-key lookup. Flushing all state would interfere with recovering a pending registration.

Remember one outstanding challenge per client. An identical string can appear in separate
challenges. Accept only the original complete challenge and a receipt from a later observation.

The server can require human action on an existing account. A registration-only block could leave a
refused contact change available for immediate resubmission. Since this client represents one
provider configuration with one directory and one outstanding terms decision, suspend mutations
across the client. A provider with separate account policies can partition its clients and enforce
its own shared decisions. Keep reads available to reconcile earlier attempts.

Each mutating call captures a weak reference to the current decision. A withdrawal invalidates that
marker on the parent and nonce children before the rejection callback. Compare the marker during
retries, at debit and handoff, and before writes. A later resolution cannot revive an earlier
permit. A completed dispatch retains its charge. Persist the provider's blocked state and the
operator's decision independently. A process-local handle cannot carry that decision across a
restart. Applications adding a worker must load the current policy before dispatch. The built-in
in-memory observer is for isolated use.

The inline test exception also requires explicit loopback address pins on the directory, nonce and
registration endpoints. Reviewing the pinned fixture alone cannot bind a future socket to the
intended test environment.

## 16.12 Account confirmation lifetime

A successful lookup, registration or read can establish local
[account eligibility](06-directory-accounts.md#62-account-outcomes). The current operator policy and
key inventory also have to agree. Check the original account claim, scope, exact URL and active role
on every use. The application must commit the current status, association requirement and policy in
the shared store. An optional association requirement belongs to the application. Carry it into
every worker and every identity used for the operation.

An immutable snapshot alone could keep authorizing work after another call observes deactivation.
Give each client a bounded table of claims with a separate liveness marker per claim. Confirmations
and outstanding attempts have weak references. A status that stops use invalidates the marker even
if the result cannot be delivered. A previously started successful response cannot revive it. A
terminal status arriving late also blocks fresh views. When authority changes while a request waits
for a slot, recheck it before debit, at handoff and in the transport. If the debit already
committed, keep the charge. Preserve possible writes after handoff.

Retain the first checked URL, including a provisional Location, for comparison. Never authorize a
read from this cache. Preserve quarantines for the client's lifetime. Only entries without an
observed URL, outstanding calls or a quarantine can be reclaimed. This limits local memory without
evicting a conflict. An application handling more than 1,024 concurrent or observed accounts can
partition its clients while sharing one authoritative ledger and inventory. Across restarts or
processes, recover protected observations and recheck all permissions in the host. A client-local
marker cannot arbitrate independent workers.

Report the checked account status to the observer at settlement. Waiting for the returned snapshot
would omit adverse evidence on a denied retired refresh or a lost reply. A generic HTTP 200 cannot
establish that the account is active. The attempt retains one bounded status value, including an
unknown spelling with redacted formatting. Journal adapters must carry forward a terminal
restriction even if no live view reached the application. No v1 bytes change.

## 16.13 Exposing a stored projection

Use a crate-owned `EncodedRecord` for compact [v1 resource bytes](10-recovery.md#resume-v1). The
formatter always hides the contents. The allocation wipes on ordinary drop. A caller explicitly
borrows the plaintext through `as_bytes()` or `AsRef<[u8]>` to authenticate and encrypt it. No
implicit slice conversion or automatic serialization belongs at this boundary.

Returning a wiping collection directly would couple downstream type signatures and diagnostic
behavior to a dependency. A plain vector would leave clearing to the application. This wrapper moves
the allocation without copying it. Code using the earlier proposed buffer can replace implicit
borrows with `as_bytes()`. The stored JSON is unchanged. Check both formatting modes on the returned
value and on the successful Result. Text marker scans alone can miss a byte dump.

## 16.14 Isolating the local certificate media exception

[RFC 8555 §9.1](https://www.rfc-editor.org/rfc/rfc8555#section-9.1) registers no optional
parameters. [Pebble v2.10.3](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L2590)
adds exactly one charset. A strict read from the isolated server returned HTTP 200 and stopped
before consuming the body. Preserve that rejection as a control. Select
[the fixture profile](08-certificates.md#81-primary-candidate) on a separately approved read of the
same certificate. Count both dispatches and keep the original charged allowance on the first. Never
perform this switch automatically.

A permissive media parser would affect ordinary providers. Changing the server or rewriting the
response in a proxy would lose direct evidence from the pinned build. A scoped option keeps that
evidence and leaves JSON, ordinary certificate and extended format validation unchanged. It adds one
request policy and one observed media variant. Match extensible enums with a fallback. Callers using
the ordinary policy need no migration. Recheck the upstream field on a fixture update and retire the
exception once the pinned server no longer needs it.

## 16.15 Order Location evidence

[HTTP Location semantics](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.2) depend on the
response. [RFC 8555 §7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4) illustrates a
successful finalization with an order Location. A matching 200 field is optional in this client. A
different validated Location on a bound order read or submission suspends prior permissions before
waiting for the header acknowledgment. This is a local consistency decision.

Waiting for a decoded body left a previous ready view live after a conflicting head and a dropped
connection. Permanently quarantining on the head alone would let an optional, context-dependent
field settle the identity question without an order object. Instead, retain the original binding and
a provisional conflict. On a complete contradictory representation quarantine the creation.
Otherwise a fresh authorized read of the original URL can provide a new observation. Disregard
in-flight reads that predate suspension. Preserve the finalization fence separately.

Issuance observers need to commit this suspension in their existing head transaction. The
single-process observer orders allocations by a non-wrapping counter. Other stores must compare
their own committed sequence or revision. Opaque attempt IDs carry no general chronological order.
Apply the same early comparison to a
[challenge head](07-orders-dns01.md#73-present-observe-acknowledge). Here the withdrawable authority
is the selected challenge on a particular authorization observation. Reject before body delivery. A
later body cannot make contradictory parent links consistent. An unrelated or newer authorization
observation keeps its own status. Account-only observers and v1 resource encodings are unchanged.

## 16.16 Issuance authority

Keep `Observer::supports_issuance` false by default. An observer that already records account
attempts can continue that work. Before opting in, implement the resource comparisons, suspended
views, quarantine, shared challenge and finalization ownership, and cumulative search and download
accounting in [the journal](10-recovery.md#101-durable-records). A durable adapter must also handle
[successor transfer and closure](10-recovery.md#closing-a-finalization-retry). Test interruption at
each commit. The opt-in is the adapter's assertion. It cannot certify independent storage.

For shared grants implement the [cancellable budget read](04-transport.md#nonce-exchanges). Its
default denies these operations. The cost is one journal read before each auxiliary allocation and
signature. Checking only at dispatch could waste a remote signing call after nonce acquisition
exhausted the grant. Returning a balance only at settlement would miss other workers' debits.
Issuing a second permit would undermine single-use admission. Keep the final check and debit in the
original dispatch transaction. Account-only observers need no new method.

Requiring a second observer trait would put a second set of bounds on every issuance call and would
still require shared transactions. Silently extending account grants to orders would allow a legacy
adapter to spend credit without comparing resources. A capability check preserves the existing
account integration and refuses issuance until the stronger contract is available. Use
`VolatileObserver::for_account` for one isolated session. It accepts orders created under that
journal and cannot carry a claim through a restart.

The client keeps at most 1,024 local order entries and 1,024 confirmed conflict identifiers, plus
4,096 authorization entries keyed by account claim and exact URL. These tables are separate from the
volatile journal's 1,024-attempt limit. Never evict history to admit another operation. If a
confirmed conflict cannot be retained, withdraw all local order views and block further access to
that table. Ordinary capacity exhaustion refuses new entries. To continue a durable session, rebuild
a client from verified storage and fresh observations. Simply increasing the journal limit cannot
reset these comparisons.

## 16.17 Retaining recovery evidence

[Resume v1](10-recovery.md#current-issuance-projections) separates small resource projections from
the authoritative attempt rows and original grants. A cursor can prove that a digest is present in
the protected set. It cannot turn a matching listing into an owned order. A certificate record can
locate a primary. It cannot establish that its body was delivered or accepted. Require distinct
proofs for each step. This costs a consistent store read across the parent, attempts, ledger and any
referenced bytes.

Persisting live permissions would require every reader to share the same clock, withdrawal state and
dispatch history. Embedding the entire history in each resource would duplicate sensitive data and
could exceed the record limit. Keep the original history in the caller's store. Compare one revision
at a time and recreate live views only through checked operations. Migrating a consumer that
previously saved only JSON requires recovering the authoritative evidence or stopping for
investigation. Never invent missing debits or observations.

## 16.18 Overlapping order reads

Keep publication conditional on the original revision. The observer receives a separate
[checked observation](03-semantics.md#32-result-contract) when a competing publication wins. Use it
to enforce the order-wide submission fence. A terminal response can withdraw authority without
creating a new live snapshot. The application stores each reply as received. Only private comparison
state accumulates constraints from more than one reply.

Use the same evidence channel for an otherwise checked order when local routing policy prevents
publication. The [terminal status](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.6) still
applies when a certificate cannot be downloaded. Discarding the response could leave an older ready
permission usable. Publishing it would grant handles for unapproved targets. Keeping its fields
costs one comparison entry even on a newly located order. The observer must also consider these
fields on a policy denial. The public types and stored record format are unchanged.

Use the supplied and locally known comparison fields at the start of reads and finalization. Recheck
positive bindings under the publication lock. A third response can arrive after a competing read
supplied an additional bound, even though its own permission has not changed. Classify omission of
that newly learned field as a lost publication. A second full comparison as if the field were known
at the start could permanently quarantine consistent responses. This policy can cost one fresh read.
Keep expiry in the private comparison state when an issuer omits it on a ready order. Writing that
previous value into the new observation would misstate the response. Treating omission as unlimited
lifetime would reopen expired work. The host retains these observations and constraints in its
journal across restarts. A contradictory default profile also suspends the local view and the
observer's ready revision. Reconciliation must confirm the winning selection.

Replacing the winner in completion order could turn an issued order back into a processing one.
Dropping the losing body could leave a ready order usable after confirmed failure. Serializing all
order reads locally would still leave separate workers racing on the same record. Observers must
protect the latest revision, permanent restrictions and immutable bindings in one transaction and
honor them after restart. Existing order record fields are unchanged.

## 16.19 Collection history across refreshes

Keep original operation grants and resource revisions in the caller's authenticated journal.
Validate a [one-to-one operation history](10-recovery.md#current-issuance-projections) when the
certificate record or nonce endpoint changes. Check the original order journal as well as both
dispatch tables. The ordinary constructor remains useful for collections with one shared binding.

Restarting a collection would reset cumulative costs. Rewriting earlier rows would lose the original
authorization. Adding the entire attempt history to the portable JSON would duplicate the journal
and couple the codec to the host's storage. The new constructors instead borrow the historical
facts. Joining by operation and comparing adjacent revisions takes bounded temporary space
proportional to the recorded attempts. The v1 representation remains unchanged. When the original
grants or parent associations are missing, retain the evidence for reconciliation and refuse further
spending.

## 16.20 DNS approval windows

[Authorization decisions](07-orders-dns01.md#72-state-transitions) use a shared marker per account
claim and required authorization URL. Register a pending order's common expiry under the same lock
that reads those markers. Record the latest deadline covered by outstanding decisions on each
member. A newly observed earlier deadline withdraws the group, including an operation waiting for a
signature, nonce or exchange slot. Ordinary refreshes outside the covered window leave independent
pending challenges usable. Keep finalization subject to its own stricter authorization checks.

Checking time only when a trigger starts misses expiry learned during the operation. Invalidating
every sibling on every refresh would disrupt independent challenges even when no bound changes. A
separate list of every outstanding application approval could grow without a fixed bound. The group
marker uses constant space per member. It can conservatively withdraw a shorter approval when
another order shares the member. Recompute the material, confirm propagation and decide again if
time remains. Never repeat an uncertain trigger. Observers across processes must compare the current
set, terminal facts and stored deadlines at admission and dispatch. No marker is serialized.

The [authorization expiry](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.4) and
[state transitions](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.6) constrain both DNS work
and finalization. Ordering concurrent replies is a local decision. Ignoring every superseded reply
can lose an earlier expiry or a reason to suspend. Accepting every reply as current could revive a
stale permission. Keep the earliest overlapping deadline per member and invalidate finalization
plans that used a longer authorization window. An ambiguous observation requires a separate refresh,
even if a concurrent read then succeeds. The client and the isolated journal each keep one extra
optional timestamp per member. The journal applies this rule in settlement order and never treats a
delayed positive answer as fresh permission. This may cost another read. It changes no stored record
or public type.

The [authorization identifier](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.4) may first
become known after another member has been approved. Withdrawing all approvals on every discovery
would interrupt compatible orders. Checking only at approval would miss an incompatible name learned
during signing. Store one write-once name per member in the bounded client table. While it is
unknown, a pending decision also retains a reference to that binding and to its own order's
requested names. Each check of that decision requires at most one additional name membership check
per previously unknown member. The journal separately retains the name and compares it at admission
and dispatch.

Use the same window checks for direct challenge reads, scoped to the selected member. Applying all
sibling constraints would interfere with reconciliation. Using only the latest wire field could
spend credit past an earlier deadline after an omission. A caller may need a fresh authorization
read first. The journal must also compare read generations before admitting an older operation that
waited through a newer refresh. No new v1 fields or automatic reads are required.

The client checks the parent again while holding the member table lock, immediately before starting
a refresh. A check before waiting for that lock would let a stale parent discard a more recent
selection. The isolated observer checks the parent again in its own admission transaction.

The client processes a body before the observer commits its settlement. Waiting for all older
settlements would delay independent work. Relying on the client alone misses a stricter journal
deadline when two matching responses settle in reverse order. Markers attached only at admission
cannot retire propagation decisions a caller still holds. They also miss a member read whose
generation the journal clears after recording dispatch.

The isolated journal therefore applies the effective cutoff or suspension to the client's existing
window in the settlement transaction. This step can only narrow a window. It cannot grant a new
selection, replace the wire observation or extend a deadline. The journal takes the member table
lock in that order. The table never enters the journal, calls application code or waits on I/O. This
costs a bounded member lookup and requires no second set of markers. Previously issued material,
propagation decisions, signed plans, nonce requests and receipts use the same local withdrawal
checks. A recorded debit remains spent.

A durable observer uses the original parent ID and its own transaction history. In particular,
retire application-held approvals across restrictions even when a later read restores eligibility.
The public nonce plan still exposes no issuance action, and no marker enters a saved record.

An admitted parent can remain allocated while a new observation supersedes its revision. Checking
only at dispatch would prevent a stale debit but allow an unnecessary permit and slot wait. Recheck
the shared view inside admission and compare the journal's order observation and member read at both
boundaries. This adds bounded lookups on a nonce exchange. A reconciliation read using a saved order
reference still needs no current snapshot.

## 16.21 Ready orders and unread authorizations

Follow the issuer's [order status](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3) when an
order arrives ready. A listed authorization may have been satisfied on an earlier order or by the
issuer's external account policy. The client can proceed to
[CSR preflight](07-orders-dns01.md#order-finalization-fence) without a separate POST-as-GET for each
unread member. This creates no authorization observation, expiry or DNS permission. A caller that
needs individual observations can explicitly fetch the resources before submission.

Always requiring those reads would spend additional nonces, signatures and HTTP credits. Always
trusting a ready response over known facts would hide pending work or a failed or expired member.
Use the earliest known deadline and recheck all known members at admission and dispatch. An
authoritative observer must retain the facts across clients and restarts. A lost history requires
reconciliation. This clarifies the existing flow without changing the API or stored record format.

## 16.22 Predecessor history and renewal approval

Validate every optional authority issuer name before returning an
[ARI identifier](09-renewal-revocation.md#91-renewal-information). Ignoring later fields would
accept malformed evidence once the key was found. Rejecting unfamiliar name forms outright would
also exclude valid certificates. Check the ASN.1 shape and bounds while leaving the meaning of open
values and issuer trust to the certificate verifier. An older client may have derived an ID from
malformed evidence. Recheck the original leaf before issuing new approval. Keep the original order
echo for reconciliation. The identifier and v1 record encodings are unchanged.

Keep the original certificate identity on a replacement order, including after the application
considers the old certificate replaced. Separate authorization to start a new operation from
evidence used for reconciliation.
[RFC 9773 §4.3](https://www.rfc-editor.org/rfc/rfc9773#section-4.3) stops polling at replacement or
expiry. [Section 5](https://www.rfc-editor.org/rfc/rfc9773#section-5) still requires the original
echo on a later order read. Discarding the identity would lose the comparison. Treating the
identifier alone as approval would bypass the inventory decision.

Order creation uses the original advertisement and a shared local withdrawal marker. This can
require fresh caller approval after a directory refresh, even if the endpoints did not change.
Unsigned renewal checks can use a still-current endpoint revision. Other processes must consult the
same durable inventory in their admission and dispatch transactions. A local marker cannot
coordinate competing hosts or survive process loss.

Distinguish a definitive replacement refusal from delivery uncertainty. The local 400 restriction
for [malformed](https://www.rfc-editor.org/rfc/rfc8555#section-6.7) keeps other statuses available
for diagnosis without admitting a new creation on ambiguous evidence. A broader policy would need
separate evidence that the issuer rejected the entire request. Never automatically retry without the
hint. The application preserves the identity and the precise original payload in its protected
intent. Existing classic v1 orders without a predecessor retain their encoding. Older readers reject
records containing the new field. Migrate those readers before saving replacements.

## 16.23 Issuing-account revocation

Require a complete HTTP 200 with an empty body or a complete, matching HTTP 400 alreadyRevoked
problem for the two terminal results.
[RFC 8555 §7.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.6) specifies the success status.
Its examples show the empty response and the 400 status on prior revocation. The local profile
requires both example shapes in their respective contexts. This can leave a successful write
unresolved with an issuer that returns additional content. Preserve the original attempt and require
independent issuer evidence before expanding either rule.

Restrict the signer to the original issuing account even when the server could accept another
authorized account or the certificate key. This requires authenticated issuance history. A retired
account needs its own valid refresh for the selected issuance. Account-only observers deny both
operations until the application implements current approval and dispatch checks. Switching from
active to retired access costs a separate account read and fresh authorization. No new wire fields
or credentials are necessary.

## 16.24 Worker loss and storage ownership

Keep the demonstration's only account signer, storage key and authoritative journal revision in a
surviving [supervisor](../../dev/certwright/examples/restart/service.rs). Give a worker the
authenticated public binding and protected history over inherited pipes. Reap that worker before
starting the next one. This makes loss of an acknowledgment observable without relying on a final
callback from the interrupted process.

The supervisor commits each [operation ID](../../dev/certwright/examples/restart/session.rs) before
use, even for local restoration. Deriving it from the next HTTP attempt would assign the same ID to
a local call and a subsequent discovery. The extra write leaves a record of unused intents after
interruption. It spends no exchange credit. A nonce child retains the signed operation's ID and
names the actual parent attempt separately.

Use one private temporary file per run, a fresh ephemeral key and
[authenticated records](../../dev/certwright/examples/restart/service/vault.rs) bound to their
ordinals. Sync a write before advancing the supervisor's boundary. A shorter file, an unresolved
write or failed authentication stops recovery. A file alone cannot prove its own freshness. The
supervisor retains the current boundary independently. A memory-only example would omit the write
boundary. A production database would tie the crate to one application's key and storage policy.

This example handles worker loss. Recovering a whole service requires independently protected keys,
a current revision and atomic ownership changes. Replacing the demo's blocking pipes also requires
asynchronous adapters with bounded commit times. Preserve every issuance, hold and attempt across
migration. A return to an earlier root set still requires a new generation and fresh permissions.
Exercise the transition with [two providers](../../dev/certwright/tests/trust_rotation.rs).

## 16.25 Restoring ordinary path permissions

Keep inert edge records separate from live request inputs. Reconstructing a path from just a URL and
a digest would lose the actual advertising response, earlier attempted destinations and alternative
incoming edges. Downloading the primary again could consume the last available credit and return a
different set of links.

Use the [complete ordinary collection](10-recovery.md#rebuilding-an-ordinary-graph). Recheck each
edge against the original observations, reparse each body and require the identical leaf. Compare
the original and current revisions separately. The application stores this additional history and
revalidates the parent after an account and order read. That costs local storage, reconciliation and
explicit refresh requests. A previously saved primary-only record remains readable with its existing
inputs. If the original advertising history was lost, preserve that primary and its charges. A
partial record cannot confer an alternate visit.

The old collection encoding already has lists of artifact and edge references. A primary-only reader
rejects nonempty edges or multiple artifacts. Upgrade all readers before recording alternate visits.
Keep pending work unsupported in this classic profile.

## 16.26 Dependency license checks

Use the [same approved terms](13-features-dependencies.md#133-dependency-policy) in both Cargo
workspaces. The previous exceptions for ISC, BSD-3-Clause and Unicode-3.0 required edits on routine
upgrades. The old policy also rejected Zlib in the
[optional JSON selection](../verification/phase-6.md#dependencies). Adding NCSA to the shared list
would allow it for unrelated client dependencies. Keep that exception local to the harness and
review it on each upgrade.

Each workspace must support a direct `cargo deny` invocation. Keep both configuration files
self-contained and [check their contents together](../../dev/scripts/test_verify.py). An approved
term may be absent from a particular dependency graph. An unused exception still fails the check.
Changing the common list requires updating both files and the policy test. Dependency updates still
require a review of the resolved versions and notices, even when every license is approved.

## 16.27 Diagnostic authorization reads

An invalid order can reach the caller before any failed authorization is visible locally. The
[order error](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3) alone may not identify the
affected name. Reusing the last pending observation would misattribute some failures. Extending
ordinary authorization refresh to terminal parents could issue a live DNS selection for an
unfinished sibling. Instead allow
[one diagnostic read](07-orders-dns01.md#diagnosing-an-invalid-order) under the original account and
return only the existing token-free observation type.

Keep the established authorization route. An observer that recognizes only active reads must add the
inspection action before enabling this operation. Compare the latest parent and account at admission
and dispatch, and persist the attempt independently of any per-name decision. A shared URL may
require a new active refresh before a different order can progress. Each explicit inspection and any
nonce acquisition spend HTTP credit. Saved v1 records need no new fields.

[RFC 8555 §7.1.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.6) describes a failed
validation as a transition to an invalid authorization. While the member still says pending, use the
same local DNS-01 uniqueness test for both kinds of read. Treating every failed entry as conclusive
would permanently disable a shared member even if the client could never have selected that entry.
Ignoring ambiguity would leave outstanding approvals usable. Suspend instead and require an
independent active refresh. Preserve a proven terminal failure across all reads.

An active read with no usable choice still identifies a member once name, URL and representation
checks pass. Discarding that information could allow a later inspection to switch an apex to its
wildcard or a later omission to remove an earlier deadline. Retain these facts before returning the
selection error. Observers that previously examined only successful reads must also check the failed
attempt. Only an independent, resolved active observation can extend the deadline.

A unique DNS-01 challenge can still fail local routing policy. Treating that read as successful
would lift an earlier suspension despite returning an error. Applying the same routing test to
inspection would hide evidence that requires no challenge request. Check the route only on active
selection and require the validated stage for a positive journal transition. Keep prior restrictions
and apply any shorter bound. Unaffected siblings can proceed within their existing permissions. A
previously suspended worker needs another active read. The stored v1 format stays unchanged.

## 16.28 Transport composition

Generic functions already accept different clients. Applications that select an adapter from
configuration may also need one concrete client type even when the suspended bodies differ. Keep
`Received` opaque. A public body mapper would let application code touch the suspended stream before
the journal acknowledged the head. Choose [one adapter](04-transport.md#choosing-an-adapter) at
construction and tag its suspended body privately. No caller callback, heap allocation or second
dispatch is needed for the choice.

The inline variants can increase the size of the client and its futures. Measure with the actual
build and collaborators. Callers can pay for a separate allocation with `Box::pin` where needed.
Existing generic applications need no migration. An application adopting the choice must supply the
selected adapter's identity and routing policy and rebuild the client to change adapters.

## 16.29 Prepared HTTPS roots and certificate failures

Some trust sources provide
[anchors](https://docs.rs/rustls-pki-types/latest/rustls_pki_types/struct.TrustAnchor.html) without
complete issuer certificates. A DER-only constructor cannot represent these inputs. Accept the
[prepared store](04-transport.md#explicit-https-trust) on the optional rustls connector. This keeps
name constraints with the selected keys and avoids a second encoding for the anchor fields.
Accepting a full TLS configuration would also admit unrelated transport settings. Both constructors
retain the same transport controls. Keep the DER entry point for callers that prefer to avoid a
dependency on the rustls type. A future incompatible rustls upgrade needs explicit migration for
prepared-store users.

Ordinary connection failure and rejection by the local certificate verifier call for different
operator decisions. Keep a fieldless `TlsCertificate` category across the adapter boundary. Classify
only the directly observed verifier error. Retain neither library error chains nor certificate
contents. A change in the handshake wrapper could hide the typed cause, so repeat the loopback
checks when updating it. Applications using a catch-all for transport failures should handle the new
category explicitly. The dispatch and recovery rules stay the same.

## 16.30 Optional hybrid transport

A preference permits a compatible server to choose another group. Some deployments must enforce an
exact pair for the entire client. Bind the [policy](04-transport.md#tls-key-exchange-policy) to the
immutable route. A check at certificate download time would leave every earlier request
unconstrained. Checking only the receipt would happen after the application write. Filter the
provider before negotiation and check the authenticated result before sending HTTP.

The existing compatible behavior remains the default. A required policy can exclude otherwise
trusted peers and needs an explicit generation change. Custom wrappers forward the TLS policy and
custom implementations must enforce and report it to opt in. Keep one small observation per
dispatch. A shared last-connection value would confuse concurrent operations, nonce requests and
retries. Store only version and group, independent of rustls types and protocol payloads. Recovery
of an old certificate body establishes no connection facts.

## 16.31 Explicit MTC selection and portable records

An advertised profile cannot prove that the issuer implements a particular draft, and a leaf
algorithm does not determine the representation. Require three independent choices for new work.
Compile the decoder, enable a reviewed scope capability and select it for one order. Requiring only
a feature flag would change behavior for unrelated users of the same dependency graph. The
capability is part of the order intent so a restart or a different worker cannot silently change the
accepted formats. Keep the existing classic v1 encoding. MTC projections use a distinct dialect with
[two additional order fields](10-recovery.md#101-durable-records). A deployment must retain the
decoder and authenticated intent until that work has ended.

An optional path may use a different end-entity representation. A shared URL still has to meet every
ordinary leaf constraint. Keep one schedule per destination. A current list of pending targets alone
loses superseded observations and the order in which stricter constraints arrived. Require an
[independent transition journal](10-recovery.md#rebuilding-an-mtc-graph) alongside the portable
snapshot. This adds a bounded row per alternate POST and a current timer table to the caller's
store. A missing journal prevents continued use of the grant.

Compare the consumer's independently verified entry and contents across representations. Whole leaf
equality would exclude different proof forms, and advertised identifiers have no authority to
establish trust. The library stays independent of log distribution and cosigner policies. Changing
the draft pair requires a reviewed decoder and migration. Preserve the old decoder until all
affected work has completed or been explicitly retired.

## 16.32 Profile refusal and interrupted alternates

A [profile refusal](06-directory-accounts.md#61-discovery) identifies a declined request. Leaving
every such response uncertain unnecessarily ties up a creation or a finalization reservation.
Recognize the narrow documented HTTP 400 form. Preserve uncertainty when the operation has no
corresponding profile or when the response is ambiguous. Acknowledgment and settlement are still
separate. Observers should record `Rejection::InvalidProfile`, preserve the profile and require a
later ready observation before considering the identical CSR again. No automatic retry or changed
profile follows from this classification.

An alternate is a read, but its response can contain uncommitted advice and a distinct
representation. The volatile journal cannot reconcile an interrupted result. Keep that destination
closed after cancellation or expiry following handoff. This may leave an optional path unavailable
for the rest of the collection. A completed primary remains available. A durable observer can use
its own independently authenticated recovery process.

## 16.33 Scheduling a replacement poll

Approving a time commits the application's earliest chosen instant for this pending response.
Keeping independent choices on cloned schedules could let an old, earlier decision dispatch after a
later hold. Apply a higher floor to the current response and recheck it before transfer. The cost is
that speculative approval can delay work. Inspect the advice before committing a time.

A copied UTC floor cannot observe a later decision. Keep a weak reference to the current choice in
the order guard on the parent and its nonce children. Checking the same guard at debit, handoff and
every connector write preserves the stop even if a callback updates the decision. Approving the same
instant again preserves the current choice. The transport does not acquire a scheduler lock.

A replacement 202 can reach the decoder before its journal reply. Discarding the old sample at that
point could remap a previous wait through a corrected wall clock. Keep one committed sample and at
most one observed successor for each destination. A successful graph update chooses the matching
sample. A fresh client starts with trusted UTC and the caller's persisted policy. The record format
remains unchanged.

## 16.34 HTTP write evidence and missing holds

Two providers can share an origin while requiring different TLS groups. A refusal during negotiation
cannot hide a server response to this request. Treating every such event as a lost response can
unnecessarily postpone unrelated work on that origin.

Expose [per-attempt write evidence](03-semantics.md) and use it in
[`Settlement::may_have_lost_hold`](10-recovery.md#102-crash-boundaries). Preserve the transport
handoff and its charges. A private selection hook distinguishes the bundled connector, including
through nested fixed choices. A user adapter cannot opt into this guarantee by reporting TLS or
forwarding a request. The dispatch binding records the transition before the HTTP driver takes
ownership. This deliberately includes driver failures that may precede the first socket write.

Classifying by failure kind or missing TLS metadata would miss adapters that sent a request before
failing. Moving the dispatch debit to the socket would leave resolver and handshake work unaccounted
for. Keep the existing settlement interface and record layouts. Applications that already persist
the hold decision need no new column. Applications that reconstruct it from handoff and status
should persist the decision atomically for new attempts and retain conservative handling of older
ambiguous records. A new request always needs its own authorization.

The connection budget ends when the authenticated stream passes to the HTTP driver. Recheck the
original deadline after the final authorization callback. Extending this budget to the first HTTP
write would make established connections subject to a setup timeout during application I/O. Keep the
existing exchange and operation limits on that work. The driver checks authorization before every
turn, even when it has made no write progress.

## 16.35 Check a single connection without HTTP

A directory GET cannot check a different approved renewal origin. A separate caller-built TLS
connector can drift from the client's address, trust or negotiation policy. Share the
[bundled setup](04-transport.md#tls-only-checks) and stop before creating an HTTP message. Checking
peer authentication alone would incorrectly pass an endpoint that omits HTTP/1.1 ALPN. Retain the
negotiated pair on that refusal.

A probe consumes connection capacity and needs a journal decision. Keep the existing route purpose
so permissions and address pins cannot cross resource classes. Use a distinct `Method::TlsProbe` and
`Stage::TlsProbe` so a journal never records a fictitious GET or submission. The fixed adapter
choice delegates only to its selected built-in branch. A custom transport can perform application
I/O during startup, so it cannot make this guarantee.

Existing callers do not start probes automatically. Before enabling the operation, teach the
observer to authorize and persist the new method, count the dispatch and settle with no HTTP headers
and zero body credit. Older journals may deny the new method. No saved ACME resource format changes.
Leave uncertain historical records under their existing recovery rules.

The route check enforces the same query-free ARI target rule for direct callers as for directory
input. Other purposes keep their exact query spelling. Renewal window delivery also depends on the
predecessor and the retained endpoint revision after slot release. A queued task can retire the
predecessor while waking. Preserve validation and settlement evidence in that case, since returning
a stale window could cause the caller to schedule work for a retired certificate.
