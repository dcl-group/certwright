# 15. Verification plan

The identifiers below define acceptance gates. Record each named test and its result in the
[verification records](../verification/README.md). Mark missing evidence as unimplemented or not
run. A partial check, dependency study or [reference inputs](../vectors/README.md) cannot qualify
these gates. See [local commands](../../TESTING.md).

## 15.1 Independent oracles

Use a fake clock and deterministic transport for ordering, an independent loopback TLS mock for
observable requests and actual connection failures, and a separate CA for interoperability. Do not
reuse the client parser in the mock. Compare client permits and committed attempts to server-side
request and effect counters. Keep the CA alive while restarting the worker.

Check the negotiated TLS version and group on both sides. Inspect the client's offered groups, test
a missing local capability and force each incompatible version or group independently. Measure
connections and HTTP bytes under the [required policy](04-transport.md#tls-key-exchange-policy).
Keep ACME transport negotiation separate from the relying party's selection of an issued path.

For the [TLS-only operation](04-transport.md#tls-only-checks), compare both ends of a single
authorized handshake. Check a separate ARI origin, wrong-purpose refusal before DNS, the connection
deadline, TCP fallback within the original resolution, no second handshake and zero HTTP bytes.
Require an authenticated close on success. Exercise cancellation at setup and slot release, loss of
a settlement reply and a real hold. A selected custom adapter must stop locally. See the
[loopback checks](../../TESTING.md#loopback-https-and-worker-loss).

| Test       | Required observation                                                                                                                                                                                           |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BUILD      | MSRV and stable, feature matrix, no unintended provider or ambient I/O                                                                                                                                         |
| GATES      | Disabled build capability touches no key or network. Absent CA capability sends no mutation.                                                                                                                   |
| SCOPE      | Swap account, provider, generation and parent at a shared directory. Reject before signing.                                                                                                                    |
| EXCHANGE   | Refusal has zero network activity. Expired permits and late signatures cannot send. Each nonce, retry and path has its own permit.                                                                             |
| TARGET     | Compare exact target bytes. Reject rewritten queries, missing or wrong roots, redirects, mixed answers, rebinding, unauthorized proxies, private peers and detectable framing conflicts.                       |
| BOUNDS     | Test limit minus one, exact limit and limit plus one across declared, streamed, informational and aggregate sizes.                                                                                             |
| JOSE       | Independently verify original ES256 segments, thumbprints and EAB. Reject DER signatures, wrong keys and inner nonce. Distinguish zero bytes from braces.                                                      |
| NONCE      | Race checkout, cancellation and reset. One initial signed POST plus at most five retries, six total. Require durable HTTP 400 badNonce rejection, a valid replacement and fresh admission each time.           |
| KEYS       | Race account and leaf reservations. For finalization, trailing DER, an unavailable registry or a leaf matching a current, pending, retired or purged account key yields zero traffic. Compare submitted bytes. |
| DIRECTORY  | Reject duplicate or malformed endpoints and distinguish absent optional endpoints.                                                                                                                             |
| ACCOUNT    | Separate lookup and registration counts, preserve original key after loss, check contacts, existing and disabled accounts. A 404 with matching type is inconclusive.                                           |
| CONSENT    | Change terms during signing, reject unsafe links, missing required EAB reflection and consumed credentials. Test delayed acceptance overtaken by lookup.                                                       |
| PROFILE    | Check explicit and default selection, withdrawal and changed echoes. Never execute descriptions.                                                                                                               |
| DNS        | Use apex and wildcard together, verify independent values, reuse valid authorizations and never implicitly acknowledge a read.                                                                                 |
| LIST       | Reject cursor substitution, loops and excess candidates. Empty, missing and ambiguous listings preserve uncertainty.                                                                                           |
| RETRY      | Both delay forms, overflow, ambiguous headers, reversed holds and deadlines shorter than server delays. Persist 429 and 503 before failed bodies.                                                              |
| ARI        | Match the unauthenticated HTTPS request path, retain sign byte, reject invalid windows, stop at expiry or replacement during admission. No global hold on success.                                             |
| REPLACE    | Check every echo. No implicit order after 409, malformed or uncertain response.                                                                                                                                |
| REVOKE     | Verify original DER, issuer account, disallowed reason and terminal alreadyRevoked.                                                                                                                            |
| PATH       | Strict chains, malformed lengths, private keys, wrong leaf, repeated downloads without new orders.                                                                                                             |
| LINK       | Repeated fields, quoted commas, multiple relations, relative targets, foreign anchor, cycles and deduplication.                                                                                                |
| PROPERTIES | Test empty versus absent, valid groups, unknown bytes, both duplicate classes, nested length faults and unsorted lists.                                                                                        |
| OPTIONAL   | Mix link kinds, 202 with both delay formats or bad advice, restart, later success, wrong entry and exhaustion. Retain primary and one issuance receipt.                                                        |
| DIALECT    | Reject unknown critical formats and cross-version restore. Disable new MTC requests while ordinary issuance and revocation work.                                                                               |
| REDACT     | Echo synthetic secrets from CA, signer and transport through display, debug, source chains, logs, metrics and panic capture. No matches.                                                                       |
| FUZZ       | JSON, DER, URLs, Link, PEM, properties, Retry-After, invalid UTF-8 and arithmetic overflow. Assert bounded work and no panics.                                                                                 |

Additional negative cases for the same checks follow.

- TARGET covers [DER and prepared roots](../../dev/certwright/tests/https.rs), name constraints, an
  unusable key, an unrelated issuer and a mismatched name. Distinguish local certificate failure
  from TCP refusal, interrupted handshakes, timeout and cancellation. Change the trust generation
  under both constructors and fence older permits even after restoring the original roots.
- EXCHANGE uses [two adapter types](../../dev/certwright/tests/exchange/either.rs) with different
  suspended bodies. Check both choices, preflight, framing, one dispatch, refusal, narrower grants
  and drop during start, acknowledgment or read. Require zero body reads before acknowledgment.
- DNS checks a terminal order with a valid apex and an invalid wildcard. Repeat the
  [inspection](../../dev/certwright/tests/orders/dns/inspection.rs) and count one failed name.
  Exercise CAA, expiry, an unavailable member, conflicting bindings, a stale order, a foreign
  account and loss of header acknowledgment. Delay an inspection until a different order has
  refreshed the shared member. Keep the terminal fact without restoring any former permission.
- SCOPE, CONSENT, REVOKE and DNS swap EAB credentials and issuance DER between accounts sharing
  names, then change a challenge token or wildcard flag. Expect no unauthorized MAC, signing, DNS
  material or submission.
- TARGET and CUT restore after a redirect or an error with an ARI-only Location. No signed read may
  follow. Cancel during dispatch commit and before the first write after TLS.
- KEYS replays a purged fingerprint across a registry format upgrade. REDACT injects markers into
  reflected EAB, unknown problems, nested errors and exported state.
- ACCOUNT, REVOKE and NONCE inject escaped duplicate keys, wrong content types and subproblem
  matches. No absence, terminal success or automatic retry may result.
- INTEROP rejects a fresh but checkpoint-inconsistent subtree and a bad hash despite valid
  cosignatures. Retain the accepted primary.

## 15.2 Failure injection

**CUT.** Pause before and after each durable transaction, before first write, after CA acceptance,
after header acknowledgment, mid-body and after return. Drop futures and separately kill the worker.
Block header acknowledgment with body bytes already buffered and assert zero body polls. Repeat with
failed observation, truncated JSON, conflicting echoes and lost Location. Race a stale worker
against a new generation.

**RESTART.** Reopen the store. A safe 201 Location must yield one observed order submission, an
authenticated reread and no premature DNS work. Require one HTTP debit per committed dispatch, no
lost acknowledged holds, no duplicate acknowledgments and identical CSR bytes on approved
resubmission. Repeat with delayed optional work. Kill a volatile observer after dispatch with only a
persisted intent. It cannot authorize another mutation or an internal retry.

**TARGET and CUT.** Compare an ordinary chunked response with both orders of Transfer-Encoding and
Content-Length. Under the [normalized HTTP/1 profile](04-transport.md#framing-and-recovery) all
three expose only chunked coding. Expect one request, no relay or reuse and at most a scoped
provisional reference before validation. An adapter exposing both fields must reject them. Fail a
duplicate length, mixed codings, a trailer declaration or an actual trailer. On a detectable head
conflict expect zero body polls and no executable metadata. A trustworthy 429 or 503 requires a
committed hold. On a valid head followed by a truncated body preserve a validated 201 Location. Test
LF acceptance separately.

**BOUNDS and CUT.** Split and coalesce 1xx and final heads at every boundary, including four and
five informational replies, 101, repeated fields and the first body byte. Test 65,535, 65,536 and
65,537 cumulative bytes and a lower caller cap. Assert that the decoder receives no extra bytes
while the observer waits and no body is polled. Inject TLS truncation, surplus bytes, long
extensions, tiny chunks, header exhaustion, missing EOF and a slow peer. A timeout cannot leave a
running driver.

**EXCHANGE and KEYS.** For registration and finalization, use one slot and a cold nonce pool.
Exercise HEAD alone and HEAD followed by the allowed GET. Trace a single parent pin and
[no child pins](04-transport.md#nonce-exchanges). Each child must have its own ID, permit, HTTP
debit and settlement. Neither child's proof can release the parent. Verify the same witness after
each child and at signed dispatch. An unavailable registry at entry yields zero traffic. Invalidate
the witness after HEAD and require one HEAD, zero fallback GETs and zero signed POSTs. Fence the
unsent parent before releasing its pin. Kill after pinning and before dispatch with separate stores.
No conflicting role may be assigned during reconciliation.

**BOUNDS.** Start two path workers with 1 MiB left. Race reservations, kill one mid-stream, reopen
the store and replay settlement twice. Require no double refund, no reset of expiry, a total byte
charge including outstanding allowances at most 8 MiB and an intact primary even if all remaining
work is refused.

**LIST and RESTART.** A single matching ready order remains read-only across restart until an
authenticated adoption decision. Omit the account's orders URL and verify known-order recovery still
works. Listing must return Unsupported without a dispatch. The original uncertain creation stays
unresolved.

**KEYS and DNS.** Match a DNS common name and SAN with the same name plus an organization field.
Then match two distinct ordered DNS names in separate subject common names without a SAN. Require
the same checked DER on the wire for an approved ready order. Before any nonce fetch reject a
missing or extra name, non-DNS SAN, malformed common name, duplicate extensionRequest or repeated
extension OID. Derive DNS-01 with the
[leading-zero coordinate](../vectors/README.md#signing-and-key-identity) and reject the shortened
representation.

**KEYS and RESTART.** Inject 403 orderNotReady on finalize. Require a same-order read and zero
resubmissions unless ready and explicitly approved with identical CSR bytes. For 400 badCSR, require
new approval and validate an amended CSR. For a lost response followed by ready, refuse automatic
replay. Give the client synthetic private-key bytes instead of a CSR. Require zero traffic and zero
key markers in any output.

**EXCHANGE and CUT.** Interrupt after allocation, expiry during signing and denial after HEAD. Each
abandoned permit is fenced. Require a new ID and fresh signing on subsequent admission. Restart the
same intent twice and reject repeated IDs. Compare hard process loss with cooperative cancellation
during each observer commit. Cancel while committing dispatch. If the receipt arrives after
cancellation but before handoff, require one debit, no transport start and settlement with no-write
evidence. Use HTTP 403 with only a rateLimited body and require a committed hold before returning.
Drop while settling, then reconcile exactly once. Inject failed release and failed re-pin after
badNonce. Neither may issue another POST.

**BOUNDS and NONCE.** Cover HEAD 200 and 204, successful HEAD without a nonce, 405 and 501 fallback,
GET 204 and limited GET error bodies. Enforce zero HEAD body budget, at most 64 KiB for GET and no
refill from error or incomplete responses. Check no-store diagnostics, expiry and capacity eviction.
Reject replays including a previously tried replacement. Verify temporary reservation deferral
becomes usable after settlement without resetting the collection. A consumed attempt budget leaves
no checked-out nonce.

**DNS, DIRECTORY and KEYS.** Test 237/238-byte bases, service-owner length, malformed A-labels,
wildcard plus apex, duplicate challenge types and changed finalize URLs. Reject names absent from
the order before a CSR nonce fetch. Exercise nested JSON depth 32/33, escaped duplicate keys in
unknown maps and oversized escaped strings. Reject compressed EC keys and leaf-to-account reuse
across providers. Test reordered EAB envelope fields, altered signed segments and missing contact
echoes.

**RETRY, ARI and PATH.** Cross the fifty-year boundary with injected time and a client clock ahead
of the server. Keep urgent ARI windows when advice is absent. Reject zero serials, duplicate AKI,
non-DNS wildcard overlap, unsupported media parameters and a primary 202. Check both relations on
one URL, unknown properties, inverted ranges and empty patterns. Fail closed on contradictory parent
links. Test [adjacent PEM blocks](08-certificates.md#81-primary-candidate) in both formats. Allow a
single empty separator line only between ordinary certificates. Reject leading, trailing,
whitespace-only and repeated blank lines.

**ACCOUNT, NONCE and KEYS.** For a durable observer return a definitive 400 badNonce with a fresh
nonce on the first registration POST. Commit the rejection and release its pin. The
[same unconfirmed claim](05-crypto-jose.md#role-identity-and-repeated-calls) must yield a new pin
for the new attempt. Require fresh admission, the same target and payload, a new outer signature and
no intervening lookup or nonce request. With the retry accepted, count two registration POSTs and
one creation. Replace the pending claim with a confirmed, retired, purged, foreign or leaf binding.
Each must yield KeyConflict and zero additional registration POSTs. A lost response must instead
enter reconciliation.

**EXCHANGE, KEYS and SCOPE.** Repeat a live pin operation with identical data and reject a different
binding under the same ID. Exercise an approved same-order CSR resubmission, explicit cross-order
leaf reuse, a conflicting account role, lost release proof and a late reservation after fencing.
Require proof of no write and no debit on dispatch deferral. In two clients for different providers
at one URL, swap roots and scope tuples. Within one client swap account public keys on `dns01`.
Require failure before disclosure or traffic. Test a valid JWK thumbprint and show that its SPKI
digest gives the wrong TXT value. Independently change the approved owner, token and TXT string.
Reject each before signing, including a swap between challenges sharing the same owner. After
restart require a new observation and approval.

**PROFILE and RESTART.** Test 255, 256 and 257 decoded UTF-8 bytes, including escaped and multibyte
names, as directory keys, explicit requests, default selections, echoes and resume values. Vary
descriptor length independently. Reject the oversized name at each boundary. Preserve an eligible
201 Location on invalid echo, with no silent fallback.

**BOUNDS and RESTART.** Authenticate a record that fits the integer widths but exceeds the
[active grant](10-recovery.md#restoring-budgets) by one. Exercise bytes, paths, attempts, pages,
candidates, visited plus remaining counts, reservations and a lower caller policy. Delete a charged
target while keeping its dispatch and assign a positive byte reservation to HEAD. Reject each
inconsistent record before network or signing. Retain prior charges and the accepted primary. Test
exact exhaustion separately from invalid state and temporary deferral.

**BOUNDS and RESTART.** Encode the [large order example](../vectors/boundaries.mjs) with an 8 KiB
Location. Compare all names, URLs and bindings after restart. Also fill all slots to the documented
maxima in a local projection. Test the order record at 1,152 KiB and one byte over, other kinds and
HTTP bodies at 1 MiB and one byte over. Reject before parsing on excess. Never drop a field to fit.

**ACCOUNT and RESTART.** A provisional account location cannot serve as a read reference. On a
lookup miss keep the original intent. Reject missing account status, cross-generation parents and
unresolved ledger references. Normalize offset timestamps to UTC before a round trip. Preserve
shared graph destinations, refuse cycles across branches and reject a changed Accept list before a
resumed fetch.

**TARGET and BOUNDS.** Exercise valid chunked metadata on HEAD 200 and 304 and forbidden coding
on 204. A bodyless head cannot raise ciphertext credit or resume body reads. Test separate pre- and
post-acknowledgment ciphertext budgets, including exact equality, one byte over, record
fragmentation and a large certificate chain.

**ACCOUNT and KEYS.** Offer a historical leaf, an unclassified key, another account's claim and a
purged key to lookup. Require KeyConflict for each. Repeat with an unavailable registry and require
Registry. In every case require zero signer calls, admissions, nonce requests, pins and HTTP
exchanges. Substitute a different public key after preflight and require zero signatures. Test an
authorized pending lookup and a confirmed hit. A miss cannot enroll a new role. Enforce the same
role check on the first signed read after restore.

**KEYS and EXCHANGE.** Hold an admitted registration for one claim. Require a second reservation to
return Deferred with no pin or permit. Fence the second allocation before returning. Inject an
outage and a leaf conflict separately, expecting Registry and KeyConflict. Close before reservation,
deliver a late reserve and replay the proof. Require no new role or pin, no change to the winner and
an idempotent release. A new admission cannot reuse any of those IDs. Repeat the pre-admission
deferral on finalization, then test a byte shortage at collection dispatch. Only the latter consumes
an existing permit. Keep the original deadline and verify the unsent proof and zero debits.

**KEYS, CUT and RESTART.** Race two workers on one ready revision with distinct operation IDs, leaf
keys and CSRs. Hold the winner after admission. The loser must send no finalize POST. Change the
revision before dispatch and stop the stale owner. In a separate run, lose the winning response,
restart, observe ready again and try both CSRs under new IDs. Require zero further submissions until
[reconciliation](10-recovery.md#finalization-record). Also race a badNonce retry against a different
CSR, cancel a nonce child and inject a crash between successful settlement and snapshot commit.

**KEYS and SCOPE.** Give two journals the same numeric attempt ID in one registry. Swap allocation
replies, registry IDs, purpose, CSR, fenced proofs and settled proofs. Each mismatch preserves the
original pin. Reject a pin-free child proof and a reused journal namespace after a counter reset.
Recover a lost allocation reply by journal and operation. Verify a matching release twice.

**EXCHANGE and GATES.** Give two clocks equal ticks and different origins. Pass a deadline between
clients and test overflow, zero interval, exact expiry and wakeup after cancellation. Map zero,
overflow and a foreign deadline to InvalidInput and elapsed positive intervals to Deadline before
key access, admission or traffic. Constructors create no attempt. Require one exact User-Agent on a
custom transport. Try missing product metadata, CRLF and 64/65-byte pairs before admission. Reject
connector rewriting.

**JOSE, CONSENT and ACCOUNT.** Offer non-ASCII, control, empty and oversized EAB key identifiers
with a warm pool. Require zero MACs, signatures and traffic. Verify exact escaping for a valid
identifier. Decode signed registrations for absent, empty and nonempty contact lists. Only the last
includes `contact`. Require an explicit approved clear update for an empty array. Test omitted,
empty, changed, repeated and reordered contact echoes. Check origin, observed list and mutation
certainty separately. Never resubmit on an unconfirmed echo.

**LINK, RETRY and CUT.** Check a matching, omitted, malformed, duplicated or cross-scope index,
relative resolution, different anchors and mixed relation names. Expect no routing change. Test
mixed-case identity and chunked with SP and HTAB, duplicate fields, lists, parameters and unknown
tokens. On 429 and 503 inject equal duplicate lengths and both orders of a visible coding/length
conflict. Check the [decoder distinction](04-transport.md#framing-and-recovery), hold
acknowledgment, fallback on unusable advice, zero body polls and no actionable reference or nonce on
refusal. Repeat with a decoder error lacking status and a failed observer commit.

**RESTART.** Give `classify_creation` an unknown outcome with a provisional Location. Require
read-only reconciliation on truncation or a bad profile echo. A confirmed identifier conflict with
the same certainty and Location must yield Quarantine and no request, including after restart. Check
the producer as well. A complete 201 with other names must supply both Unknown and Confirmed
conflict. A missing conflict classification on BindingMismatch must stop, never authorize a read.
Reconcile a truncated 201 under a new journaled read. On a confirmed mismatch, revoke the original
creation reference across workers. An unrelated attempt with the same local ID must retain its own
evidence.

**KEYS, NONCE and RESTART.** Reject a missing replacement or a seventh signed POST without reserving
a successor. Interrupt a finalize retry between settlement and allocation, during pinning and just
after transfer. Lose acknowledgments at each cut. Fence the worker and replay closure twice. Never
release an admitted successor or leave an abandoned reservation blocking fresh decisions after
reconciliation.

**REVOKE and KEYS.** Import an existing account key without its URL. Permit lookup, refuse
registration even after a miss. Retire a confirmed account. Refuse its old handle and ordinary
refresh before traffic. Test explicit revocation refresh and issuing-account revocation, then CA
deactivation. Reject a revocation-only view at compile time for new_order, updates, acknowledgment
and finalization.

**DIRECTORY, RETRY and CUT.** Refresh identical endpoints under a fake clock within the nonce
lifetime, then change newNonce and change it back. Verify cache invalidation and stale permits. Pass
RFC 850 dates on a refused 429 through a transport without a clock. Cross the leap-day fifty-year
boundary and skew server Date. Require wrapper-resolved advice. Fail no-handoff settlement and
require Observer, Unknown for the mutation, zero transport starts, the debit and any fence still in
place.

**OPTIONAL, BOUNDS and RESTART.** Join ledger rows for primary, HEAD and fallback GET to their
authenticated attempts. Omit a row in each direction and change a method. In a diamond, add an
ordinary edge after optional 202. Restore the original delay, re-fetch once when due, reject another
202 and count only one target slot. Test 512 and 513 directed edges. Keep the primary.

**OPTIONAL, PROPERTIES and RESTART.** Round-trip a flexible collection through two independent
stores. Keep an accepted ordinary primary, an extended path with an unknown property, an encoded
empty list and a pending path. Compare actual types, original PEM, DER order, typed and opaque
values and acceptance after restart. Merge two incoming edges without copying the destination. Swap
advertising and fetch attempts, modify a byte, substitute the Accept list, remove a body, change a
revision and swap two rows. Reject before any request. Preserve primary evidence and all charges.
Repeat with a crash on either side of the commit.

**FUZZ.** Use separate [offline targets](../../dev/fuzz/README.md) for each parser and the framing
adapter. Extend the harness with each new representation. Seed with
[reference cases](../vectors/README.md), limit boundaries and minimized regression inputs. Start
with at least 60 seconds per target on a pull request and 30 minutes per target before release. Fail
on panic, crash, a two-second per-input timeout, uncontrolled growth or any declared, buffered or
accepted value exceeding its applicable [domain cap](04-transport.md#43-bounds). Measure decoder
allocation separately from harness memory. Set an independent process memory limit and record
platform, seed, harness version and corpus digest with results. Minimize and retain synthetic
failures.

## 15.3 Environment gates

**PEBBLE.** Pin the [server build](https://github.com/letsencrypt/pebble/tree/v2.10.3) and local DNS
setup. Exercise genuine validation, with and without EAB, distinct profiles, contact changes, apex
and wildcard, fresh and reused authorizations, invalid TXT, ARI, replacement and revocation. Test
timeouts, malformed problems and throttling against the controllable mock. Capture exact wire values
even when a server tolerates a malformed request.

[Pebble v2.10.3](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L180) advertises
inline terms. Pin the exact reference and approved text with the local server identity in the
[fixture](../vectors/pebble.json). Set PEBBLE_WFE_NONCEREJECT to 0 for deterministic flows. Use
PEBBLE_AUTHZREUSE=0 with fresh isolated state and unique names for the no-reuse run.
[The comparison](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L1565) allows a zero
roll even at zero. Set it to 100 for reuse with an eligible prior authorization. Assert the
resulting authorization IDs. Inject exact nonce rejections in the mock. Provide an explicit test
consent receipt scoped to that revision. Verify the signed `termsOfServiceAgreed` boolean and its
absence on lookup and updates. A missing receipt, a one-byte change or a different provider must
yield zero registrations. Repeat withdrawal on a contact update with a complete and incomplete
challenge. Verify that a new discovery alone cannot lift the block. Deliver two identical challenges
in sequence and accept only the latest challenge with a fresh receipt. Test unsafe
userActionRequired links separately and require operator intervention.

On the first completed certificate, send a separately budgeted ordinary read. Verify a parameterized
HTTP 200 stops before body consumption and retains its grant. With the
[explicit local fixture](08-certificates.md#81-primary-candidate), fetch the same unmodified
representation and verify the actual media type before decoding. Independently validate the ordered
DER against the original PEM, the management root and the caller's reserved leaf key.

**INTEROP.** Independently provision a CA, log, verifier and authenticated trust material.
Demonstrate standalone acceptance, delayed retrieval, restart, matching landmark path and primary
fallback. Check the [distinct anchor IDs for log 8](11-mtc.md#issuance-identity-and-path-selection).
Swap the authenticated CA while holding the log number and index fixed. Reject a conflicting anchor
hint, a substituted group ID and a changed entry hash without replacing the primary. Reject modified
log, entry, cosignature, stale landmark, insufficient quorum and untrusted anchor. Record dialect,
server and verifier builds, log, fixture origin and results. A conventional Pebble pass cannot
establish this claim. Before claiming TLS selection, perform an independent TLS handshake test with
and without the matching trust anchor IDs and a stale or untrusted path. Record which chain and
proof the peer actually verified.

**DURABLE_CONSUMER.** Run the restart example against an independently provisioned store. Compare
durable attempt records with the [mock journal](14-layout.md#143-independent-mock-server) across
worker loss, cancellation, resumed downloads and revocation. Count each issuance once. Optional
downloads charge only HTTP exchanges. Require explicit roots. With no roots fail closed. Only the
supplied anchors can authorize a chain. Change the root set and verify invalidation of cached
capabilities and stale permits. A definitive rejection may allow an explicitly budgeted order
without replaces. Uncertainty cannot authorize one. Never duplicate a live order for comparison.

**PACKAGE.** Check [release gates](16-decisions.md) from a clean checkout, then verify both
extracted packages. Build and run the offline minimal and restart examples against the extracted
client on MSRV and stable, with the appropriate feature sets. Check that the archive contains the
promised examples and no workspace-only path dependency. Keep external staging isolated, separately
authorized and out of default CI.
