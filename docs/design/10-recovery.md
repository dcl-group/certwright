# 10. Recovery after interruption

## 10.1 Durable records

The client owns no journal. The durable consumer keeps three kinds of data.

| Record   | Minimum contents                                                                                                                                                                                                                                                     |
| -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Intent   | Stable operation ID, scope and generation, requested identifiers, account key reference, profile, predecessor, dialect, original budgets and expiry where applicable                                                                                                 |
| Attempt  | Intent ID, unique attempt ID, optional collection ID and reserved bytes, purpose, exact target and method, dispatch evidence, status, checked media type and links, validated confidential location, delay, outcome, timestamps and any committed artifact reference |
| Resource | Versioned resume fields, authoritative snapshot revision, bound parent, completed representations and pending work                                                                                                                                                   |

For a [TLS-only check](04-transport.md#tls-only-checks), persist `Method::TlsProbe` with the
original route purpose. A completed settlement keeps the attempt debit with zero body charge. There
is no HTTP status or resource record. An unconfirmed dispatch or settlement still requires
reconciliation. A probe cannot settle an earlier operation or clear a hold.

The caller supplies a stable opaque 16-byte operation ID for each logical intent.
`Observer::allocate` reserves a fresh opaque 16-byte attempt ID before admission, nonce checkout or
a registry pin. A durable observer must allocate uniquely across all workers and restarts within the
journal, for example with a transactional non-wrapping counter. Use the
[journal ID and attempt ID together](05-crypto-jose.md#pin-state-transitions) across stores. Persist
the journal ID with the journal and authenticate it on reopen. A ledger references attempts in one
journal. Reject a reference from another namespace. Enforce uniqueness in storage and refuse reuse
or exhaustion. The client never resets a durable sequence. A deterministic in-memory counter is
sufficient only for an isolated example. These IDs are local evidence, never sent as an ACME
idempotency key. Allocation consumes no HTTP credit. For signed registration and finalization
attempts persist the [key-purpose binding](05-crypto-jose.md#pin-state-transitions) as part of
allocation. It enables recovery even when the registry witness is lost. For a nonce attempt, record
the signed parent ID from the plan at admission. An allocation interrupted before admission has no
permit. Never copy the parent's pin into a child record.

For path retrieval, persist the [collection budget](08-certificates.md#83-collection-budget) with
its expiry, outstanding allowances, settlement status and visited targets. Link each attempt to its
intent and each path attempt to its collection. Keep byte reservations and dispatch records in the
same transaction.

### Worker and supervisor

The [supervised example](../../dev/certwright/examples/restart/main.rs) starts with one previously
authorized account and an interrupted submission. The supervisor provisions a new store with an
ephemeral key. It assigns one worker at a time, synchronizes each protected record before
acknowledgment and retains the current file length and ordinal outside the worker. A worker cannot
grant credit to its successor. Settlement and the atomic attachment of an artifact are separate
decisions. The [loopback checks](../../dev/certwright/tests/restart.rs) interrupt each side of those
decisions and test a separate revocation approval.

The [restriction checks](../../dev/certwright/tests/restart/restrictions.rs) carry a conflicting
account Location across a worker exit at the header commit. A deactivated or revoked account blocks
both revocation roles at settlement. An unknown status leaves the next worker dependent on a fresh
confirmation. The order settlement stores its complete v1 comparison record even if delivery of the
certificate reference never finishes. Check subsequent order reads against those fields. An invalid
order remains terminal. A matching read can supply a fresh certificate reference without changing
the prior issuance.

The [acceptance check](../../dev/certwright/tests/restart/alternates.rs) commits the caller's
independent decision and corresponding artifact revision together. Stopping either side of the write
leaves exactly the previous or the next complete version. A later path visit preserves that
decision. Revocation still requires explicit approval for that action.

The supervisor must survive. Losing its keys or current boundary stops recovery. A persistent
service needs independently authenticated current revisions, key custody and bounded nonblocking
callbacks. For concurrent workers, replace the single lease with transactions that fence old
writers. See the [design decision](16-decisions.md#1624-worker-loss-and-storage-ownership).

### Finalization record

Keep a caller-owned coordination record alongside the order and journal. It is not a portable resume
field. Authenticate the latest order revision, status, authorization evidence, generation and
[finalization binding](07-orders-dns01.md#order-finalization-fence). Serialize order updates with
admission and dispatch. A stale writer may append evidence but cannot roll back a newer status or
clear another attempt's ownership.

At settlement, check for [authorization evidence](07-orders-dns01.md#72-state-transitions) even on a
failed read. A missing or ambiguous DNS-01 choice can leave a checked name, wildcard bit and expiry.
Retain the identity and any shorter deadline across restart. This includes a denied challenge route.
Require a current `Issuance::ReadAuthorization` at `Stage::Validated` with a resolved status before
lifting a suspension or accepting a later explicit expiry. A complete body alone cannot establish
that the route check passed. Never manufacture a live selection from the attempt.

At admission compare each read's generation with the latest start for its account and member before
replacing the journal row. A delayed admission must not discard a newer completed read. At both
admission and dispatch, check every known required name against the current order before an
acknowledgment or finalization. A direct challenge read uses the retained cutoff for its own member.
Carry the applicable checks through an associated nonce request. Resolve the parent by attempt ID in
the admission and dispatch transactions. When the parent uses a current order observation, compare
it with the latest revision. For an authorization read, also compare its generation with the current
read of that member. Refuse a stale permit before granting a slot. Check the parent's reservation
without creating a second owner or changing its read generation. A late settlement can narrow the
journal's window even when the client saw the body before a newer refresh. Withdraw outstanding
permission through handoff and keep any committed debit. A completed HEAD retains its own evidence
if the fallback GET stops.

If settlement clears a member's current read, withdraw both that request and its pending nonce
through handoff. Also withdraw propagation decisions the application has not yet submitted. Keep the
restriction in the application's history so that a later successful refresh cannot revive an older
approval.

| Last fact                                                       | Next permitted transition                                                                                                                                                  |
| --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ready, no owner or outstanding dispatch                         | Atomically claim this revision at admission.                                                                                                                               |
| Admitted, no dispatch                                           | Only its owner can dispatch. Fence the attempt and prove it unsent before releasing ownership.                                                                             |
| Dispatch committed                                              | Block other submissions. Preserve the owner, exact CSR, pin and debit across restarts. Settlement of cost alone cannot clear the block.                                    |
| Proven no handoff                                               | Close the owner on authenticated settlement. A new admission still checks the current revision.                                                                            |
| Definitive badNonce                                             | Use the [explicit retry decision](#closing-a-finalization-retry). Any reserved successor still needs a fresh ID, pin, permit and dispatch.                                 |
| Other definitive refusal                                        | Close the attempt with proof. Require a fresh ready revision and [refusal-specific approval](07-orders-dns01.md#order-finalization-fence). Never reuse the old permission. |
| Success or independently confirmed processing, valid or invalid | Block further submissions. Commit the authoritative result or reconcile if the snapshot was lost.                                                                          |
| Uncertain outcome                                               | Keep the fence. Reconcile by admitted reads. Only evidence ruling out delayed effects permits a new decision on the identical CSR.                                         |

Compare both published orders and `IssuanceEvidence::superseded_order()` during settlement. Apply
any independently proven processing or terminal restriction to the original creation even when
callbacks arrive out of order or a required target fails local routing policy. An older publication
or refusal cannot clear this restriction. Keep the attempt, its exact fields and receipt time
separate from the current revision. Preserve positive bindings first learned from a concurrent
response for comparison on the next read. Distinguish an observation already in flight from one
admitted with those fields available. If competing profile selections conflict, suspend the winning
revision and require a matching read allocated after suspension. Neither an earlier delayed commit
nor a later matching observation releases an existing submission fence. Preserve the latest known
expiry separately when the newest representation omits it. Check this constraint in the
authoritative journal across restarts. A v1 snapshot with no expiry cannot prove that earlier
records contained no deadline.

Keep a closed-attempt history and invalidate stale permits atomically. If the role registry uses a
separate store, leave the order blocked during any uncertain release or retry handoff. Recover the
owner by its full journal and attempt identity before opening another admission. Missing or
inconsistent coordination evidence blocks a restored finalization.

### Closing a finalization retry

The observer commits the rejection before settlement. Read `Settlement::finalize_retry()` in
`settle`. The wrapper requests `FinalizeRetry::NoReservation` unless a durable finalize operation
can still use the [replacement nonce](05-crypto-jose.md#52-replay-protection). Missing, invalid or
repeated replacement, sixth POST, exhausted budget, cancellation or expiry selects NoReservation.
Close the prior submission with its proof. A future submission requires a new caller decision. Do
not retain a nonce in the journal.

1. `FinalizeRetry::Reserve` atomically settles the rejected attempt and reserves one successor for
   its exact journal, operation, order, revision, generation and CSR. The observer must reject an
   inconsistent reservation. Resolve lost acknowledgments by the predecessor's binding. A replay of
   settlement cannot reopen a closed reservation.
2. After confirmed predecessor pin release, allocate a new attempt with `Finalization::retry_of`
   naming the predecessor in the same journal. Atomically associate at most one successor. At
   allocation and admission require the predecessor's **reservation** to remain open. The rejected
   attempt itself is already closed. At admission recheck the ready revision, require the recorded
   successor, consume the reservation and transfer ownership in the same transaction. Compare the
   successor's entire binding again at dispatch.
3. On abort before transfer, discard the nonce. Fence the worker and any allocated successor, prove
   no dispatch with `close_unsent` and close its pin with that proof. Call
   `close_finalization_retry` with the predecessor's exact binding even if no successor was
   allocated. Serialize closure with allocation and admission. Derive the successor from the
   journal. Refuse closure while an allocated successor can still dispatch. Atomically close only
   the unconsumed reservation and forbid any later allocation against it. A duplicate close is
   harmless. A stale close must never clear a successor that already took ownership. After transfer
   use the successor's own fence and dispatch record.
4. On drop, crash, lost allocation reply or uncertain close, use the same cleanup after inspecting
   journaled predecessor and successor state. Never resume the automatic retry after process loss.
   If rejection committed before settlement, finish with NoReservation unless settlement already
   committed. Reconcile all affected pins before reopening the order for explicit approval. Failure
   to establish who owns the order keeps it blocked. Never infer that a later dispatch was unsent
   from the predecessor's rejection.

The returned `AttemptSummary::finalize_retry` records the request to the observer. Check `settled`
independently. `RetryHandoff::Admitted` identifies the successor, and `RetryHandoff::Closed` records
confirmed closure of the reservation. Resolve missing evidence against the journal before inferring
either outcome. These facts do not authorize a new operation.

### Resume v1

This is a candidate interchange schema.
[Do not freeze it](17-open-points.md#before-freezing-the-api) until two independent stores and the
restart example round-trip it. The caller authenticates, decrypts and checks freshness before
decoding. A valid signature on a stored object is insufficient if a stale revision can be replayed.

Encode one resource per UTF-8 JSON object. Limit an `order` record to 1,152 KiB and each other kind
to 1 MiB. Assign a nonzero 16-byte `RecordId` independently of the attempt and account identifiers.
Use `Limits::with_order_resume_bytes` and `Limits::with_resume_bytes` to lower the respective
ceilings independently. Count the complete encoded bytes before parsing, including whitespace. This
local storage allowance never increases the [HTTP response limit](04-transport.md#43-bounds). Apply
[structural checks](14-layout.md#142-json-boundary) before interpreting it. Reject duplicate,
unknown, missing or out-of-kind fields, nulls, version changes and mismatched dialects. A trailing
`?` in the tables marks a field that may be omitted. It is not part of the name. An empty string
never denotes absence. A collection or cursor can reference protected rows in the same authenticated
transaction.

Emit compact [UTF-8 JSON](https://www.rfc-editor.org/rfc/rfc8259#section-7) with only required
escaping. The 128 authorization URLs alone can occupy 1 MiB. Reserve another 24 KiB for the order
URL from Location, finalize and certificate, 512 bytes for the directory, 128 × 239 bytes for
[wildcard names](07-orders-dns01.md#71-names-and-order-membership), up to 2 KiB for four escaped
text values and 8 KiB for syntax, fixed fields, IDs and times. Authorized ASCII URLs and names need
no JSON escapes. These bounds total 1,114,496 bytes. The independent wire cap can exclude some joint
maxima. Even a smaller response can grow beyond 1 MiB when saved with its Location and bindings.
Never truncate the record.

| Type              | Encoding                                                                                                                                                |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| id, hash          | Exactly 16 or 32 octets respectively as canonical unpadded base64url. Digests are SHA-256.                                                              |
| u8, u16, u32, u64 | Exact unsigned JSON decimal integer of that width. No sign, leading zero, exponent, fraction, rounding or wrap.                                         |
| time              | UTC `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, valid calendar date, years 0001–9999, seconds 00–59, one to nine fractional digits when present. Reject offsets. |
| url               | Exact authorized absolute ASCII URL, preserving escapes and query. Apply the relevant [length and target checks](04-transport.md#42-routing-and-tls).   |
| name              | Canonical lowercase ASCII DNS identifier, including the wildcard marker where applicable.                                                               |
| text, bool        | Nonempty UTF-8 string of at most 256 bytes excluding Unicode category `Cc`, or a JSON boolean. Preserve exact protocol strings.                         |
| profile_name      | Nonempty `text` with the same [decoded UTF-8 name limit](06-directory-accounts.md#61-discovery) as the directory and order.                             |
| ref               | Object with exactly `id: id` and `revision: u64`. Require a matching stored record at that revision.                                                    |
| poll              | Object with `target: hash`, `attempt: id` and optional `next_poll: time`. Require a matching pending target and its last 202 attempt.                   |
| T[]               | JSON array of distinct T values within its [domain count](04-transport.md#43-bounds). Preserve order when it is meaningful.                             |

| Field on every record              | Type and invariant                                                           |
| ---------------------------------- | ---------------------------------------------------------------------------- |
| `schema`, `kind`                   | u8 equal to 1, exact lowercase tag from the next table                       |
| `id`, `revision`                   | id, monotonically increasing u64 within this record                          |
| `scope`, `generation`, `directory` | id, u64 and url matching the trusted caller configuration                    |
| `dialect`                          | Exact `classic` or `mtc-09+tai-08`. Reject disabled or unsupported decoding. |
| `observed_at`                      | time of observation. Never persist monotonic ticks.                          |
| `parent_id?`, `parent_revision?`   | id and u64. Both required for each listed parent, both absent on a root.     |

For CA wire timestamps accept
[RFC 3339 numeric offsets](https://www.rfc-editor.org/rfc/rfc3339#section-4.2), including `+00:00`.
Normalize each instant to UTC before applying the v1 grammar. The Z-only restriction applies to
storage. Preserve the instant across date changes, reject overflow and never silently round
unrepresentable precision or leap seconds.

The notation `field: type` describes flat fields. An order request binding consists of `intent: id`,
`creation_journal: id`, `creation_attempt: id`, `url: url`, nonempty `expected_names: name[]`,
`requested_profile?: profile_name` and `replaces?: text`. The attempt record preserves the exact
request target and any predecessor identity. A successful account lookup alone cannot authenticate
an arbitrary saved order. For a replacement, store the canonical
[ARI identifier](09-renewal-revocation.md#91-renewal-information) in `replaces` and retain the
authenticated predecessor, digest, names and expiry outside the document. Bind that original history
with `OrderIntent::with_replacement` before decoding either order form. Expiry and withdrawal stop
new checks and replacement attempts. They do not erase the expected echo.

For `mtc-09+tai-08` require `requested_profile`, `mtc_algorithm: text` and `mtc_formats: text[]` on
both order forms. Omit `replaces`. Compare the algorithm (`P-256`, `P-384`, `ML-DSA-44`, `ML-DSA-65`
or `ML-DSA-87`) and the [ordered media types](11-mtc.md#112-download-sequence) with the caller's
original `MtcCapability` on `OrderIntent::with_mtc`. The two MTC fields are forbidden on classic
records. Validate the dialect against the trusted parent or explicit account decoder at every level,
including provisional orders, cursors, paths and collections.

| Kind                | Parent        | Fields in addition to the common fields                                                                                                                                                                                                                                                 |
| ------------------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account`           | Root          | `url: url`, `fingerprint_version: u8` equal to 1, `fingerprint: hash`, `orders?: url`, `status: text`                                                                                                                                                                                   |
| `provisional_order` | Account       | Order request binding only. The observed Location permits a reconciliation read.                                                                                                                                                                                                        |
| `order`             | Account       | Order request binding, `status: text`, `finalize: url`, `authorizations: url[]`, `selected_profile?: profile_name`, `expires?: time`, `not_before?: time`, `not_after?: time`, `certificate?: url`. Require expires on pending and valid, certificate on valid and every required echo. |
| `authorization`     | Order         | `url: url`, `base: name` without marker, `wildcard: bool`, `status: text`, `expires?: time` required on valid                                                                                                                                                                           |
| `challenge`         | Authorization | `url: url`, `type: text`, `status: text`. Re-read before constructing fresh approval.                                                                                                                                                                                                   |
| `certificate`       | Valid order   | `url: url`, `formats: text[]` of accepted media types, `issuance: id`. Keep verified identity and original DER separately.                                                                                                                                                              |
| `path`              | Certificate   | `url: url`, `source_attempt: id`, `relations: text[]`, `issuance: id`, `collection: id`                                                                                                                                                                                                 |
| `list_cursor`       | Account       | `intent: id`, `next?: url`, `pages_left: u16`, `candidates_left: u16`, `pages: hash[]`, `candidates: hash[]`, `expires: time`, `incomplete: bool`                                                                                                                                       |
| `collection`        | Certificate   | `issuance: id`, `expires: time`, `attempt_limit: u32`, `byte_limit: u64`, `path_limit: u16`, `targets: hash[]`, `edges: ref[]`, `pending: poll[]`, `artifacts: ref[]`, `ledger: id`, `ledger_revision: u64`. The record ID is the collection ID.                                        |

A full account record always contains the observed status. Use `AccountRecord::new` to project an
observation and `encode` to produce the compact plaintext for protected storage. The returned
`EncodedRecord` has a redacted formatter and wipes its own allocation on ordinary drop. Use
`as_bytes()` to borrow the exact sensitive bytes. Protect any copies independently. Omit an unusable
listing. When a listing is present on restore, check it for the listing purpose. A provisional
account location belongs only to its attempt.

Before calling `AccountRecord::decode`, authenticate and decrypt the bytes. Supply a `RecordVersion`
and an independently trusted `AccountReference` from the same authoritative transaction. The version
pairs a stable store ID with a revision. The caller prevents rollback and wraparound. Plain JSON
cannot prove that the local account ID, registry and any external association belong together. These
come only from the trusted input. An authenticated record, including a saved `valid` status, still
requires [local signer preflight and a new read](02-public-api.md#22-operations). A new generation
requires a new authorization decision and a revalidated record.

Save a complete order only after comparing its normalized identifiers with `expected_names`. On
mismatch quarantine evidence separately. The resume record needs only one copy of the validated set.

Bind the immutable ordered `formats` list through the parent certificate revision. Each collection
uses the journal of the original order creation. Require the same authenticated `journal: id` with
the ledger revision. Resolve all attempt IDs in that namespace. Even if both tables agree, reject a
journal different from that of the creation. Store SHA-256 of each exact resolved ASCII target URL
in `targets` for each distinct path slot, including the primary. A nonce exchange has no such slot.
Each element of `edges` references a protected `path` record and its pinned revision in the same
authenticated store snapshot. Resolve its source via `source_attempt`. At most 16 distinct
successfully fetched sources can each add 32 outgoing links. Keep at most 512 edges, merge repeated
source-target observations and reject cycles as described in
[section 8.2](08-certificates.md#82-link-traversal). Never truncate an oversized graph or record to
fit. Retain the previous committed state and failed-attempt evidence.

Store one `poll` per pending target, at most the path limit. Require unique targets in `pending`,
each also in `targets`. Read the attempt's advice and retain an explicit caller scheduling decision
if a date cannot be derived. Absent `next_poll` does not authorize an immediate fetch. Apply the
[combined relation rules](08-certificates.md#82-link-traversal) on restore, even if a new ordinary
edge was recorded after the 202. On a completed new result replace or remove the pending row
atomically with the target state.

For either dialect a nonce HEAD that precedes a fallback GET or a parent POST must be settled at
zero. A fallback GET preceding the POST must also be settled at zero. Only a bodyless success can
supply the nonce for that POST. Preserve terminal child charges when no successor was sent. Zero
alone cannot establish status or nonce usability. Check the original observations separately.

The dispatch ledger belongs to the caller's store. Its rows are separate from the versioned JSON
resource kinds. Require an authenticated complete ledger for the referenced revision. Each dispatch
row has `attempt: id`, `collection: id`, `target: hash` of the exact approved URL, `reserved: u64`,
`state: text` (reserved, settled or forfeited) and `charged?: u64`. A reserved row has no final
charge. A settled row requires a charge at most its reservation. Forfeiture charges the full
reservation. Count distinct dispatches once. Validate totals, visited sets, deadlines, parent
membership, scope and every foreign key before use. Reject missing, stale or cross-account rows. A
refreshed parent requires explicit revalidation and a new child revision. Account identity may be
shared across dialects only through a freshly validated binding and deliberately created records for
the new dialect.

Consent receipts, pending registration state, provider revisions, EAB credential references,
original CSR bytes and role records belong to the caller's protected intent store. Restore them
separately when relevant. A stored snapshot contains only the listed projection. Exclude raw account
and authorization bodies, challenge objects and response headers. Never put a signer, nonce, EAB
secret or reflected JWS, challenge token, TXT value or signed message into resume data. Protect URLs
and digests for both confidentiality and integrity.

Before any network I/O, check the schema, intent, parent revisions, scope, signer fingerprint,
current endpoint policy and [saved budgets](#restoring-budgets) locally. Then revalidate the
directory and call `read_account` before any saved account-bound resource read or mutation. The sole
retired-account route uses [`read_account_for_revocation`](09-renewal-revocation.md#93-revocation)
instead and has no ordinary access. A provisional account uses original-key lookup first. This costs
one extra read per restored account and generation. It prevents relying on a stale account status or
binding. Re-read the resource and check authoritative status before allowing effects. No
serializer-specific opaque blob is required.

### Current issuance projections

The [issuance codec](../../dev/certwright/src/resume/issuance.rs) implements the two order forms,
authorization, challenge, certificate, list cursor, path and collection. Replacement orders preserve
their original comparison identifier. Scheduling remains with the application. Use the same checked
limits and purpose-specific routing on save and restore. Unsupported data stops the restore. Keep
the protected original intact.

- Use `ProvisionalOrderRecord::new` only with the original creation attempt and validated Location.
  Authenticate the creation, intent and current lack of quarantine separately. A complete order
  cannot be downgraded by omitting its echoes.
- Project current evidence with `OrderRecord::from_observation`,
  `AuthorizationRecord::from_snapshot`, `ChallengeRecord::from_reference` and
  `CertificateRecord::from_reference`. A live projection can compare the observing attempt with its
  parent. The v1 resource bytes omit these transient observation IDs. Authenticate each attempt join
  and latest parent revision independently at restore. The creation attempt, current observation and
  stored revision are three different coordinates. A decoded record never supplies a `ReadyOrder` or
  a DNS approval.
- Capture the page with `ListCursorRecord::new`. Keep the independently approved search grant,
  protected candidate URLs and complete attempt journal. The digest sets support membership checks.
  They cannot recover the original URL or prove completeness. Recheck all three sources before using
  a cursor or inspecting a listed candidate.
- Supply `CollectionSnapshot` to `CollectionRecord::new` or `decode`. Authenticate the original
  grant, format, nonce endpoint, journal and ledger revision. Sort the complete dispatch and debit
  slices separately in strictly increasing attempt ID order for a one-to-one comparison. Sorting
  gives no temporal ordering. The caller verifies the historical admission, dispatch sequence and
  authority for each refund. Preserve exhausted and elapsed collections as history. They grant no
  credit.
- If any certificate revision or authorized nonce endpoint changed between requests, use
  `CollectionRecord::new_with_history` and `decode_with_history`. Supply a protected
  `CollectionOperation` per operation with at least one dispatch, including nonce-only work. Sort
  these rows strictly by operation ID. Compare each attempt's operation grant, certificate revision
  and original nonce endpoint, independently of the current endpoint. Each certificate, order and
  account keeps its record ID as the revisions advance. Check every intervening parent association,
  immutable order binding, issuance and target. Authenticate chronology and each revalidation
  separately. Keep every debit and the original collection expiry. The completed primary and its
  artifact must both bind the exact current certificate revision.
- Prepare an unverified `PrimaryArtifact` and matching receipt from the original `Primary`. Commit
  the exact PEM bytes at their own pinned revision. The codec compares the receipt, artifact, ledger
  and original body and reparses the ordered chain. A `RecoveredPrimary` is evidence for an
  independent trust check. The caller validates any linked acceptance record. Only
  `Formats::PemChain` is portable for classic collections. Use the dedicated MTC snapshot for
  extended or flexible collections. The local Pebble exception is excluded.

The [packaged consumer](../../dev/scripts/provider_consumer/checkpoints.rs) demonstrates these joins
in memory. Storage authentication, power-loss behavior and agreement among workers remain caller
responsibilities.

### Rebuilding an ordinary graph

Preserve the complete resource observations from every completed response. The
[head projection](../../dev/certwright/src/resume/issuance/collection/paths.rs) retains framing,
time, checked media type, coding, the Link diagnostic and the number of values before merging. Save
resolved resource links with every recognized relation and preserve the original order, including
self-links, cycles and inert links. Reconstruct them locally with `Link::from_stored`. Human links,
Location and scheduling advice are outside this projection. A recovered source supplies no usable
Location or retry advice. Keep holds and decisions independently.

Save a [PathRecord](../../dev/certwright/src/resume/issuance/path.rs) for each accepted outgoing
edge from a successful result. Its source attempt fetched the advertising representation. Its own
URL identifies the destination. The source receipt pins the edge revisions in original publication
order. Compare that complete sequence with the graph reconstructed from the protected observations.
A failed operation supplies no edges.

Use `CollectionRecord::new_with_paths` and `decode_with_paths` with a `PathSnapshot`. Supply the
original operation grants, exact selected edge and source digest on every dispatch of a visit,
including its nonce requests. Keep one reverse receipt on the successful fetch for each committed
artifact. Keep original publications and every intervening debit. Supply artifacts and paths in
publication order and attempts and operations in their respective ID order. Opaque IDs convey no
chronology. Recompute target digests in first occurrence order in the sorted dispatch table.

After local verification, fence previous workers and reconcile outstanding work. Refresh the
directory, account and order. Project the live order observation and certificate. Advance child
revisions under stable IDs, including both ends of each artifact reference. Commit them together.
Only then call [resume_paths](../../dev/certwright/src/resume/issuance/collection/rebind.rs) on the
same client. Supply the fresh account snapshot, live certificate and revalidated collection. A
decoded order has no live observation. A concurrent change to the directory endpoints during local
reconstruction invalidates the selection. Check the endpoint revision again before returning the
graph. A volatile observer cannot restore credits. Only the durable observer can serialize a later
visit against all prior attempts.

### Rebuilding an MTC graph

Use the [dedicated codec](../../dev/certwright/src/resume/issuance/collection/pending.rs). Choose
`AccountRecord::new_mtc` or `AccountSnapshot::mtc_record` and decode with
`AccountRecord::decode_mtc`. A shared signing account can have separate protected projections. Keep
the original order capability independently of the client's current creation setting.

Supply `CollectionRecord::new_mtc` or `decode_mtc` with an authenticated `MtcSnapshot`. Its `paths`
has the same source, receipt, dispatch and ledger joins as an ordinary graph. Provide `visits` in
protected publication order, one `MtcVisit` per alternate POST, including retries. Exclude primary
requests and auxiliary nonce exchanges from this list only. They still spend their grants. Record
the count of published sources immediately before each transition. Put open dispatches last. The
visit outcome determines the target update.

- `Pending` retains the observation time, original advice if usable and exact settled byte count of
  an exclusively optional 202. Discard its body. A new 202 supersedes the old timer.
- `Completed` links the committed representation and removes the timer.
- `Failed` retires the timer on settled terminal failure, including a new ordinary 202.
- `Unchanged` leaves the target untouched for uncertain work, holds and retries.

Compare the independently stored active `pending` rows to the reconstructed transitions and the
portable array in the same order. Check that each path was available when used. Retain the original
delay if another source later adds an ordinary constraint. Preserve the publication order, admission
history, prior scheduling decisions, holds and fencing outside the codec. Rows omitted from all
authenticated inputs cannot be detected by the decoder.

After revalidation use `resume_paths`. Establish a new clock origin and require fresh
[poll approval](08-certificates.md#82-link-traversal) on a fresh client. Within the same client
retain the first timing sample and latest approved floor for each current pending response. After a
lost settlement, authenticate which response the store kept and replay its complete history,
including charges for any uncommitted successor. Reapply the caller's persisted scheduling floor on
a new client. Never persist a monotonic tick, an active permit or a poll approval. A reconstructed
head has no negotiated TLS report. Keep any historical connection evidence with the original
protected attempt.

### Completed downloads

A `path` describes an incoming edge. Its `source_attempt` fetched the **advertising** response. An
artifact preserves the representation fetched at the **destination**. These attempts differ. The
primary has no incoming edge. Require one protected row in `artifacts` per committed completed
target, including the primary, at most `path_limit`. Use the same row for a shared target. Never
also mark it pending. Commit the reference, row, immutable body, outgoing edges and target state
together in the authenticated collection revision. Accept a reference only at its exact revision. A
store can prewrite an immutable blob if a failed commit leaves it unreachable.

| Protected row fields                                                            | Required binding                                                                                                                                              |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id: id`, `revision: u64`, `certificate: ref`, `collection: id`, `issuance: id` | Match the collection reference, parent certificate revision, issuance, account, provider generation and dialect.                                              |
| `target: hash`, `journal: id`, `fetch_attempt: id`, `observed_at: time`         | Join the exact resolved target in the completed 200 Attempt to its settled ledger entry and observation.                                                      |
| `media_type: text`, `size: u64`, `digest: hash`, `body: ref`                    | Store the actual lowercase type/subtype from the checked response. Match the receipt, allowed formats, measured charge, SHA-256 and exact original PEM bytes. |
| `state: text`, `acceptance?: ref`                                               | Use `unverified` without acceptance or `accepted` with the caller's authenticated verification decision bound to this representation and issuance.            |

For primary require the certificate URL. For each additional target verify **every** incoming edge
in this revision. Resolve its source to the advertising artifact's fetch attempt and validated
links. Compare destination URLs exactly, check relations and enforce all current constraints. A
digest alone cannot authorize a URL. Require every source to be reachable from the primary. For each
completed download, record the artifact reference in the fetch Attempt in the same commit and
validate the reverse join. A 200 header or byte settlement alone cannot establish that the caller
committed the candidate. Reject
[parameters on a certificate type](03-semantics.md#32-result-contract), including on restore. Never
substitute the requested Accept list for the actual response type. The process-local Pebble
exception cannot supply a portable v1 completed artifact or collection.

Keep the bounded bytes outside the resume JSON. Enforce the original grant, 1 MiB per body and 8 MiB
across the collection. Check lengths before reading, then authenticate and reparse under the pinned
[PEM](08-certificates.md#81-primary-candidate) and
[property rules](11-mtc.md#113-property-decoding). Recover the ordered DER and the exact serialized
property list, including unknown bytes, from the original representation. Distinguish ordinary
absence from an encoded empty list. Recheck any separately stored DER and derived values. Never
rebuild original bytes from typed properties.

Restore a 202 only as pending work. A lost commit supplies no completed candidate. Reject missing,
altered, swapped or stale artifacts before network use. Block continuation on a broken snapshot.
Preserve existing charges and independently committed primary evidence. Never silently fetch again.
An accepted state records a past decision. Check current trust, identity, generation and revocation
before use. Unverified results remain unverified across restart.

### Restoring budgets

Integer widths describe storage only. Before admitting work from a saved record, compare each limit
and counter with the original authenticated grant, the current caller policy and the
[profile ceilings](04-transport.md#43-bounds). Use the lowest applicable ceiling for that scope.
Check the original expiry as well. If an applicable grant, ledger or current policy is missing,
stop. Reject overflow and inconsistencies before signing or network I/O.

| Scope         | Required checks                                                                                                                                                                                                                                                                                                                               |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Collection    | `byte_limit` ≤ 8 MiB and `path_limit` ≤ 16, both subject to smaller grants. Count distinct targets against `path_limit`. Sum outstanding reservations and terminal charges exactly once against `byte_limit`.                                                                                                                                 |
| Listing       | Distinct visited pages plus `pages_left` ≤ 32 and distinct candidates plus `candidates_left` ≤ 1,024. Each sum must match its original approved allowance and fit the active policy. Reject duplicates and inconsistent search history.                                                                                                       |
| HTTP attempts | Check each stored `attempt_limit` against its caller grant. Count every committed dispatch in its scope, including nonce requests, retries and unresolved attempts. Debits cannot exceed the limit. Any stored remainder must match the ledger. Also enforce the [per-operation signed POST ceiling](05-crypto-jose.md#52-replay-protection). |

Join every ledger row to exactly one authenticated Attempt in the same journal by attempt ID.
Require a recorded dispatch, matching collection ID, target hash, reservation, scope and purpose.
Check the reverse join for every collection dispatch. Reject missing, duplicate or inconsistent
rows. The Attempt supplies method and purpose. Accept HEAD and fallback GET only for newNonce, and
POST-as-GET only for primary or additional paths. A nonce request never adds a path even if URLs
coincide.

Derive the target set from path dispatches, including failed attempts. It must match `targets`. A
repeated poll adds no path slot. Check each reserved amount against the
[response allowance for its method and purpose](08-certificates.md#83-collection-budget), including
zero bytes for HEAD.

Never infer a grant from its serialized width or a saved counter. An over-limit record cannot be
repaired by clamping, discarding prior debits or starting a fresh collection. Keep the evidence and
any accepted primary. If a valid budget has no remaining credit, restore it as exhausted. Pending
reservations may instead require [deferral](08-certificates.md#83-collection-budget). Do not
conflate an operation's attempt limit with the separate cumulative budget of its parent.

## 10.2 Crash boundaries

| Last durable fact                                                      | What the next worker can infer                                                        |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Durable intent and fenced proof of no possible write                   | Re-evaluate prerequisites and request fresh admission                                 |
| Exit with volatile observations, a missing journal or uncertain commit | Outcome unknown. No admission to repeat that intent based on the missing record.      |
| Dispatch committed, no later proof                                     | The CA may have accepted the request, even if the worker died before writing          |
| Settled with proof of no transport handoff                             | No write was possible. Keep the attempt debit. Any new attempt needs fresh admission. |
| Headers committed                                                      | Honor holds and reconcile any provisional reference even if the body is lost          |
| Complete response returned, snapshot uncommitted                       | Same recovery as the last acknowledged fact                                           |
| Snapshot and next action committed                                     | Continue from that revision after checking authoritative status                       |

Serialize competing workers by operation and generation. Also enforce the
[order-wide fence](#finalization-record) across different operations and generations. Durable
dispatch consumes the permit and debits the attempt atomically. A lease timeout never proves a
request failed. Use conditional commits so a stale worker can retain evidence and holds without
advancing the resource. If a callback commit is uncertain, reread by attempt ID. Never rely on
asynchronous cleanup during drop. If a hold may have been lost, apply a finite positive
caller-supplied minimum deferral from recovery time or block until a trusted operator resolves the
uncertainty.

Commit `Settlement::may_have_lost_hold()` with the attempt. A bundled HTTPS failure before the first
possible HTTP write rules out a hidden response even after handoff. Preserve existing holds, the
debit, byte charge and mutation fences. A missing settlement or an older record without this
distinction still requires conservative recovery. Do not infer the result from the absence of a TLS
observation, a status or a header acknowledgment.

Cancellation or expiry can win before the next body poll, even if the body and stop woke the same
task. On an accepted error head compatible with problem JSON, an interrupted body can hide a
[body-only limit](04-transport.md#44-time-and-retries). Include transport failures and incomplete
delivery after reading starts. A body refused before reading due to a known size violation and a
malformed document received in full are separate protocol errors. Neither alone constitutes an
interrupted read. On interruption, block the scope or apply the recovery floor. Preserve any
stronger existing hold. A 429 or 503 already requires a header hold. An interrupted directory 200
cannot establish a body-only limit. Do not report an unobserved problem or grant a late poll to the
transport.

Retain the maximum applicable hold deadline. Commit a body-only rate limit through
`observe(BodyLimit)` before returning failure. A hard stop before acknowledgment preserves dispatch
uncertainty, without guaranteeing recovery of unseen advice. Before an automatic badNonce retry,
require the observer to commit the definitive rejection of the previous attempt. On failure expose
uncertainty and stop. A fresh permit cannot erase an unrecorded attempt.

Check every dispatch in the affected scope. In the
[replacement recovery tests](../../dev/certwright/tests/replacement_recovery.rs), a confirmed
refusal precedes a separately approved ordinary order. Losing that second response defers even
discovery. Once the delay expires, independent reads still respect any later account hold. Elapsed
time alone cannot settle either creation.

The volatile observer records dispatch, headers, rejection and settlement in order for one isolated
process. It cannot authorize automatic badNonce retries or supply restart evidence. Even a persisted
intent paired with volatile observations remains uncertain on exit. A durable observer acknowledges
only after commit. Never infer no write from silence.

## 10.3 Reconciling mutations

A possible write keeps its charge and blocks automatic resubmission. Use separately admitted
authenticated reads. Only evidence excluding delayed effects can close the old attempt as
ineffective. Otherwise keep it unresolved. If the operation permits a distinct new intent, an
operator must explicitly accept the duplicate-effect risk, record the unresolved attempt and
rationale, check current bindings, retain its debit and obtain a new budget and permit. A ready or
pending read alone never supplies this authority.

- **Registration.** Follow the stricter
  [lost registration rule](06-directory-accounts.md#lost-registration) with the original key. A
  lookup miss cannot authorize another registration.
- **New order.** A unique validated 201 Location from the creation response survives invalid JSON,
  truncation, missing echoes or a body timeout. Expose a read-only provisional handle on failure.
  Compare account, identifiers, authorization membership when known, available time constraints,
  profile and replacement on reread. On [confirmed conflict](03-semantics.md#32-result-contract)
  quarantine the evidence and revoke the provisional handle atomically before further use. A
  conflict first detected by a read after restart revokes the original creation reference, even
  though the read has its own attempt ID. Do not restore it as an actionable `provisional_order`.
  When a definitive replacement refusal precedes a separately approved ordinary order, store the
  ordinary 201 Location under that second intent and dispatch. Its reconciliation read requires
  separate permission and must reject any `replaces` echo. The
  [replacement fixture](../../dev/certwright/tests/replacement_recovery.rs) commits the checked
  order at settlement of either a creation or a read. A replacement 201 with a lost body or missing
  `replaces` echo preserves only the provisional binding. Neither response establishes the order
  fields or requires a missing-hold delay. Publication of a snapshot is a separate step. A worker
  that loses the settlement reply still leaves the original finalize URL and authorization set
  available for comparison. An acknowledged quarantine also survives loss of its worker.
- **Invalid order.** After a new authenticated order read, use its current references for
  [diagnostic reads](07-orders-dns01.md#diagnosing-an-invalid-order). Record the original creation,
  order revision, account, member identity and signed attempt separately. A quota decision must
  reconcile the exact settlement and deduplicate the failure under the caller's accounting policy.
  Keep the HTTP debit for each inspection. Neither a missing resource nor an order-level error
  establishes failure of every name. A superseded response can restrict other work without
  establishing a current per-name result. The
  [worker test](../../dev/certwright/tests/order_recovery.rs) loses one header acknowledgment and
  one settlement acknowledgment. A surviving supervisor counts one failure for the same creation and
  name across the last two completed inspections.
- **Acknowledgment.** Serialize on account and challenge URL across orders. Recheck both challenge
  and authorization. For any explicitly approved new attempt require both still pending and
  matching, plus a propagation check made after the last possible dispatch and before approval.
  Revalidate the
  [exact owner, token and TXT string](07-orders-dns01.md#73-present-observe-acknowledge) using fresh
  observations. Stop on disagreement.
- **Finalization.** Preserve exact signed CSR bytes and the leaf reservation. Follow the
  [order state](07-orders-dns01.md#74-finalization). The general duplicate-risk decision above
  cannot bypass the [finalization record](#finalization-record). Block even an identical submission
  while the earlier effect remains unresolved. A processing or valid order needs no new POST.
- **Contact update and revocation.** Reconcile contacts via a read. No general revocation status
  read is assumed. Require caller resolution under the same evidence and risk rules.
- **Downloads.** The application commits verified primary acceptance and optional work atomically.
  Recheck issuance, trust freshness, revocation and generation before attaching an additional path.
  Count each HTTP attempt once and each issuance once.

## 10.4 Missing order location

An authenticated account can lack a usable listing endpoint. When the orders URL is omitted,
complete the account read and return Unsupported locally on `list_orders`. Keep known-order reads
available. Distinguish a malformed endpoint, an empty page and a truncated page from missing
capability. None resolves the original uncertain creation. When available, read one
[orders page](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.2.1) by POST-as-GET. Validate every
candidate URL and a unique next relation. Bind the cursor to scope, account, visited pages, page and
candidate limits and deadline. Track SHA-256 of exact approved absolute page URLs and candidate URLs
in separate bounded sets across restarts. Protect these digests like URLs. Keep the actual next URL
separately. A repeated page is a cycle. Record each new page and distinct listed candidate once,
reducing the corresponding remaining count in the same commit. A candidate repeated on a later page
costs no additional candidate slot. Inspecting it uses the search's HTTP budget. Charge each actual
exchange. An unresolved candidate read must resume against its original attempt record. On a settled
HTTP error that establishes the applicable holds, release only the matching page or candidate
marker. Keep its debit and cursor unchanged. After the hold expires an independently admitted read
may try again. An incomplete success or an unresolved hold still requires recovery.

Each listed URL yields a read-only candidate bound to the listing and original account. Use
`inspect_order` to request one candidate read and return evidence without a mutable order handle,
challenge authority or certificate access. A ready candidate stays read-only across restart.
Adoption requires a separate authenticated caller record linking the intent and candidate through
independent correlation or an audited operator decision. Recheck it through the ordinary restore
procedure and require all known bindings to match before progression.

Listings can be incomplete. ACME supplies no general client attempt identifier or mandatory creation
timestamp. Even a single matching SAN set cannot prove ownership of the attempt. Use independent
correlation or an audited operator choice. Otherwise retain the ambiguous debit. A new order needs
an audited new intent under [section 10.3](#103-reconciling-mutations). Never infer a URL from a
domain or convert an empty page into proof of non-creation.

## 10.5 Worked interruption

A scheduler requests one order for `example.org`. The table uses synthetic aliases for confidential
URLs and starts after directory and account discovery. Assume the caller can revalidate its trusted
directory snapshot locally, an empty nonce pool and a server that returns a fresh nonce on every
successful POST. If policy requires fresh discovery, account for that GET separately.

| Worker | Durable event                                               | Network observation                       | Permitted next step                              |
| ------ | ----------------------------------------------------------- | ----------------------------------------- | ------------------------------------------------ |
| A      | Intent O, allocated and admitted parent O1, no slot held    | None                                      | Admit auxiliary nonce fetch                      |
| A      | Dispatch N1                                                 | HEAD succeeds                             | Complete N1, recheck admission for O             |
| A      | Dispatch O1                                                 | Signed newOrder gets 201                  | Commit validated Location L under O1             |
| A      | Headers of O1 committed                                     | Process stops before body consumption     | No authorization or DNS work                     |
| B      | Restore intent, revalidate policy and admit account read A1 | No cached nonces survive                  | Obtain fresh nonce N2                            |
| B      | Dispatch N2, then account read A1                           | HEAD, then authenticated account response | Confirm original binding                         |
| B      | Admit and dispatch order read R1                            | POST-as-GET to L                          | Compare bindings, commit snapshot, then continue |

The mock must count five exchanges, one creation request and zero acknowledgments through R1. Each
dispatch has its own permit. If the returned order is inconsistent, keep the same counts and
quarantine it. If L is missing, omit R1 and enter the bounded discovery procedure. A process that
stops before committing headers cannot claim it saved L.
