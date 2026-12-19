# 5. Signing and key separation

## 5.1 Signing contract

The caller supplies an account signer with a stable public JWK, algorithm and permission to sign the
exact protected input. Treat denial, cancellation and an inconsistent public identity as terminal
for that attempt. No private-key export is required. Validate the public point and verify the
returned signature over the exact input before dispatch. The bundled signer uses ES256 with
[aws-lc-rs](13-features-dependencies.md#132-candidates-for-the-first-implementation). Use provider
primitives for hashing, HMAC, signatures and key validation. The signer owns any randomness its
signature algorithm needs. The Crypto trait has no RNG method. The
[observer allocates attempt IDs](10-recovery.md#101-durable-records) independently.

Build a flattened [JWS](https://www.rfc-editor.org/rfc/rfc7515#section-7.2.2) with exactly one
protected header and one signature. Use unpadded base64url and ASCII
`encoded_protected.encoded_payload`. Require `alg`, `nonce`, exact `url` and precisely one of `jwk`
(registration or lookup) and `kid` (bound account URL). Under
[RFC 8555 §6.2](https://www.rfc-editor.org/rfc/rfc8555#section-6.2) forbid detached payloads,
unprotected headers, the unencoded payload option, `none` and any outer MAC. Allow exactly
`protected`, `payload` and `signature` on the outer object. Allow only the specified protected
fields in this profile, rejecting even `b64: true`, `crit` or unknown members. Use ES256 only. The
server recommendation for EdDSA with Ed25519 does not add a client algorithm. Use
`application/jose+json`. ES256 encodes two fixed-width 32-byte unsigned integers in order under
[RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4). Use only crv, kty, x and y in
canonical P-256 [thumbprints](https://www.rfc-editor.org/rfc/rfc7638#section-3). Apply
[verified erratum 7565](https://www.rfc-editor.org/errata/eid7565) to
[RFC 8555 §8.1](https://www.rfc-editor.org/rfc/rfc8555#section-8.1). Preserve every octet of the
32-byte [x](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.2) and
[y](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.3) coordinates including leading zeroes.
Reject incorrectly sized inputs. A required zero is part of the coordinate.

| Request               | Payload bytes                                        |
| --------------------- | ---------------------------------------------------- |
| POST-as-GET           | Zero, leaving a trailing period in the signing input |
| DNS-01 acknowledgment | Exactly `{}`                                         |
| EAB inner signature   | Same public JWK as the outer registration            |

For [EAB](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4), use HS256, the external key ID and
the exact registration URL in a separate protected header without nonce. The CA-provided external
`kid` must be ASCII. Locally require 1–1,024 bytes in 0x20–0x7e. Reject controls, DEL, non-ASCII and
out-of-range lengths before key access, admission or traffic. Report a changed credential binding as
`BindingMismatch`. A matching credential over the caller's current ID limit yields `InvalidInput` at
preflight and during MAC preparation. Preserve spaces and case exactly and escape only as required
for JSON. This rule applies to the inner EAB identifier. The outer account `kid` is a validated
account URL. Require at least 256 bits of decoded MAC key per
[RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2). Never include it in the outer
JWK or retain it in resume data. See [vectors](../vectors/README.md).

## 5.2 Replay protection

[RFC 8555 sections 6.5.1–2](https://www.rfc-editor.org/rfc/rfc8555#section-6.5.1) requires a
base64url-encoded octet string. Its alphabet grammar alone is insufficient. Accept one nonempty
value, 1–512 ASCII bytes after HTTP whitespace handling, unpadded and decodable. Require a
byte-for-byte round trip as a local canonicality rule under
[RFC 4648 §3.5](https://www.rfc-editor.org/rfc/rfc4648#section-3.5). Ignore an invalid or ambiguous
field. In particular a length congruent to one modulo four cannot encode octets. This differs from a
[DNS token](07-orders-dns01.md#73-present-observe-acknowledge). Charge the entire field before
removing surrounding HTTP whitespace. Check canonicality in fixed wiping buffers and move the
field's existing allocation into storage. This avoids classifying a second allocation failure as bad
syntax, which could otherwise authorize a fallback GET.

For [newNonce](https://www.rfc-editor.org/rfc/rfc8555#section-7.2), prefer HEAD 200 and also
accept 204. Neither has a body. For 405, 501 or a successful 200/204 without a usable nonce, allow
at most one separately admitted GET. Require 204 with no body and a valid nonce on that GET. No
fallback on rate limits, invalid framing or transport uncertainty. The server must send
Cache-Control with no-store. Never cache HTTP responses. Surface missing no-store as a protocol
diagnostic, accept a fresh usable value under this policy and reject a known replay. Never fetch a
substitute for a badNonce retry.

Partition nonces by provider, generation, exact directory,
[endpoint revision](06-directory-accounts.md#endpoint-revision) and account or pending key. Cache
only fresh values from successful, fully consumed and validated exchanges in that partition. Exclude
unauthenticated ARI, errors, incomplete bodies and invalid framing. A fresh acquisition goes
directly to its admitted parent. Atomically check out the newest unexpired value, evict the oldest
at either [pool limit](04-transport.md#43-bounds) and expire by monotonic age. This local policy
makes no assumption about server TTL.

Apply the same half-open age interval from first receipt to every use, including direct acquisitions
and error replacements. Check it before signing, after waiting for a slot, inside the journal debit
decision and immediately before the transport handoff. Carry only local time bounds into the
decision. A stale input nonce yields `InvalidResponse` and cannot authorize a refill. If the debit
already committed, retain its charge and settle the no-handoff evidence. Expiration after handoff
does not interrupt delivery or invalidate a confirmed response. Limiting age only at checkout would
allow a blocked signer or observer to extend the configured lifetime.

Within a client track active checkouts across all its account partitions for the same CA and
consumed values for the duration of each operation. Reject duplicate checkout. Separate clients
never share the pool. Independent processes cannot detect every duplicated server value and must
still handle badNonce. Discard abandoned, consumed or uncertain values. Reset on restart or scope
change.

[RFC 8555 §6.5](https://www.rfc-editor.org/rfc/rfc8555#section-6.5) recommends retrying a badNonce
rejection and requires the error response nonce for that retry. In this profile, only a complete
HTTP 400 problem with the unique top-level ACME badNonce type permits an automatic signed retry. The
error response must supply a valid replacement distinct from the rejected nonce and all values
already tried in this operation or checked out elsewhere. Reserve a usable replacement exclusively
for this retry. Record the rejection and settle the attempt even when the replacement is missing,
invalid or repeated. Release any [attempt pin](#pin-state-transitions) only with the matching proof.
A missing or unusable replacement ends the operation.

For an eligible retry, reserve the exact replacement after durable rejection acknowledgment, before
settlement. Keep it exclusive during settlement and pin release. Failure to obtain local capacity
reports `BudgetExhausted` while preserving the rejection and its problem. An invalid or repeated
replacement leaves the original ACME failure. Wait for successful settlement and any required
release, then check freshness again before allocating a new ID. Recheck prerequisites and obtain a
fresh pin for registration or finalization only. Obtain a fresh permit and sign the unchanged
payload and target with the reserved nonce. Discard it on any failed prerequisite. Never substitute
a nonce fetch or a cached value. Use the
[finalization retry transition](10-recovery.md#closing-a-finalization-retry) to reserve or close the
successor. All other settlements pass `FinalizeRetry::NoReservation`.

The observer defaults to `Durability::Volatile`. A durable implementation must explicitly opt in. A
complete signed badNonce refusal produces an `ObservationKind::Rejected` event, independent of its
replacement field. `AttemptSummary::rejection` keeps the reason and the acknowledgment flag even if
a simultaneous stop or lost callback prevents further work. A pure read retains
`Certainty::NotApplicable`. A mutation retains `Certainty::Rejected`. Only a separate, successful
settlement can finish accounting.

Only a durable observer can authorize automatic retries. A volatile observer returns the first
rejection and discards the replacement. For a durable observer the ceiling per operation is one
initial signed POST plus at most five signed retries (six total). This ceiling is independent of the
caller budget. Each dispatched HEAD, GET, POST or retry debits the budget. With two credits and a
cold pool, HEAD plus fallback GET leaves zero POSTs and no reusable acquired nonce. A deadline,
cancellation or smaller budget wins.

For a durable operation below the six-POST ceiling, distinguish a missing or unusable replacement
from insufficient HTTP credit. An otherwise usable replacement with no credit left yields
`BudgetExhausted` for both reads and mutations. Keep the acknowledged rejection, its original
problem and the effect. Do not retain the replacement or reserve a finalization successor. A
missing, repeated, stale or invalid replacement leaves the ACME failure, as does a sixth rejection
or the first rejection with a volatile observer. This ordering avoids implying that replenishing
credit would make an unusable nonce eligible.

### Implementation boundary

The [private executor](../../dev/certwright/src/exchange/signed.rs) drives the public account and
issuance operations, including search and primary download. It exposes no raw HTTP operation. The
executor checks the current account and directory selection, obtains the attempt-specific
reservation, acquires admission and prepares the payload. An inner EAB is computed once after
admission and before nonce acquisition. On a retry the same payload remains in wiping storage.
Before dispatch recheck the account, pin, nonce, permit and current routing policy, including after
any wait for a slot. The unacknowledged case remains visible in
[the evidence](03-semantics.md#32-result-contract).

`ReceiptMetadata::nonce_status()` reports field syntax without retaining the value.
`ReceiptMetadata::no_store()` records whether a well-formed Cache-Control list included a bare
`no-store` directive. Invalid syntax makes this diagnostic false. The private pool limits active
reservations across all operations to 1,024, separately from its 64 reusable entries. Retain the
currently selected value and the operation's previously consumed values through settlement and
release. Never return an abandoned checkout to the cache. Newly delivered cache entries are ordered
by the original response time. A late settlement cannot make an older value younger. When two
workers sample time before taking the pool lock, apply the latest observed tick at checkout. A valid
earlier sample can arrive after a concurrent insertion. Reject a sample older than the operation's
own lower bound. Never reset the receipt time.

## 5.3 Excluding account keys from certificates

[RFC 8555 §11.1](https://www.rfc-editor.org/rfc/rfc8555#section-11.1) motivates a stricter local
reservation rule. Reserve a fresh dedicated account key before registration. Reuse that key only for
the same account and its recovery. The caller's registry covers pending, active, retired and purged
account public fingerprints across providers. A single-account example must explicitly enforce its
one-key inventory. Never cast a leaf signer into an account signer.

### Account key preflight

Require a caller-maintained role before a [lookup](06-directory-accounts.md#62-account-outcomes). A
check for the absence of a leaf is insufficient. A concurrent worker could reserve an unclassified
key for a certificate while the lookup is signing. Provision the dedicated account role and its
stable claim atomically in the same inventory that excludes leaf keys. For an imported account,
require a trusted key history. An unknown history blocks import. Record a known existing account
without a trusted URL as `UnlocatedExisting`. This role allows only original-key lookup. On a hit,
bind the verified URL before use. On a miss, preserve the role and require investigation. Never
convert it to a pending registration. A new registration can establish its own pending role under
[section 5.5](#55-reservation-lifetime).

On lookup, first call `Registry::account_role` with the requested scope and caller's claim. This is
a read. No pin, enrollment or role change occurs. Require a matching pending, unlocated existing or
active account role. Reject any historical leaf, another claim, a retired or purged key, or a
missing role with KeyConflict. A registry failure returns Registry. Stop before any signer call,
admission or traffic in these cases. Then validate `Signer::public()` and compare its canonical
fingerprint with the checked claim. A mismatch cannot sign or acquire a nonce.

For subsequent account requests, including the first authenticated read after restore, check the
stored claim, registry namespace, fingerprint and confirmed URL against the active role. A locally
retired account permits only an expressly authorized refresh for revocation and
[issuing-account revocation](09-renewal-revocation.md#93-revocation). A local `resume_account` view
provides no signing authority. Check eligibility on every attempt before admission, again before
signing and enforce current authorization at dispatch. The role's permanent exclusion must survive
changes to account status. Neither lookup nor an account read can bypass it.

### Certificate key preflight

Before any finalize exchange, including a nonce request, take an immutable bounded copy or exclusive
immutable ownership of [PKCS#10 DER](https://www.rfc-editor.org/rfc/rfc2986#section-4). Require
exact consumption, well-formed lengths, validated algorithm parameters and key material. Reject a
PKCS #8 container, bare private key or PEM input locally with zero network traffic. Never include
the supplied bytes in diagnostics. Compare the canonical algorithm and public key with the current
signer locally, then check the entire registry. Convert supported JWK and SPKI inputs to the
canonical encoding below. Reject other encodings before comparison. Never compare PEM text or
blindly hash unvalidated SPKI bytes.

Require an exclusion reservation bound to key identity, CSR digest, account, order and attempt.
Serialize conflicting account reservations in the same inventory. Revalidate at dispatch and keep
the exclusion effective across possible writes and reconciliation. The application must retain
purpose history to prevent later reuse. An unavailable registry, stale reservation, unknown encoding
or collision stops the operation. Send exactly the bytes checked.

A pre-signed [ML-DSA CSR](https://www.rfc-editor.org/rfc/rfc9881) requires a recognized algorithm,
absent parameters and validated public-key encoding. Its leaf secret stays outside the client.
Post-quantum account signing requires a separate capability, published JOSE/JWK identifiers,
independent thumbprint and EAB vectors and an accepting CA.

## 5.4 Encoding profile

Pin an account-only key version through dispatch. Reject private or duplicate JWK members. Preserve
leading zeroes in fixed-width coordinates. Reject DER-encoded JOSE signatures and late signer
results. Keep a replacement nonce out of the pool at all times. Use it only after a durable
rejection acknowledgment. Never fetch a substitute nonce for that retry. Missing nonces on
successful POSTs must never trigger replay.

Fingerprint format v1 stores version 1 separately from the 32 bytes of
`SHA-256(canonical_spki_der)`. Hash only the reconstructed DER SubjectPublicKeyInfo, including
AlgorithmIdentifier and BIT STRING. Display or serialize the digest as unpadded base64url. This is
distinct from the JWK thumbprint. Use a single uniqueness constraint across both purposes. A
reserved leaf permanently excludes that fingerprint from future account use, including after a
failed order. An account fingerprint remains excluded from leaf use after retirement or purge. Never
hold a transaction across network I/O.

Reconstruct the shortest DER SEQUENCE containing the exact AlgorithmIdentifier and a primitive BIT
STRING with zero unused bits. Do not hash the algorithm name, a version prefix, a PEM wrapper, the
raw point alone or a JOSE representation.

| Key       | Algorithm OID             | Parameters                           | BIT STRING after the unused-bit count |
| --------- | ------------------------- | ------------------------------------ | ------------------------------------- |
| P-256     | `1.2.840.10045.2.1`       | namedCurve OID `1.2.840.10045.3.1.7` | `04` then 32-byte x and 32-byte y     |
| P-384     | `1.2.840.10045.2.1`       | namedCurve OID `1.3.132.0.34`        | `04` then 48-byte x and 48-byte y     |
| ML-DSA-44 | `2.16.840.1.101.3.4.3.17` | Absent                               | 1,312 raw bytes                       |
| ML-DSA-65 | `2.16.840.1.101.3.4.3.18` | Absent                               | 1,952 raw bytes                       |
| ML-DSA-87 | `2.16.840.1.101.3.4.3.19` | Absent                               | 2,592 raw bytes                       |

Use [RFC 5480 §2.1.1](https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1) and
[RFC 9881 §2](https://www.rfc-editor.org/rfc/rfc9881#section-2). Reject NULL in place of an absent
parameter. Preserve leading zero bytes in big-endian coordinates. Keep the initial fingerprint
encoding stable. If it changes, compare every retained version atomically until migration is
complete. Fail closed if a retained version cannot be checked. A purged key may have only its
historical digest. A registry cannot attest to keys outside its inventory.

For EC leaf keys accept only named P-256 and P-384 with id-ecPublicKey, zero unused bits and a
validated uncompressed point (04 followed by fixed-width x and y) under
[RFC 5480 §2](https://www.rfc-editor.org/rfc/rfc5480#section-2). Reject compressed 02/03, hybrid,
infinity and explicit-parameter forms. No decompression in the first profile. Use the same encoding
for an equivalent account JWK. RSA, P-521 and Ed25519 leaf requests are outside this profile. These
restrictions do not constrain issuer key types in downloads. For ML-DSA-44, 65 and 87 require
respectively 1312, 1952 and 2592 raw public key octets, zero unused bits and the matching signature
algorithm. See [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) and
[erratum 8699](https://www.rfc-editor.org/errata/eid8699).
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) supplies JOSE identifiers and thumbprints. ACME
account interoperability still needs its own EAB and CA tests.

## 5.5 Reservation lifetime

The signed registration or finalization attempt owns the pin. Establish the key role and obtain its
attempt witness before any nonce fetch, checkout or use of a reserved replacement. A durable
consumer must commit these together in the registry. Keep that same pin through every
[auxiliary nonce exchange](04-transport.md#nonce-exchanges). Revalidate the witness after each child
and at the signed dispatch. With one store, validate the witness and record that dispatch in a
single transaction.

The [in-memory journal](../../dev/certwright/src/exchange/volatile.rs) accepts one shared
`Arc<IsolatedRegistry>` for its lifetime. Each registry accepts a single journal attachment. Select
the same instance for every key operation. At debit, take one time sample for the hold, operation,
permit and nonce. The volatile journal attempts both locks without waiting, ledger first. On
contention it drops the sample and any guard, requests another poll under the commit timer and
repeats with fresh authorization checks. With both locks held, validate the directory guard, current
role, exact binding and applicable pin before consuming credit. An unsigned child checks its
admitted parent's eligibility without receiving a witness. Release both locks before any callback,
wake or suspension. Registry methods never take the ledger lock. A refused attempt is fenced without
a debit.

An earlier lookup followed by a separate journal write would race confirmation or retirement. The
old claim-only constructor could not enforce this check. Replace its journal, scope and claim
arguments with a shared inventory created from those values. Other registries require a coordinated
observer. An in-memory inventory cannot safely reopen an installation whose key history was lost.

With separate stores, the registry must first pin the exclusion durably to the intent and attempt. A
pin cannot expire, be reassigned or be revoked under a dispatched or unresolved attempt. The
dispatch transaction verifies the pin's exact binding and current authorization generation. A lookup
followed by a freely revocable lease cannot provide this guarantee. Reject unsupported registries
before network use. If the registry becomes unavailable or the witness is stale after HEAD, stop
before the signed POST.

Reconcile orphan pins against the dispatch journal by attempt ID. Release an attempt pin only after
fencing future dispatch and proving no write or settling the outcome. A crash or uncertain commit
leaves the pin in place. Retain the permanent role history independently of the pin.

### Role identity and repeated calls

Use one permanent role per canonical fingerprint across the inventory. Separate the durable role
from a pin for an individual attempt. Enforce these comparisons atomically.

For registration, bind `AccountClaim` to the provider, directory, caller's stable account ID and key
fingerprint. Recheck generation and lifecycle at reservation and dispatch. Record the confirmed
account URL once known. After validating the stores, arguments and operation purpose, apply these
`reserve_account_key` outcomes in order. A changed binding includes an existing attempt ID offered
with a different claim. A new valid binding for a foreign claim instead fails the role check. This
makes stale attempts identifiable even if the role changed after settlement. Apply the same
binding-first rule to finalization.

| Registration state                                                                                            | Result                                                                                             |
| ------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Fenced or settled attempt ID, or changed attempt binding                                                      | Return `InvalidBinding` before checking the key role. A closed attempt can never regain authority. |
| Leaf role, different claim, unlocated existing account, confirmed account URL, retired or purged account role | Return `KeyConflict` for registration. Preserve the existing role and URL.                         |
| Same pending claim, same active attempt and identical binding                                                 | Return its existing witness without adding a pin.                                                  |
| Another worker still authorized to dispatch for this claim                                                    | Defer competing registration until the other worker has been fenced.                               |
| Same pending claim, fresh eligible attempt after a committed badNonce rejection and prior pin release         | Return a **new** pin and witness for the same permanent role. Reusing the pending claim is valid.  |
| First approved attempt or another explicitly authorized attempt for the same pending claim                    | Establish or retain the pending role and create a distinct attempt pin.                            |
| Any other case                                                                                                | Stop without a new pin or registration.                                                            |

The pin proves key-role compatibility. Permission to register still requires current
[consent and EAB checks](06-directory-accounts.md#63-consent-and-external-binding), a fresh permit
and an acknowledged dispatch. Serialize competing registrations for one claim. A lost response
requires original-key lookup and cannot take the badNonce branch. Any distinct registration after an
unresolved write must meet the
[lost registration conditions](06-directory-accounts.md#lost-registration) and retain the earlier
charge and unresolved pin. A provisional Location alone does not confirm an account. An already
confirmed key remains usable for authorized operations on its bound account, subject to the
account's status.

For the other registry operations and shared retry rules, apply the following constraints.

- `pin_csr_exclusion` rejects any historical account role. An existing leaf role is compatible with
  a new checked attempt for the same order. Leaf reuse on another order requires an explicit caller
  key selection and policy authorization for that order. The library never selects a prior leaf
  automatically. Each pin separately binds the approved account, order and exact CSR digest. Keep
  independent pins for compatible uses. A pin cannot override the
  [per-order finalization fence](07-orders-dns01.md#order-finalization-fence). Releasing one cannot
  remove another.
- While the role remains eligible, repeating the same active attempt and binding returns the same
  witness without extending authority or adding a pin. A changed binding or closed attempt ID fails.
  Never resurrect an old pin after a late acknowledgment. The registry must serialize closure with
  creation and remember the closed attempt even if fencing won the race before the first reservation
  completed.
- For an [eligible badNonce retry](#52-replay-protection) or an approved resubmission, retain the
  role and allocate a new attempt ID, witness and permit. Each fresh attempt independently satisfies
  [registration](06-directory-accounts.md#63-consent-and-external-binding) or
  [finalization](07-orders-dns01.md#74-finalization) prerequisites.

### Registry outcomes

Use [`RegistryResult`](api-contract.rs) on the inventory boundary. An authoritative missing,
foreign, leaf or purged role on lookup returns `RegistryError::KeyConflict`. Map an ineligible role
for this purpose to the same client category, including a retired account on ordinary lookup or
refresh. A store outage or unprovable history returns Unavailable. A malformed witness, a new
reservation against a closed or changed binding, or a cross-journal proof returns InvalidBinding.
Both errors map to Registry, preserving unresolved evidence. Replaying an identical completed
release remains a success. Do not retry by treating an outage as absence.

Both reservation methods return `PinReservation::Pinned` on success. A temporary ownership conflict
yields `PinReservation::Deferred` with bounded delay and no pin. Return Deferred to the caller only
after fencing this allocation with `close_unsent` and closing its binding with `release_pin` and the
fenced proof. No permit exists yet. The same cleanup applies to a definitive reservation failure
after allocation. If the journal fence fails, report Observer. If registry closure fails, report
Registry. Preserve any earlier evidence and reconcile the allocation before another attempt. A later
admission always gets a new ID. Neither a registry deferral nor an
[HTTP deferral](04-transport.md#41-one-permit-one-exchange) transfers a permit.

### Pin state transitions

Obtain `Registry::namespace()` and `Observer::namespace()` from the selected, trusted adapters.
Assign stable, distinct 16-byte IDs to independent registries and journals within the installation.
Workers sharing a store share its ID and allocation sequence. Never reuse an ID after resetting a
counter, replacing a store or forking a backup. Refuse a restore that could reissue an earlier pair.
Bind each registry to its authorized journals.

The observer reads `AllocationRequest::pin_intent` to obtain the registry ID, scope and generation,
operation ID, account claim and exact purpose. Include the registration target or the
[finalization binding](07-orders-dns01.md#order-finalization-fence). Consume the request with
`allocated(attempt_id)`. Persist the original intent from `Allocation::binding` together with the
new attempt ID in one transaction. Return the allocation only after that commit. Exactly when
requested, the binding includes the journal ID, attempt ID and full intent. Compare the returned
association with the original input and selected stores before asking the registry for a pin. Stop
on mismatch. Pin-free allocations cannot release a pin. A volatile observer holds its association in
memory.

Use the pair (journal ID, attempt ID) to find or fence an attempt. A registry checks its own ID as
well. A `ReleaseProof` exposes its original `binding()` and a `ReleaseKind` of `Fenced` or
`Settled`. Require authenticated evidence from the bound journal, compare every binding field and
reject an absent or different binding in the proof before changing the registry. A matching numeric
ID alone never proves authority. The proof constructor must be bound to the committed transaction.
An adapter that cannot authenticate the journal or reconstruct its binding cannot release a pin.

If the reservation reply is lost, the caller can still obtain a fenced proof for the recorded
binding. `release_pin` takes the original binding and a proof matching both namespaces and the
attempt. It can therefore close a pending reservation without recovering a lost witness. With a
matching fenced proof, record closure even if the registry has no pin yet. This prevents a delayed
reserve for that attempt. Never create a permanent role or release another attempt's pin in this
branch. Reject cross-binding proofs. A failed lookup or an uncertain transaction cannot produce a
proof. The witness contains the full binding and a registry-issued pin ID. Treat it as sensitive.
The library validates the binding before passing it to the dispatch transaction.

| Event                                                                                  | Required transition                                                                                                                                                                                              |
| -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| New registration                                                                       | `reserve_account_key` atomically records the permanent role and pins the original pending key for this attempt.                                                                                                  |
| Finalize                                                                               | `pin_csr_exclusion` checks both directions, establishes the leaf role and pins the exact DER binding before nonce work.                                                                                          |
| Nonce HEAD or GET completes                                                            | Leave the parent pin intact. The child has no pin. Revalidate the parent before any further exchange.                                                                                                            |
| After signing                                                                          | `revalidate_pin` must succeed. Invalidate stale authorization before sending.                                                                                                                                    |
| Denial, deferral, cancellation, expired permit, failed signer or nonce before dispatch | Fence the attempt with `close_unsent`. Release the transient pin only with its unsent proof. No role is removed.                                                                                                 |
| `Dispatch::Unsent(proof)` or `Dispatch::Deferred(delay, proof)`                        | Dispatch already fenced this attempt. Discard its nonce and signature. Release its transient pin with a `Fenced` proof. Defer without holding a slot.                                                            |
| Dispatch recorded, cancellation or expiry proven before handoff                        | Keep the debit. Require acknowledged settlement before releasing the pin with its completion proof. A failed or uncertain settlement preserves the pin and order fence. Never use `close_unsent` after dispatch. |
| Uncertain dispatch or lost observer acknowledgment                                     | Leave the pin in place. Resolve by ID and fence the worker before cleanup.                                                                                                                                       |
| Definitive rejection, including badNonce                                               | Commit the rejection, settle and release the old pin with proof. A retry requires a fresh pin. If release or re-pinning fails, stop and discard the replacement nonce.                                           |
| Completed or reconciled pin-owning attempt                                             | Release only its own pin on authenticated completion evidence. Replaying a release is idempotent.                                                                                                                |

The caller must sweep unresolved allocations after a dropped future or crash, including a reserve
whose reply was lost. Never infer absence of dispatch from a missing response. A failed release
remains visible for reconciliation. The original account role and pending EAB evidence stay
independent of these temporary pins.

### MAC adapter

The built-in path accepts an already provisioned key handle. The
[aws-lc-rs 1.20.0 import path](https://docs.rs/crate/aws-lc-rs/1.20.0/source/src/hmac.rs#355) uses a
private fallible constructor and a public constructor that can panic. Never call that constructor on
caller bytes inside the library. Use
[sign_to_buffer](https://docs.rs/aws-lc-rs/1.20.0/aws_lc_rs/hmac/fn.sign_to_buffer.html) with an
existing handle and a wiping 32-byte destination, or a caller-provided fallible operation. If
neither is available, reject EAB before traffic. Keep raw key import outside the advertised
capabilities until it can fail without panicking.
