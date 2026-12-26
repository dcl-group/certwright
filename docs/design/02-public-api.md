# 2. Public API proposal

## Current implementation

The [offline example](../../dev/certwright/examples/directory.rs) uses the implemented
`Client<T, O, C>`. Its constructor takes a transport, observer, clock, limits, routing policy and
connector identity, in that order. `directory` is the first operation. It needs no key or crypto
adapter. `cached_directory` reads the last accepted snapshot without a request. It returns a
standalone `FailureKind` on local failure. The category and the operation-level `Failure` implement
`std::error::Error` with bounded messages. [Provider attachment](#21-construction),
[key roles](05-crypto-jose.md#53-excluding-account-keys-from-certificates), checked DNS sets and
caller-signed CSR parsing are available locally. Use `select_profile` on a directory observation to
bind an explicit name. The [account operations](../../dev/certwright/src/account/operations.rs)
expose lookup, explicit registration, refresh and contact changes through the private
[signed executor](05-crypto-jose.md#implementation-boundary).
[Order operations](../../dev/certwright/src/order/operations.rs) use that executor for creation,
reads and submission of a caller-signed CSR. The same client exposes
[DNS-01](../../dev/certwright/src/validation/operations.rs),
[read-only listing](../../dev/certwright/src/listing/operations.rs) and
[certificate downloads](../../dev/certwright/src/certificate.rs) including opt-in [MTC](11-mtc.md),
[renewal information](../../dev/certwright/src/renewal.rs) and
[issuing-account revocation](../../dev/certwright/src/account/revocation/operations.rs). Local
operations include `resume_account`, `dns01` and the
[account and issuance projections](10-recovery.md#resume-v1).

For the current contracts, see the [observer](../../dev/certwright/src/exchange/authority.rs) and
[transport](../../dev/certwright/src/transport.rs). The observer issues one allocation per request.
The admission grant borrows the plan. The wrapper consumes it in a `DispatchRequest`. Only a
committed receipt can produce a `Dispatched` request. The transport consumes that request to return
an opaque `Received` with either the response head and suspended stream or a framing refusal. The
client checks the live binding, resolves retry dates with its own clock and waits for the observer's
acknowledgment. The transport must consume the corresponding `BodyLimits` in `finish` after end of
message. A receipt or completed body from another exchange fails even if the target, status and
length match. The client exposes no raw request interface.

Use a generic function over `Transport` to accept different client types. For a single concrete type
the [closed choice](../../dev/certwright/src/transport/either.rs) exposes
`EitherTransport<L, R>::left(L)` and `EitherTransport<L, R>::right(R)` with the associated body
`EitherBody<L::Body, R::Body>`. The observer and client retain the
[exchange contract](04-transport.md#choosing-an-adapter). See the
[application example](../../dev/certwright/README.md#choose-a-transport) for a generic function that
boxes a single nested call.

## 2.1 Construction

Pass a transport, observer, clock, validated `Limits`, explicit `RoutingPolicy` and a
[checked connector identity](04-transport.md#42-routing-and-tls) to `Client::new`. Construction does
no I/O. To enable cryptography, consume this client once with `client.with_crypto(provider)`. The
resulting `Client<T, O, C, K>` keeps the same configuration, budget, directory state and clock
domain. Borrow the attached adapter with `client.crypto()` for local checks and the active ceilings
with `client.limits()`. Attaching a provider conveys no account authority.

The [compile-checked appendix](api-contract.rs) illustrates required arguments, ownership, adapter
boundaries and return paths for the target design. Its fields show the expected information. Use the
actual crate's accessors, constructors and method signatures when writing an application. The
Operations trait groups proposed inherent methods for type checking. Consumers will not implement
that trait. The appendix is outside the crate. Public extensible enums are non-exhaustive. Fallible
operations use Result. Forbid unsafe code and panicking library paths.

Use a checked limits builder with the [ceilings in section 4.3](04-transport.md#43-bounds) and
explicit finite connect and exchange timeouts. Reject inconsistent, overflowing or excessive
settings. One client covers exactly one immutable scope tuple of provider ID, generation and
directory URL. Bind the resolver and [trust roots](04-transport.md#explicit-https-trust) to this
tuple when constructing the connector. The routing policy records authorized destinations by purpose
and required framing capabilities. Reject any scope or transport capability mismatch before key
access, admission or network use. At local resume, check the connector's framing and support for
this exact policy. Defer runtime readiness to a network operation. Changing roots, provider,
directory or policy generation requires a new client and explicit restoration. Fence earlier
generations in the observer before enabling new work.

The caller assigns a unique 16-byte ID to each intent. The local identities for provider, operation,
journal, attempt, registry, account, pin and stored record have separate types. Each reserves the
all-zero value as a local sentinel. Never use a default or recycled ID. Supply an `OperationContext`
on every ACME operation with that ID, scope, correlation token, a
[client-issued deadline](#25-time-cancellation-and-adapter-coordination), cancellation signal,
finite commit timeout and attempt limit. The observer assigns an
[attempt ID](10-recovery.md#101-durable-records) per planned exchange before admission, including
each nonce fetch, auxiliary read and signed retry. An in-memory observer is sufficient for a
one-shot program. A durable observer must commit before it acknowledges.

An `Account<'a, S, R, State>` borrows the current validated directory snapshot, a signer, a registry
and a binding. The default State is Confirmed. The directory supplies newNonce, newOrder, profiles,
renewalInfo and revokeCert, as applicable. Refreshing creates a new view over the same binding only
after checking the exact directory, scope and generation. Drop cached nonces and invalidate permits
on an endpoint or policy revision change. Never mix snapshots inside an attempt. A scope generation
change requires explicit restore.

## 2.2 Operations

Use `OrderInput` to select DNS names, an optional advertised profile and an optional
[eligible predecessor](09-renewal-revocation.md#92-replacing-a-predecessor) for `new_order`.
`download` yields an unverified primary. An explicit `download_alternate` reads one selected
[ordinary edge](08-certificates.md#82-link-traversal). With `mtc` use `download_mtc_path` for one
additional path under the original policy, including a separately scheduled poll. No operation
follows further links implicitly.

Every network operation returns an owned [observed result or failure](03-semantics.md). The local
`resume_paths` method takes no operation context. It rebuilds unfinished edges without admission,
key access or traffic. The common context is omitted below. The standalone
`AriIdentifier::from_leaf_der` constructor is pure. Its type is shown as `FromLeafDer` in the
appendix. It requires neither a client nor an operation context and produces no exchange evidence.
**Account** means a confirmed view including the directory, signer and registry. A read on an
account uses signed POST-as-GET. Local operations, TLS checks, directory discovery and ARI omit ACME
signing.

| Operation                      | Additional inputs                                                                            | Successful result                                                                     | Effect                                |
| ------------------------------ | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- | ------------------------------------- |
| `probe_tls` with `https`       | Approved purpose and target                                                                  | [Negotiated version and group](04-transport.md#tls-only-checks)                       | TLS only                              |
| `directory`                    | Approved URL                                                                                 | Validated snapshot with observation time                                              | GET                                   |
| `lookup_account`               | Account identity (directory, signer, registry, existing claim)                               | Existing account or definitive absence                                                | Signed lookup                         |
| `register_account`             | Pending account (directory, signer, registry, key claim, optional EAB), contacts and consent | Created or existing account                                                           | May create                            |
| `resume_account`               | Signer and trusted existing account reference                                                | Unconfirmed binding                                                                   | Local                                 |
| `read_account`                 | Active, unconfirmed account view                                                             | Snapshot with confirmed binding if usable                                             | Read                                  |
| `read_account_for_revocation`  | Retired, unconfirmed issuing account and trusted issuance record                             | Revocation-only binding on valid status                                               | Read                                  |
| `update_contacts`              | Account, explicit contacts                                                                   | Observed snapshot and [echo outcome](06-directory-accounts.md#contact-update-results) | Update                                |
| `new_order`                    | Account, DNS set, optional profile and eligible predecessor                                  | Located order                                                                         | May create                            |
| `read_order`                   | Account, known or provisional order reference                                                | Reconciled order                                                                      | Read                                  |
| `list_orders`                  | Account, optional scoped cursor, listing budget                                              | One page of candidate references and next cursor                                      | Read                                  |
| `inspect_order`                | Account, listed candidate, listing budget                                                    | Read-only evidence                                                                    | Read                                  |
| `read_authorization`           | Account, member of a pending or ready order                                                  | Status, expiry and challenges                                                         | Read                                  |
| `inspect_authorization`        | Account, member of a current invalid order                                                   | [Token-free observation](07-orders-dns01.md#diagnosing-an-invalid-order)              | Read                                  |
| `dns01`                        | Validated public account key, order and observed authorization                               | Unique DNS-01 challenge, owner and TXT to publish                                     | Local                                 |
| `acknowledge`                  | Account, one-use approval bound to the challenge, owner, token and TXT string                | Updated challenge                                                                     | Trigger validation                    |
| `read_challenge`               | Account, scoped challenge reference                                                          | Status and problem                                                                    | Read                                  |
| `finalize_csr`                 | Account, ready order, immutable signed DER                                                   | Updated snapshot                                                                      | Request issuance                      |
| `download`                     | Account, valid-order certificate reference, formats, collection budget                       | Primary candidate and links                                                           | Read                                  |
| `resume_paths`                 | Fresh account and certificate observations, revalidated collection                           | Unfinished path references under the original grant                                   | Local                                 |
| `download_alternate`           | Account, approved path, formats, same collection budget                                      | Unverified ordinary alternate                                                         | Read                                  |
| `download_mtc_path`            | Account, MTC path and optional approval for its current timer                                | Pending schedule or unverified alternate                                              | Read                                  |
| `AriIdentifier::from_leaf_der` | Leaf DER                                                                                     | Identifier or explicit absence                                                        | Local                                 |
| `renewal_info`                 | Directory, eligible predecessor with ID, expiry and replacement state                        | Window and advice or unavailable                                                      | HTTPS GET without ACME authentication |
| `revoke`                       | Revocation-only issuing account, issuance record, original DER, optional reason              | Terminal outcome                                                                      | Revoke                                |

`AccountIdentity` supplies a stable claim independently of the signer. Lookup accepts no
registration data. A `PendingAccount` adds registration-only credentials. An account snapshot
exposes an unconfirmed read reference for future refreshes and a confirmed binding only when the
status and evidence permit use. Call `Confirmed::as_unconfirmed()` to borrow a refresh reference for
`read_account` without retaining an older snapshot. A provisional registration or lookup location is
separate evidence. It cannot be passed to `resume_account` or `read_account`. Reconcile it by
original-key lookup. The synchronous local `resume_account` checks the signer and reference against
the client policy before any discovery. It returns an unconfirmed binding without spending a
request. An active restored account must complete `read_account` before other account-bound
requests. A retired issuer requires the
[revocation-only refresh](09-renewal-revocation.md#93-revocation). Neither path accepts a
provisional account Location. This conservative extra read checks status and binding before a saved
resource becomes a signing target. Reuse the confirmed view across polls within one process and
generation.

A decoded resume record has no authority until [restoration](10-recovery.md) succeeds. Listed
candidates never grant mutation rights. Listing and candidate inspection share the search's
`ListingBudget`. Its page, candidate and HTTP limits survive each call and
[restart](10-recovery.md#restoring-budgets). A primary download uses a shared `CollectionBudget`
with collection ID, issuance ID, limits and expiry. All paths and optional polls share that grant.
The observer checks the provider, generation and directory through `Plan::scope()` and binds each
operation to the same [authoritative ledger](08-certificates.md#83-collection-budget). Copying the
grant never copies spending rights. Recheck that ledger with `Observer::check_budget` before a nonce
child or signature. A
[collection that outlives a refresh](10-recovery.md#current-issuance-projections) retains the
original binding of each operation.

## 2.3 Consumer walkthroughs

**Run the account lifecycle today.** The
[offline example](../../dev/certwright/examples/account/main.rs) interrupts a 201 after the location
arrives. It supplies explicit consent and keeps the original key in memory. It uses a second
operation ID to look up that same key with the comparison-only location. A complete matching hit
permits the application to call `record_confirmation`. It then projects an account record, rechecks
it against independent coordinates and performs a separately admitted read. The
[contact tests](../../dev/certwright/tests/accounts/contacts.rs) show the difference between
explicit clearing, a missing echo and a changed echo. The
[package consumer](../../dev/scripts/provider_consumer/issuance.rs) uses the issuance API without a
network. Its [checkpoint checks](../../dev/scripts/provider_consumer/checkpoints.rs) exercise
account, resource, listing and collection recovery inputs. The
[minimal program](../../dev/certwright/examples/minimal/main.rs) uses a volatile inventory. The
[scheduler](../../dev/certwright/examples/scheduler/main.rs) owns renewal decisions. The
[supervised program](../../dev/certwright/examples/restart/main.rs) keeps the journal and keys
outside its replaceable worker.

**One-shot program.** Supply explicit roots, an in-memory observer and a registry that excludes the
account key from certificate requests. Use only a fresh isolated inventory. The volatile observer
cannot recover across exits or authorize automatic signed retries. If the process exits after a
possible write, follow the [unknown-outcome rule](10-recovery.md#102-crash-boundaries). Do not rerun
that intent as a new script invocation.

1. Read the directory. For an existing account, use the stored signer and its
   [account claim](05-crypto-jose.md#account-key-preflight) in `lookup_account`. For a new account,
   select a fresh dedicated key and explicitly authorize registration with current terms and any
   required [external binding](06-directory-accounts.md). Record the confirmed URL in the inventory
   before using the account.
2. Call `new_order` with the confirmed account and names. On success retain the snapshot and
   Location before any authorization read. For pending skip to step 4, for ready to step 5. Stop on
   terminal or inconsistent state.
3. On failure call [`Failure::creation_action`](../../dev/certwright/src/order/reference.rs). The
   [appendix](api-contract.rs) shows how a caller could handle the branches. Quarantine a
   [confirmed conflict](03-semantics.md#32-result-contract) regardless of the mutation's certainty.
   A truncated 201 can carry a provisional Location. Preserve the evidence and admit a separate
   `read_order` through the original account before DNS work. Without a trusted Location, stop and
   investigate. A durable caller can use `list_orders` and `inspect_order` under
   [section 10.4](10-recovery.md#104-missing-order-location). An inconclusive read gives no
   authority for another order.
4. For a pending order, reuse valid authorizations. For each required
   [DNS-01 challenge](07-orders-dns01.md), publish the TXT value independently, confirm propagation
   and pass the exact observed owner and value to `Dns01Material::approve`. Consume that approval
   with `acknowledge`. Read the authorization and order within a deadline. Keep the TXT value during
   validation retries and remove only that value when validation ends. Stop on failure or unknown
   status.
5. For a ready order, check [known authorization facts](07-orders-dns01.md#72-state-transitions).
   Unread members need no extra request. Sign a certificate signing request (CSR) with the separate
   leaf key. Check its signature, names and key ownership before calling
   [`finalize_csr`](05-crypto-jose.md) with the result of `OrderSnapshot::ready`. Read a processing
   order within the remaining budget. A fresh ready view cannot remove an unresolved
   [submission fence](10-recovery.md#finalization-record).
6. [Download](08-certificates.md) the unverified chain and independently check identity, key,
   validity, usage and trust before deployment.

**Concurrent service.** Keep one client per active scope tuple. Two providers at the same endpoint
have different clients and can have different roots. Multiple accounts in one scope can share a
client. Partition account bindings, nonces and quotas. Share a registry across all providers and
coordinate the observer ledger where limits span clients. Use one context per operation. Schedule
each read independently. Attribute a 429 to its own exchange. Never infer ownership from a host
name. Coordinate [finalization per order](07-orders-dns01.md#order-finalization-fence) even when
workers use different operation IDs or leaf keys.

**Durable scheduler.** Commit intent, dispatch and header facts in order. Commit the returned
snapshot before requesting another operation. Restore after a simulated stop, call `resume_account`
then `read_account` to confirm the stored binding, reconcile the provisional location and continue.
Persist the [original primary](10-recovery.md#completed-downloads), acceptance and optional work
atomically. A 202 schedules the pending target independently. Restore completed paths without
silently downloading them again. Replay with an injected clock, then repeat across an actual process
boundary.

The first release requires compiling examples of these flows. No background workers or unbounded
convenience poller. A future poller must accept a clock, deadline, cancellation and delay policy and
return control when a delay exceeds the remaining budget.

## 2.4 Adapter shape

The call shape is `client.new_order(&op, &account, input).await` returning
`Result<Observed<OrderSnapshot>, Failure>`. Both branches carry evidence. A short-lived account view
borrows the confirmed account handle, signer and registry. A shared client accepts concurrent calls
through a shared reference. Keep all mutable request context local.

For example, the server can send 201 and a valid Location, then truncate the body. The failure
carries the provisional reference. Save it and call `read_order` before touching DNS. Without a
usable location follow [section 10.4](10-recovery.md#104-missing-order-location). A failed call
alone never authorizes another order. Dropping the future leaves no returned failure to inspect.

| Interface | Contract                                                                                                                      |
| --------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Signer    | Expose a pinned public identity and asynchronously sign borrowed exact bytes                                                  |
| Crypto    | Provide fallible digest, public-key validation, signature verification and scoped EAB MAC                                     |
| Registry  | Check existing account roles, reserve registration and CSR pins, revalidate and release under proof                           |
| Observer  | Allocate IDs, admit, commit dispatch and limits, observe headers, rejections and holds, settle usage, fence unsent attempts   |
| Transport | Start once, report a head or [framing refusal](04-transport.md#framing-and-recovery), read an accepted body only under bounds |
| Clock     | Provide UTC, monotonic time and wakeable deadlines                                                                            |

Use Send + Sync collaborators, crate-owned data and explicit Send bounds on returned futures. The
client wrapper alone constructs a dispatched request after observer acknowledgment. If the operation
can proceed, invoke transport start once under the
[dispatch and cancellation rules](04-transport.md#41-one-permit-one-exchange). The body owns the
connection driver and is consumed at most once. A denial, timeout or failed observation drops it.
Cooperative cancellation returns `Err(Failure)` with `FailureKind::Cancelled`, the last stage,
certainty and any recorded evidence. An uncertain commit takes precedence as an observer failure
with the caller's signal recorded separately in `Evidence::cancellation_requested`. A deadline alone
does not set that flag. Dropping the operation future returns nothing. Use the durable record to
recover. Prefer static dispatch. An enum adapter can host heterogeneous signers without forcing
boxing on all callers. Do not retain client-wide locks across awaits.

With no default features, attach the caller's Crypto implementation with `with_crypto`. For
registration only, pass an optional scoped EAB handle carrying a provisioned MAC key reference and
the [checked external key ID](05-crypto-jose.md#51-signing-contract). The client constructs the
exact inner signing input. The Crypto implementation computes the fallible HS256 MAC with that
handle and returns the fixed-width result. The application can keep the key in a separate secret
service. A missing required capability fails before any ACME traffic. Never invoke this operation on
lookup. Keep JOSE encoding, nonce state, header validation and budget arithmetic private. Exercise
the same interfaces in the minimal consumer before adding any further public traits.

## 2.5 Time, cancellation and adapter coordination

`Clock::utc` supplies observation time. `Clock::now` and `Clock::sleep_until` use durations from one
fixed monotonic origin. Call `Client::deadline_after` with a positive interval. A zero interval is
ZeroInterval. An unrepresentable result is Overflow. Both map to InvalidInput, without an attempt.
The [appendix](api-contract.rs) checks addition and binds the resulting opaque `Deadline` to a
private token owned by this client. Sharing the client shares that domain. A newly constructed
client gets its own domain even with equal clock readings. Never replace the clock in place or
compare raw ticks from different domains.

Before key access, admission or traffic, check `Client::remaining`. Reject a foreign deadline as
InvalidInput and an elapsed one as Deadline. Check the domain before reading ticks. On restore
derive a fresh deadline from the remaining trusted interval. A fake clock can advance a counter and
wake every due sleeper.

The borrowed `CancelSignal` is level-triggered. Once cancellation is requested, all current waiters
must wake and future polls must be ready. Register the waker and recheck cancellation to avoid a
lost wakeup. A caller that never cancels can supply an always-pending signal. Never persist the
signal, domain token or monotonic ticks.

The core can poll pinned work, a clock sleeper and cancellation with
[standard futures](https://doc.rust-lang.org/stable/std/future/fn.poll_fn.html). Give a ready stop
signal or expired deadline priority over starting new I/O. Apply the
[commit rules](04-transport.md#41-one-permit-one-exchange) once an evidence write starts. Blocking
storage belongs behind the caller's async adapter.

An account-only observer defaults to `supports_issuance() == false`. Explicitly opt in only after
implementing [the issuance transactions](16-decisions.md#1616-issuance-authority). Check the signed
action with `Plan::issuance`. A nonce child carries its own actual method, purpose and attempt, plus
`AttemptOrigin::NonceFor`. It inherits the applicable `listing()` or `download()` budget and
resource expiry. It cannot consume the parent's pin or grant submission rights.

`ExclusionWitness` is a crate-owned value shared by Registry and Observer. Its private fields carry
the journal and registry namespaces, opaque pin identifier and
[exact binding](05-crypto-jose.md#55-reservation-lifetime). Adapters construct it through a checked
binding supplied by the library. It has no authority outside the issuing registry. Dispatch
validates that registry and binding atomically with the debit or verifies a durable cross-store pin.
Unrelated adapter combinations fail closed. For an isolated process, pass the same
`Arc<IsolatedRegistry>` to `VolatileObserver::for_account` once and retain the handle to that
inventory. The journal derives its namespace, scope and claim from the inventory. See the
[in-process dispatch rule](05-crypto-jose.md#55-reservation-lifetime).
[Registry errors and pre-admission deferrals](05-crypto-jose.md#registry-outcomes) have distinct
outcomes. Fallible callbacks return bounded categories. No adapter error becomes a raw public error
source.

A transport declares its framing and [TLS policies](04-transport.md#tls-key-exchange-policy) before
admission. The opaque `Received` carries the framing policy and any negotiated TLS evidence through
the original handoff binding on both the accepted and refused paths. Use
[`Dispatched::respond`, `refuse_local` or `refuse`](04-transport.md#framing-and-recovery). The
wrapper rejects mismatches and constructs a sanitized receipt from the bounded head. A caller
adapter gets checked access to plan and dispatch fields and can create permits, receipts and proofs
only for the corresponding journal, attempt and scope. Compare the returned
[allocation and proof bindings](05-crypto-jose.md#pin-state-transitions) on every pinned attempt.
Dispatch success records the byte allowance even if no head arrives. The wrapper constructs the pin
release proof after it verifies an unsent fence or an acknowledged terminal settlement. The observer
returns `()` on successful settlement. Accounting for bytes alone cannot release an unresolved key
pin.
