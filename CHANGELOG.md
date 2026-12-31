# Changelog

## 0.2.0 - 2026-12-31

### Added

- With `https`, use `Client::probe_tls` to check an approved route and read the negotiated version
  and group without sending HTTP. Observers see one `Method::TlsProbe` attempt with zero body
  credit. The connector uses the same policy as ordinary requests.
- Inspect `AttemptSummary::http_write()` to distinguish a proven stop before HTTP from a possible
  request write. The bundled connector tracks this even through `EitherTransport`.
- Set `TlsPolicy::RequireHybrid` on a routing policy to require TLS 1.3 and X25519MLKEM768 for every
  HTTPS exchange. The default `PreferHybrid` keeps compatibility. Examine each attempt's negotiated
  version and group, including after an HTTP failure.
- The mock can restrict TLS 1.3 to one group and reports the observed selection independently.
  `Event::close_notify_before_request` distinguishes a clean TLS-only close from an abrupt one.
- The optional `mtc` feature decodes certificate properties under Trust Anchor IDs draft 08. It
  preserves the binary list, typed anchor IDs and group ranges, and unknown entries.
- Applications can select MTC draft 09 for one advertised profile and leaf algorithm. Choose
  extended PEM only or explicitly allow ordinary PEM. Neither policy changes classic orders.
- Each optional path can return a separately scheduled HTTP 202. Shared destinations retain one
  timer, the original collection grant and every applicable ordinary leaf constraint.
- MTC account, order and collection checkpoints retain their draft revisions, negotiation policy,
  exact bodies, ledger charges and pending visits. Classic v1 records keep their original layout.
- Compare independent MTC verification results for one issuance across live and restored paths.
  Applications still verify signatures, inclusion, consistency, trust, names, time and keys.
- Run the offline `mtc` example to follow a caller-signed ML-DSA-44 order and a delayed path under
  one collection grant.
- Replay a separately verified pair of MTC paths with the repository-only test driver.

### Changed

- CI keeps the Rust 1.99.0 minimum and pins formatting, Clippy and rustdoc to 1.101.0.
- Both release packages target crates.io. The isolated parser workspace remains unpublished.

### Fixed

- Check time-bound resources again after sampling cancellation and the clock at handoff. Recheck
  renewal approval and the endpoint revision after returning the connection slot. Keep the settled
  GET evidence if the window can no longer be delivered. Direct TLS checks for renewal information
  reject a query just as directory validation does.
- A proven pre-HTTP stop no longer reports a potentially lost response hold at settlement. Keep the
  original handoff, charges, mutation certainty and all existing holds. Custom transports retain the
  conservative result after handoff.
- Reject a certificate link list when a mixed directory index could hide a second relation for the
  same destination. Independent references on unrelated targets remain usable.
- Check that a saved collection's nonce requests settled at zero before a fallback or signed
  successor could have used them. Keep terminal charges when no successor was sent.
- Recognize an unambiguous HTTP 400 `invalidProfile` refusal on a profiled order or submission.
  Preserve the selected profile and require a fresh decision before any further work.
- Keep an interrupted alternate and its aliases closed in the volatile observer after cancellation
  or deadline expiry following handoff, including during settlement. Preserve its charge and the
  accepted primary.
- Retire older MTC paths and queued polls after a successful recovery, even when outstanding
  reservations leave no credit for a new path.
- Validate digests before replacing recovery state. A failed or superseded rebind preserves the
  current paths and monotonic poll delays.
- Keep approved MTC poll times from moving earlier within a client. A lost acknowledgment for a
  replacement 202 preserves the timing samples needed to reconcile either outcome. Extending a wait
  also withdraws the earlier poll and its nonce requests during dispatch and resolution.

## 0.1.0 - 2026-12-24

### Added

- `certwright` supports account registration and lookup, external account binding, DNS-01 orders,
  certificate downloads, renewal information, replacement and issuing-account revocation.
  Applications control DNS, storage, trust, scheduling and permission to send each request.
- The default client uses caller-supplied adapters. Enable `aws-lc-rs` for the bundled provider or
  `https` for both the provider and a Tokio-based HTTP/1.1 connector with explicit trust roots.
- `certwright-mock` provides a separate loopback HTTPS test server with scripted replies, request
  checks, synchronization points and a redacted journal.
- Both packages target Rust 1.99.0 or newer. The client handles ordinary certificate chains. See
  [compatibility](COMPATIBILITY.md) for tested environments and limitations.

### Development history

- Set up a Rust 2024 workspace.
- Set the shared GitHub repository in both manifests. Restricted the client and mock to crates.io
  and kept the isolated test workspace unpublished.
- Prepared a shared private vulnerability report form and checks for reporter access and maintainer
  notifications.
- Documented the proposed API, consent, key separation, recovery records, verification
  responsibilities and limits. Selected a single-use Hyper HTTP/1.1 design with bounded input and
  explicit normalized framing rules.
- Clarified repeated key reservations, one client per provider configuration, DNS-01 public key
  binding, provisional account evidence, collection graphs and bodyless response budgets.
- Specified how pending registrations retry after badNonce, how nonce exchanges preserve parent key
  reservations and how restored budgets are checked. Aligned profile name limits across discovery,
  orders and recovery. Clarified DNS approval and PEM separators.
- Required read-only account key checks, per-order finalization coordination and release proofs
  bound to both stores. Specified deadline ownership, EAB identifier limits, connector identity,
  unconfirmed contact updates and quarantine of confirmed order conflicts.
- Distinguished observable framing violations from missing heads, specified index diagnostics and
  coding comparisons, and separated MTC issuance identity from path-specific trust anchors.
- Specified cleanup of abandoned finalize retries, restricted retired-account access, and moved
  retry timing to the wrapper. Linked collection charges to authenticated attempts and shared one
  poll schedule per pending target. Extended conflict handling through restart.
- Distinguished registry conflicts, deferrals and outages. Specified CSR name comparison,
  registration contact omission, the storage allowance for large orders and authenticated recovery
  of original certificate representations.
- Added reference vectors, dependency policy and Linux CI checks for the design and workspace.
- Added checked operation, journal, attempt and provider IDs, bounded correlation values, resource
  ceilings, product identification and redacted adapter errors.
- Added a standalone loopback TLS peer with fresh test roots, scripted HTTP/1.1 faults, bounded
  request decoding, pause points and a redacted journal. Enabled the active dependency license gate.
- Added dependency guard regressions, all-target provider checks and a separate offline consumer for
  the packaged client. CI checks the locked graph and a fresh MSRV resolution.
- Added exact HTTPS target validation, per-purpose origin and address authorization, bounded
  single-resolution plans and checks on the actual peer before TLS.
- Added a large intermediate certificate scenario for multi-record TLS handshake accounting.
- Added runtime-independent clock and cancellation interfaces with distinct deadline errors.
- Added bounded decoder field tests for framing, links, media types and retry timing.
- Added structural JSON limits and checked discovery and problem decoding with synthetic fixtures.
- Checked body grants against the originating exchange, declared size and application cap.
- Added a bounded mock check for client closure during an incomplete reply, independent of server
  shutdown.
- Exercised client clock domains, independent commit timeouts and cancellation-safe FIFO slots.
- Implemented unsigned directory discovery with a custom transport, client-bound deadlines,
  cancellation, single-use grants, a bounded in-memory observer and distinct head and body events.
  Added strict HTTP and JSON checks, inert capability metadata and ordered snapshot publication.
- Added an offline directory example and exercised it against the extracted client package.
- Added isolated AddressSanitizer campaigns for URLs, JSON, Link, retry timing and the decoded
  framing adapter. Each campaign checks resource limits independently of the workspace tests.
- Added the optional HTTPS connector with explicit TLS 1.2 and 1.3 trust, AWS-LC, a Tokio clock and
  a single-use Hyper HTTP/1.1 driver. Enforced cumulative plaintext and ciphertext limits.
- Exercised directory discovery through the independent TLS peer, including framing errors, lost
  connections, partial reads, failed handshakes and cancellation. Kept the mock dependency out of
  the client package.
- Reopened a synchronized test journal after process termination and checked that a retained hold or
  debit prevented a second request.
- Enforced the protocol dependency version policy on each active tree, including packaged consumers.
- Counted numeric scalars consistently when applications unify Serde JSON features. Preserved all
  key and depth checks on real objects.
- Resolved empty Link targets against the exact response URI. Kept blank Location fields invalid and
  shared HTTP whitespace and token checks across the client.
- Rechecked the exchange deadline at delivery. Preserved evidence and required holds when a stop
  coincides with a completed response or an allocation decision.
- Checked for cancellation before each HTTPS body driver turn, preserved write failure
  classifications and allowed transport byte counters to resume at a reduced grant.
- Applied problem limits before body admission, retained the provider scope on accepted heads and
  preserved delay advice on local HTTP refusals. Documented the problem type requirement.
- Tested missing ALPN and a peer offering only HTTP/2. Checked that failed hostname and root
  validation stop during TLS negotiation with no request bytes.
- Compared discovery refreshes, metadata, malformed replies and error body grants through both the
  bundled and injected transports.
- Interrupted workers before both header and body hold commits. Exercised a separate recovery delay
  for new work when the journal cannot supply the lost advice.
- Added an offline consumer that runs the mock integration suites against the extracted server
  package on both toolchains.
- Retained accepted connections through the header acknowledgment even for a bodyless or oversized
  response. Kept their read grants closed.
- Blocked the volatile scope when a stop can conceal a body-only rate limit. Added an explicit
  settlement check for durable observers.
- Checked for a missing Tokio runtime before allocating a request. Preserved uncertainty when a
  transport fails in its first poll.
- Preserved help and terms relations on valid index links. Distinguished unsafe anchors from
  unrelated link contexts without authorizing any traversal.
- Rejected ambiguous non-shortest encodings in path escapes before resolving relative links.
  Preserved original text and opaque query bytes.
- Clarified permit lifetime limits and tested on-time validation followed by a late settlement, with
  and without cancellation.
- Replayed changes to the optional revocation and renewal endpoints and escaped UTF-8 profile names
  through both public transports.
- Implemented `std::error::Error` for standalone failure categories so callers can propagate cache
  errors with `?`. Shared the same bounded diagnostics with operation failures.
- Tightened the mock request boundary. Reject upgrade options and immediately readable surplus
  plaintext before a synthetic effect, including a split fixed-length body.
- Distinguished representational overflow from invalid syntax when a two-digit HTTP date selects a
  year beyond 9999. Retained the date source without scheduling a retry.
- Kept the mock request boundary active through a pre-effect pause. Added a bounded wait for
  incoming byte counts so tests can order delivery and release without sleeps.
- Added IPv6 loopback and an opt-in TLS session cache to the test peer. Verified full handshakes,
  exact Host spelling and the absence of SNI on IP literals.
- Separated TLS close notification from TCP shutdown in the mock. Verified authenticated close
  delimiting before TCP EOF on TLS 1.2 and 1.3.
- Made the 382,338 URI comparisons reproducible from the checkout. Added offline parser checks for
  HEAD, bodyless replies, delay retention and resource index diagnostics.
- Expanded the isolated fuzz checks with independent calendar arithmetic, relative URL spelling,
  scope and size checks, directory metadata and problem identifiers.
- Added distinct registry, account and pin IDs, signing failure categories and lowerable limits for
  PKCS #10, DNS names, external key IDs and nonce handling.
- Separated admission from HTTP slot ownership. Retained Replay-Nonce and Cache-Control occurrences
  for validation and added wiping storage for request, field and response bytes.
- Recorded definitive HTTP 400 badNonce rejections independently of settlement. Added a volatile
  default for observer durability and separate evidence of the acknowledgment.
- Added checked public key, ES256 signer and scoped EAB interfaces. The optional `aws-lc-rs`
  provider is available independently and through `https`.
- Added checked ASCII DNS names, wildcard-aware sets and local PKCS #10 validation against the exact
  order names and supported SPKI encodings.
- Introduced a typed account and leaf key inventory, an isolated single-account implementation and
  attempt-specific pin, witness and release evidence. Linked nonce acquisitions and rejection
  retries to their original attempts.
- Shared volatile operation credit across an admitted parent and its separately observed nonce HEAD
  and GET. Refused unsigned children without a live, matching parent.
- Bound the dispatch decision and transport checks to the live endpoint map. A replaced map stays
  invalid even when the previous URLs return.
- Connected the bounded JOSE encoder, nonce pool and registry to the private exchange path.
  Automatic retries require durable badNonce acknowledgment, settlement and any required pin
  release.
- Interrupted a signed operation after each of 28 recorded events and before a separate registry
  replied. Reopened each journal twice and required refusal before another reservation, signature or
  dispatch.
- Reserved the exact badNonce replacement across settlement and key cleanup. A full nonce pool now
  reports the local capacity limit and retains the acknowledged refusal.
- Tested nonce cache expiry and endpoint changes during signed work. Covered a registry
  confirmation, retirement or purge between durable rejection and the next reservation.
- Added signed expectations to the independent loopback server. A single-use nonce, the original
  ES256 signature, bound key, URL, payload and optional HS256 EAB are checked before an effect.
- Exercised the private signed exchange over TLS 1.2 and 1.3 with a separate local verifier. Tested
  EAB, rejection, account partitioning, connection loss and the 64 KiB nonce error limit.
- Exercised the six-POST ceiling against the independent peer on both TLS versions. Verified the
  last permitted success, six definitive rejections and a tighter operation budget.
- Checked signed failure diagnostics in a separate caller process, including the output of an
  application panic after a verified rejection.
- Added a Node.js recipient for 386 freshly generated ES256 envelopes, including all permitted nonce
  widths and exact URL and request size ceilings.
- Verified the signed spelling of empty paths through the TLS peer. Counted explicit body reads
  while the observer held the signed response headers and after release or cancellation by drop.
- Extended the lost reservation reply test through an explicit dispatch fence, repeated cleanup and
  a new reservation under a distinct binding. The original proof cannot release the successor.
- Required both restarted workers to reach the journal fence. Checked encoded JWS and EAB segments
  and caller correlation in diagnostic output.
- Isolated signed test artifacts and matched admission with wire counts. Checked the nonce GET limit
  over TLS for declared and chunked errors, including the unsent parent's release.
- Checked a full 64-entry cache, retries without a pin and cancellation before rejection
  acknowledgment. Tested registration eligibility again after a signed request waited for a slot.
- Compared both HS256 bindings and all seven fixed ACME requests directly with the Rust encoder in
  the offline signing tests.
- Made signed mock expectations single-use. The verifier drops its key before any effect barrier.
  Covered ledger capacity, script budget, protected fields and EAB binding.
- Added an offline OpenSSL cross-check for caller-signed PKCS #10 requests covering both EC curves,
  all three ML-DSA parameter sets and ordinary and wildcard DNS sets.
- Checked feature wiring, direct dependencies and package contents in the workspace, extracted
  crates and offline consumers. Added a full verification run after fresh MSRV resolution.
- Bound registration and its nonce children to the exact directory observation through dispatch and
  transport checks. Metadata refreshes preserve the endpoint-based cache for ordinary lookup.
- Changed `VolatileObserver::for_account` to accept one shared isolated registry. Eligibility and a
  live registration pin are now checked together with the debit, including on nonce children.
- Checked the account claim, journal and registry identities before the provider can inspect an EAB
  credential.
- Separated nonce request timeouts from expired parent permits. Identified the parent in failure
  evidence when fencing or pin release needs recovery.
- Allowed overlapping nonce checkouts to select a newer concurrent insertion without extending its
  original lifetime or accepting a regressing clock.
- Reused the charged Replay-Nonce field for storage. Canonicality checks now use fixed buffers so a
  local allocation failure cannot trigger a fallback GET.
- Blocked subsequent operations after interrupted problem reads that might conceal a body-only rate
  limit. Preserved the failed exchange's actual evidence and debit.
- Capped each signed response by the operation, client and observer limits, including successful
  responses.
- Made the mock spend the nonce of a complete signed request independently of where surplus input
  appears in the read sequence.
- Enforced the input nonce lifetime at the journal debit and immediately before handing off a signed
  request. A late acknowledgment cannot restart the lifetime.
- Reported a changed or closed reservation as `InvalidBinding` even when the key role also became
  ineligible. A fresh incompatible claim still reports `KeyConflict`.
- Retained a validated ACME problem on each `AttemptSummary`. `Failure::problem` now shares the
  decisive attempt's problem via `Arc`, including when other attempts also have problems.
- Rechecked the volatile journal's time and directory decisions after contention on either the
  journal or the inventory. No clock or cancellation callback runs under those locks.
- Used one time sample for both the deadline and nonce age at signed handoff. Rechecked the
  directory binding after local callbacks in the wrapper and transport.
- Added lowerable account contact limits. Account reads, contact updates and order listing now have
  separate routing purposes.
- The one-account volatile observer blocks another registration across an uncertain reply, an
  observed lookup hit and the caller's confirmation step. A lookup miss cannot reopen a possible
  creation.
- An invalid index target with a simultaneous terms relation now prevents a competing terms link
  from appearing unique. The rejected index URL remains unavailable.
- Added local signer and account reference validation before discovery. An account Location retained
  after failed delivery permits comparison during recovery with the original key.
- Added explicit profile selection, terms receipts bound to one directory observation, and complete
  or incomplete operator-action diagnostics. A directory refresh requires a new decision.
- Withdraw registration consent on a signed operator challenge. Require a later discovery, exact
  HTTPS terms and explicit operator confirmation to resume. Check loopback pins for the local test
  exception.
- Add provisional account records with independent revision checks, exact UTC round trips and active
  route validation. Saved status and listing data grant no signing rights.
- Added original-key lookup, explicit account registration, authenticated refresh and contact
  updates. A missing or different update echo preserves the observed account and leaves the effect
  unknown. A conflicting location or disabled account withdraws earlier views.
- Added an offline registration recovery example and a public TLS check for the original external
  binding after five acknowledged nonce rejections.
- Compare a restored or active account URL before reading the reply body. A conflicting success
  Location on a read or update withdraws stale views even if the operation is canceled at the
  response headers.
- Return protected resume plaintext in a crate-owned `EncodedRecord`. Borrow its contents with
  `as_bytes()` for storage. The v1 encoding is unchanged.
- Recheck both directory and account routes during local restoration before consulting the signer.
- Suspend mutations throughout a client after a verified terms challenge. Keep approved reads
  available and require fresh authorization for new changes after operator resolution.
- Preserve a complete account read or contact update when an optional Location is unusable. Keep the
  header diagnostic and the original authenticated URL.
- Reject an expired directory observation before checking whether a valid profile name is
  advertised.
- Classify an external credential that exceeds a tightened identifier limit as invalid input. Keep
  credential binding errors distinct.
- Reject an incompatible connector policy or framing capability before signer access during local
  resume. A live runtime is needed only for network operations.
- Compare a restored provisional account location with a confirmed inventory URL before asking the
  signer for its public key. An inconsistency quarantines the claim locally.
- Added isolated PKCS #10 syntax and identifier checks alongside the account representation harness.
  Documented the supported open ASN.1 tags and the limits of typed object identifiers.
- Verified local Pebble account registration with and without EAB. The clear request's missing
  contact echo leaves the outcome unconfirmed. Added recovery tests on both sides of a contact
  change with two denied restarts, one separate read and no replay.
- Added separate read, acknowledgment, finalization and download permissions. Bound order records,
  listing and certificate resources independently. Require a parameter-free PEM chain for the
  download response and expose its exact Accept field to transport adapters.
- Added signed order creation and reconciliation, scoped authorization and challenge reads, explicit
  DNS-01 material and propagation approval, CSR submission and one unverified primary PEM chain.
- Added bounded account listing and candidate inspection. A listing hit grants no order permissions.
- Added an issuance opt-in for observers. A durable observer must coordinate order revisions, key
  reservations, trigger ownership, budgets and finalization retry handoff or closure. Existing
  account-only observers decline issuance by default.
- Preserved provisional order Locations on interrupted responses. Suspend stale permissions on
  conflicting order or challenge heads. Quarantine confirmed order conflicts separately from the
  certainty of a write. Compare previously observed targets even when a read uses an older
  provisional Location and another echo or route check also fails.
- Added caller-authenticated v1 order, authorization, challenge, certificate, search and ordinary
  collection records. Cross-check ledger debits against recorded dispatches and reparse the exact
  original representation on restore.
- Check historical download grants and original nonce endpoints across certificate revisions.
  Preserve v1 bytes and all debits. Require the ledger to share the order creation journal.
- Aligned the error reported for a usable badNonce replacement without enough HTTP credit. Keep
  definitive rejection evidence and never allocate an unfunded retry.
- Withdraw DNS-01 approvals for the whole affected order when any required authorization or selected
  challenge has a terminal failure, including when a direct route is denied. Keep separate
  reconciliation reads available. Suspend triggers on unknown states and require renewed approval
  when a sibling shortens the validation window.
- Retain the embedded order problem on the observing attempt when cancellation or a competing read
  prevents delivery. Keep it separate from an HTTP rejection.
- Reject an empty or reversed order validity interval before evaluating identity conflicts. Preserve
  independent warnings from the response headers.
- Keep delayed order responses and restored records from reopening a terminal order or returning
  from processing to a new validation or submission.
- Preserve checked order fields when another read wins publication. A terminal result blocks
  submission even if it loses the race. An earlier processing reply cannot withdraw a certificate
  first seen on a concurrent valid order.
- Suspend a ready view on conflicting concurrent profile selections. Preserve validity bounds
  learned during another read without quarantining an earlier omission.
- Keep an order's last known expiry across omitted fields. Require a fresh read if a competing reply
  supplies an earlier expiry or an unknown status.
- Clarified when a ready order can proceed without reading each authorization. Enforce known
  deadlines even when the issuer reuses an authorization from another order.
- Keep the earliest expiry across overlapping authorization reads. Withdraw affected DNS approvals
  and signed finalization plans. Require an independent refresh after an unknown status or malformed
  authorization, even when its response was delayed. Apply the same restrictions in the isolated
  journal at settlement.
- Preserve checked order evidence when a required route is denied. A disallowed certificate origin
  no longer leaves an earlier ready order eligible for submission.
- Recheck shared search and download credit before nonce acquisition and each signature. An
  exhausted grant now stops the admitted parent before fallback or signing.
- Charge zero bytes after an acknowledged bodyless response settles, even when the status fails
  validation. Preserve HTTP debits and visited paths. Require complete evidence to return credit.
- Retain holds while releasing completed page and candidate reads on settled HTTP errors.
- Allow an explicit finalization after a definitive terms refusal, complete operator confirmation
  and a fresh ready observation. Preserve the same CSR and key. Never repeat an uncertain
  submission.
- Added TLS workflow tests, supervised worker interruptions, concurrent finalization checks,
  extracted consumers and offline order and chain parser campaigns.
- Exercised local ordinary, wildcard and combined issuance under Pebble v2.10.3 with isolated DNS, a
  rejected TXT answer and independent OpenSSL checks. Require an explicit loopback-only read policy
  for the fixture's extra charset. Keep the ordinary media check strict.
- Added an absence check for HTTP request fields in the independent mock. An empty field still
  counts as present. Positive and negative expectations share one bounded inventory.
- Added issuing-account revocation with a narrowed active view and an issuance-specific retired
  refresh. Check the original leaf, optional reason, current approval and account role. Preserve
  uncertain writes and distinguish a prior revocation from a successful POST.
- Added bounded ARI identification, one unsigned renewal GET, separate retry advice and explicit
  replacement orders. Preserve the original echo through reconciliation and v1 recovery.
- Added one-at-a-time ordinary alternate downloads. Require the exact primary leaf, retain
  independent source and destination attempts and enforce one shared path, HTTP and byte budget.
- Exercised overlapping orders and reversed authorization settlements on one account.
- Added offline examples for one-shot issuance, renewal scheduling and supervised recovery. Checked
  the packaged application against a loopback peer across worker loss, cancellation and revocation.
  Preserve a committed hold through worker loss and apply a separate recovery floor only to missing
  decisions. Exercised changes to caller-supplied roots with outstanding permits.
- Exercised an unsigned ARI request, an explicit replacement with matching echoes and revocation of
  the original certificate against local Pebble. Checked both certificates independently.
- Check for a late Pebble container after a local Docker create timeout. Retain the original label
  and failed step for each unconfirmed cleanup, including failures on both a peer and its host.
  Never repeat creation.
- Added parser campaigns for ARI and replacement orders. Extended the ordinary chain checks with
  explicit alternative visits and byte-for-byte comparisons of the original leaf.
- Exercise replacement recovery across actual worker loss. A committed refusal may support a new
  application decision. A lost reply to the subsequent ordinary order defers reads and blocks both
  creation forms. Preserve later account holds independently. Recover an observed ordinary Location
  under its own creation attempt and reject any replacement echo on reread. Preserve checked order
  fields and confirmed conflicts across the loss of a settlement reply. Exercise complete
  replacement responses and provisional Locations after body loss or a missing echo.
- Preserve ordinary path records, original publications and completed alternate representations
  across worker exits. Rebuild unfinished visits with a durable observer and fresh account and order
  reads. Keep the primary-only v1 encoding readable. Exercise one separately selected alternate
  across five starts of the offline worker.
- Commit the caller's original certificate acceptance and updated representation reference together
  in the supervised example. Retain the decision independently of revocation approval.
- Recheck the directory endpoints before returning recovered paths if another operation refreshed
  the directory during local reconstruction.
- Exercise the ordinary path and collection decoders with independent publication and fetch
  histories. Keep the protocol parser usable separately from the client's recovery types.
- Give each call in the restart example its own committed operation ID, including local account
  restoration. Preserve a sibling's reserved bytes in the continuation test observer.
- Expose a checked account status at settlement, including on a denied refresh of a retired issuer.
  Keep terminal evidence available when a worker loses the response.
- Retain account conflicts at the header commit and the checked order fields at settlement in the
  supervised example. Reject a changed finalize target before downloading a certificate.
- Check every authority issuer name when deriving an ARI identifier. Reject incomplete object
  identifiers, missing open values and malformed EDI or X.400 fields even when no key is present.
- Exercise two processes competing for the final 1 MiB of a collection. Reopen the example store
  after losing one worker. Verify one refund, the original deadline and the accepted primary.
- Share the dependency license allowlist across both Cargo workspaces. Accept Zlib for downstream
  JSON feature selections and keep the NCSA exception specific to the locked fuzz engine.
- Classify issuer validation problems by exact type with `ValidationProblemKind`. Keep unknown types
  available for protected inspection without using remote text in routine diagnostics.
- Add `Client::inspect_authorization` to identify a failed member of an invalid order without
  reopening issuance. The observer sees `Issuance::InspectAuthorization` on the existing read route.
  Keep any shared terminal restriction and return only token-free observations.
- Extend the offline account example with an unresolved contact clear and a refused registration
  followed by a lookup miss. Show how to retain evidence and stop without a second write.
- Select one of two adapters with `EitherTransport`. Preserve the suspended body and the header
  acknowledgment boundary. Show generic use and selective boxing of a nested operation.
- Accept caller-prepared rustls 0.23 anchors with `HttpsTransport::with_root_store`. Keep the DER
  constructor and the same fixed TLS configuration. Distinguish local certificate or name rejection
  with `TlsCertificate` on both `AdapterError` and `FailureKind`.
- Keep a resolver's own certificate failure in the transport category. No ACME peer has been
  contacted during address resolution.
- Suspend shared issuance on an ambiguous DNS-01 observation until a fresh active read. Keep
  terminal authorizations and unambiguous failed challenges binding across reads.
- Retain the checked identifier and any shorter expiry when a pending authorization has no unique
  DNS-01 choice. The failed read still supplies no permission to answer a challenge.
- Preserve suspensions and earlier deadlines when an active authorization read fails its challenge
  route check. Diagnosis of an invalid order still needs no challenge route.
- Check each shared member's name and wildcard flag before DNS approval and dispatch. A direct
  challenge read now honors a retained member expiry after an omission. A delayed inspection
  admission can no longer displace a newer valid refresh in the isolated journal.
- Apply delayed journal restrictions to admitted challenge reads, acknowledgments and finalization
  through handoff, including nonce HEAD and fallback GET. A stale parent no longer displaces a newer
  shared member while waiting for the client table.
- Refuse a nonce permit if its parent order observation or authorization read was superseded while
  waiting for admission. This preserves the current read and spends no HTTP credit.
- Retire caller-held DNS approvals on a late journal restriction. A subsequent refresh can permit a
  new propagation decision. Withhold an outstanding member read or nonce when its generation is
  cleared, retaining any recorded debit.
- Recheck the plan's UTC expiry at transport handoff and during adapter checks. A forward clock
  adjustment after the debit can stop the signed request or its nonce even when the original
  monotonic deadline has time left.
