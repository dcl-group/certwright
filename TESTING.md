# Checking the workspace

For a quick check run `cargo test --manifest-path dev/Cargo.toml --workspace --locked` from the
repository root. Run `node docs/vectors/check.mjs` for the
[offline vectors](docs/vectors/README.md). Each [protocol gate](docs/design/15-testing.md) needs its
own evidence.

When an operation or feature changes, compare the [design overview](docs/design/README.md),
[threat model](docs/design/12-security.md) and [public operations](dev/certwright/README.md) against
the exported API. Check that the [verification index](docs/verification/README.md) links to the
tested revision for each claim. Compare its dependency counts, feature selections and package
inventories with a clean build. Distinguish private test paths from public operations.

See [the phase 7 verification record](docs/verification/phase-7.md) for the measured source,
compiler matrix, local issuer results and diagnostic worker counts.
[Phase 6](docs/verification/phase-6.md#worker-loss) covers the earlier worker schedules.

## Local checks and CI

Use rustup with Rust 1.99.0 (MSRV), stable and 1.101.0, Python 3.12 or newer, cargo-deny 0.20.2 and
[Node.js](.node-version) with npm. Install Clippy and rustfmt on 1.101.0. Pin the strict lint and
format toolchain so new stable lints enter through a reviewed update. Keep testing on rolling
stable. The mock, standalone provider and HTTPS connector build AWS-LC and need a C compiler and
native build tools. Socket tests require IPv4 and IPv6 loopback access. Use a temporary directory
outside any Cargo workspace for the dependency checks and extracted packages. If you set `TMPDIR`,
choose a location outside `dev/`. In particular, a path under `dev/target/` can cause Cargo to treat
a temporary package as a member of the surrounding workspace.

From the root of a clean checkout run

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run format:check
npm run vectors
cd dev
cargo +1.101.0 fmt --all --check
rustfmt +1.101.0 --check --edition 2024 ../docs/design/api-contract.rs scripts/consumer.rs scripts/csr_interop.rs scripts/provider_consumer.rs \
  scripts/pebble/main.rs scripts/mtc/verified.rs certwright/tests/support/signed_peer.rs certwright/tests/support/jws_vectors.rs \
  certwright/tests/support/jws_reference.rs
cargo +1.101.0 clippy --workspace --locked --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.101.0 doc --workspace --locked --all-features --no-deps
python3 scripts/verify.py 1.99.0
python3 scripts/verify.py stable
python3 -I -B scripts/test_consumer_contract.py 1.99.0
python3 -I -B scripts/test_consumer_contract.py stable
python3 -I -B scripts/test_provider_consumer.py 1.99.0
python3 -I -B scripts/test_provider_consumer.py 1.101.0 --lint
python3 -I -B scripts/test_signed_peer.py 1.99.0 --node
python3 -I -B scripts/test_signed_peer.py 1.101.0 --lint --node
python3 -I -B scripts/mtc/test_run.py
cargo +1.99.0 deny --locked check
(cd fuzz && cargo +1.99.0 deny --locked check)
```

The standalone rustfmt command names module roots. With these pinned options rustfmt follows the
module declarations in `scripts/pebble/main.rs` and `scripts/provider_consumer.rs`. When moving a
helper, check that a deliberate formatting change in a disposable copy fails that command.

The [CI workflow](.github/workflows/ci.yml) runs on Linux on pull requests and pushes to main. The
[tooling lockfile](package-lock.json) pins Prettier with an integrity digest. Updating the pinned
actions, formatter, Node.js or lint toolchain requires rerunning these checks. Downloading tools,
dependencies and security advisories uses the network. All tests must work without external services
or credentials. Frozen Cargo commands constrain Cargo itself. They do not prevent arbitrary test
code from opening sockets. The dependency job exports a fresh checkout without the workspace
lockfile, resolves and audits it, then runs the full verifier with the MSRV. It never replaces the
reviewed lockfile. CI also runs strict Clippy and rustdoc on the client alone with defaults, without
defaults, with only `aws-lc-rs`, with `https`, with `mtc` alone and with each provider and transport
selection plus `mtc`. Repeat with the corresponding `--no-default-features` and `--features` flags
when changing the matrix.

The [URI reference test](dev/certwright/tests/support/uri_reference.rs) enumerates 382,338 cases
using six fixed bases, a systematic prefix and xorshift64 with seed `0x1234567890ABCDEF` per base.
The verifier compiles the same generator on its own and hashes the tab-separated base URL, reference
and expected URL, including an LF after each row. The expected SHA-256 is
`e5a72c09b5af6a715b03d0ac7d491c3c1c3950f93891941f327692848974e08d`. Run just the resolver comparison
from `dev/` with `cargo test -p certwright --test routing reference_resolution_matches --locked`.

## What the verification script checks

[verify.py](dev/scripts/verify.py) type-checks the [signature appendix](docs/design/api-contract.rs)
as a standalone Rust 2024 library, then runs the following checks on each toolchain.

1. Run [dependency guard tests](dev/scripts/test_verify.py) against real Cargo metadata. Check path
   declarations, resolved dependency kinds, package identities and source registries. The only
   eligible local dependency between packages is a direct development dependency from `certwright`
   to `../mock`. Reject renamed, versioned and target-specific variants. The
   [path exception](dev/deny.toml) is paired with this check. Remove it if the test edge disappears.
2. Check each direct dependency and its default features before fetching locked dependencies. Check
   all targets and run tests under defaults, no defaults and all features. Run the client with the
   provider alone and with HTTPS, each without defaults, with and without MTC. Include normal
   doctests. Rerun the minimal library, account and issuance records, ARI identifier, contact and
   approval tests and all [paired HTTPS suites](dev/scripts/verify.py) with
   `serde_json/arbitrary_precision`, `raw_value` and `float_roundtrip` enabled together. Cargo can
   activate these features when another dependency shares the same parser.
   [Cargo normally compiles examples](https://doc.rust-lang.org/cargo/commands/cargo-test.html#target-selection)
   without running their main functions.
3. Check both workspaces against the [shared license policy](#dependency-license-checks). Check
   normal, build and development edges across all targets for unexpected cryptography providers.
   Inspect the minimal client separately for dependencies on the mock, a bundled runtime or TLS.
   Require both AWS-LC packages in the standalone provider build while excluding the TLS and runtime
   packages. Require the provider and all transport components for HTTPS. Check exact version
   restrictions on license exceptions and duplicates at protocol boundaries. Require `mtc` alone to
   keep the portable dependency graph. Check `aws-lc-rs,mtc` and `https,mtc` separately.
4. Require the workspace repository URL and disabled publication for both development packages. At
   an [authorized release](docs/design/16-decisions.md#162-version-and-release-discipline) change
   the manifest and guard together to require exactly `["crates-io"]`. Keep publication disabled for
   the isolated test workspace. Build both locked packages. Inspect the archive allowlist, licenses,
   manifest, exact source inventory and bytes, generated lockfile and example targets. Verify that
   the repository URL and registry restriction survive packaging. Extract to a temporary directory
   outside the workspace. Repeat all applicable feature selections there. Reject additional local
   packages and registry versions outside the workspace lock. Build and run a
   [separate offline consumer](dev/scripts/consumer.rs) against the extracted client with all eight
   selections. The consumer must resolve without the mock or any path into the workspace. Override
   both Cargo output and intermediate build directories for each isolated build. A shared
   intermediate directory can otherwise supply artifacts from a different source tree. The mock
   archive contains no integration tests. Copy the repository's Rust test sources into a second
   external consumer that imports only the extracted mock and the matching rustls configuration.
   Verify the resolved paths and registry versions. Run the limits, transport and signed integration
   targets offline and leave the extracted package unchanged.
5. Require [offline discovery](dev/certwright/examples/directory.rs) with no features. Run
   [account recovery](dev/certwright/examples/account/main.rs) including an unresolved contact clear
   and an EAB refusal followed by an original-key lookup miss,
   [minimal issuance](dev/certwright/examples/minimal/main.rs),
   [scheduling](dev/certwright/examples/scheduler/main.rs) and
   [restart](dev/certwright/examples/restart/main.rs) from the extracted crate with only
   `aws-lc-rs`. Run the [MTC example](dev/certwright/examples/mtc/main.rs) with `aws-lc-rs,mtc`,
   including a simulated 202 and its separately scheduled poll. Compile and run the discovery source
   as the separate consumer to detect dependencies that are available only in the repository. Also
   check provider attachment, a synthetic registry, fixed key and CSR inputs and HTTPS construction
   from that consumer. Use the same license and MSRV as the package.

6. Build a separate test application against **both** extracted packages. The main dependency is the
   client with HTTPS and MTC. Only its tests depend on the independent mock. Check both local
   dependency edges, exact source paths, provider selection, registry releases and checksums. Copy
   the exchange, HTTPS, account, order, competing read, parallel order, finalization, revocation,
   trust rotation and worker suites to that application. Import the worker and supervisor modules
   directly from the extracted example. Check required names before running the tests, since an
   unavailable feature could otherwise select zero cases. Reject duplicate requirements and subtract
   the ignored cases from the full listing. A required case must run in a normal invocation. Match
   the test application's version to the client so the independent peer can check the exact
   User-Agent. Include the [ML-DSA-44 consumer](dev/certwright/tests/mtc_consumer.rs), the
   [property corpus](dev/certwright/tests/mtc_properties.rs) and both
   [checkpoint stores](dev/certwright/tests/mtc_recovery/stores.rs). Copy the fixed test inputs from
   the repository separately. They do not ship in either archive.

After the verifier has populated the local dependency cache, run the
[public contract check](dev/scripts/test_consumer_contract.py). It extracts a separate minimal
client and compiles a positive Rust 2024 consumer, including 28 checks for `Send` futures. It then
compiles 583 distinct invalid examples in isolation. There are 103 core cases, 75 account cases, 148
issuance cases, 28 resource record cases, 71 checkpoint cases, 35 renewal cases, 49 revocation
cases, 23 alternate cases and 51 path recovery cases. Of these, 102 import the locked Serde metadata
to exclude implicit serialization and deserialization of sensitive records, encoded bytes and active
permissions. Each rejection needs the expected primary diagnostic, including the code where
available. A dependency build failure cannot count as a rejection. Review diagnostic changes when
upgrading Rust. The check uses the archive's lockfile and accepts a clean checkout or an exported
source tree.

The [provider consumer](dev/scripts/test_provider_consumer.py) builds another application with both
freshly extracted crates and a direct AWS-LC dependency. It checks the archive inventories and
dependency edges, registry versions and checksums, and the client's standalone provider feature
independently of the mock's transport. The [application](dev/scripts/provider_consumer.rs)
provisions ephemeral keys, verifies a local signature, checks the credential binding and builds a
signed mock step. Its [account workflow](dev/scripts/provider_consumer/account.rs) expects seven
in-memory exchanges. It covers registration, original-key lookup, inventory activation, local
restoration, authenticated refresh, contact replacement and a refusal after retirement. A further 12
exchanges exercise [issuance and investigation](dev/scripts/provider_consumer/issuance.rs). The
[checkpoint tests](dev/scripts/provider_consumer/checkpoints.rs) verify the original order,
challenge, certificate, target digest, fetched body, cursor and budget joins without extra traffic.
An explicit operation history must reproduce the same v1 bytes and match the original grant. The
signed peer runner separately verifies wire behavior.

For uncommitted local changes only, append `--allow-dirty` to each `verify.py` invocation. This mode
is a preview. Require a clean checkout for release evidence. The metadata check runs locally.
Confirm public reachability at the [publication gate](docs/design/17-open-points.md). No check
publishes a package. Keep [external checks](live/README.md) separate and opt-in.

## Dependency license checks

Run `cargo deny --locked check` separately in [dev](dev/deny.toml) and
[dev/fuzz](dev/fuzz/deny.toml). The [policy tests](dev/scripts/test_verify.py) check both lists
against the [approved SPDX terms](docs/design/13-features-dependencies.md#133-dependency-policy) and
limit the NCSA exception to the locked fuzz engine. An unused exception fails even when all other
licenses pass. Recheck license changes and bundled notices on each dependency update.

To reproduce the optional JSON check, use a disposable export of the repository. In its
`dev/certwright/Cargo.toml`, replace `serde_json.workspace = true` with the following declaration.

```toml
serde_json = { workspace = true, features = ["arbitrary_precision", "raw_value", "float_roundtrip", "preserve_order"] }
```

In the exported `dev/` directory, run `cargo generate-lockfile` and review the extra packages. Run
`cargo fetch --locked` and use the advisory database from the main check. Confirm that
`cargo deny --frozen list` shows `foldhash` under `Zlib` before running `cargo deny --frozen check`.
Repeat the two [unified JSON selections](#what-the-verification-script-checks) with defaults
disabled. Enable `https,mtc` for the [paired suites](dev/scripts/verify.py). Compare suite and test
names with the run without `preserve_order`. Keep this selection outside the checked-in manifests
and lockfiles.

## Loopback HTTPS and worker loss

The [TLS-only checks](dev/certwright/tests/https/probe.rs) run in the same HTTPS suite. Compare the
peer's selection with the exact attempt. Require one connection, zero HTTP bytes and no retry on a
TLS refusal. Check the original connection budget during resolution and allow a refused TCP
candidate to advance within that lookup. Check both policies, a separate renewal origin, an
unauthorized purpose, mixed addresses, a foreign root, missing ALPN and a selected custom wrapper.
Check SNI on authenticated DNS connections, including an ALPN refusal. With IPv4 and IPv6 literals,
require no resolver calls and no SNI. At the
[observer boundary](dev/certwright/tests/https/probe_journal.rs) verify the method, one debit, zero
grant, no header transaction, a stop after debit, lost settlement and a real hold. Force a queued
waiter to cancel delivery when the first probe releases its slot. Require an authenticated
[TLS close](dev/mock/tests/transport.rs) before any request byte on success. Drop a
[pending lookup](dev/certwright/tests/https/connection.rs) and confirm that the next operation
cannot spend another credit on an unreconciled volatile journal.

Use the [exchange clock](dev/certwright/src/exchange/tests/cuts.rs) to expire the operation as the
slot is returned and inject a close failure after recording the TLS selection. Retain the negotiated
pair and debit in both cases. For an [ARI GET](dev/certwright/tests/orders/renewal.rs), have a
queued waiter withdraw the predecessor or advance UTC to its expiry. Repeat both changes from a
signal that reports no cancellation. At handoff, require a settled debit without a request. At
delivery, require the validated and settled evidence without returning the window. Reject both empty
and nonempty queries on a renewal base before a connection check.

Run `cargo test -p certwright --features https --locked --test https --test recovery` from
[dev](dev/Cargo.toml). The HTTPS suite uses an injected resolver, new roots, IPv4 loopback and an
IPv6 control socket. It installs no trust roots and never consults DNS. Exercise both DER and
prepared roots. Check that the supplied name constraints apply and that an unusable key, unrelated
issuer or mismatched name stops before HTTP. Compare the certificate category to a resolver's own
certificate error, TCP refusal, lost handshake, cancellation and timeout. Repeat a peer certificate
rejection on the nonce and on the registration itself. Check each debit, the unsent or uncertain
registration effect and the registration pin before considering another request.

Use the [shared directory test](dev/certwright/tests/https/tls.rs) to compare a strict TLS refusal
with a different provider's compatible request on the same origin. Check the observer and final
evidence for the bundled and forwarding branches. Verify that a missing final head after a request
still requires hold recovery. Test a completed handshake with no ALPN choice, a pending
[lookup](dev/certwright/tests/https/connection.rs), a
[canceled handshake and a hard drop](dev/certwright/tests/https/cancellation.rs). A fresh read after
a stop before HTTP requires settled evidence. An abandoned debit remains fenced.

For cancellation after TLS, wait for the client's single-address connection checks and the server's
handshake barrier. A TCP accept alone can precede the client's connect completion. Stop again at the
final authorization check and at the first driver turn. Both peers see zero request bytes, but only
the earlier stop can rule out HTTP after handoff. In the
[shared origin test](dev/certwright/tests/https/origin.rs), let one provider record a 429 or 503
while the other is resolving. Check that the late TLS refusal preserves the original delay.

Compare the [client TLS report](dev/certwright/tests/https/tls.rs) to the mock's own handshake
observation. Check the actual offered groups. Require an authenticated hybrid peer to work with
either trust constructor. A TLS 1.2 peer and a TLS 1.3 peer limited to X25519 must receive zero HTTP
bytes and one connection under `RequireHybrid`. Exercise both with the default policy. Keep
mismatched trust, denied addresses, cancellation, ALPN and framing checks active. Run the account,
order, renewal and revocation scenarios with compatible TLS 1.2 and required hybrid TLS 1.3. The
packaged MTC consumer requires the hybrid combination throughout.

The recovery test starts the same test binary as a worker under a separate temporary directory. It
kills selected workers, reopens each test journal in a fresh process and checks the independent
mock's counters. A synchronous test store can demonstrate a crash boundary. The nine restart cases
include the gap between receiving a hold and saving it. When no delay survived the cut, the test
store defers a fresh intent for 60 seconds from restart. This fixture value is separate from the
server's 120-second advice. Deployments need their own recovery policy and an authenticated, fenced
and nonblocking store. See
[provider holds and unresolved orders](#provider-holds-and-unresolved-orders) for an example with a
known delay and an uncertain creation.

Use the public account and worker suites with the independent verifier on both TLS versions.

```sh
cargo test --locked -p certwright --features https --test accounts --test account_recovery
```

The [account suite](dev/certwright/tests/accounts.rs) checks real ES256 signatures, external
binding, current terms and contact effects. The
[supervisor](dev/certwright/tests/account_recovery.rs) retains the synthetic key, journal and
independent peer while workers exit. The cases cover a lost response, an acknowledged 201 before
body delivery, truncation, loss before application commitment, a location conflict, acceptance after
an intervening miss and a contact update with no echo. The delayed fixture models a queue that
accepts one submission and exposes the account later. A miss never authorizes another registration.
Interrupt a contact change on either side of the peer's effect, before any response. For the earlier
cut, keep the verified request queued through the original worker's death and two denied restarts.
Check the supervisor's 60-second recovery floor at restart, one second before expiry and at
equality. Once the peer has applied the original request, reconcile with one separately admitted
read. Deny both the original operation and a second ID for the same change. For conflicting
locations, verify continued quarantine in a fresh worker. Require each event to match its debit, TLS
version and SNI, without session resumption.

The supervisor's memory survives the worker. These checks cover no supervisor crash, power loss,
storage authentication or concurrent production writers. Synchronous pipe acknowledgments belong
only to this test. Never log the pipe contents.

Run the order suites from the same directory. Both workers and the standalone mock run locally.

```sh
cargo test --locked -p certwright --test order_reference --test issuance_records
cargo test --locked -p certwright --features https --test orders --test order_recovery --test order_concurrency --test finalization
cargo test --locked -p certwright --features https --test ari_identifier --test issuance_records --test revocation --test parallel_orders
cargo test --locked -p certwright --features https --test restart --test replacement_recovery --test trust_rotation
```

- The [order suite](dev/certwright/tests/orders.rs) uses the public account, order, DNS-01, listing
  and primary download operations. Check every dispatch against the independent peer. Distinguish
  HTTP credit, reserved body bytes and delivered representations. Interrupt a
  [budget inquiry](dev/certwright/tests/orders/budget.rs) before a nonce, its fallback or a
  signature. Recheck credit after a competing operation spends the last available attempt.
- [Inspect an invalid order](dev/certwright/tests/orders/dns/inspection.rs) using only current
  members under the issuing account. Compare the signed target and the observation in settlement.
  Distinguish a failed wildcard from its valid base, expiry and CAA. Repeat a read, lose a header
  acknowledgment and withhold a member. No inspection can authorize another challenge or CSR. Supply
  a missing choice, two DNS-01 choices and a challenge URL shared with another type. Check that a
  later active read can resolve ambiguity but cannot reverse a proven failure. Deliver a delayed
  inspection after a valid active read and check the restriction before and after settlement.
  [Refuse selection](dev/certwright/tests/orders/dns/selection.rs) on the active path. Reject a
  later wildcard change and verify the deadline for both siblings after an omitted expiry. Deny the
  challenge route with no expiry and with a later one. Keep the previous suspension and deadline.
  Check an independently eligible sibling against a shorter deadline on the denied read. Check
  direct challenge reads just before and at the retained deadline with and without a nonce. Deliver
  an earlier expiry on both sides of dispatch. Keep any recorded debit without a handoff.
  [Advance UTC](dev/certwright/tests/orders/dns/handoff.rs) with the monotonic clock fixed. Compare
  the last second of eligibility with exact expiry after the debit and during resolution. Check each
  challenge read, acknowledgment, finalization, nonce HEAD and fallback GET against the peer. Expire
  the GET on either side of dispatch and keep the completed HEAD's debit in both cases. Keep a
  finalization reservation unresolved if the signed request reached the adapter before expiry. Omit
  the order expiry on a ready read and return a longer-lived authorization. Compare the earlier
  order deadline at admission and dispatch on both signed calls and their nonce children.
  [Share one authorization](dev/certwright/tests/parallel_orders/membership.rs) between orders that
  request different names. Learn its wildcard flag after approval, at admission or during dispatch.
  Verify both the matching and incompatible cases. Pause an older inspection on either side of
  admission and check that the newer valid refresh still permits submission. Keep a direct read
  available when an unrelated sibling expires.
  [Hold a settlement](dev/certwright/tests/order_concurrency/windows.rs) across a successful active
  refresh. Apply the earlier expiry or suspension during a challenge read, acknowledgment and
  finalization. Check both sides of the debit for the signed request, nonce HEAD and fallback GET.
  Preserve a completed HEAD and any committed debit without transferring a stale request. Hold DNS
  material and a separate approval for a sibling across a delayed settlement and a fresh read. Only
  a new propagation decision may proceed after a suspension or shorter window. Keep compatible
  decisions live. Clear an outstanding authorization read at settlement and check the signed read
  and its nonce on each side of the debit.
  [Replace the parent observation](dev/certwright/tests/order_concurrency/authorization.rs) before
  and after the debit, on both the nonce child and the signed inspection. Preserve any committed
  debit, withhold the stale request and confirm a fresh inspection still works. Pause a nonce before
  admission, then replace just the order or just the inspection. Require denial at allocation
  without a grant or debit in both cases.
- Compare the [published identifier examples](dev/certwright/tests/ari_identifier.rs) with the
  original AKI and serial octets. Check
  [every issuer name](dev/certwright/tests/ari_identifier/issuer.rs) with and without a key,
  including a malformed name after a valid one. On
  [loopback](dev/certwright/tests/orders/renewal.rs) require an unsigned GET with no credentials,
  independent polling advice, a shared cutoff and an explicit replacement echo through submission.
  Interrupt nonce and signed requests after the debit. Check the preceding approval and its
  protected v1 comparison independently.
- [Interrupt a replacement](dev/certwright/tests/replacement_recovery.rs) before and after the
  rejection record commits. A separate ordinary order needs an explicit new budget and a definitive
  rejection. An unanswered creation or incomplete refusal blocks both request forms even after the
  60-second recovery floor. Lose the ordinary reply on either side of settlement and require silence
  through second 59. Check that a later 90-second account hold still controls reads. Reconcile a
  saved Location with an independent order read. Compare the original echo after local withdrawal.
  Check a complete replacement 201 on both sides of settlement and through snapshot publication.
  Lose the body or omit the required echo. Keep only the provisional Location and request binding in
  either case. Require the first checked read to supply the comparison fields. Stop the ordinary
  worker after headers and on both sides of settlement. Require the second intent and attempt in the
  recovered record. Reject a replacement echo on that ordinary order. Compare the first complete
  authorization set and finalize URL after losing a settlement reply. Require a confirmed change to
  block the original creation across the next worker exit.
- Exercise [revocation](dev/certwright/tests/revocation.rs) with both an active and a locally
  retired issuing account. Verify the original DER and reason, distinct account refresh, withdrawal
  of approval, lost acknowledgments and refusal classifications.
- [Collect ordinary alternates](dev/certwright/tests/orders/alternates.rs) with the same grant and
  explicit source evidence. Exercise shared destinations, cyclic links, failed or simultaneous
  visits, 512 accepted edges, path slots and the aggregate byte ceiling. Require the exact leaf and
  retain the primary on every failure.
  [Reconstruct the graph](dev/certwright/tests/orders/alternates/recovery.rs) from authenticated
  history before allowing a new visit. Check original and current revisions, every body and reverse
  receipt, all incoming sources, the complete accepted edge list and cumulative charges. Reject a
  decoded order in place of a new live observation.
- [Run two live orders](dev/certwright/tests/parallel_orders.rs) through the same account. Keep
  their keys, nonces and recovery decisions separate. Reverse settlement of observations shared by
  both orders. An unrelated authorization failure must leave the other submission eligible.
- Use the [packaged restart modules](dev/certwright/tests/restart.rs) against a separate TLS peer.
  Compare each debit with a peer request or a documented stop before handoff. Exercise lost
  acknowledgments, the 300-second recovery floor, expiry, cancellation and repeated worker loss.
  Confirm one primary artifact and verify the exact leaf against independent roots before
  authorizing a revocation. An unanswered write must block replay across active and retired jobs.
- [Recover the alternate](dev/certwright/tests/restart/alternates.rs) after stopping on each side of
  the order refresh and candidate commit. Match the primary leaf exactly. Charge a different-leaf
  response and an interrupted attempt without creating another issuance. A subsequent worker
  restores both committed representations locally.
- [Race two workers](dev/certwright/tests/restart/bounds.rs) for the final 1 MiB. Seven synthetic
  failed reads and a verified primary account for the initial 7 MiB. Hold both dispatches until the
  two reservations fill the 8 MiB limit. Kill one worker with a body read pending, reopen the
  journal and replay the survivor's settlement twice. Check the original expiry, one refund, all ten
  debits and the accepted primary after refusal of another visit.
- [Check holds through worker loss](dev/certwright/tests/restart/holds.rs) on a 429, 503 or complete
  rate-limit problem. Test just before and exactly at the original deadline. A lost body decision
  requires a new floor measured from recovery. An explicit hold with missing advice blocks the job.
- [Rotate trust](dev/certwright/tests/trust_rotation.rs) with two providers on the same origin. Run
  each schedule with both DER certificates and a prepared root store. Reject a stale permit after
  returning to the first root set. Cancel an already debited request before handoff, check the debit
  and require a new confirmation.
- The [worker suite](dev/certwright/tests/order_recovery.rs) keeps the journal and peer alive,
  terminates the worker at a selected boundary, then starts another process. Preserve an observed
  Location or a quarantine. Reconcile a lost trigger and a lost finalization by reads. Neither a new
  operation ID nor another ready view authorizes a duplicate effect. Interrupt the header
  acknowledgment for a conflicting Location or challenge parent. An older approval cannot restore
  the withdrawn reference. Check starts and hard stops for each schedule, including workers that run
  while another process waits for admission.
- Start four [workers](dev/certwright/tests/order_recovery.rs) per TLS version on an order whose
  trigger was accepted. Stop one after the trigger head, one after the diagnostic head and one after
  committing the failure. Require 21 HTTP debits, two remote effects, three diagnostic reads and a
  single failed name in the surviving supervisor. Leave both incomplete exchanges open.
- For a definitive HTTP 400 badNonce during finalization, compare a live retry against the volatile
  stop. [Interrupt the worker](dev/certwright/tests/order_recovery/retry.rs) around rejection,
  settlement, release, closure, allocation, pinning and admission. Repeat the predecessor's release
  after transfer and check the new owner's pin. Stop the successor at dispatch, after the peer's
  effect or while acknowledging headers, settlement or release. A committed dispatch keeps its debit
  and fence even when the peer saw no second POST. An accepted head alone cannot release the pin. A
  confirmed settlement permits release but still blocks another submission. After worker loss,
  repeat cleanup. Require a separate caller decision before any eligible new submission.
- [Interrupt a primary download](dev/certwright/tests/order_recovery/primary.rs) after its head,
  during settlement or after delivery to the application but before the artifact commit. Without
  committed settlement, restore the outstanding byte reservation and then record forfeiture.
  Otherwise keep the measured charge. None of these projections contains a primary. Check that the
  original operation and a fresh attempt on a spent grant produce no second download. These cases
  keep the supervisor alive.
- The [competing reads](dev/certwright/tests/order_concurrency.rs) pause delivery of two 200
  responses after both header acknowledgments. Check both completion orders, the resulting
  submission and download permissions, and the observer's retained evidence. Also hold an
  acknowledgment signature while a sibling authorization fails. Reverse the order of
  [journal settlements](dev/certwright/tests/order_concurrency/settlement.rs) after publication.
  Keep a terminal order binding even when the certificate route is denied. Vary which
  [authorization read](dev/certwright/tests/order_concurrency/authorization.rs) starts first and
  which settles first. Stop prior propagation decisions on unknown status or elapsed expiry. When a
  shorter window withdraws a signed submission, compare both sides of the debit. Only the recorded
  branch retains a charge. Neither branch may transfer the CSR to the transport. For a separate
  journal check, pause the first authorization settlement after local publication, commit the other
  response and then release the paused transaction. Repeat with the start order reversed. Compare
  both recorded deadlines. Require a later independent read after an unknown response, and keep a
  terminal failure in force even after that read.
- The [directory refresh tests](dev/certwright/tests/orders/creation/refresh.rs) keep endpoint URLs
  unchanged while replacing the published observation before or after a debit. Exercise both nonce
  methods and the signed parent under each policy.
- The [diagnostic check](dev/certwright/tests/orders/dns/diagnostics.rs) captures a caller's panic
  in a child test process, verifies redaction and checks that the peer received no replay.
- The [coordination suite](dev/certwright/tests/finalization.rs) tests two submitters, a change in
  ready revision, a rejected attempt with an exclusive successor, a failed release and lost
  acknowledgments. It models durable decisions in test memory. No production store is bundled.

For real ES256 and EAB checks on loopback, use the
[signed peer runner](dev/scripts/test_signed_peer.py) above. The typed account operations share the
private executor. The runner copies both crates to a temporary workspace, adds the
[loopback module](dev/certwright/tests/support/signed_peer.rs) and
[fixed envelope checks](dev/certwright/tests/support/jws_vectors.rs) under the existing unit tests
and checks the exact test inventory. The fixed checks exercise the Rust encoder with all seven
published request examples and both HS256 bindings. The fixture signer returns a recorded signature
only after checking the exact requested input. AWS-LC verifies the signature. The temporary
workspace owns both Cargo output directories, including when a parent process configured different
paths. Production sources, the checkout, the frozen lock and both package archives are unchanged.
The mock stays out of normal client dependencies. Use `--lint` on the pinned formatting toolchain.

With `--node` the runner also installs an
[envelope generator](dev/certwright/tests/support/jws_reference.rs) in the temporary test tree. An
[independent recipient](dev/scripts/jws_reference.mjs) uses the [pinned Node.js](.node-version) to
check one ephemeral public JWK and 386 newly signed envelopes. Only the public key and synthetic
records travel through a local pipe. The recipient reconstructs every expected input, checks the
exact encoded segments and verifies ES256 using
[IEEE P1363 signatures](https://nodejs.org/api/crypto.html#cryptoverifyalgorithm-data-key-signature-callback).
The quality job runs this check. On a host without Node.js omit `--node` to run the TLS and fixed
envelope tests.

On each of TLS 1.2 and 1.3 the script checks the exact protected URL and independently verified
inner and outer signatures. For the durable simulation, it requires one effect across the first five
connections, then a cold KID request and another using its response nonce. With volatile
acknowledgment the first refusal stops all work. A separate disconnect after an effect must yield an
unknown outcome and exactly one effect.

Use ten credits to check the separate six-POST ceiling. The sixth POST may succeed after five
rejections. Six rejections stop all work even if another valid nonce arrives. With four credits the
HEAD, fallback GET and two rejected POSTs exhaust the budget. The peer checks the same EAB payload
and each new outer signature, counts requests and records synthetic effects. Also run the
[nonce GET limits](docs/verification/phase-3.md#nonce-get-body-limits) with a declared length or
chunked transfer across independently sized writes. Count allocations, admissions, debits and
settlements separately. A separate public registration spends eight credits on one HEAD, one GET and
six signed POSTs. It requires exact reflection of the external binding, one remote effect and a
separate caller commitment of the account URL. Continue on a separate run with the confirmed
account. Spend three more credits on a nonce HEAD, a contact update rejected with badNonce and one
newly authorized update using the rejection's nonce. Verify the KID and exact contact payload, no
reservation on either attempt and exactly one contact change. On a third run, use the registration
nonce for an original-key lookup and a fresh HEAD for a KID read. Require each operation to recover
from exactly one rejection, spend its replacement nonce, and retain its own association evidence.
The [account continuation](dev/certwright/tests/support/account_retry.rs) checks 14 exchanges, seven
acknowledged rejections and a single registration effect across this sequence. The observer
simulates durable acknowledgments. No order or certificate is created.

For signed interruption tests, run
`cargo test -p certwright --locked --lib exchange::tests::signing::recovery` from the same
directory. The test uses an in-memory wire script and a file-backed journal for one synthetic
operation. It kills the worker after each of 28 events from the first allocation through release of
the retry pin. It compares the committed events to the expected prefix, then attempts the same
operation in two successive new processes. The journal must refuse both before another reservation,
signature or dispatch. The file contains no keys, nonces, protected fields or payloads.

A separate case keeps the inventory in the parent process. Kill the worker after the parent pins the
key and before the worker gets the reply. Verify the pending role, the unchanged witness and the
refusal of competing claims after each restart. The parent stays alive throughout. Storage
authentication, loss of the inventory, power loss and distributed reconciliation need separate
evidence.

### Provider holds and unresolved orders

Test a durable observer with two separate decisions. The provider hold determines when the caller
can consider another request. The creation record determines how to reconcile a particular
`newOrder`. Keep both records across restart.

First use the [parallel order fixture](dev/certwright/tests/parallel_orders.rs) with two slots,
independently approved intents and no provider hold. Pause the first creation after its debit, just
before the observer commits its response headers. While that worker is still live, let the other
creation acquire its own nonce and finish. Resume the first and verify two distinct creation IDs and
one debit per exchange. A missing settlement alone cannot distinguish a running worker from a lost
one. A store that serializes work can wait for the owner and recheck on completion. If ownership is
uncertain, follow the [crash rules](docs/design/10-recovery.md#102-crash-boundaries). A lease
timeout cannot establish that the issuer did nothing.

For the second case, use the [order fixture's manual clock](dev/certwright/tests/orders/peer.rs).
Return [HTTP 429](https://www.rfc-editor.org/rfc/rfc6585#section-4) with
[`Retry-After: 120`](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3) and a complete top-level
[`rateLimited` problem](https://www.rfc-editor.org/rfc/rfc8555#section-6.6) for the creation POST.
Assume no stronger hold. Advance the clock by five seconds between the header commit and body
processing. Measure elapsed time from receipt of the headers.

| Elapsed | Provider hold                                                                               | Original creation                                                                                         |
| ------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| 0 s     | Save `event.receipt().advice().earliest()` before acknowledging the headers.                | Keep the debit and the pending creation.                                                                  |
| 5 s     | Merge `ObservationKind::BodyLimit` for the same attempt. The remaining wait is 115 seconds. | Expect `FailureKind::RateLimited`, `Certainty::Unknown` and `CreationAction::InvestigateMissingLocation`. |
| 119 s   | A fresh directory read is deferred for one more second without a debit.                     | Retain the unresolved intent and its reservation.                                                         |
| 120 s   | A separately approved directory read can proceed and spends its own credit.                 | No second creation POST. The original outcome still needs reconciliation.                                 |

During settlement, `Settlement::may_have_lost_hold()` returns false for this complete, acknowledged
exchange. The effect remains unknown. Use
[`Failure::creation_action()`](dev/certwright/src/order/reference.rs) to choose the investigation.
On restart, recover the original [hold deadline](docs/design/04-transport.md#44-time-and-retries)
from the journal and recheck all applicable holds. Expiry of the timer never grants permission to
[repeat a creation](docs/design/10-recovery.md#103-reconciling-mutations).

## Fresh certificate requests

The [optional cross-check](dev/scripts/test_csr_interop.py) needs an OpenSSL CLI with
[ML-DSA](https://docs.openssl.org/4.1/man7/EVP_PKEY-ML-DSA/) support. Run from `dev/` with the
locked dependencies already available. This is separate from the mandatory fixed-input tests in
[the CSR suite](dev/certwright/tests/csr.rs). The client has no OpenSSL runtime dependency.

```sh
python3 -I -B scripts/test_csr_interop.py 1.99.0
python3 -I -B scripts/test_csr_interop.py 1.101.0 --lint
```

Each invocation generates 15 fresh PKCS #10 requests. It combines P-256, P-384 and ML-DSA-44, 65 and
87 with an ordinary DNS name, a wildcard and both names together. The
[CLI](https://docs.openssl.org/4.1/man1/openssl-req/) discards private key output and checks each
self-signature. A separate [Rust consumer](dev/scripts/csr_interop.rs) uses only the client with
`aws-lc-rs`. It checks the exact input DER, normalized DNS set, key algorithm, public-key DER and
SHA-256 digests against the corresponding public values and requires a different DNS set to fail.
All inputs are synthetic and local. The temporary project and generated inputs are removed on exit.

## Isolated DNS-01 issuance

The regular verifier runs the [cleanup tests](dev/scripts/pebble/test_cleanup.py) with a simulated
clock and Docker commands. They cover delayed container creation after a timeout, the additional
60-second observation limit and cleanup by exact label and full ID. Check that failed lookup,
removal and confirmation retain the label and identify the step, even when both a peer and the host
fail cleanup. These checks require no daemon.

Use the [local Pebble instructions](dev/scripts/pebble/README.md) with preloaded images and a pinned
source revision. The driver requires a local Docker Engine and an offline build environment. Keep
this opt-in run separate from CI. It uses no public service or external DNS. Require actual issuer
TXT lookups, an incorrect-answer rejection, a shared apex and wildcard owner, authorization reuse
and independent verification of every successful certificate with OpenSSL. In a separate order, let
the wildcard fail before either pending member is refreshed. Require three diagnostic reads of the
invalid order's members, one pending name and one distinct failed wildcard. The runner also checks
strict rejection of a fixture-specific media parameter before an explicit second read. Check the
original certificate before an unsigned ARI GET, match each replacement echo, verify the replacement
independently and check both issuer statuses after revoking the original. Never enable unconditional
authorization success.

## Independent MTC replay

The [driver checks](dev/scripts/mtc/test_run.py) use synthetic files and simulated commands. The
[optional replay](dev/scripts/mtc/README.md) needs a separately authenticated pair from one issuance
and its trusted input digest. Run it on a pinned revision with a prepared offline Cargo cache. It
uses the loopback client and mock, including restart after a delayed response and an exhausted
attempt budget. The driver has no issuer, trust store or proof verifier. See the
[independent experiment](docs/verification/phase-9.md) for proof checks, trust inputs and the
separate TLS credential selection exercise.

## Parser fuzzing

The [isolated harness](dev/fuzz/README.md) runs under AddressSanitizer. Follow its setup and run
commands separately from workspace verification. CI checks the dedicated lock and policy, builds all
targets and runs each for at least 60 seconds. Keep unsuccessful corpus entries local until a
minimized synthetic regression is available. The
[full gate](docs/design/15-testing.md#152-failure-injection) requires additional targets as their
parsers land and longer campaigns before release.

The unpublished harness enables `mtc` by default. Its [property target](dev/fuzz/src/properties.rs)
checks the binary framing and reconstructs every accepted range and opaque entry from public
accessors. The [extended PEM target](dev/fuzz/src/issuance/extended.rs) replays an explicitly
selected order and checks strict adjacency, original body bytes, properties and DER. Replay with
`--no-default-features` as well to exercise the conventional parsers without the extension.

The [order target](dev/fuzz/src/issuance/order.rs) exercises creation, authorization and
reconciliation over a synthetic in-memory exchange. Check active and diagnostic reads separately,
including the exact signed member after a change in list order and the absence of DNS material
during inspection. Compare validation categories against each decoded problem type. The
[chain target](dev/fuzz/src/issuance/chain.rs) checks PEM boundaries, ordered DER preservation and a
generated two-block response. It selects two explicit alternates, checks each source and verifies
that the exact original leaf survives. The [path target](dev/fuzz/src/issuance/path.rs) checks
ordinary v1 edges and a collection with two completed downloads. Compare the authenticated publisher
and fetch histories, immutable bodies and charges independently of the restored JSON. The
[replacement target](dev/fuzz/src/issuance/replacement.rs) checks the predecessor echo and both
saved forms of the order. Re-encode validated records, recompute their bindings and allow a separate
authenticated read after withdrawal. The [ARI target](dev/fuzz/src/ari.rs) compares the original
serial and key identifier bytes and checks renewal windows independently. No fuzzer verifies a trust
path.

The [CSR target](dev/fuzz/src/csr.rs) compares original request and public key bytes, exact DNS sets
and external digest inputs. Its generated requests exercise syntax only. Run the independent
[OpenSSL checks](dev/scripts/test_csr_interop.py) to verify fresh signed requests. For the open
identifier boundary, `openssl asn1parse -genstr OID:2.40.1 -noout -out oid.der` in a temporary
directory must produce `06 02 78 01`. The
[open value profile](docs/design/07-orders-dns01.md#open-values-in-a-request) explains why this
encoding is supported.

## Private reporting check

The [security policy](SECURITY.md) covers both packages. Run these checks outside CI and record the
date and outcome of each check separately, without names, private links or report contents.

1. Confirm public visibility of `dcl-group/certwright` before enabling
   [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository)
   for that repository and
   [read the setting back](https://docs.github.com/en/rest/repos/repos#check-if-private-vulnerability-reporting-is-enabled-for-a-repository).
   Expect `enabled: true`. A policy file alone cannot enable reporting.
2. **After activation**, check that the default branch contains `SECURITY.md` and
   [the private form](.github/VULNERABILITY_REPORT.yml). From a signed-in account without admin or
   security privileges, open **Security → Advisories → Report a vulnerability**. Verify the
   repository, synthetic-data warning and affected component field. These distinguish the intended
   form from GitHub's default. No submission is needed to check the form.
3. **Delivery check.** Verify that a designated maintainer has security notifications enabled.
   Coordinate an explicitly authorized delivery test with that maintainer. Use a harmless synthetic
   report labeled as a channel test. Confirm private receipt and close it privately. Never publish a
   test advisory or request a CVE for it. List supported versions in the policy. For 0.1.0 and 0.2.0
   the maintainer deferred the reporter and delivery checks until after publication. Enabling the
   channel alone does not demonstrate delivery.
