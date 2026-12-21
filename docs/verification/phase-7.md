# Phase 7 verification

## Scope

The [client](../../dev/certwright/README.md) can inspect a member after an order fails, classify an
issuer's validation problem, accept caller-prepared HTTPS roots and use either of two transport
types. These local checks extend the [phase 6 workflows](phase-6.md). The API remains provisional.
The caller still owns consent, account custody, authorization to send, recovery storage, quota
policy, DNS, trust decisions and scheduling.

## Measured revision

The measured implementation is `7c9d13c39ad9f74ab51ba7021fd430c070e0b74a`, tree
`97ff6b64f3d3d4208d47ab79168e51e0e44a745b`. Its 534 tracked files have a SHA-256 manifest digest of
`4eeaca82d25b3355817a3181012432856296b864aad38af561babb59e88690e7`. The original fifteen vector
files are unchanged. Reproduce the digest on a clean copy of this revision with LF line endings and
checkout filters disabled.

```sh
git ls-files -z | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
```

### Build matrix

Counts are per compiler. Rust 1.99.0 and 1.100.1 ran the same source tests on macOS arm64 and on
Debian x86-64 under local emulation. The comparison used both suite and case names. The remaining
columns cover independent macOS builds from extracted archives. Client-only selections do not build
a mock package.

| Selection                   | Source | Extracted client | Client consumer | Extracted mock |
| --------------------------- | -----: | ---------------: | --------------: | -------------: |
| Workspace defaults          |    645 |              389 |               1 |             13 |
| Workspace without defaults  |    645 |              389 |               1 |             13 |
| Client with AWS-LC only     |    620 |              400 |               2 |              — |
| Client with HTTPS           |   1095 |              425 |               3 |              — |
| Workspace with all features |   1144 |              425 |               3 |             13 |

The full workspace ran 1,105 tests and 39 doctests. A separate run enabled the three
[unified JSON features](../../TESTING.md#what-the-verification-script-checks). It covered 446 cases
without the bundled connector and 469 in the HTTPS suites, for 915 in total. The macOS verifier
recorded 7,646 Rust test executions per compiler across the repeated selections, packages and
consumers. A separate Rust 1.99.0 run with a fresh offline resolution reproduced the checked-in
lockfile and the test inventory.

Rust 1.100.1 passed formatting, strict Clippy and rustdoc with warnings denied. The workflow checks
and [vectors](../vectors/check.mjs) also passed. The verifier ran 19 Cargo guard tests and 13
[simulated fixture cleanup tests](../../dev/scripts/pebble/test_cleanup.py) separately. On Linux,
only loopback was available. Each compiler repeated 576 integration cases and 83 signed operation
cases three times. Both the IPv4 and IPv6 controls passed.

The optimized macOS workspace matched all 1,144 source cases by name. Each compiler repeated 697
selected cases with one, four and twelve test threads. Each of 40 selected cases also ran in 128
separate processes, for 5,120 further test executions per compiler. These schedules are samples. See
[reproduction](#reproduction-and-limits).

### Package checks

Both Cargo versions produced identical unpublished archives from the measured revision. The archives
include Git metadata. A later commit changes that metadata even if the packaged source is unchanged.

| Local archive                 | Entries | SHA-256                                                            |
| ----------------------------- | ------: | ------------------------------------------------------------------ |
| `certwright-0.1.0.crate`      |     220 | `ca8e3a708391358eb3f905907979a6252b8c0abe748de59ef840658e796a0074` |
| `certwright-mock-0.1.0.crate` |      17 | `c17ac2922533e9ba3bdabd4e26e71a80d63813358959bb8be666b96dc07ef636` |

The [verifier](../../dev/scripts/verify.py) ran 36 integration tests against the extracted mock. A
separate application used the extracted client and a test-only dependency on the extracted mock. Its
thirteen suites ran 469 tests. The same suites ran under the unified JSON selection. The verifier
required 312 distinct runnable names, including handshake cancellation and member selection. It
rejected duplicate requirements and excluded ignored tests. The
[loopback peer](../../dev/certwright/tests/https.rs) checked the client version in `User-Agent`.

Each compiler ran 14 examples or external copies. The
[compile contract](../../dev/scripts/test_consumer_contract.py) accepted the positive consumer,
checked 28 futures for `Send` and rejected 581 invalid programs for the expected reasons. The
[provider consumer](../../dev/scripts/provider_consumer.rs) exercised account and order workflows in
memory. The [signed peer](../../dev/scripts/test_signed_peer.py) ran 8 loopback tests and 2
fixed-input tests. The [independent recipient](../../dev/scripts/jws_reference.mjs) checked the
original envelope rules. The [CSR consumer](../../dev/scripts/test_csr_interop.py) checked 15 fresh
requests per compiler with `OpenSSL 4.1.1 1 Dec 2026`.

### Dependencies

The main workspace retained the [previous target and feature counts](phase-4.md#package-identity).
On both compilers the graphs agreed on 128 registry checksums and every active feature edge. Each
active crate had one version per selection. The minimal client still excludes the bundled provider
and transport. The HTTPS constructor accepts an explicit compatible rustls 0.23 store without a
dependency on a particular root catalog. A separate consumer passed a store with all 112 anchors
from webpki-roots 1.0.12. The consumer confirmed that the connector accepted that store and rejected
an empty one without resolving a host.

Both workspace lockfiles regenerated byte for byte from the offline cache on both compilers. The
locked and regenerated checks passed with cargo-deny 0.20.2 and advisory database
`5b2b7853b76ff541d8c5af72de0f8b919abed179`. The two workspaces together resolved 131 distinct
registry archives. The local comparison checked 8,248 files, 233 license and notice files and 34
direct declarations. The [notice limitations](phase-4.md#dependency-and-notice-checks) remain. This
is a local snapshot of the available registry and advisory data.

The [optional JSON experiment](../../TESTING.md#dependency-license-checks) enabled `preserve_order`
in a disposable copy. It added four packages. The shared policy accepted the Zlib declaration of
foldhash 0.2.0. Both compilers passed the same 915 cases as the normal unified JSON run. The
workspace manifests do not enable this extra feature.

### Parser campaigns

The [offline harness](../../dev/fuzz/README.md) ran 109 deterministic checks on each compiler. The
[authorization checks](../../dev/fuzz/src/issuance/order/authorization.rs) compare decoded fields,
selection, retained evidence, wildcard identity and problem categories. The macOS arm64 run used
cargo-fuzz 0.13.2, nightly-2026-12-17, AddressSanitizer, seed 19012 and 180 seconds requested per
target. It recorded 1,938,957 executions.

| Target        | Executions | Seconds | Peak RSS (MiB) | Initial corpus SHA-256                                             |
| ------------- | ---------: | ------: | -------------: | ------------------------------------------------------------------ |
| `account`     |     63,048 |     184 |            151 | `07aa002ca390e38ce2bf8b00fbe9b714d63e823f724b7dd8079e5ff7f767b378` |
| `ari`         |    110,271 |     188 |            154 | `afb1b8c466d98e77a19b5dec3271a14db366836ce948374adb87274b256b6d56` |
| `chain`       |     20,758 |     181 |            147 | `8e58faf8a75a0612861a9b7659735be7440ed1421cbe089036e3496fd13f9469` |
| `csr`         |    355,742 |     181 |            165 | `84b49e2280e6ee43e07ba100e33205ba746b552499a194f86889411483b6546f` |
| `framing`     |    327,951 |     181 |            148 | `50712af5411f8b022fdb32c1bd7317ec8e16c07cad6201ec52f4023094ce6f99` |
| `json`        |    194,818 |     181 |            182 | `abec15925a61cde1d5fd9a9775ee64e23a8a008b464619be220b8a059c9885e4` |
| `link`        |     80,758 |     182 |            142 | `ebb60acb06e6edf9e52248531a908cbd3b2fd7dc5f576a201885781c18240e09` |
| `order`       |     17,481 |     184 |            159 | `9fff50c74385cfd795fb062d34a12368a3d5093d2c50f7756ea82fb9d09665fb` |
| `path`        |     30,758 |     181 |            154 | `974ced904661ad60e75178a37e9121a06e7cc671df4c4435881b87bb890f108b` |
| `replacement` |     24,757 |     181 |            157 | `3041d53dd12b7c82228ee7c6c51cf27736199b65d7c61f86e03d039d0eb21f29` |
| `retry`       |    318,245 |     181 |            125 | `7581d91c570fef3cc4f8eb3151020cc5ccd57f7f43b5bb1fefaf866022ac9c31` |
| `url`         |    394,370 |     181 |            153 | `4ba0b4ee150234ca34ef6420dd539fd24aa80cbbefa91c19ef5eb2135176ac53` |

These finite runs cover the specified inputs and build. They do not qualify extended formats or
replace release testing.

## Public workflows

### Diagnosing an invalid order

The [order tests](../../dev/certwright/tests/orders/dns/inspection.rs) start with both the apex and
wildcard pending. Once the order becomes invalid, the caller uses `Client::inspect_authorization`
with the original confirmed account and a member from the latest order snapshot. The observer admits
each signed read separately under `Issuance::InspectAuthorization`. The order can be past its expiry
if the operation deadline still permits a read. A changed identity, conflicting `Location` or
foreign account cannot supply failure evidence for another name.

In the mixed result, the scripted peer returns a valid apex and an invalid wildcard. Reading the
wildcard again costs another HTTP credit. The caller still counts one failed name using the checked
status, wildcard and challenge evidence. An earlier processing error, CAA refusal, expired
authorization or missing response alone cannot establish a failed DNS validation. The
[problem type](../../dev/certwright/src/protocol/problem.rs) uses the exact decoded string and does
not infer a cause from remote prose. The enclosing status and caller policy determine whether to
count a failure.

[Selection checks](../../dev/certwright/tests/orders/dns/selection.rs) cover a missing choice,
multiple DNS-01 entries and a URL shared with a different type. A refused active read of a complete
matching representation retains the checked name and any shorter deadline. Ambiguous evidence cannot
authorize a challenge. A fresh active read that validates a unique choice can resolve the
suspension. A denied challenge route cannot lift it or extend the deadline. The
[separate sibling case](../../dev/certwright/tests/orders/dns/eligibility.rs) requires a new
approval when a refusal shortens the window. A later omitted expiry cannot erase the earlier cutoff.
A proven terminal failure remains binding. The
[overlap checks](../../dev/certwright/tests/parallel_orders/authorization.rs) also apply those rules
to a delayed diagnostic reply.

[Overlapping orders](../../dev/certwright/tests/parallel_orders/membership.rs) may learn a shared
member's name only after approving a different challenge. The tests cover a compatible name and a
wildcard outside the second order's requested set, including a change during the dispatch callback.
At admission, a newer refresh takes precedence over an older inspection. A
[direct challenge read](../../dev/certwright/tests/order_concurrency/sibling.rs) still honors the
selected member's retained expiry, including during nonce acquisition.

The [delayed settlement cases](../../dev/certwright/tests/order_concurrency/windows.rs) hold an
journal commit for an earlier read until after an independent refresh. They cover a shorter deadline
and an unresolved state. The signed challenge read, acknowledgment and finalization each stop if the
journal withdraws permission. The same holds for nonce HEAD and fallback GET. A completed HEAD keeps
its own debit. If a restriction arrives after debit but before handoff, the charge remains and the
adapter receives no request. A compatible shared deadline and an expired unrelated sibling both
leave the selected read available. When a
[nonce waits for admission](../../dev/certwright/tests/order_concurrency/authorization.rs), a newer
order revision or a new inspection of the same member prevents even a permit. The original signed
attempt remains unsent, and a fresh inspection succeeds.

A suspension recorded only in the journal can stop the affected authorization read or its nonce
after debit. DNS material and propagation approvals held for a sibling stay withdrawn after a
shorter deadline or suspension, even when a later refresh restores the original window. The tests
retain a compatible decision, verify that a fresh one can proceed after a restriction, and count the
actual peer requests separately from the journal debits.

The [independent clock cases](../../dev/certwright/tests/orders/dns/handoff.rs) advance UTC with
monotonic time fixed. The challenge read, acknowledgment, finalization, nonce HEAD and fallback GET
can proceed with one second left. A ready order that omits an earlier expiry still limits admission
and dispatch of an authorization read, finalization and their nonce requests. A longer-lived
authorization cannot extend that grant. A GET refused in the debit transaction leaves only the
completed HEAD charged. A valid CSR can still be submitted in the final eligible second. At exact
expiry after the debit, the charge remains and the adapter receives no request. When UTC reaches the
same expiry during local resolution, the peer still sees no connection. A mutation already handed to
the adapter stays uncertain, including its finalization reservation.

[Revision changes](../../dev/certwright/tests/order_concurrency/authorization.rs) before dispatch
stop the signed read or its nonce child. After dispatch, withdrawal prevents handoff and retains the
debit. No diagnostic observation reopens its invalid order.

### Transport and application choices

The [signature sketch](../design/api-contract.rs) omits constructors. The
[consumer compile checks](../../dev/scripts/test_consumer_contract.py) use the public
`EitherTransport` and `EitherBody` types. The [HTTPS tests](../../dev/certwright/tests/https.rs)
call `HttpsTransport::with_root_store` with a rustls 0.23 store.

- [Prepared roots](../../dev/certwright/tests/https.rs) preserve name constraints. An empty store
  fails construction. Unusable key material, an unrelated issuer and a mismatched name prevent HTTP
  traffic. [Rotation](../../dev/certwright/tests/trust_rotation.rs) requires the caller to fence an
  old generation even when returning to the same trust set.
- [Connection cases](../../dev/certwright/tests/https/connection.rs) distinguish a local ACME
  certificate rejection from a resolver's own certificate failure, a refused TCP connection, an
  interrupted handshake and a deadline. When the bundled connector rejects the ACME peer's
  certificate or name, the client reports `FailureKind::TlsCertificate`. An issuer's TLS problem
  during identifier validation has a separate category, `ValidationProblemKind::Tls`.
  [Registration cases](../../dev/certwright/tests/https/registration.rs) check both root inputs on
  TLS 1.2 and 1.3. Rejection on the nonce leaves registration unsent. Rejection on the registration
  itself retains the unresolved reservation and blocks another write.
- [Transport selection](../../dev/certwright/tests/exchange/either.rs) preserves preflight, framing,
  ownership of the suspended body, header acknowledgment and the narrowed read limit. Cancellation,
  refusal or failure cannot switch branches. Selective boxing is an application decision. Future
  sizes depend on the concrete types, target and compiler.
- The [account example](../../dev/certwright/examples/account/main.rs) keeps a request to clear the
  last contact unresolved after two omitted contact fields. A generic registration refusal followed
  by an original-key lookup miss leaves enrollment pending. Neither outcome authorizes a second
  mutation.

## Worker loss

The [diagnostic recovery case](../../dev/certwright/tests/order_recovery.rs) uses four workers per
TLS version. The first stops after the trigger response headers. The next stops during
acknowledgment of the inspection headers. The third stops after the journal commits the inspection
result. A fourth worker reconciles the order and reads the member again. The surviving supervisor
records 21 HTTP debits, two effects, two unsettled exchanges and one distinct failed name. No second
trigger, finalization or certificate follows.

For the [order recovery suite](../../dev/certwright/tests/order_recovery.rs) alone, a separate local
copy added counters to the test supervisor and its child process joins. Both compilers produced the
same totals. On each compiler, TLS 1.2 and 1.3 each ran 33 scripts. Combined, they started 206
workers, including 80 forced stops. The peer received 878 requests and recorded 112 effects. The
observer retained 880 HTTP debits. A committed dispatch can precede transport handoff.

The supervisor, local peer and keys outlive each worker. The checks do not cover the loss of that
supervisor, a shared production database, whole-host recovery or distributed fencing.

## Local issuance and renewal

The [isolated harness](../../dev/scripts/pebble/README.md) used local Pebble v2.10.3 at
`5caaab384f267491d407b1ecaf2286cb69078fc4` with three strict instances, a private DNS fixture and
separate histories for both compilers. Only loopback was available. No live credentials, public DNS
or external CA participated.

In the [order-first case](../../dev/scripts/pebble/diagnosis.rs), the client observed two pending
names. It published and approved only the wildcard TXT value. After the answer changed, it
acknowledged only that challenge. It waited for the order to become invalid before refreshing either
member. The fixture cleared the TXT owner. Three separately charged reads of the two members
identified one failed wildcard and one pending sibling. The failed challenge carried
`ValidationProblemKind::Unauthorized`. The client sent no additional trigger or CSR for that order.

| Rust    | Settled exchanges | Triggers | Primary downloads | Issuer TXT queries | Diagnostic reads | Distinct failed names in the order-first case | Checked replacement echoes |
| ------- | ----------------: | -------: | ----------------: | -----------------: | ---------------: | --------------------------------------------: | -------------------------: |
| 1.99.0  |                70 |        7 |                 5 |                 21 |                3 |                                             1 |                          4 |
| 1.100.1 |                70 |        7 |                 5 |                 21 |                3 |                                             1 |                          4 |

The [independent check](../../dev/scripts/pebble/proof.py) verified five CSR signatures, distinct
keys, six SAN entries, ordered DER, validity, server purpose and the chains to the corresponding
management roots. An unrelated key, incomplete SAN set, reversed DER and another issuer's root
failed as expected. Ordinary handling rejected the additional media parameter. The explicit
[fixture policy](../design/16-decisions.md#1614-isolating-the-local-certificate-media-exception)
allowed the separate fixture download.

The renewal flow required an unsigned ARI GET, one replacement POST, at least four checked echoes
and one separate revocation POST. The harness removed its disposable containers on each compiler.
These observations apply to that build and setup.

## Reproduction and limits

Use [the local checks](../../TESTING.md#local-checks-and-ci),
[the parser harness](../../dev/fuzz/README.md),
[the isolated issuer instructions](../../dev/scripts/pebble/README.md) and
[the phase 6 optimized commands](phase-6.md#reproduction-and-limits) at the measured revision. The
optimized loop used the same eighteen exact cases as phase 6 plus the following cases. Run each case
in 128 independent processes per compiler on macOS. The last column gives the configured minimum
interval between starts of the same case in seconds.

<details>
<summary>Additional cases and requested intervals on macOS</summary>

| Test target         | Exact name                                                                                        | Seconds |
| ------------------- | ------------------------------------------------------------------------------------------------- | ------: |
| `exchange`          | `either::hard_drop_releases_the_suspended_owner_at_each_wait_and_preserves_the_debit`             |    0.30 |
| `https`             | `cancellation::canceling_a_pending_handshake_preserves_the_debit`                                 |    0.30 |
| `https`             | `connection::a_dropped_handshake_is_a_transport_failure`                                          |    0.30 |
| `https`             | `prepared_anchors_retain_their_name_constraints`                                                  |    0.30 |
| `order_concurrency` | `authorization::a_nonce_grant_requires_the_current_order_and_inspection`                          |    0.50 |
| `order_concurrency` | `authorization::diagnostic_debit_follows_the_live_revision_on_parent_and_nonce_child`             |    0.50 |
| `order_concurrency` | `sibling::a_late_member_expiry_withdraws_a_direct_read_before_handoff`                            |    0.50 |
| `order_concurrency` | `windows::a_delayed_settlement_also_retires_unsubmitted_sibling_approvals`                        |    0.50 |
| `order_concurrency` | `windows::a_delayed_settlement_caps_a_direct_read_and_its_nonce`                                  |    2.50 |
| `order_concurrency` | `windows::a_delayed_suspension_retires_a_recorded_member_read_and_its_nonce`                      |    0.50 |
| `orders`            | `dns::eligibility::a_denied_pending_route_tightens_the_window_for_an_independent_sibling`         |    0.30 |
| `orders`            | `dns::handoff::a_utc_step_after_debit_limits_member_work_and_its_nonce`                           |    2.00 |
| `orders`            | `dns::handoff::a_utc_step_during_resolution_keeps_the_handoff_evidence`                           |    1.00 |
| `orders`            | `dns::inspection::an_interrupted_inspection_preserves_the_debit_without_reading_the_body`         |    0.30 |
| `orders`            | `dns::selection::a_denied_challenge_route_cannot_lift_a_suspension_or_extend_its_deadline`        |    0.30 |
| `orders`            | `dns::selection::an_unusable_choice_preserves_the_shared_deadline_after_a_refresh_without_expiry` |    0.30 |
| `parallel_orders`   | `authorization::a_delayed_ambiguous_inspection_requires_an_independent_refresh`                   |    0.30 |
| `parallel_orders`   | `authorization::a_delayed_inspection_restricts_a_shared_member_without_restoring_its_parent`      |    0.30 |
| `parallel_orders`   | `authorization::a_superseded_inspection_cannot_replace_a_newer_refresh_at_admission`              |    0.30 |
| `parallel_orders`   | `membership::the_nonce_observes_an_earlier_inspection_settled_after_a_refresh`                    |    0.30 |
| `parallel_orders`   | `membership::the_shared_member_must_still_match_at_the_trigger_debit`                             |    0.30 |
| `parallel_orders`   | `membership::the_shared_member_must_still_match_at_trigger_admission`                             |    0.30 |

</details>

The API remains under development. The caller must enforce current permissions and reconcile
uncertain writes across processes. Local tests do not establish production trust, a storage
migration, external issuer behavior, hosted CI results, extended certificate support or release
readiness. The [open points](../design/17-open-points.md) remain in force.
