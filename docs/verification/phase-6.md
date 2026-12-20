# Phase 6 verification

## Scope

The [client](../../dev/certwright/README.md) supports ordinary alternate chains, ACME Renewal
Information (ARI), explicit replacement and revocation by the issuing account. A caller supplies the
verified prior issuance, trust policy, scheduler and recovery store. A download by itself never
authorizes installation, renewal or revocation.

These checks extend the [phase 5 results](phase-5.md) with parallel orders, recovery across actual
worker exits and the three [offline workflows](../../README.md#try-three-offline-workflows). The
public API remains provisional. This is local development evidence. No external CA, real account or
public DNS participated.

## Implementation measurements

The measured source is `64d6777f3321b84ddb02d709e38685088275d93c`, tree
`9510a6f9996d95d200b3145c497ec26853b8d29c`. Its 524 tracked files have a manifest with SHA-256
`212e741eed8ab1f6d68760023485943599832a0f5d0738db080fb0f1819b42f0`. The original fifteen vector
files are unchanged. To reproduce the manifest digest, start in a clean checkout of that revision,
use LF line endings and disable checkout filters.

```sh
git ls-files -z | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
```

### Build matrix

Counts are per compiler. Rust 1.99.0 and 1.100.1 produced the same test inventory. The source checks
matched by suite and test name between macOS arm64 and Debian x86-64 under local emulation. The last
three columns use separate macOS builds of the extracted archives. Client-only feature selections
have no matching mock row.

| Selection                   | Source | Extracted client | Client consumer | Extracted mock |
| --------------------------- | -----: | ---------------: | --------------: | -------------: |
| Workspace defaults          |    633 |              385 |               1 |             13 |
| Workspace without defaults  |    633 |              385 |               1 |             13 |
| Client with AWS-LC only     |    608 |              396 |               2 |              — |
| Client with HTTPS           |   1033 |              419 |               3 |              — |
| Workspace with all features |   1082 |              419 |               3 |             13 |

The all-feature workspace ran 1,046 tests and 36 doctests. A separate selection of 812 tests
exercised unified JSON dependency features. Across all feature selections and package checks,
including repeated cases, the macOS verifier recorded 7,258 Rust test executions per compiler. A
fresh offline resolution on Rust 1.99.0 reproduced the checked-in lockfile and test inventory. The
pinned formatter, strict Clippy and rustdoc checks passed. The verifier also ran thirteen
[fixture cleanup tests](../../dev/scripts/pebble/test_cleanup.py) with simulated time and simulated
Docker commands. The tests cover delayed creation and failures while closing several containers.
They require no daemon and count separately from the Rust tests.

On Linux, each compiler ran 521 integration tests and 82 signed operation tests three additional
times. Only loopback was available. Both IPv4 and IPv6 controls passed and no DNS resolver was
configured. The Linux checks covered the source workspace. The archive builds and the separate
Node.js comparison ran on macOS.

The optimized macOS workspace matched all 1,082 checks by name. Each compiler repeated 641 selected
tests at one, four and twelve test threads. Each of eighteen concurrency cases ran in 128 separate
processes, for 2,304 additional runs per compiler. They cover trust rotation, approval withdrawal,
overlapping orders, delayed dispatch, path reconstruction, held reservations and the
[phase 5 races](phase-5.md#public-issuance-checks). Each compiler ran 5,309 optimized checks in
total. Other schedules remain possible.

### Package checks

Both Cargo versions produced identical archive bytes for the measured commit. Each archive embeds
the source revision. A later documentation commit changes that field.

| Local archive                 | Entries | SHA-256                                                            |
| ----------------------------- | ------: | ------------------------------------------------------------------ |
| `certwright-0.1.0.crate`      |     219 | `57259ef1dacefaef014b16bd88db92fa500e00b3b5de18e794e2f7743a98e411` |
| `certwright-mock-0.1.0.crate` |      17 | `e04ce94aa5c4b01c187015bdfc6a4a2109bf6008ee21857420fc03c190d877a7` |

The [verifier](../../dev/scripts/verify.py) ran the 36 mock integration tests against the extracted
server and 368 tests against both extracted packages together. It required 254 named tests,
excluding ignored cases before comparing the inventory. Integration tests stay outside the archives.
Each compiler ran the directory example or its external copy ten times and the account, minimal,
scheduler and restart examples once each.

The [compile contract](../../dev/scripts/test_consumer_contract.py) accepted the positive consumer,
checked 26 Send futures and rejected 562 invalid programs for the expected reasons. The
[provider application](../../dev/scripts/provider_consumer.rs) exercised account management,
issuance and investigation with 19 in-memory exchanges. The
[signed peer](../../dev/scripts/test_signed_peer.py) ran eight TLS tests and two fixed-input tests.
The [Node.js recipient](../../dev/scripts/jws_reference.mjs) checked 386 fresh envelopes per
compiler. The [OpenSSL comparison](../../dev/scripts/test_csr_interop.py) verified 15 fresh CSRs per
compiler with OpenSSL 4.1.1.

### Dependencies

Both compilers agreed on all 128 main registry checksums, active versions and feature edges. The
[phase 4 graph counts](phase-4.md#package-identity) remain unchanged. The minimal graph excluded the
bundled provider and transport. Each active crate had one version per selection. No active graph
included `ring`. Target resolution alone gives no execution evidence.

The main and fuzz workspaces resolved 131 distinct registry archives in total. The local comparison
covered their 8,248 regular files, 233 license and notice files and 34 direct dependency
declarations. Both lockfiles regenerated byte for byte from the offline cache. All eight locked and
regenerated policy checks passed with cargo-deny 0.20.2 and advisory database
`5b2b7853b76ff541d8c5af72de0f8b919abed179`. This is a snapshot of the available cache and database.
The [notice limitations](phase-4.md#dependency-and-notice-checks) still apply.

An optional downstream experiment enabled `serde_json/preserve_order` alongside the three
[JSON features in CI](../../TESTING.md#local-checks-and-ci). Both compilers passed the same 812
tests. This change added four registry packages. On both compilers the unchanged license policy
rejected the `Zlib` declaration of `foldhash 0.2.0`. The extra selection is outside the package and
policy results above.

### Parser campaigns

The [offline harness](../../dev/fuzz/README.md) passed 107 deterministic checks on each compiler. On
macOS arm64, cargo-fuzz 0.13.2 and nightly-2026-12-17 ran twelve AddressSanitizer campaigns with
seed 19012 and 180 seconds requested per target. The runner set a two-second per-input timeout and a
1,024 MiB process limit. The run recorded 4,829,825 executions.

| Target      | Executions | Time (s) | Peak RSS (MiB) | Initial corpus SHA-256                                             |
| ----------- | ---------: | -------: | -------------: | ------------------------------------------------------------------ |
| ari         |    201,722 |      181 |            161 | `afb1b8c466d98e77a19b5dec3271a14db366836ce948374adb87274b256b6d56` |
| replacement |     42,859 |      181 |            158 | `3041d53dd12b7c82228ee7c6c51cf27736199b65d7c61f86e03d039d0eb21f29` |
| path        |     69,299 |      181 |            159 | `974ced904661ad60e75178a37e9121a06e7cc671df4c4435881b87bb890f108b` |
| chain       |     29,239 |      181 |            149 | `8e58faf8a75a0612861a9b7659735be7440ed1421cbe089036e3496fd13f9469` |
| order       |     44,616 |      181 |            157 | `9fff50c74385cfd795fb062d34a12368a3d5093d2c50f7756ea82fb9d09665fb` |
| csr         |  1,022,588 |      181 |            167 | `84b49e2280e6ee43e07ba100e33205ba746b552499a194f86889411483b6546f` |
| account     |    109,224 |      181 |            155 | `07aa002ca390e38ce2bf8b00fbe9b714d63e823f724b7dd8079e5ff7f767b378` |
| url         |    646,540 |      181 |            153 | `4ba0b4ee150234ca34ef6420dd539fd24aa80cbbefa91c19ef5eb2135176ac53` |
| json        |    452,025 |      181 |            180 | `abec15925a61cde1d5fd9a9775ee64e23a8a008b464619be220b8a059c9885e4` |
| link        |    328,090 |      182 |            145 | `ebb60acb06e6edf9e52248531a908cbd3b2fd7dc5f576a201885781c18240e09` |
| retry       |    997,096 |      181 |            128 | `7581d91c570fef3cc4f8eb3151020cc5ccd57f7f43b5bb1fefaf866022ac9c31` |
| framing     |    886,527 |      181 |            146 | `50712af5411f8b022fdb32c1bd7317ec8e16c07cad6201ec52f4023094ce6f99` |

These campaigns sample parser behavior, allocation bounds and selected invariants. Longer
pre-release runs and extended certificate formats remain open.

## Public workflows

- [Alternate downloads](../../dev/certwright/tests/orders/alternates.rs) use a separate approval and
  an explicit visit for each destination. A shared destination preserves its incoming links. A
  different leaf, unusable links, cycles, a failed visit or exhaustion cannot replace the primary.
  The [ledger](../../dev/certwright/tests/orders/alternates/ledger.rs) retains an outstanding visit
  and its charge during overlapping operations.
- [Path recovery](../../dev/certwright/tests/orders/alternates/recovery.rs) checks the original
  graph, completed representations and byte reservations. Each stored visit must match an attempt,
  and each relevant attempt must appear in the collection history. The
  [largest graph test](../../dev/certwright/tests/orders/alternates/recovery/limits.rs) accepts 512
  directed edges and rejects a 513th. The
  [continuation tests](../../dev/certwright/tests/orders/alternates/recovery/continuation.rs)
  withdraw a selection if the nonce endpoint changes during reconstruction.
- [ARI identifiers](../../dev/certwright/tests/ari_identifier.rs) preserve the issuer key identifier
  and serial content, including a required leading sign byte. The
  [issuer cases](../../dev/certwright/tests/ari_identifier/issuer.rs) check every name, including a
  malformed second name in an extension without a key. The
  [unsigned GET](../../dev/certwright/tests/orders/renewal.rs) uses the exact path and contributes
  no nonce. A valid window survives missing or unusable polling advice. A successful poll imposes no
  provider-wide hold. Expiry and withdrawal stop the request, including after a delayed debit.
- [Replacement tests](../../dev/certwright/tests/orders/renewal/replace.rs) compare the original
  issuer, exact identifier overlap and every echo through finalization and recovery. A covered
  hostname cannot substitute for a wildcard. If a success response omits the echo, the caller must
  authorize a separate read of the saved order. Even a complete refusal requires a new application
  decision before an ordinary order.
- [Revocation](../../dev/certwright/tests/revocation.rs) checks the original DER, issuer account,
  reason and authorization. A retired account needs a separate restricted refresh. Terminal success
  requires a complete HTTP 200 response with an empty body. A settled top-level HTTP 400
  `alreadyRevoked` refusal requires a separate rejection acknowledgment. A lost acknowledgment
  cannot trigger an automatic resubmission.
- [Parallel orders](../../dev/certwright/tests/parallel_orders.rs) retain separate submission
  ownership, nonces and state when one order succeeds and the other loses its response.
  [Root rotation](../../dev/certwright/tests/trust_rotation.rs) rejects empty roots, a different
  issuer and crossed provider scopes. Returning to an earlier root set cannot revive an old permit
  or nonce. Withdrawal after dispatch preserves the debit.

## Worker loss

The [packaged example](../../dev/certwright/examples/restart/main.rs) starts five workers in
sequence. The first stops after primary headers. The next completes that download and a third
restores it locally. A fourth worker makes a separately selected visit. The fifth restores both
representations locally. The supervisor checks one primary, one alternate, 15 dispatches, 14
settlements and nine signatures. It starts with one known issuance and creates no order.

The [TLS recovery tests](../../dev/certwright/tests/restart.rs) run the same application against the
independent mock. The [replacement suite](../../dev/certwright/tests/replacement_recovery.rs) uses
the same storage service and a separate worker. A disposable copy added counters at child startup,
exit, journal comparison and peer shutdown. Each forced exit reported signal 9. The table gives
**one TLS version on one compiler**. Both TLS 1.2 and TLS 1.3 ran every script on each compiler.
Each script starts one worker at a time. The Signed column counts signatures. The POSTs column
counts signed requests received by the peer. The table excludes the separate two-worker check below.

| Worker checks                             | Scripts | Children | Stops | Canceled | Requests | Admitted | Debits | Settled | Signed | POSTs | Effects |
| ----------------------------------------- | ------: | -------: | ----: | -------: | -------: | -------: | -----: | ------: | -----: | ----: | ------: |
| Primary and local checks                  |      10 |       37 |    15 |        1 |      112 |      114 |    114 |     103 |     68 |    66 |       1 |
| Ordinary alternates and caller acceptance |      10 |       58 |     8 |        1 |      136 |      137 |    137 |     136 |     81 |    80 |       1 |
| Recovery delays                           |       8 |       25 |     5 |        0 |       73 |       73 |     73 |      68 |     43 |    43 |       2 |
| Issuing-account revocation                |      18 |       58 |    14 |        2 |      172 |      178 |    176 |     168 |     98 |    92 |      10 |
| Account and order history                 |      18 |       51 |    11 |        0 |      145 |      145 |    145 |     143 |     73 |    73 |       2 |
| Replacement and reconciliation            |      31 |      120 |    32 |        0 |      353 |      353 |    353 |     339 |    163 |   163 |      28 |
| Per TLS version                           |      95 |      349 |    85 |        4 |      991 |     1000 |    998 |     957 |    526 |   517 |      44 |

Across these 95 scripts on both TLS versions, each compiler ran 698 child processes, including 170
forced stops and eight cooperative cancellations. The peer recorded 1,982 requests and 88 effects.
Fourteen of 1,996 debits had no matching request because the worker stopped after recording dispatch
and before handoff. Four more signed attempts ended before a debit. The scripts recorded 1,914
settlements. The application cannot treat a missing settlement as a definite refusal.

The [journal](../../dev/certwright/examples/restart/service/vault.rs) uses a private temporary file
and an authenticated boundary held by the supervisor. In the download scripts, each TLS version
accounted for 1,490,944 reserved bytes across all jobs and forfeited 278,528 bytes when final usage
was uncertain. Actual delivered lengths vary with the generated certificates. A worker stopped on
either side of the [acceptance write](../../dev/certwright/tests/restart/alternates.rs) can restore
only a complete revision. A later alternate preserves that independent decision. A revocation still
needs its own approval.

[Recovery floors](../../dev/certwright/tests/restart/holds.rs) preserve the original deadline of an
observed hold and delay recovery if a hold might have been lost. The
[revocation worker](../../dev/certwright/tests/restart/revocation.rs) distinguishes proven
non-delivery, an unresolved write and a settled terminal response for both active and retired
accounts.

For replacement and ordinary orders, a validated and saved HTTP 201 `Location` allows a separately
approved read. The first checked order binds the authorization set and finalize URL when its
settlement commits. A later read that confirms a change blocks the original creation, even if the
worker loses the acknowledgment of that restriction.

- A replacement requires the original `replaces` echo. A worker can publish a complete, checked
  response directly. If it loses the body or receives no echo, only the provisional binding
  survives. The next approved read can supply the first verified fields.
- After a saved refusal, the application can authorize a separate ordinary order. An incomplete
  refusal or missing reply leaves the replacement unresolved. The ordinary order has its own
  creation attempt and rejects a replacement echo. Three interruptions per TLS version cover the
  ordinary header commit and both sides of settlement. A lost ordinary response defers reads for 60
  seconds from recovery. A later account hold has its own deadline.

The [account and order checks](../../dev/certwright/tests/restart/restrictions.rs) preserve
conflicting account locations and terminal statuses before worker acknowledgment. An unknown account
status requires a fresh confirmation. A changed finalize target or a settled invalid order stops the
download even if the worker exited before publishing the order snapshot. The matching control makes
a separate read and obtains the certificate once.

### Two simultaneous workers

A [separate check](../../dev/certwright/tests/restart/bounds.rs) uses one supervisor and two
processes that each request the last MiB of an 8 MiB download budget. Seven synthetic failed visits
and an actual primary account for the first 7 MiB. Both workers wait for the supervisor to commit
their reservations. It grants 768 KiB and 256 KiB. After the peer sends 32 bytes and the first
worker waits for the rest, the supervisor stops that worker and reopens the journal.

The interrupted worker loses its full reservation. The survivor pays only for the body it received.
Reopening the file twice and repeating the settlement leaves both the charge and the primary
unchanged. The byte refund cannot restore any of the ten allowed download attempts. The final
request for admission stops before a signature or connection.

For each compiler and TLS version, the peer saw 11 requests on 11 connections with seven signatures
and no state change at the issuer. Eight requests were for setup and three were downloads. The
supervisor recorded 11 debits and ten settlements. The byte counts below vary with the generated
chain. In each row the total charge plus the refund equals 8,388,608 bytes.

| Rust and TLS     | Survivor body (bytes) | Total charged (bytes) | Refunded (bytes) |
| ---------------- | --------------------: | --------------------: | ---------------: |
| 1.99.0, TLS 1.2  |                   540 |             8,127,004 |          261,604 |
| 1.99.0, TLS 1.3  |                   544 |             8,127,008 |          261,600 |
| 1.100.1, TLS 1.2 |                   540 |             8,127,004 |          261,604 |
| 1.100.1, TLS 1.3 |                   540 |             8,127,004 |          261,604 |

### Earlier order checks

The earlier [order worker suite](phase-5.md#worker-loss) ran separately. Each compiler repeated its
64 scripts across both TLS versions with 198 children, 74 forced stops, 836 requests, 838 debits and
108 effects. These counts exclude the example and all the worker checks above.

## Local issuance and renewal

The [isolated runner](../../dev/scripts/pebble/README.md) used three instances of Pebble v2.10.3 at
`5caaab384f267491d407b1ecaf2286cb69078fc4` in strict mode with a private DNS responder. Each fresh
Linux x86-64 consumer verified the source manifest, tool bundle and 128 dependency archives. In each
run the responder checked the TXT values and their removal after every case.

| Flow           | Result                                             | Issuer TXT lookups |
| -------------- | -------------------------------------------------- | -----------------: |
| Ordinary       | One name, default profile                          |                  3 |
| Wildcard       | External account binding, short-lived profile      |                  3 |
| Combined       | Apex and wildcard, two values under one owner      |                  6 |
| Changed answer | Invalid authorization and order, no CSR submission |                  3 |
| Renewal        | Two orders, one authorization, distinct leaf keys  |                  3 |

Each compiler observed six challenge acknowledgments and five primary downloads. Rust 1.99.0 settled
62 HTTP exchanges and Rust 1.100.1 settled 62. The number of polling requests can vary. The default
certificate policy refused the extra media parameter before an explicit read with the
[fixture policy](../design/16-decisions.md#1614-isolating-the-local-certificate-media-exception).
OpenSSL checked the five CSR signatures, distinct leaf keys, six SAN entries, ordered DER, validity,
server purpose and paths to the respective management roots. An unrelated key, incomplete SANs,
reversed DER and a foreign root each failed the comparison.

In the last flow the application independently approved the predecessor and the replacement. The
[history check](../../dev/scripts/pebble/history.rs) required an unsigned renewal GET, one
replacement POST, four matching echoes and a separate revocation POST for the original DER. The
management service reported the predecessor revoked and the replacement still valid. Each compiler
used a new server history. The runner removed the disposable containers after each run.

## Reproduction and limits

Follow the [workspace and package commands](../../TESTING.md#local-checks-and-ci), the
[loopback suites](../../TESTING.md#loopback-https-and-worker-loss) and the separate
[local Pebble instructions](../../TESTING.md#isolated-dns-01-issuance). Run the
[parser campaigns](../../dev/fuzz/README.md) with `--seconds 180` for these development checks. For
optimized repeats start in `dev/` at the measured revision with dependencies cached.

```sh
set -eu
for compiler in 1.99.0 1.100.1; do
  cargo "+$compiler" test --release --frozen --all-features --workspace
  for threads in 1 4 12; do
    cargo "+$compiler" test --release --frozen --all-features -p certwright \
      --test https --test recovery --test exchange --test discovery \
      --test accounts --test account_recovery --test approval --test resume \
      --test contacts --test account_reference --test order_reference \
      --test issuance_records --test orders --test order_recovery \
      --test finalization --test order_concurrency --test parallel_orders \
      --test revocation --test restart --test replacement_recovery --test trust_rotation \
      --test ari_identifier -- --test-threads="$threads"
    cargo "+$compiler" test --release --frozen --all-features -p certwright \
      --lib exchange::tests::signing:: -- --test-threads="$threads"
    cargo "+$compiler" test --release --frozen --all-features -p certwright-mock \
      --test signed -- --test-threads="$threads"
    cargo "+$compiler" test --release --frozen --all-features -p certwright \
      --lib nonce::tests:: -- --test-threads="$threads"
  done
done
```

For each compiler, run each case below 128 times in its own optimized test process. Use the same
client package and features as above with `--test <target> -- --exact <case>`. Use `--lib` for the
library case. Require one pass, no ignored tests and a zero exit status on every run.

<details>
<summary>Exact test names and minimum intervals between process starts on macOS</summary>

| Test target         | Exact case                                                                                                     | Seconds |
| ------------------- | -------------------------------------------------------------------------------------------------------------- | ------: |
| `trust_rotation`    | `rotating_back_to_the_original_roots_cannot_revive_a_signed_permit`                                            |    0.30 |
| `trust_rotation`    | `rotation_cancels_a_recorded_update_before_handoff_and_keeps_its_debit`                                        |    0.30 |
| `revocation`        | `cuts::approval_withdrawal_after_nonce_or_inside_dispatch_prevents_the_post`                                   |    0.30 |
| `parallel_orders`   | `independent_submission_keeps_its_pin_and_nonce_after_the_other_order_issues`                                  |    0.30 |
| `orders`            | `renewal::a_delayed_dispatch_receipt_keeps_the_debit_without_handing_over_the_get`                             |    0.30 |
| `orders`            | `alternates::recovery::continuation::a_new_nonce_endpoint_during_reconstruction_withdraws_the_local_selection` |    0.30 |
| `orders`            | `alternates::ledger::an_outstanding_visit_excludes_replays_and_defers_unfunded_siblings`                       |    0.30 |
| `order_concurrency` | `a_delayed_invalid_read_withdraws_the_winning_ready_view_and_blocks_submission`                                |    0.50 |
| `order_concurrency` | `a_delayed_processing_read_preserves_the_issued_certificate_and_download`                                      |    0.50 |
| `order_concurrency` | `sibling::a_terminal_sibling_during_signing_prevents_the_trigger_debit`                                        |    0.50 |
| `order_concurrency` | `sibling::an_expired_sibling_learned_during_signing_prevents_the_trigger_debit`                                |    0.50 |
| `order_concurrency` | `staggered::different_concurrent_defaults_withdraw_ready_until_a_consistent_read`                              |    0.50 |
| `order_concurrency` | `staggered::an_overlapping_omission_preserves_late_bounds_for_independent_reads`                               |    2.00 |
| `order_concurrency` | `expiry::a_delayed_shorter_expiry_suspends_the_winning_ready_view`                                             |    0.50 |
| `finalization`      | `races::the_retry_remains_exclusive_through_settlement_pinning_and_transfer`                                   |    0.30 |
| `finalization`      | `races::a_new_ready_revision_wins_at_admission_and_at_dispatch`                                                |    0.30 |
| `exchange`          | `concurrent_callers_with_one_operation_id_share_one_debit`                                                     |    0.30 |
| `--lib`             | `exchange::tests::signing::volatile::contention_discards_the_sample_before_debit`                              |    0.30 |

</details>

During an earlier Linux run, two restart cases missed their expected checkpoints on a second repeat.
The same cases had passed in the full workspace and the first repeat. Around the same time, a
separate local Docker operation timed out during Pebble setup. The original logs do not establish a
common cause. The tests now identify the missed checkpoint, elapsed time and request counts. The
[fixture driver](../../dev/scripts/pebble/README.md) checks for delayed creation with the original
label. The measured Linux and issuer runs used separate time slots and the same worker deadlines.

A separate signed worker test timed out during an earlier emulated Linux run that spanned host
sleep. A chain campaign on macOS exceeded its per-input limit before sleep. The same 65,537-byte
input then passed 161 fixed-input executions under the original limits and 128 repetitions without
AddressSanitizer. These replays did not reproduce the timeout or establish its cause. The earlier
incomplete runs and these replays are excluded from the reported totals.

A Linux verification session ended during the third integration repeat without a process exit
status. The full Rust 1.100.1 sequence restarted in a fresh container with the same verified inputs.
Only the complete run contributes to the reported Rust 1.100.1 results.

An earlier burst of processes produced loopback failures. One invocation of the overlapping omission
case can use 288 connections. Spacing the starts left time for local ports to become available
again. Each test still runs all its overlapping operations. The intervals are a reproduction detail
for this machine.

The worker checks require a surviving supervisor and one writer. They leave supervisor loss, power
failure, distributed storage and production key custody to separate qualification. Local Pebble
evidence cannot establish public trust. Hosted CI, public interoperability and release qualification
remain open.
