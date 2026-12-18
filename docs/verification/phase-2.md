# Phase 2 verification

This is development evidence for unsigned directory discovery. It does not qualify a release, a
certificate authority or any signed operation.

## Reproduction

The initial clean source was `94a89feb710d00cbf7d57bfaf2d3451c4d1a67a4`. Checks used
`aarch64-apple-darwin`, Rust 1.99.0 and stable 1.100.1, with rustfmt, Clippy and rustdoc on 1.100.1.
The repository [test commands](../../TESTING.md#local-checks-and-ci) describe the clean workspace
and archive runs. Repeat from a new checkout with a separate build directory per extraction. Reusing
the same target directory across independent source snapshots can make one source appear to have
built with another snapshot's artifacts.

The first integrated implementation was `3b318980a3cb05174ab98a3f461526881ce38d50`. Each of
`cargo +1.99.0 test --workspace --all-features --frozen` and
`cargo +stable test --workspace --all-features --frozen` passed 210 checks in
[dev](../../dev/Cargo.toml). The count includes 102 client unit tests, 72 client integration tests,
14 client doctests and 22 mock checks. Ten client doctests expect a compile error. One recovery test
is the subprocess entry point. The parent test verifies all seven reopen scenarios. These counts do
not multiply repeated feature selections or the number of cases within one test.

After the first repairs, `b12d9e46393ffbd0751a4a6afa17cb9171a0f2db` passed 227 checks with all
features and 178 without defaults on each compiler, both on macOS and on Debian 12.15 x86-64 under
local emulation on Apple Silicon. The latter used offline, network-isolated containers. This is
local evidence. Hosted CI and Windows remain unverified.

The second repair set, `1f5f0c23b4f8a16d49180fedbb01721a847355c2`, passed these checks on macOS in a
clean checkout. Each row gives the result per compiler.

| Workspace selection | Client unit | Client integration | Client doctests | Mock including docs | Total |
| ------------------- | ----------: | -----------------: | --------------: | ------------------: | ----: |
| No default features |          97 |                 53 |              14 |                  23 |   187 |
| All features        |         119 |                 83 |              14 |                  23 |   239 |

Both packages in the clean run identified that exact revision. A separate resolution from the
manifests alone regenerated the same MSRV lockfile. Optimized runs with the same Rust sources passed
the 239 checks on each compiler. The discovery, exchange, HTTPS and recovery targets passed all 50
tests again with 1, 4 and 12 test threads per compiler. These are repeated selections. The remaining
sections describe the repaired behavior.

## Evidence by boundary

- **Local identity and limits.** [Consumer checks](../../dev/certwright/tests/core_types.rs)
  exercise every lowerable ceiling, the 1–64 slot range, 16-byte identifiers, the correlation
  alphabet and intervals. The default TLS allowances for pre-body, directory and maximum generic
  body were 393,216, 655,360 and 2,621,440 bytes.
  [Identity checks](../../dev/certwright/tests/identity.rs) verify exact product order, inclusive
  length 64 and redacted formatting.
- **Targets.** [Wire and binding checks](../../dev/certwright/tests/routing.rs) cover the distinct
  512 and 8,192 byte ceilings, required slash for origin-form, explicit ports, escaped octets,
  repeated queries and empty query markers. A separate RFC 3986 reference calculation matched
  382,338 cases. The original resolver spent excessive time on paths with thousands of empty
  segments. A linear path merge replaced that step. The regression
  `dense_empty_segments_preserve_the_boundary_between_path_and_authority` exercises the case without
  imposing a hardware-dependent timing assertion. Additional direct, relative and discovered targets
  exercise the [encoded path policy](../design/16-decisions.md#163-http-connector). Valid multibyte
  spellings, opaque single octets and query data retain their exact wire form.
- **Address authorization.** [Resolver tests](../../dev/certwright/tests/routing_resolver.rs) count
  answers before deduplication, reject mixed answers beyond the dial limit, alternate distinct
  address families, and require the actual peer to match the last selected candidate. Rejection
  never grants a second lookup. These tests use injected addresses.
- **Independent peer.** [Transport tests](../../dev/mock/tests/transport.rs) use fresh roots, TLS
  1.2 and 1.3, a one-byte record script and a separate process. The termination case observes one
  synthetic effect before killing the child. After another connection, the peer reports two requests
  and one effect. [Controller limits](../../dev/mock/tests/limits.rs) reject excess scripts, invalid
  barrier offsets and work beyond 128 connections. Server write counts cannot prove client
  consumption. The mock supplies no CA, signature verification or authorization semantics.

## Packaging and dependencies

The [guard tests](../../dev/scripts/test_verify.py) check declared and resolved local edges and
reject 15 declaration substitutions. Both packages retain `publish = false`. A package test opens
the real Cargo archive, verifies its allowlist and creates a separate project using only the
extracted client and registry sources. The mock archive contains its unit tests and doctests. The
first external mock consumer ran three repository limit tests, twelve repository transport tests and
two of its own controller checks against an early extraction. The
[verifier](../../dev/scripts/verify.py) now copies the complete repository integration suites into a
temporary project. Both compilers passed the three limit and fifteen transport tests against the
unchanged mock extraction. These include the large intermediate, client closure and ALPN cases. The
client is absent from that graph. No registry publication was attempted.

A separate compile check exercised an extracted minimal client at `1f5f0c2` on both compilers. A
positive consumer compiled. Each compiler rejected 51 misuse examples for the expected reason. These
included constructing private permits and receipts, repeating dispatch or body consumption,
retaining borrowed plans past their lifetime, mixing identifiers and formatting opaque targets. The
packaged compile-fail doctests cover a subset of those rules.

The native dependency review compared 80 packaged non-vendored files in aws-lc-sys 0.48.0 with
[its upstream revision](https://github.com/aws/aws-lc-rs/tree/e322e42f8a70793b80699be5cfba8addb5ab66f1)
and 2,016 bundled files with the
[pinned AWS-LC tree](https://github.com/aws/aws-lc/tree/aadfbaa4c5d9ca44715cba9848157354c56c21bb).
The macOS build used the C compiler and pregenerated bindings. The 26 packaged NASM objects matched
the upstream blobs. They are for Windows x86-64. This check included neither a Windows build nor an
independent rebuild of the objects.

## Exchange observations

| Scenario and executable test                                                                                                | Observed outcome                                                                                                                                      |
| --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`refresh_revisions_follow_exact_endpoint_changes_and_ignore_metadata`](../../dev/certwright/tests/discovery.rs)            | One GET per explicit refresh. Only changes to executable endpoints advance the local revision. The return to an earlier spelling gets a new revision. |
| [`stale_completion_cannot_replace_a_newer_success`](../../dev/certwright/tests/discovery.rs)                                | An older completion cannot replace a newer accepted snapshot.                                                                                         |
| [`matching_scope_and_ledger_numbers_cannot_authorize_foreign_reply_objects`](../../dev/certwright/tests/discovery.rs)       | A different attempt cannot donate a response or a completed body to the current attempt.                                                              |
| [`one_slot_orders_every_commit_and_drops_the_driver_before_settlement`](../../dev/certwright/src/exchange/tests/cuts.rs)    | One allocation, admission, debit, start, write, head, body read, driver drop and settlement.                                                          |
| [`hard_drop_at_each_commit_keeps_exactly_the_committed_prefix`](../../dev/certwright/src/exchange/tests/cuts.rs)            | Sixteen interruptions either side of eight transactions. The committed prefix survived each drop. The timer, slot and suspended driver were released. |
| [`each_commit_has_its_own_timeout_and_observer_failure_wins_over_a_stop`](../../dev/certwright/src/exchange/tests/cuts.rs)  | The failure retained both the observer error and the concurrent cancellation. A deadline alone did not set the cancellation flag.                     |
| [`lost_no_handoff_settlement_never_proves_unsent_even_after_local_commit`](../../dev/certwright/src/exchange/tests/cuts.rs) | One debit, zero handoffs, failed settlement. Potential writes remained Unknown. Reads retained NotApplicable.                                         |
| [`coalesced_body_stays_suspended_until_the_head_is_acknowledged`](../../dev/certwright/src/exchange/tests/responses.rs)     | Zero body polls until acknowledgment, then one body read.                                                                                             |
| [`one_slot_revalidates_a_queued_permit_after_a_body_or_header_hold`](../../dev/certwright/tests/exchange.rs)                | The body-only 403 rate limit, truncated 429 and refused 503 each blocked a queued dispatch at one total start.                                        |
| [`concurrent_callers_with_one_operation_id_share_one_debit`](../../dev/certwright/tests/exchange.rs)                        | Eight contenders, one admitted request, one read and seven refusals before allocation.                                                                |

The [grant and cutoff tests](../../dev/certwright/src/exchange/tests/cuts.rs) applied a maximal
permit lifetime at a nonzero tick. The operation deadline remained the upper bound. An accepted
result validated at second 19 could settle at second 21 with a 20-second exchange interval and
40-second operation window. Cancellation before publication retained the validated facts and
prevented a cache update. Delivery at the cutoff failed.

The private POST test uses opaque synthetic bytes. Its assertions cover accounting and uncertainty
only. A public directory GET always has NotApplicable effect. The in-memory observer records 1,024
attempts without recycling, has no durable authority and cannot authorize a signed retry.

The [HTTP consumer tests](../../dev/certwright/tests/protocol.rs) exercised all 23 retry and 11 Link
fixtures. Both ordinary and locally refused heads used the injected receipt time. The
[structural checks](../../dev/certwright/src/protocol/tests/json.rs) covered nested, ignored and
escaped duplicate keys, excessive depth, member, byte and value counts and trailing input. Separate
[problem tests](../../dev/certwright/src/protocol/tests/problem.rs) checked nulls, missing fields,
conflicting statuses, subproblems and diagnostic redaction. The JSON checks also passed with
`arbitrary_precision`, `raw_value` and `float_roundtrip` enabled together. Arrays of 4,680 and 4,681
decimal values both fit. An internal Serde event no longer consumes the wire key budget.

The [same seven refresh cases](../../dev/certwright/tests/support/directory_cases.rs) ran with the
injected connector and TLS 1.2 and 1.3. They exercise optional revocation and renewal endpoints,
revision changes and escaped multibyte profile names at 256 and 257 bytes. A failed response
preserves the scope and generation of its accepted head even at a shared URL.

## Boundary for signed work

The current [client type](../../dev/certwright/src/client.rs) takes three adapter types. The
[appendix](../design/api-contract.rs) adds a cryptography parameter for future operations. The
concrete observer borrows single-use capabilities. The transport preflights local prerequisites and
consumes an existing dispatch. Its response is opaque. The tests check publication order, attempt
identity and body ownership independently. See
[the implemented surface](../design/02-public-api.md#current-implementation).

The [admission path](../../dev/certwright/src/exchange.rs) must leave its HTTP slot free while an
admitted parent obtains a nonce and signs. A nonce exchange will need its own admission, budget and
settlement. A denied or expired permit cannot be reused. No test in this record establishes signed
retry, key exclusion or durable mutation recovery.

## Single-use HTTPS

The [socket tests](../../dev/certwright/tests/https.rs) matched exact Host, SNI, origin-form,
User-Agent, Connection and Accept-Encoding at the independent peer. Each accepted exchange had one
HTTP request, one handshake and one resolver call for the supplied DNS name. A local refusal had no
lookup or connection. The mixed and incomplete answers produced no connection. On a pre-write IPv6
refusal the same resolution could supply IPv4. An independent listening socket on the second address
saw no connection after a trust or hostname failure.

- `an_absent_runtime_does_not_spend_an_intent_or_disable_the_observer` failed locally before
  allocation and then succeeded in a configured runtime with the original operation ID. A separate
  process check confirmed that a Tokio runtime with I/O enabled and time disabled still exposes a
  handle and panics on a sleep. This is outside the
  [hosting contract](../design/13-features-dependencies.md#132-candidates-for-the-first-implementation).
  Both drivers must stay enabled. The client cannot inspect their individual status.
- `aggregate_head_ceiling_counts_interim_replies_and_all_delimiters` and
  `coalesced_interim_responses_never_reset_head_or_field_credit` covered 65,535–65,537 cumulative
  plaintext bytes, four and five interim replies and 256 and 257 exposed fields. The
  [driver tests](../../dev/certwright/src/https/tests/bounds.rs) exercised the 8 KiB per-turn
  ceiling, exact boundary preference, a small grant and the 1 MiB generic body cap. Directory tests
  applied the separate 65,536-byte cap to fixed and chunked data. The
  [smaller problem budget](../../dev/certwright/tests/https/directory.rs) was applied at body
  authorization, with both 16 and 17 byte inputs against a 16-byte limit. A valid directory retained
  its larger allowance.
- In later contended debug runs the in-memory tiny-chunk case timed out after 15 seconds. The
  separate socket case had also hit its 8-second test deadline once. The
  [buffered test](../../dev/certwright/src/https/tests/bounds.rs) now requires a wake after every
  pending poll and caps the number of polls by the input allowance plus one. It exercises the same
  final delimiter at the limit and one byte on either side. The
  [socket test](../../dev/certwright/tests/https.rs) still sends 40,000 single-byte chunks. It
  requires InvalidResponse under a 30-second test timeout. Expiry has separate tests. Neither change
  affects library timeouts. Both cases passed three consecutive runs per compiler.
- [Suspension tests](../../dev/certwright/tests/https/suspension.rs) checked that even a bodyless
  response or a suppressed body kept its connection until the header transaction completed. An
  interrupted compatible 403 problem can lose a body-only hold. The
  [observer tests](../../dev/certwright/tests/exchange.rs) retain this fact at settlement and block
  the next dispatch with the volatile observer.
- `normalized_chunked_profile_follows_the_one_decoder_in_both_field_orders` confirmed the
  [normalization boundary](../design/04-transport.md#45-http1-response-processing). Visible
  conflicts, exposed repeated lengths, trailers and unauthenticated close delimiting failed. A raw
  policy stopped the connector before admission.
  [Short-write and drop tests](../../dev/certwright/src/https/tests/cuts.rs) verified no driver
  activity during a held acknowledgment, transport failure on interrupted writes and no second send.
  A ready body cannot start a second network turn without a cancellation check. A local version
  refusal can retain independently reliable advice. Framing that mandates field discard cannot.
- `handshake_and_record_fragmentation_spend_the_same_cumulative_credit` used a large intermediate
  and one-byte TLS records. A separate local experiment measured each random handshake flight and
  record overhead, then aligned the final needed plaintext byte with the last TLS record. On both
  TLS versions, the pre-body limit was 393,216 encrypted bytes. Grants of 32,768, 65,536 and
  1,048,576 application bytes gave encrypted limits of 589,824, 655,360 and 2,621,440 bytes,
  respectively. The [counter tests](../../dev/certwright/tests/core_types.rs) also cover a one-byte
  grant, which allows 524,290 encrypted bytes. The alignment experiment tested the pre-body limit
  and the three larger grants at the limit and one byte on either side. Each limit and one byte
  below passed. One byte over failed. An overrun before a head produced no status. A later one
  preserved the head and no completed body. The last case used a private synthetic POST. This exact
  record alignment experiment is outside the automated suite.
- [Cancellation checks](../../dev/certwright/tests/https/cancellation.rs) kept the executor and
  server alive after interruption. The peer observed stream closure for partial heads and partial
  bodies, both on cooperative stop and hard drop, with no second dispatch. A slow 429 retained the
  hold on expiry. [Connection checks](../../dev/certwright/tests/https/connection.rs) expired a
  pending resolver and a stalled TLS handshake. Neither reached HTTP.

## Worker loss

[`a_fresh_process_honors_debits_and_committed_holds_after_each_cut`](../../dev/certwright/tests/recovery.rs)
used nine separate journals and a fresh worker for every reopen. The parent killed six workers at
deterministic boundaries. Three further cases exercised truncation, framing refusal and a lost
header acknowledgment. Each journal retained one debit. Only the dispatch cut stopped before the
peer saw a connection. The eight other cases had one connection and one HTTP request each. Reopens
added zero connections and zero requests.

| Interruption                                                                       | Reopen decision                                                |
| ---------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| Recorded dispatch or validated body before settlement                              | Reject the spent operation ID                                  |
| Before saving a 429 hold or a body-only 403 hold                                   | Defer a new intent for the store's 60-second recovery interval |
| After saving either hold, truncated 429, refused 503 or lost header acknowledgment | Defer a new intent for the remaining 119 of 120 seconds        |

The clock advanced one second before recovery. The recovery interval is a test policy. The fixture
serializes fixed test events to a synchronized file and checks the exact prefix. It supplies no
production authentication, multiple-writer coordination or mutation recovery.

## Dependency inventory

The reviewed lockfile contained 101 registry artifacts. All checksums matched. The active normal and
build trees on macOS arm64, Linux arm64 and Linux x86-64 contained nine registry packages for the
minimal client, 43 with HTTPS and 36 for the mock. The all-target workspace graph including
development edges contained 65 distinct registry packages with no active duplicate versions. An
inactive ring entry in the lock did not select another provider. Compiling a target remains separate
from inspecting its Cargo feature graph.

## Parser campaigns

The [isolated harness](../../dev/fuzz/README.md) used cargo-fuzz 0.13.2, AddressSanitizer, nightly
1.102.0 (09a4ad6b6), seed 19012 and 61 seconds per target. The macOS arm64 run at `1f5f0c2`
completed 3,538,112 executions. Execution counts depend on machine load. No crash, timeout,
assertion failure or allocation budget violation occurred. This is the short campaign for the
current surface. It leaves DER, PEM, extension parsing and the longer pre-release runs open.

| Target  | Executions | Peak RSS (MiB) | Initial corpus SHA-256                                             |
| ------- | ---------: | -------------: | ------------------------------------------------------------------ |
| url     |     968378 |            151 | `d4b3b33617ac85ea7547a4c76aeaf59e12067df1f8d3e944bcb98403e269a095` |
| json    |     546091 |            183 | `a7ed11524d44b2f4ab7475ba4d0cfcd978bc517c947b97006546ea04fa9aef91` |
| link    |     578708 |            140 | `1c9fcaa866e40294d680c484e11dd6e3c7397fdf70d372ddaf24f9b30fee8dee` |
| retry   |     743944 |            123 | `6d42655c4ad6593ad8744ef2a502bd38a1eab8870b6d00cb02136fc7a02926db` |
| framing |     700991 |            140 | `17f5710fb99ce3190a604868aa41bb282507bc196afbb6ac0c7f8b6f1fad91e3` |
