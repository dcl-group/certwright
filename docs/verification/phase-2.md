# Phase 2 verification

This record covers unsigned directory discovery at the [phase 2 boundary](#final-implementation).
Read the API and test descriptions against those revisions. Consult the
[verification index](README.md) for subsequent work. These results do not qualify a release, a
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

The subsequent review snapshot `32ea03e3dbece64ca0cf4a7636d3ac1f6cc9acc2` changed three documents.
Two independent reviews used the same immutable 150-file archive. Both ran the vectors, 210 MSRV
workspace checks and strict Clippy. One also verified the packages on Rust 1.99.0 and stable and
checked formatting, rustdoc and the dependency policy. The test peer still accepted two kinds of
unexpected data. The [request completion checks](#evidence-by-boundary) describe the repairs.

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

A separate offline Linux run at the same revision matched all 239 and 187 tests by suite and name
against both macOS runs. On each Linux compiler, three more selections of 50 passed. These used the
same Debian image and network isolation as the preceding run.

Both packages in the second clean run identified that exact revision. A separate resolution from the
manifests alone regenerated the same MSRV lockfile. Optimized runs with the same Rust sources passed
the 239 checks on each compiler. The discovery, exchange, HTTPS and recovery targets passed all 50
tests again with 1, 4 and 12 test threads per compiler. These are repeated selections. The final
changes to the independent peer, parser tests and URI corpus are covered below.

### Final implementation

The phase 2 client and mock were tested at `6bcebc299d787dcae5c92a28787303f72f50ccd0`. Both Rust
1.99.0 and 1.100.1 passed on macOS arm64 and on network-isolated Debian 12.15 x86-64 under
emulation. Each row gives the count per compiler and platform. All suite and test names matched.

| Workspace selection | Client unit | Client integration | Client doctests | Mock including docs | Total |
| ------------------- | ----------: | -----------------: | --------------: | ------------------: | ----: |
| No default features |          98 |                 54 |              14 |                  29 |   195 |
| All features        |         120 |                 88 |              14 |                  29 |   251 |

The Linux runs repeated all 54 discovery, exchange, HTTPS and recovery tests three times per
compiler. Each also passed nine dependency guards and nine JSON checks with combined features. macOS
separately passed the [archive and consumer checks](#packaging-and-dependencies). The same matrix
passed at the preceding reviewed revision. Hosted checks remain open. To identify the exact 156
inputs, use `6bcebc2` in a clean checkout. For each tracked path in UTF-8 byte order write its
lowercase SHA-256, two spaces, the path and LF. The SHA-256 of those rows is
`91f4e5706d53591a33548a087496bd6de021be7ef84562c5a1307f606b45b081`. Compare the implementation with
the evidence update using
`git diff --exit-code 6bcebc2 HEAD -- dev .github docs/vectors ':!dev/fuzz'` at the phase boundary.
The [separate fuzz workspace](#parser-campaigns) received additional checks after the client run.

The preceding reviewed source `440f7f3416e7b834315a6ff550655a2ad466fe81` differs only in tests, mock
documentation and the offline harness. At both revisions, each optimized build passed 251 tests plus
three additional selections of 54 tests with 1, 4 and 12 test threads. Across both compilers this
produced 826 passes per revision. At `440f7f3` a separate MSRV resolution regenerated the original
lockfile byte for byte, and both dependency inventories matched. The manifests and lockfiles did not
change. These totals exclude the five parser campaigns and the external consumers.

## Evidence by boundary

- **Local identity and limits.** [Consumer checks](../../dev/certwright/tests/core_types.rs)
  exercise every lowerable ceiling, the 1–64 slot range, 16-byte identifiers, the correlation
  alphabet and intervals. The default TLS allowances for pre-body, directory and maximum generic
  body were 393,216, 655,360 and 2,621,440 bytes.
  [Identity checks](../../dev/certwright/tests/identity.rs) verify exact product order, inclusive
  length 64 and redacted formatting.
- **Targets.** [Wire and binding checks](../../dev/certwright/tests/routing.rs) cover the distinct
  512 and 8,192 byte ceilings, required slash for origin-form, explicit ports, escaped octets,
  repeated queries and empty query markers. An
  [independent RFC 3986 segment stack](../../dev/certwright/tests/support/uri_reference.rs) matched
  all 382,338 generated rows, including repeated paths. The
  [reproduction procedure](../../TESTING.md#local-checks-and-ci) fixes the six bases and seed
  `0x1234567890ABCDEF`. Both compilers produced corpus SHA-256
  `e5a72c09b5af6a715b03d0ac7d491c3c1c3950f93891941f327692848974e08d`. The original resolver spent
  excessive time on paths with thousands of empty segments. A linear path merge replaced that step.
  The regression `dense_empty_segments_preserve_the_boundary_between_path_and_authority` exercises
  the case without imposing a hardware-dependent timing assertion. Additional direct, relative and
  discovered targets exercise the
  [encoded path policy](../design/16-decisions.md#163-http-connector). Valid multibyte spellings,
  opaque single octets and query data retain their exact wire form.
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
- **Request completion.** [The parser](../../dev/mock/src/server/request.rs) rejects an upgrade
  option in any Connection list. The [TLS tests](../../dev/mock/tests/transport.rs) compare an exact
  65,537-byte payload with one additional octet in the final record. The valid case records one
  effect. The invalid case records no complete request or effect. A later record can arrive while
  the controller pauses the effect. The peer now watches one byte through that pause. For both empty
  and nonempty bodies, the controller waits until the byte is observed and then releases. The
  original request remains counted with no effect or response. A write first observed after the
  reply with `await_client_close` cannot undo the prior effect. A server cannot predict future
  writes from a single immediate read.

## Packaging and dependencies

The [guard tests](../../dev/scripts/test_verify.py) check declared and resolved local edges and
reject 15 declaration substitutions. Both packages retain `publish = false`. A package test opens
the real Cargo archive, verifies its allowlist and creates a separate project using only the
extracted client and registry sources. The mock archive contains its unit tests and doctests. The
first external mock consumer ran three repository limit tests, twelve repository transport tests and
two of its own controller checks against an early extraction. The
[verifier](../../dev/scripts/verify.py) now copies the complete repository integration suites into a
temporary project. At `1f5f0c2` both compilers passed the three limit and fifteen transport tests
against the unchanged mock extraction. These include the large intermediate, client closure and ALPN
cases. At `440f7f3` and `6bcebc2` the external consumer passed all 20 transport tests and three
limit tests on both compilers. The client is absent from that graph. No registry publication was
attempted.

At the same revision an independently written host ran a single 407-byte discovery with the
extracted client on both compilers. It verified the empty cache, accepted head, requested scope,
single body read, missing retry advice, settled debit and new cache entry. A separate downstream
HTTPS host type-checked with both drivers enabled. At `9f3b845` the first host also passed with `?`
on both cache lookups. Its error type was `Box<dyn Error>`. The host repeated this check against
`440f7f3` and `6bcebc2` with both compilers.

A separate compile check exercised an extracted minimal client at `1f5f0c2`, `440f7f3` and `6bcebc2`
on both compilers. A positive consumer compiled. Each compiler rejected 51 misuse examples for the
expected reason. These included constructing private permits and receipts, repeating dispatch or
body consumption, retaining borrowed plans past their lifetime, mixing identifiers and formatting
opaque targets. The packaged compile-fail doctests cover a subset of those rules.

The clean source at `6bcebc299d787dcae5c92a28787303f72f50ccd0` produced byte-identical local
packages under both Cargo versions on this host. Each contained the tested revision in its VCS
metadata. These digests identify development archives before any following documentation update.

| Package         | Archive entries | SHA-256                                                            |
| --------------- | --------------: | ------------------------------------------------------------------ |
| certwright      |              56 | `bb9b61079b1c1c2323f73eade3bbd17734128a8037eae781d5e7a75b3d4448cd` |
| certwright-mock |              13 | `a435d8a5cb32bd38e312210e0d972661fd085262bdc4bd95597d7be6e28629c3` |

The native dependency review compared 80 packaged non-vendored files in aws-lc-sys 0.48.0 with
[its upstream revision](https://github.com/aws/aws-lc-rs/tree/e322e42f8a70793b80699be5cfba8addb5ab66f1)
and 2,016 bundled files with the
[pinned AWS-LC tree](https://github.com/aws/aws-lc/tree/aadfbaa4c5d9ca44715cba9848157354c56c21bb).
The macOS build used the C compiler and pregenerated bindings. The 26 packaged NASM objects matched
the upstream blobs. They are for Windows x86-64. This check included neither a Windows build nor an
independent rebuild of the objects.

To reproduce the inventory, verify the registry archive against the
[workspace lockfile](../../dev/Cargo.lock). Remove the package directory prefix. Exclude only the
root `.cargo_vcs_info.json`, `Cargo.lock` and normalized `Cargo.toml`. Split off the `aws-lc/`
subtree. For each group sort the original relative paths by UTF-8 bytes. For each file write its
lowercase SHA-256, two spaces, that relative path and LF. Hash the resulting bytes.

| Group                                     | Files | Inventory SHA-256                                                  |
| ----------------------------------------- | ----: | ------------------------------------------------------------------ |
| Outside `aws-lc/`                         |    80 | `9737ebadb125e1bacf264d5d87ea52cef53e75d9d0e1658e53e5d19739702cef` |
| Under `aws-lc/`                           | 2,016 | `78d6c253763413aea210280709d2b4134f2f8c6b400a3822b90a8c5146ebeded` |
| Subset ending in `.obj` outside `aws-lc/` |    26 | `fc37a7453605fcdd2f2287a3f1853bc6cc9b80c017b8a8884ae7a91ae8dbd9b8` |

For the upstream comparison, remove `aws-lc/` when matching paths inside the submodule. In the
provider tree, `builder/` and `sys-common/` map to repository paths of the same name. All other
files map under `aws-lc-sys/`, with `Cargo.toml.orig` compared against `Cargo.toml`. The submodule
reference must match the package metadata. Compare actual file contents or Git blob IDs.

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
fixtures. Both ordinary and locally refused heads used the injected receipt time. The additional RFC
850 case placed the fiftieth anniversary in year 10000. Both paths reported overflow. Moving the
field one second beyond that anniversary selected the exact 9900 instant in the
[calendar test](../../dev/certwright/src/protocol/tests/retry.rs). The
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

The phase 2 [client type](../../dev/certwright/src/client.rs) takes three adapter types. The
[appendix](../design/api-contract.rs) adds a cryptography parameter for future operations. The
concrete observer borrows single-use capabilities. The transport preflights local prerequisites and
consumes an existing dispatch. Its response is opaque. The tests check publication order, attempt
identity and body ownership independently. See
[the implemented surface](../design/02-public-api.md#current-implementation).

The [admission path](../../dev/certwright/src/exchange.rs) must leave its HTTP slot free while an
admitted parent obtains a nonce and signs. Each nonce exchange requires its own admission, budget
and settlement. A denied or expired permit cannot be reused. No test in this record establishes
signed retry, key exclusion or durable mutation recovery.

## Single-use HTTPS

The [socket tests](../../dev/certwright/tests/https.rs) matched the exact request target and decoded
Host, User-Agent, Connection and Accept-Encoding values at the independent peer. The peer compared
the DNS name exposed by rustls without regard to ASCII case. Each accepted exchange had one HTTP
request, one handshake and one resolver call for the supplied DNS name. A local refusal had no
lookup or connection. The mixed and incomplete answers produced no connection. On a pre-write IPv6
refusal the same resolution could supply IPv4. An independent listening socket on the second address
saw no connection after a trust or hostname failure.

- TLS 1.2 and 1.3 both accepted literal IPv4 and IPv6 targets with no DNS or SNI. Mixed-case DNS
  names kept their exact Host spelling. Missing ALPN and a peer offering only HTTP/2 reached no HTTP
  request. A [control with session caching](../../dev/mock/tests/transport.rs) demonstrated actual
  resumption. With the same server configuration the
  [client](../../dev/certwright/tests/https/directory.rs) completed two full handshakes on two
  explicit calls. Each sent one request. A close-delimited response completed after an authenticated
  TLS alert even when the peer waited for the client to close TCP first. With the identical response
  bytes and an abrupt close, both versions recorded the 200 head, settled with InvalidResponse and
  reported no complete body. Both peer events showed the full response length.
- [Twenty-four loopback cases](../../dev/certwright/tests/https/directory.rs) used 429 or 503 and
  six field configurations on both TLS versions. An upgrade option, Upgrade field, Trailer,
  unsupported transfer coding or comma-list length caused framing refusal. An oversized declared
  length preserved the head and prevented body admission. All kept 120 seconds of advice, issued no
  application body grant and deferred the next attempt before a second lookup.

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
  requires InvalidResponse under a 30-second test timeout, at least 196,608 bytes flushed by the
  peer and no peer timeout. Expiry has separate tests. Neither change affects library timeouts. Both
  cases passed three consecutive runs per compiler.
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
  record alignment experiment ran separately on `440f7f3` with both compilers. It is outside the
  automated suite.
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
1.102.0 (09a4ad6b6), seed 19012 and 61 seconds per target on macOS arm64. The earlier run at
`1f5f0c2` completed 3,538,112 executions. The expanded run at `440f7f3` completed 2,872,688. The
client and mock verification at `6bcebc2` included a run of 2,481,960 executions. Execution counts
depend on machine load. No crash, timeout, assertion failure or allocation budget violation
occurred.

The final isolated harness at `190e2111b7cb11496412d7c6167c23dfe8b45f1a` completed 2,668,194
executions. The table covers only this last run. This revision changed no client or mock source.

| Target  | Executions | Time (s) | Peak RSS (MiB) | Initial corpus SHA-256                                             |
| ------- | ---------: | -------: | -------------: | ------------------------------------------------------------------ |
| url     |    531,440 |       61 |            148 | `4ba0b4ee150234ca34ef6420dd539fd24aa80cbbefa91c19ef5eb2135176ac53` |
| json    |    474,611 |       61 |            181 | `abec15925a61cde1d5fd9a9775ee64e23a8a008b464619be220b8a059c9885e4` |
| link    |    322,642 |       61 |            147 | `ebb60acb06e6edf9e52248531a908cbd3b2fd7dc5f576a201885781c18240e09` |
| retry   |    702,906 |       61 |            125 | `7581d91c570fef3cc4f8eb3151020cc5ccd57f7f43b5bb1fefaf866022ac9c31` |
| framing |    636,595 |       61 |            149 | `b40cc7fac9460134f2258816a4fdb84518f3dcb2c696144a84dfa1cf3d9d364c` |

The framing target varies GET and HEAD with status 200, 204, 304, 429 or 503. It checks hypothetical
lengths, refusal, field discard and retry advice. HEAD runs at the decoded field boundary. Only GET
runs through the public client. The Link target compares directory and resource contexts, preserves
ordered relations and checks the precedence of malformed, mismatching and competing indexes. The
same production modules are used in both paths. Independent tables, complete inputs around the body
limit and transformations of each list provide the expected results.

A subsequent review identified two limitations in the original harness. A single Retry-After value
could escape semantic checks when no timestamp was returned. Re-parsing a resolved URL or a partial
check of JSON fields alone could miss a shared interpretation error.

The [separate retry oracle](../../dev/fuzz/src/delay.rs) now checks field multiplicity, wire
grammar, calendar validity, source, UTC range, skew, adjusted time and delay. It uses Gregorian day
counts without the client's time library. The [URL comparison](../../dev/fuzz/src/references.rs)
checks dot-segment-free merges, reduced byte limits and route authorization. The
[JSON comparison](../../dev/fuzz/src/documents.rs) checks every visible endpoint and metadata group,
problem fields, nested identifiers and the rate-limit decision against a separate decoded tree. This
tree shares Serde syntax handling. Repeated keys and malformed input require explicit controls. Each
compiler passed 61 harness tests including imported parser tests. These count separately from
workspace totals.

These are short campaigns. DER, PEM, extension parsing and the longer pre-release runs remain open.
