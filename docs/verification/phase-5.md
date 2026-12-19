# Phase 5 verification

## Scope

The [client](../../dev/certwright/README.md) implements explicit order creation, reconciliation,
listing and inspection, DNS-01 material and acknowledgment, CSR submission and one ordinary primary
download. The application owns the keys, DNS publication and propagation checks, scheduling, trust
and persistence. The downloaded bytes are an unverified candidate.

The initial review covered `71b90dbb94aedfeeb26a14ec7926a76b05d71562`. The measured implementation
retains binding and deadline restrictions across competing responses, rechecks shared credits before
signing and exercises additional interruptions. All fifteen original vector files are unchanged.
This is a local development record. The API remains provisional. Hosted CI, production trust and
public CA interoperability remain unverified.

## Implementation measurements

The measured source is `b4a569e78266f36f092e964446e4f8aefbe141d6`, tree
`f31cb7012016c394e8199985da95c9f9d81cf605`. Its 432 tracked files have a manifest with SHA-256
`da8222ca96f0d79c73edc7da76ef96842a2d941cd57dabab084a55876de7b9f0`. Each manifest line contains the
lowercase hex SHA-256, two spaces, the root-relative path and LF. Reproduce the digest at the root
of a clean checkout of that revision, with LF line endings, the hidden files included and no
checkout filters.

```sh
git ls-files -z | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
```

### Build matrix

Counts are per compiler. Rust 1.99.0 and 1.100.1 produced the same results. The source selections
matched by suite and test name between macOS arm64 and offline Debian x86-64 under local emulation.
The last three columns use separate macOS builds of the extracted archives. Client-only feature
selections have no matching mock row.

| Selection                   | Source | Extracted client | Client consumer | Extracted mock |
| --------------------------- | -----: | ---------------: | --------------: | -------------: |
| Workspace defaults          |    603 |              371 |               1 |             13 |
| Workspace without defaults  |    603 |              371 |               1 |             13 |
| Client with AWS-LC only     |    577 |              382 |               2 |              — |
| Client with HTTPS           |    858 |              405 |               3 |              — |
| Workspace with all features |    907 |              405 |               3 |             13 |

The all-feature workspace ran 874 tests and 33 doctests. Dependency feature unification added a
separate selection of 641 JSON-related checks per compiler on both systems. On macOS the verifier
recorded 6,432 Rust test executions per compiler across all selections and package checks, including
repetitions. The independently resolved offline minimum-version run reproduced the workspace lock
and test inventory. The pinned formatter, strict Clippy and rustdoc checks passed. Each Linux
compiler ran 360 focused integration tests and 82 signed executor tests three times each. The Linux
client image had the same x86-64 image ID as the
[isolated issuance run](../../dev/scripts/pebble/README.md). Each test container exposed only
loopback, with no configured DNS resolver. Both IPv4 and IPv6 loopback controls passed. The Linux
checks covered the source workspace. Package extractions and the Node.js comparison ran on macOS.

The optimized macOS workspace matched all 907 checks by name. Each compiler repeated 480 selected
tests at one, four and twelve test threads and ran 1,408 additional processes across eleven
concurrency cases, 128 per case. These cases cover publication order, authorization expiry,
finalization ownership, shared operation credit and dispatch timing. Each compiler ran 3,755
optimized checks in total. Repetition does not exhaust all possible schedules.

### Package checks

Both Cargo versions produced identical bytes for each local archive with the measured revision in
the VCS metadata. These digests identify the builds of that commit. Later documentation commits
change the embedded Git revision.

| Local archive                 | Entries | SHA-256                                                            |
| ----------------------------- | ------: | ------------------------------------------------------------------ |
| `certwright-0.1.0.crate`      |     189 | `8ab56aed100d94786bdcc401482a3f8fbc1b5590412baaa00f846973c1c1c94d` |
| `certwright-mock-0.1.0.crate` |      17 | `c0c8092e71add82d568608ce01cd3b2b2d6e2258c34bbea1ccbcf1a9f71310d2` |

The [verifier](../../dev/scripts/verify.py) ran the repository's 36 mock integration tests against
the extracted server. A separate application used both packages for all 224 account, order,
recovery, concurrency and finalization tests. The verifier required 112 named tests to be runnable.
It excluded ignored tests before comparing the inventory. The integration suites remain outside both
archives. Per compiler, the verifier ran the directory example or its external copy ten times and
the account example once.

The [compile contract](../../dev/scripts/test_consumer_contract.py) accepted the positive consumer
with 20 checks for Send futures and rejected 405 invalid programs for the expected reasons. The
[provider application](../../dev/scripts/provider_consumer.rs) used 19 in-memory exchanges across
account management, issuance and investigation. Its
[checkpoint checks](../../dev/scripts/provider_consumer/checkpoints.rs) verify parent,
representation and budget joins. The [signed peer](../../dev/scripts/test_signed_peer.py) ran eight
TLS tests and two fixed-input tests. On macOS the
[Node.js recipient](../../dev/scripts/jws_reference.mjs) also checked 386 fresh envelopes per
compiler. The [OpenSSL comparison](../../dev/scripts/test_csr_interop.py) verified 15 newly signed
CSRs per compiler with OpenSSL 4.1.1.

### Dependencies

Both compilers agreed on all 128 main registry checksums, active versions and feature edges. The
[phase 4 graph counts](phase-4.md#package-identity) remain unchanged for the minimal, provider,
HTTPS, mock and workspace selections. Each active crate had one version per selection. The minimal
graph excluded both the bundled provider and transport. No active graph included `ring`. Target
resolution alone gives no execution evidence.

The main and fuzz workspaces together resolved 131 distinct registry archives. The local comparison
covered their 8,248 regular files, 233 license and notice files and 34 direct dependency
declarations. Both lockfiles regenerated byte for byte from the offline cache. All eight locked and
regenerated policy checks passed with cargo-deny 0.20.2 and advisory database
`5b2b7853b76ff541d8c5af72de0f8b919abed179`. This is a snapshot of the available cache and database.
The [notice limitations](phase-4.md#dependency-and-notice-checks) still apply.

An additional downstream experiment enabled `serde_json/preserve_order` alongside the three
[JSON features in CI](../../TESTING.md#local-checks-and-ci). Both compilers passed all 224 paired
tests with no ignored cases. A disposable manifest reproduced the selected dependency graph and
exposed four extra registry packages. On both compilers the workspace policy rejected the `Zlib`
declaration of `foldhash 0.2.0`. The unmodified workspace passed on both. The extra selection is
outside the package and policy results above.

### Parser campaigns

The [offline harness](../../dev/fuzz/README.md) passed 92 deterministic checks on each compiler. On
macOS arm64, cargo-fuzz 0.13.2 and nightly-2026-12-17 ran nine AddressSanitizer campaigns with seed
19012 and 180 seconds requested per target. The runner set a two-second per-input timeout and a
1,024 MiB process limit. All started from the measured sources. The run recorded 1,800,360
executions.

| Target  | Executions | Time (s) | Peak RSS (MiB) | Initial corpus SHA-256                                             |
| ------- | ---------: | -------: | -------------: | ------------------------------------------------------------------ |
| csr     |    292,283 |      181 |            173 | `84b49e2280e6ee43e07ba100e33205ba746b552499a194f86889411483b6546f` |
| order   |     22,432 |      181 |            149 | `9fff50c74385cfd795fb062d34a12368a3d5093d2c50f7756ea82fb9d09665fb` |
| chain   |     14,181 |      181 |            144 | `8e58faf8a75a0612861a9b7659735be7440ed1421cbe089036e3496fd13f9469` |
| account |     29,624 |      181 |            150 | `07aa002ca390e38ce2bf8b00fbe9b714d63e823f724b7dd8079e5ff7f767b378` |
| url     |    396,485 |      181 |            147 | `4ba0b4ee150234ca34ef6420dd539fd24aa80cbbefa91c19ef5eb2135176ac53` |
| json    |    227,767 |      181 |            187 | `abec15925a61cde1d5fd9a9775ee64e23a8a008b464619be220b8a059c9885e4` |
| link    |    197,376 |      181 |            143 | `ebb60acb06e6edf9e52248531a908cbd3b2fd7dc5f576a201885781c18240e09` |
| retry   |    286,307 |      181 |            124 | `7581d91c570fef3cc4f8eb3151020cc5ccd57f7f43b5bb1fefaf866022ac9c31` |
| framing |    333,905 |      181 |            143 | `50712af5411f8b022fdb32c1bd7317ec8e16c07cad6201ec52f4023094ce6f99` |

These campaigns sample parser behavior, allocation bounds and selected invariants. They give no
coverage guarantee for other inputs, production transports or external implementations.

## Public issuance checks

- [Creation](../../dev/certwright/tests/orders/creation.rs) and
  [rereads](../../dev/certwright/tests/orders/read.rs) distinguish a provisional Location, a
  confirmed conflict and an unknown outcome. A complete valid order still closes submission if its
  certificate origin is denied. No handle grants access to the denied origin.
- [Overlapping replies](../../dev/certwright/tests/order_concurrency.rs) preserve earlier deadlines,
  terminal status and checked immutable fields. The
  [settlement tests](../../dev/certwright/tests/order_concurrency/settlement.rs) commit the newer
  result before the earlier ready transaction. An older commitment cannot revive submission.
- [DNS-01](../../dev/certwright/tests/orders/dns.rs) uses two distinct TXT values at a common owner.
  The [sibling checks](../../dev/certwright/tests/order_concurrency/sibling.rs) vary the start order
  of two reads and the timing of an acknowledgment. Unknown or elapsed facts stop the earlier
  approval before another nonce request or trigger. A supplemental test in a disposable export
  reversed the journal commits independently of local publication. It varied which reply carried a
  shorter deadline, an unknown status, malformed data or terminal failure. Across 64 scenarios per
  compiler, an overlapping reply never lifted a suspension or widened the window. This supplement is
  separate from the workspace counts.
- A [current ready creation](../design/16-decisions.md#1621-ready-orders-and-unread-authorizations)
  permits CSR preflight without fetching an unread authorization. Known facts still constrain
  eligibility. [Finalization](../../dev/certwright/tests/finalization.rs) binds a checked CSR and a
  key reservation to one submission owner. A shorter authorization window before dispatch prevents
  the debit. After the debit the journal settles the charge without a transport handoff.
- [Order search](../../dev/certwright/tests/orders/listing.rs),
  [primary retrieval](../../dev/certwright/tests/orders/download.rs) and
  [collection history](../../dev/certwright/tests/orders/collection.rs) preserve the original
  grants. A [competing debit](../../dev/certwright/tests/orders/budget.rs) can prevent nonce
  acquisition, fallback or signing. A settled bodyless response costs zero body bytes. An
  interrupted body can forfeit the entire reservation.
- [Resource records](../../dev/certwright/tests/issuance_records.rs) validate identifiers, parent
  revisions and active limits. [Live projections](../../dev/certwright/tests/orders/records.rs)
  distinguish observations of identical bytes. Agreement between supplied records cannot prove that
  both histories are complete.

## Worker loss

The [order recovery suite](../../dev/certwright/tests/order_recovery.rs) contains twelve supervisor
tests and one child entry point. The supervisor retains the journal, inventory and TLS peer. It
counts every start, including nested workers in a competing admission, and verifies each forced
exit. The table gives totals for **one TLS version on one compiler**. Both TLS 1.2 and TLS 1.3 ran
all scenarios. A second count in a disposable export recorded joined child statuses, signer calls,
settlements and the peer journal after shutdown.

| Scenario                        | Scripts | Children | Stops | Requests | Signed POSTs | Signatures | Debits | Settlements | Effects |
| ------------------------------- | ------: | -------: | ----: | -------: | -----------: | ---------: | -----: | ----------: | ------: |
| Creation and reconciliation     |       8 |       23 |    12 |       85 |           39 |         39 |     85 |          76 |       8 |
| DNS acknowledgment              |       3 |       11 |     3 |       60 |           42 |         42 |     60 |          57 |       6 |
| Interrupted first submission    |       3 |       11 |     3 |       39 |           21 |         21 |     39 |          36 |       6 |
| Live retry and volatile refusal |       2 |        2 |     0 |       11 |            7 |          7 |     11 |          11 |       3 |
| Before successor dispatch       |       8 |       24 |     8 |      112 |           64 |         64 |    112 |         112 |      16 |
| Successor debit or peer effect  |       2 |       10 |     2 |       27 |           15 |         16 |     28 |          26 |       3 |
| Successor reply and release     |       3 |        9 |     3 |       42 |           24 |         24 |     42 |          41 |       6 |
| Primary delivery and accounting |       3 |        9 |     6 |       42 |           24 |         24 |     42 |          37 |       6 |
| Total per TLS version           |      32 |       99 |    37 |      418 |          236 |        237 |    419 |         396 |      54 |

Each complete suite therefore launched 198 children, including 74 forced stops. The peer verified
472 signed POSTs among 836 requests. There were 474 signatures, 840 admissions, 838 debits, 792
settlements and 108 recorded peer effects. One successor per TLS version stopped after dispatch but
before transport handoff. Its debit and signature remain without a matching peer request. The
initial 62-child measurement describes `71b90db`, which had ten scripts per TLS version. It included
both nested conflict workers.

The [retry cases](../../dev/certwright/tests/order_recovery/retry.rs) interrupt the parent and
successor on either side of reservation transfer, response acknowledgment, settlement and release. A
missed reply cannot justify another submission. Repeated release of a prior reservation leaves a
later owner's pin intact. The [primary cases](../../dev/certwright/tests/order_recovery/primary.rs)
interrupt delivery after the head, after decoding and after settlement but before the application
commits the artifact. The first two forfeit 4,096 reserved bytes. The third retains the measured
charge. No restart recovers an uncommitted candidate.

## Isolated DNS-01

The [isolated runner](../../dev/scripts/pebble/README.md) used three strict Pebble v2.10.3 servers
and a private DNS responder. Fresh Linux x86-64 clients ran under emulation with only loopback. The
source manifest matched the measured revision. Each compiler produced the following results.

| Flow           | Result                                                  | Issuer TXT lookups |
| -------------- | ------------------------------------------------------- | -----------------: |
| Ordinary       | One name, default profile                               |                  3 |
| Wildcard       | EAB, short-lived profile                                |                  3 |
| Combined       | Apex and wildcard, two simultaneous values at one owner |                  6 |
| Changed answer | Invalid authorization and order, no CSR submission      |                  3 |
| Reuse          | Two orders, one authorization, different leaf keys      |                  3 |

Each run recorded six triggers, 60 settled exchanges and five primary downloads. Polling counts can
vary with scheduling. OpenSSL independently confirmed the five CSR signatures, distinct leaf keys,
six SAN entries, ordered DER blocks, TLS server purpose, validity and chains to the corresponding
management roots. Checks with a different leaf key, an incomplete SAN set, reversed DER order and a
foreign root all failed as expected. The default certificate policy refused the extra media
parameter before the caller chose the
[local fixture profile](../design/16-decisions.md#1614-isolating-the-local-certificate-media-exception).
The DNS responder verified cleanup after each case. Both runs removed all disposable containers.

## Reproduction and limits

Follow the [build and package checks](../../TESTING.md#local-checks-and-ci), the
[loopback suites](../../TESTING.md#loopback-https-and-worker-loss) and the separate
[local Pebble instructions](../../TESTING.md#isolated-dns-01-issuance). Use the runner from the
measured revision. All inputs were synthetic. No external CA, staging environment or real account
participated.

To repeat the principal optimized selections, start in `dev/` at the measured revision with
dependencies cached. The first command inside the loop runs the whole workspace. The remaining
commands select the integration, signing, mock and nonce cases. Use separate build directories when
testing different source revisions.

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
      --test finalization --test order_concurrency -- --test-threads="$threads"
    cargo "+$compiler" test --release --frozen --all-features -p certwright \
      --lib exchange::tests::signing:: -- --test-threads="$threads"
    cargo "+$compiler" test --release --frozen --all-features -p certwright-mock \
      --test signed -- --test-threads="$threads"
    cargo "+$compiler" test --release --frozen --all-features -p certwright \
      --lib nonce::tests:: -- --test-threads="$threads"
  done
done
```

For the additional process counts, run the exact case in a fresh test process each time. Require one
pass, no ignored tests and a zero exit status on every run. See the
[parser runner](../../dev/fuzz/README.md) for the separate nightly prerequisites.

A surviving supervisor establishes worker recovery only. Production durability, power loss and
distributed agreement need separate evidence. A local chain to a fixture root is no evidence of
public trust. Alternate collection, ARI, replacement, revocation, MTC and external interoperability
remain outside these measurements.
