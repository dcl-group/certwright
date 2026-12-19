# Phase 4 verification

## Scope

The client implements account lookup, registration, authenticated refresh, contact changes and the
account root of the provisional v1 format. These
[public operations](../../dev/certwright/src/account/operations.rs) share the
[signed executor](phase-3.md#replay-and-admission) and [transport](phase-2.md#single-use-https). The
public API remains provisional. See the [source revision](#implementation-measurements) and
[local commands](../../TESTING.md#loopback-https-and-worker-loss).

The first review covered `012b3eeabc50e5a4fb824fbe808f619239e7139a`. The measured implementation
adds early conflict handling, exact optional-field diagnostics and worker recovery checks. All
server interactions here used isolated synthetic inputs. This is a local development record. Hosted
CI, public CA behavior and release artifacts remain unverified.

## Implementation measurements

The source revision is `03e8653e84f6bb87ba9743e3fe13b876fa9c5f5d`. Its Git tree is
`9f420c5ae62331d357a7495bcc8c827204d24a01`. The snapshot contains 297 tracked files. The SHA-256 of
the source manifest is `69e10165aa6f7285ea8d63ff178f8d11b7b7e0cbf24333eff977d387b64bad1d`. To
reproduce it on a Unix host with a clean checkout of this revision, write one SHA-256 line per
unmodified Git blob, sorted by root-relative path. Each line contains the lowercase hex digest, two
spaces, the root-relative path and LF. Include the hidden files. Reproduce the digest from the clean
repository root with LF line endings and no filters.

```sh
git ls-files -z | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
```

### Build matrix

The table gives passing test counts for each of Rust 1.99.0 and 1.100.1. The source selections
matched by suite and test name on macOS arm64 and in offline Debian x86-64 containers under local
emulation on Apple Silicon. The containers had only loopback access. The three rightmost test
columns show separate package checks on macOS. A client-only selection has no corresponding mock
feature.

| Selection                  | Source tests | Extracted client | Client consumer | Extracted mock |
| -------------------------- | -----------: | ---------------: | --------------: | -------------: |
| Workspace defaults         |          502 |              299 |               1 |             13 |
| Workspace without defaults |          502 |              299 |               1 |             13 |
| Client, AWS-LC only        |          468 |              302 |               2 |            n/a |
| Client, HTTPS              |          581 |              325 |               3 |            n/a |
| Workspace, all features    |          630 |              325 |               3 |             13 |

The 630 all-feature workspace checks comprise 598 tests and 32 doctests. Each compiler also passed
375 JSON checks with unified dependency features on both systems. On macOS, the verifier ran 36
repository integration tests against the extracted mock and 56 account tests against both extracted
packages together. Both sets of test sources live outside the packages. This yields 4,749 Rust test
executions per compiler across repeated selections on macOS. The verifier ran the directory example
or its external copy 10 times and the provider-only account example once per compiler. The fresh
offline MSRV run regenerated the same lock from the available registry cache and matched the
complete verifier inventory. This records the local resolution. A later registry update can change
it.

Separately, [the Rust contract runner](../../dev/scripts/test_consumer_contract.py) compiled a
positive control and rejected 170 incorrect programs on each compiler. The
[provider consumer](../../dev/scripts/test_provider_consumer.py) verified seven in-memory exchanges
in a separate application with both extracted packages. The
[wire runner](../../dev/scripts/test_signed_peer.py) passed 8 TLS tests and 2 fixed-vector checks on
each host and compiler. On macOS, each compiler also ran the independent
[Node.js recipient](../../dev/scripts/jws_reference.mjs) over 386 fresh envelopes. The
[OpenSSL comparison](../../dev/scripts/test_csr_interop.py) ran on macOS with OpenSSL 4.1.1. These
checks are outside the table.

The optimized macOS workspace matched all 630 source tests with all features. The 269 focused
account, discovery, exchange, HTTPS, recovery, signing, nonce and signed mock checks passed with 1,
4 and 12 test threads. Two contention cases ran in 256 additional processes per compiler, half for a
shared operation ID and half for a dispatch that must resample after waiting. This makes 1,693
optimized executions per compiler. Each Linux compiler repeated 163 account, discovery, exchange,
HTTPS and recovery checks and 69 signed executor checks three times. These counts describe the
selected cases and repetitions. They make no claim of scheduler fairness or exhaustive interleaving
coverage.

### Package identity

Both Cargo versions produced the same bytes for each local archive at the implementation revision.
Each embedded Git revision matched the clean checkout. Changing only the documentation commit can
change the archive digest because Cargo embeds a revision. Nothing was published.

| Archive                       | Files | SHA-256                                                            |
| ----------------------------- | ----: | ------------------------------------------------------------------ |
| `certwright-0.1.0.crate`      |   134 | `6d902130f7d2a4364b8dfc07e9498f9c9d021be49135d65818ddfed44c1b84d4` |
| `certwright-mock-0.1.0.crate` |    17 | `52a16a6603876230eaa749dd8050d8009cef12d2be193b69f7be36e2093a1144` |

The workspace lock contained 128 registry packages. Both toolchains agreed on the checksums, active
versions, features and license inventory. The client and mock rows include normal and build
dependencies. The workspace row also includes development dependencies. Resolving a graph for a
target does not imply execution there.

| Build                   | All targets | macOS arm64 | Linux x86-64 | Linux arm64 |
| ----------------------- | ----------: | ----------: | -----------: | ----------: |
| Client without defaults |          47 |          43 |           43 |          43 |
| Provider                |          60 |          53 |           53 |          53 |
| HTTPS                   |          85 |          75 |           75 |          75 |
| Mock                    |          50 |          43 |           43 |          43 |
| Workspace               |          93 |          83 |           83 |          83 |

No second active version of a crate or active `ring` dependency appeared. The minimal client
excluded the bundled provider and transport. The provider selection excluded the bundled transport.
The workspace includes the test server. See the [dependency policy](../../dev/deny.toml) and
[feature decisions](../design/13-features-dependencies.md) for scope.

### Dependency and notice checks

The main and fuzz workspaces used cargo-deny 0.20.2 with the local advisory database at
`5d94d31d658764648610f41b095c1408ac29fa34`. On both compilers the locked and freshly resolved
offline selections passed all eight policy checks. The review compared 131 unique registry archives
with 8,248 regular files in the local cache and found 233 bundled license or notice files. Hashes of
the 26 bundled AWS-LC object files matched their archives. This does not verify a Windows build, an
independent native rebuild or a later advisory database.

Each active package in the main graph contained notice material. Two packages outside that selection
have a license declaration without a separate notice file in their archive.
[stats_alloc 0.1.10](https://raw.githubusercontent.com/neoeinstein/stats_alloc/be31f749696faab326bf18b5dd75eaf93010693d/Cargo.toml)
is used only by the unpublished fuzz workspace.
[asn1-rs-impl 0.2.0](https://raw.githubusercontent.com/rusticata/asn1-rs/a20e5f7319c896737ad0f2557037817b91ad854f/impl/Cargo.toml)
is present in the main lock and inactive in all reviewed selections. Keep the distinction between
resolved metadata, active dependencies and the material accompanying a distributed tool.

### Parser campaigns

The isolated fuzz harness passed 75 deterministic checks per compiler. The macOS AddressSanitizer
campaigns used `nightly-2026-12-17` and completed 4,585,190 executions. The
[runner](../../dev/fuzz/run.py) records the initial input hashes. Throughput and the generated
corpus can vary. Repeat the [local checks](../../TESTING.md) to reproduce the selection.

| Target  | Executions | Time (s) | Peak RSS (MiB) | Initial corpus SHA-256                                             |
| ------- | ---------: | -------: | -------------: | ------------------------------------------------------------------ |
| csr     |    797,661 |      181 |            159 | `84b49e2280e6ee43e07ba100e33205ba746b552499a194f86889411483b6546f` |
| account |    133,203 |      181 |            159 | `07aa002ca390e38ce2bf8b00fbe9b714d63e823f724b7dd8079e5ff7f767b378` |
| url     |    989,506 |      181 |            158 | `4ba0b4ee150234ca34ef6420dd539fd24aa80cbbefa91c19ef5eb2135176ac53` |
| json    |    655,403 |      181 |            182 | `abec15925a61cde1d5fd9a9775ee64e23a8a008b464619be220b8a059c9885e4` |
| link    |    508,881 |      181 |            149 | `ebb60acb06e6edf9e52248531a908cbd3b2fd7dc5f576a201885781c18240e09` |
| retry   |    813,688 |      181 |            124 | `7581d91c570fef3cc4f8eb3151020cc5ccd57f7f43b5bb1fefaf866022ac9c31` |
| framing |    686,848 |      181 |            155 | `50712af5411f8b022fdb32c1bd7317ec8e16c07cad6201ec52f4023094ce6f99` |

The campaigns target the parsers in the table. They do not qualify a signer, proof of possession,
certificate chains or a remote service. Hosted CI and Windows remain unverified.

## Reproduction

Run the [workspace and package checks](../../TESTING.md#local-checks-and-ci), including the external
application with the mock and client extracted from their own archives. From `dev/`, exercise the
principal account boundaries with the following commands. Repeat each Cargo command with `+1.99.0`
and `+1.100.1` after `cargo`.

```sh
cargo test --frozen -p certwright --no-default-features --test approval --test contacts --test resume
cargo test --frozen -p certwright --all-features --lib exchange::tests::signing::
cargo test --frozen -p certwright --features https --test accounts --test account_recovery
cargo run --frozen -p certwright --no-default-features --features aws-lc-rs --example account
python3 -I -B scripts/test_consumer_contract.py 1.99.0
python3 -I -B scripts/test_consumer_contract.py 1.100.1
python3 -I -B scripts/test_provider_consumer.py 1.99.0
python3 -I -B scripts/test_provider_consumer.py 1.100.1 --lint
python3 -I -B scripts/test_signed_peer.py 1.99.0 --node
python3 -I -B scripts/test_signed_peer.py 1.100.1 --lint --node
```

See the [extra request checks](../../TESTING.md#fresh-certificate-requests) and
[parser runner](../../dev/fuzz/README.md) for separate prerequisites. The local Pebble comparison
uses a temporary host as described [below](#local-account-interoperation).

## Account checks

The [account suite](../../dev/certwright/tests/accounts.rs) uses an independent scripted HTTPS peer.
It checks signed JWK and KID requests, exact URL spellings, empty read payloads, current consent and
nested external binding on TLS 1.2 and 1.3. The application commits the account URL to the inventory
in a distinct step. A 200 on registration gives no proof of association. The
[external binding cases](../../dev/certwright/tests/accounts/binding.rs) vary the protected header,
payload and signature separately. A one-space change inside the encoded JSON changes the segment.
Reordering the outer members preserves it.

[Contact tests](../../dev/certwright/tests/accounts/contacts.rs) distinguish a missing echo, an
empty list and exact multiplicities. The
[test observer](../../dev/certwright/tests/accounts/journal.rs) copies the effect supplied at
settlement after the inner callback succeeds. Tests compare it with the returned row, including a
lost outer acknowledgment and a simultaneous stop. The built-in volatile journal retains the
settlement stage, byte count and failure. It provides no restart guarantee.

On a bound read or contact update, an unusable optional Location leaves the original KID intact. The
client retains the field diagnostic. A different usable Location withdraws earlier confirmations as
soon as the client checks the response headers, even if the body never arrives. An inactive or
unknown status also invalidates earlier views. After an unknown status, a fresh valid read can
supply a [new confirmation](../../dev/certwright/tests/accounts.rs). Retained handles stay invalid.
A deactivated or revoked account and a binding conflict block further use on the same client. See
the [overlapping requests](../../dev/certwright/src/exchange/tests/signing/lifecycle.rs) and
[lookup checks](../../dev/certwright/tests/accounts/lookup.rs).

[Directory decisions](../../dev/certwright/tests/approval.rs) bind a selected profile and reviewed
terms to one observation. The
[controlled signer](../../dev/certwright/src/exchange/tests/signing/consent.rs) also permits a
policy change during signing, dispatch or retry. An operator challenge can stop a waiting change or
its nonce request on either side of the debit. An authorized read remains possible. Resolving a
later challenge cannot revive an earlier permit. The
[operator tests](../../dev/certwright/tests/accounts/consent.rs) require the latest decision, fresh
discovery and explicit approval.

The [loopback check](../../dev/certwright/tests/support/signed_peer.rs) uses a simulated durable
observer. It requires one exact external binding across five rejected signatures and an accepted
sixth POST. A separate continuation checks the subsequent KID partition and a pin-free contact
update after a single nonce rejection. The peer accepts exactly one change. The
[lookup and read sequence](../../dev/certwright/tests/support/account_retry.rs) rejects each initial
read once. The JWK lookup reuses the fresh registration response nonce and proves no association.
The successful lookup supplies a fresh JWK nonce. The KID read still starts with HEAD, signs an
empty payload and preserves the original proof. This run has 14 exchanges, seven acknowledged
rejections and a single effect. The account suite also leaves a JWK nonce available before a KID
read. The [pool checks](../../dev/certwright/src/nonce/tests/cache.rs) verify that the pending key
and active account occupy separate partitions of one pool. The peer parses requests independently.
Both sides use AWS-LC for these exchanges.

## Worker loss

The [recovery consumer](../../dev/certwright/tests/account_recovery.rs) keeps the synthetic account
key, inventory, journal and independent peer alive in a supervisor while workers terminate. The
delayed-acceptance case models one verified submission waiting in a queue. An intervening negative
lookup cannot authorize replay. A later hit must match the original Location when known. An
unconfirmed contact update permits a separate authenticated read. One test stops the worker after
the peer accepts an update but before it replies. Another keeps the verified update queued through
the worker's death and two blocked restarts. The supervisor denies work during a synthetic 60-second
recovery hold. The peer applies the original update once. At expiry, only a separately approved
reconciliation can read the account. Reusing the original operation or choosing another ID cannot
repeat the change. A separate worker inherits quarantine on conflicting account locations. It
observes a denied inventory lookup and a blocked discovery before it can acquire a directory for
another signed call.

Seven supervising tests cover nine scenarios on each TLS version. An eighth test is the worker entry
point. The [supervisor](../../dev/certwright/tests/account_recovery/supervisor.rs) matches each
connection to its debit, TLS version, SNI and effect. Every connection must use a fresh handshake.
The table counts one run per TLS version. Requests include the signed POSTs, 19 discovery GETs and
22 nonce HEADs.

| Interruption or reconciliation                | Requests | Signed POSTs | Effects | Header acknowledgments | Settlements |
| --------------------------------------------- | -------: | -----------: | ------: | ---------------------: | ----------: |
| Lost registration response                    |        6 |            2 |       1 |                      5 |           5 |
| Registration stopped after headers            |        6 |            2 |       1 |                      6 |           5 |
| Truncated account                             |        6 |            2 |       1 |                      6 |           6 |
| Complete account before local confirmation    |        6 |            2 |       1 |                      6 |           6 |
| Delayed registration with an intervening miss |        9 |            3 |       1 |                      8 |           9 |
| Conflicting lookup                            |        6 |            2 |       1 |                      6 |           6 |
| Contact update without an echo                |        8 |            3 |       2 |                      8 |           8 |
| Stop after contact acceptance                 |        8 |            3 |       2 |                      7 |           7 |
| Stop before contact acceptance                |        8 |            3 |       2 |                      7 |           7 |
| Total                                         |       63 |           22 |      12 |                     59 |          59 |

The two identical totals of 59 cover different attempts. The queued registration settles with an
unknown effect and no headers. The cut after registration headers has a receipt but no settlement.
In both contact cuts the interrupted update still has no header acknowledgment or settlement after
reconciliation.

The [record tests](../../dev/certwright/tests/resume.rs) check exact URL, UTC, inventory and
revision binding against independent caller inputs. Neither a saved status nor a retained Location
authorizes a new mutation. The [offline example](../../dev/certwright/examples/account/main.rs)
exercises the caller's choices inside one process.

## Parser coverage

The [account harness](../../dev/fuzz/src/account.rs) checks outbound contacts, an authenticated
record context supplied by the test and two public registration responses. A generated 201 must
succeed. A separate 200 uses the original input. The test compares accepted fields with a separate
JSON tree. It also checks the observed account's complete saved projection. The 256 generated
selectors vary status, listing, contact shape and association policy. Deterministic tests cover
escaped duplicate names, contact counts and size limits.

This target shares Serde JSON, general URI syntax and target parsing with the client. It cannot
decide independently whether every rejected input should have been accepted. The
[in-memory peer](../../dev/fuzz/src/account/wire.rs) uses inert cryptographic adapters. The 8 MiB
harness allocation bound includes both registrations and excludes the subsequent comparison of an
accepted input with the separate tree.

The [request harness](../../dev/fuzz/src/csr.rs) checks arbitrary inputs and independently
constructed requests with both DNS names. It verifies exact accepted bytes, key and digest input
identity, smaller caller limits, canonical lengths and a closed set of open-value tags. Its provider
recognizes one public test key and returns sentinel digests. It cannot verify a signature. The
[open value tests](../design/07-orders-dns01.md#open-values-in-a-request) include the first
subidentifier boundaries at 39, 40, 79, 80, 119, 120, 127 and 128.

A separate comparison used OpenSSL 4.1.1 and the client at
`f3daf9b8eea1eb963b417000a2ad5151e3143629`. The client library source and locked dependencies match
the measured revision. The [CSR consumer](../../dev/scripts/test_csr_interop.py) received new
requests with two additional extensions. The values for `1.2.3` and `1.2.4` were `06 02 78 01` and
`06 03 88 37 03`. OpenSSL converted them to and from `2.40.1` and `2.999.3`. Both values survived
all 15 request checks on each compiler. The
[typed identifier restriction](../design/16-decisions.md#165-reading-a-caller-signed-request)
applies to the extension IDs themselves. Do not apply it to an object identifier inside an unrelated
extension.

## Local account interoperation

A separate test application exercised
[Pebble v2.10.3](https://github.com/letsencrypt/pebble/releases/tag/v2.10.3) at
`5caaab384f267491d407b1ecaf2286cb69078fc4` in strict mode with
[the pinned terms](../vectors/pebble.json). One fresh instance required EAB, the other omitted it.
Use the same settings for each compiler. Isolate the client and both peers on loopback with a
separate test resolver, no external interface, no published ports and no system DNS. Trust only the
fixture root. Keep random nonce rejection off. Use new keys for every run. Only synthetic contacts
and accounts belong on this fixture.

| Test input       | SHA-256                                                            |
| ---------------- | ------------------------------------------------------------------ |
| Pebble image     | `0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef` |
| DNS test image   | `0152c8cb506e2ecba2900ed47d23932e27e3e6575a7d2c8ef93c7719ee3dea4c` |
| TLS root DER     | `51eb79799d8ed32a3dc86854bf2cfa36a022a32e4a776e8eaa5caa98dffab5bf` |
| Local Rust probe | `63a0c2c5d7b3f0d5848ae381e4dea006a6751e4f3b8f4452487a79a438b18ff6` |

The Rust probe ran outside the packages. The two Linux toolchains ran it as a temporary integration
test in a clean export of the measured implementation revision. The test counted signed payloads by
operation before forwarding each request to the bundled TLS connector. It checked the inner header
and public key for EAB. The server independently checked the signatures.

- Withhold the loopback route for each of the advertised revocation and renewal endpoints in turn.
  Each case saw a directory 200, refused publication locally and sent no enrollment. With both
  routes available, select each of the two advertised profiles locally.
- Withhold consent or the required EAB. A fresh key without an existing claim cannot sign even a
  lookup. Each refusal spent zero exchanges. An approved registration with one credit spent it on a
  nonce HEAD, fenced the unsent parent and left the role pending.
- Use the original key for a lookup. Observe the settled 400 miss. The independent reason to proceed
  was the proven unsent parent and fresh test approval. Register once, confirm the 201 in the
  inventory and look up the same binding. Only the creation with an exact reflection proved
  association.
- Encode, decode and resume the account. Read, replace contacts, read again, request an approved
  clear and issue a final read. The server
  [omits empty contacts](https://github.com/letsencrypt/pebble/blob/v2.10.3/acme/common.go#L40-L47).
  Both the clear and later read omitted the member. The clear returned `UpdateUnconfirmed(Missing)`
  and an unknown effect. No automatic replay followed.

On Rust 1.99.0 and 1.100.1, each positive run required 13 requests. One GET, four HEADs and eight
signed POSTs covered the complete sequence. These counts exclude the two separate directory
refusals. This exercise covered discovery, nonce and account endpoints. The isolated resolver did no
validation work. The [issuance gate](../design/15-testing.md#153-environment-gates) requires
separate DNS-01 and certificate evidence.

## Limits

The mock records synthetic effects, and the worker tests retain a supervisor. These checks cover no
supervisor loss, authenticated production storage, rollback resistance or distributed coordination.
Profile echoes require order tests. This account milestone leaves issuance, ARI, revocation, public
CA behavior and release qualification open.
