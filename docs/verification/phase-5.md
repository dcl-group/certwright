# Phase 5 verification

## Scope

The public client implements scoped orders, DNS-01 material and explicit acknowledgment, CSR
submission, read-only order search and ordinary primary download. It returns unverified certificate
material. The caller owns propagation checks, private keys, policy, trust, storage and scheduling.
The [design](../design/README.md) includes additional work. This record neither freezes the API nor
qualifies a release.

## Implementation measurements

This is the initial review record. The observations below identify their inputs separately. Final
clean builds, package provenance, repeated local issuance, independent review and any required
corrections are pending. The [previous measurements](phase-4.md) apply to the account baseline.

### Build matrix

At `08faecc` the five public HTTPS suites passed 136 cases on Rust 1.100.1 in an isolated source
export. The verifier checks 26 required names before running them against both extracted packages.
At `14458f9` the separate [signed peer runner](../../dev/scripts/test_signed_peer.py) passed all 11
cases with Node.js on Rust 1.99.0 and 1.100.1. The first combined run at `95812e4` detected two
outdated private request initializers in this runner. The repair supplies no issuance authority to
these isolated signing tests.

### Package checks

The [compile contract](../../dev/scripts/test_consumer_contract.py) at `92aa9fc` passed 400 expected
rejections and a positive consumer including 19 future checks on Rust 1.100.1. The
[provider application](../../dev/scripts/provider_consumer.rs) ran 19 exchanges with synthetic
identities and no sockets. Its normal dependencies exclude the mock and bundled client transport.
Its test dependency exercises the separately extracted mock. Check the
[checkpoint comparisons](../../dev/scripts/provider_consumer/checkpoints.rs) independently from
worker recovery.

### Parser campaigns

The initial [nine campaigns](../../dev/fuzz/README.md) used the client at `c868f97` and the
`dev/fuzz` tree in `db3ae9f`. With 90 seconds requested per target, all nine finished with a
combined 2,697,873 executions. The order and chain targets contributed 37,358 and 31,421. These
short runs exercise parsing, budgets and selected invariants. They do not measure trust or include
later client changes.

## Public issuance checks

- [Creation](../../dev/certwright/tests/orders/creation.rs) and
  [reads](../../dev/certwright/tests/orders/read.rs) distinguish a safe provisional Location,
  confirmed disagreement and an unresolved creation. Check explicit and default profile selection,
  expiry, terminal states and stale permissions. A conflicting head can suspend use before a
  complete representation exists.
- [DNS-01](../../dev/certwright/tests/orders/dns.rs) uses separate token-derived values at a shared
  owner. A read has an empty payload. Only a consumed propagation approval permits a trigger. An
  unusable parent link withdraws a previous selection even if the body never arrives.
- [Finalization](../../dev/certwright/tests/orders/finalize.rs) compares the original signed DER on
  the wire and preserves an uncertain submission across a new ready observation. The separate
  [coordination suite](../../dev/certwright/tests/finalization.rs) tests exclusive retry transfer,
  abandoned allocations, pin release, cancellation, lost acknowledgments and competing operations.
  Its journal models durable commits in memory.
- [Listing](../../dev/certwright/tests/orders/listing.rs) verifies a bounded search, restored
  cursors and read-only inspections. [Downloads](../../dev/certwright/tests/orders/download.rs) and
  [collections](../../dev/certwright/tests/orders/collection.rs) check byte charges, interrupted
  delivery, nonce costs, the fetched representation and the separate receipt, attempt and ledger
  joins.
- [Resource records](../../dev/certwright/tests/issuance_records.rs) use independent JSON inputs,
  parent revisions and active limits.
  [Live projections](../../dev/certwright/tests/orders/records.rs) distinguish different
  observations of the same bytes. Authentication of the current original rows remains outside the
  codec.

## Worker loss

The [supervisor](../../dev/certwright/tests/order_recovery.rs) retains a journal, an inventory and
an independent TLS peer while the client process exits. Six tests exercise ten schedules on each of
TLS 1.2 and 1.3. A seventh test is the worker entry point. The expected total is 62 child processes,
24 hard stops and 242 HTTP exchanges per suite. Compare each request with its recorded debit and the
peer's effect.

The cuts include creation with and without a Location, a competing stale read, loss of a quarantine
acknowledgment, a DNS trigger and finalization. A missing reply or a saved head alone cannot permit
a second effect. An authorized read can reconcile the original reference. Recovery never invents a
missing order URL.

## Isolated DNS-01

On `6a9ec0916e88c5d954aa33c0207b548e64da7fef` the
[isolated runner](../../dev/scripts/pebble/README.md) used three strict Pebble v2.10.3 servers and a
private DNS responder. Fresh Linux/amd64 clients ran under emulation with only loopback. Each of
Rust 1.99.0 and 1.100.1 produced these results.

| Flow           | Result                                                  | Issuer TXT lookups |
| -------------- | ------------------------------------------------------- | -----------------: |
| Ordinary       | One name, default profile                               |                  3 |
| Wildcard       | EAB, short-lived profile                                |                  3 |
| Combined       | Apex and wildcard, two simultaneous values at one owner |                  6 |
| Changed answer | Invalid authorization and order, no CSR submission      |                  3 |
| Reuse          | Two orders, one authorization, different leaf keys      |                  3 |

Each run observed six triggers and 60 settled exchanges, including explicit polling. Counts can vary
with scheduling. The DNS fixture checked cleanup. OpenSSL independently confirmed five CSR
signatures, five distinct leaf keys, six SAN entries, the ordered DER blocks, TLS server purpose,
validity and chains to the corresponding management roots. The default certificate policy refused
the extra media parameter before the caller chose the
[local fixture profile](../design/16-decisions.md#1614-isolating-the-local-certificate-media-exception).
All disposable containers were removed.

## Reproduction and limits

Follow [the build and package checks](../../TESTING.md#local-checks-and-ci), the
[loopback suites](../../TESTING.md#loopback-https-and-worker-loss) and the separate
[local Pebble instructions](../../TESTING.md#isolated-dns-01-issuance). Use the runner from the
revision under test. No public CA, staging environment or real account was used.

The surviving supervisor does not establish process-independent storage durability, power-loss
recovery or agreement among distributed writers. A local chain to a fixture root is no evidence of
public trust. Alternate collection, ARI, replacement, revocation, MTC and external interoperability
remain outside these measurements.
