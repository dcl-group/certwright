# Optional MTC and HTTPS policy checks

The December 26, 2026 local functional checks cover source revision
`f0bcbc043fe3f575a80c96515e85f4a3ab128a13`, tree `640e5d3f24481a484acb0754d7b8a7f600355c33`. The
SHA-256 of the sorted list of 577 tracked file digests is
`e55fd2cc5ca56a9c37f5e3c40f25c3400eeec6de7725f1478f66132e28983052`. This was a development snapshot
before the package version change. The published 0.1.0 archives do not include these additions.

## Local checks

On macOS arm64, Rust 1.99.0 and 1.101.0 passed the same 1,225 workspace cases including doctests
with all features. The 20 dependency and package guard tests passed on each compiler. Rust 1.101.0
checked all targets with strict Clippy for the workspace and the HTTPS client without MTC. Reproduce
in a clean checkout from the repository root.

```sh
git ls-files -z | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
cd dev
for toolchain in 1.99.0 1.101.0; do
  cargo +"$toolchain" test --locked --workspace --all-features
  RUSTUP_TOOLCHAIN="$toolchain" python3 -B scripts/test_verify.py
done
cargo +1.101.0 clippy --locked --workspace --all-features --all-targets -- -D warnings
cargo +1.101.0 clippy --locked -p certwright --no-default-features --features https --all-targets -- -D warnings
```

The [independent peer](../../dev/mock/tests/transport.rs) offered a restricted TLS 1.3 group and
reported the actual selection. The [connector tests](../../dev/certwright/tests/https/tls.rs) used
both DER and prepared root inputs. The default accepted a TLS 1.2 peer and a TLS 1.3 peer limited to
X25519. The required policy stopped both before HTTP, with one connection and no weaker retry per
dispatch. Both policies negotiated X25519MLKEM768 with a compatible peer. The
[offer check](../../dev/certwright/src/https/tests.rs) examined the actual supported groups and
rejected a missing provider capability. Dedicated tests compared version and group after success,
framing refusal, an ALPN failure after TLS and HTTP failure. Old scope-only adapters cannot opt in
to required hybrid by returning a positive route check.

The [account](../../dev/certwright/tests/accounts.rs), [order](../../dev/certwright/tests/orders.rs)
and [revocation](../../dev/certwright/tests/revocation.rs) scenarios include compatible TLS 1.2 and
required hybrid TLS 1.3. Their [shared assertions](../../dev/certwright/tests/support/connection.rs)
compare the peer group with reported client evidence. These include nonce exchanges, DNS-01
operations, certificate downloads, ARI and replacement. The
[MTC consumer](../../dev/certwright/tests/mtc_consumer.rs) requires hybrid TLS for all five scripts
and checks ordinary, flexible and strict format decisions with an ES256 account and a caller-signed
ML-DSA-44 request. The transport group is independent of the subject key and certificate proof.

## Retrieval and restart

The [property tests](../../dev/certwright/tests/mtc_properties.rs) cover the pinned binary vectors,
group bounds, opaque values and malformed lists. The
[path cases](../../dev/certwright/tests/orders/mtc.rs) include primary publication, delayed 202
responses, a later 200, mixed relations, limits, clock corrections, cancellation and aggregate
charges. An ordinary constraint arriving during signing can stop the pending request before debit. A
conflict during settlement preserves the charge and the previously usable primary.

The [restart test](../../dev/certwright/tests/orders/mtc/restart.rs) reopens a collection with new
creation disabled, checks old and current approvals at equal clock readings and after a UTC
correction, then spends the last two attempts on a nonce and the due POST. The
[retry cases](../../dev/certwright/tests/orders/mtc/restart/retry.rs) check a definitive badNonce
refusal, full and exhausted credit and lost settlement acknowledgments. A complete unambiguous
[profile refusal](../design/06-directory-accounts.md#61-discovery) closes the rejected attempt
without a profile change. [Worker tests](../../dev/certwright/tests/mtc_recovery/stores.rs)
interrupt two synthetic store layouts around the shared destination commit. The tests rely on the
application for authenticated chronology and fencing.

A separate rebind test stops an operation during allocation. A rejected snapshot preserves the live
path. A successful rebind with all remaining bytes reserved returns no paths and retires the old
approval before admission. [Interruption tests](../../dev/certwright/tests/orders/mtc/visits.rs)
check cancellation and deadline expiry after a 202 head through two aliases. An
[independent destination](../../dev/certwright/tests/orders/alternates/ledger.rs) can still spend
the exact remaining grant after a failed ordinary visit.

The paired consumer ran all 535 selected cases against the two extracted development archives on the
minimum compiler. With optimizations enabled, both compilers ran the 219 order tests at 1, 4 and 12
test threads. Each new empty-rebind, alias and expiry case also passed in 16 separate processes per
compiler. An initial cache reuse returned the old 216-case suite on Rust 1.101.0. Test name
comparison detected the omission. Both compilers rebuilt the library and test executable before the
reported runs.

## Delivery and recovery recheck

The follow-up on `577520a8f7ced89e713015a988f4727c0427fec9` used tree
`6d4386db49f721b16e4e3176c719eeb4f96bc403`. Running the inventory command above on this revision
gives SHA-256 `b6e43da4c8175a3992718344a8b52861ecd02b78bad6d289838cfbbe579a32cd` for 583 files. Rust
1.99.0 and 1.101.0 passed the same 1,232 all-feature cases and 20 package policy checks. The minimum
compiler passed the 542 paired cases with extracted packages. Each compiler rebuilt the optimized
library and order suite, ran all 226 order cases at 1, 4 and 12 threads and repeated ten recovery
and interruption cases 16 times in separate processes.

The previous tests stopped at headers. A stop after settlement could still leave a decoded 202
eligible for another request. The [updated visits](../../dev/certwright/tests/orders/mtc/visits.rs)
stop at both points and lose a settlement acknowledgment. A recorded schedule alone cannot authorize
another visit. An independent destination receives the exact residual credit for both complete and
interrupted reads.

The [new rebind cases](../../dev/certwright/tests/orders/mtc/restart/rebind.rs) exercise a provider
error, a changed poll digest at full reservation, an expiry after the clock sample, a plan's
certificate reference and two overlapping restorations. A failed rebind preserves the previous
timing origin. When the reserved dispatch is reconciled as a new 202, the original ledger and the
new timer are both retained. These tests cover client-side permission checks with a surviving
supervisor. The application must also authenticate and serialize its own storage transactions.

## Compatibility with the published pair

The [0.1.0 archives](0.1.0.md#published-artifacts) passed all 469 original paired consumer cases on
Rust 1.99.0 and 1.101.0. Against the development archives from `577520a`, the unchanged suite passed
468 cases on each compiler. The sole failing assertion in
[`only_created_can_supply_a_location_and_invalid_profile_never_falls_back`](https://github.com/dcl-group/certwright/blob/v0.1.0/dev/certwright/tests/orders/creation.rs#L339-L384)
expected `Certainty::Unknown` after an explicit HTTP 400 profile refusal. The client now reports
`Certainty::Rejected` and `CreationAction::Stop` for that case under the
[documented conditions](../design/06-directory-accounts.md#61-discovery).

In a separate copy of the test, changing just those two expectations for status 400 passed on both
compilers. The assertions on request counts, other statuses, the missing order and the absence of a
fallback stayed unchanged. Retain the old failure in comparisons with 0.1.0. The
[current test](../../dev/certwright/tests/orders/creation.rs) also checks the acknowledged, settled
refusal and ambiguous responses.

An additional 58 account, order reference and v1 record cases passed with both sets of archives on
each compiler. They include the original byte-for-byte account projection and all five
[issuance document projections](../../dev/certwright/tests/issuance_records.rs). These comparisons
exercise the public workflow and record contracts. They cannot establish compatibility for an
application's private database or policy.

## Scheduling and transfer checks

The final development run on `27fc0944ccdfe3fc4dfe951c51d4bcf86dbfd0cc` used tree
`ba46004100f58c04a752bf371d8bf57d11855bdb`. Its 585-file manifest has SHA-256
`eed1501e7ba6b7444ba2420f2456ff00c7f27b0027b093a2483b0521953bebf0`. Rust 1.99.0 and 1.101.0 on macOS
arm64 matched all 1,239 all-feature workspace cases. Both compilers passed the 20 package policy
checks. The extracted packages passed the 549-case paired suite on Rust 1.99.0. Both optimized
builds ran 233 order cases at 1, 4 and 12 threads. The 17 new order cases since the first delivery
recheck also ran in 16 independent processes per compiler.

The [timing checks](../../dev/certwright/tests/orders/mtc/restart/timers.rs) extend a wait, rebind
at a later UTC time and confirm the remaining monotonic delay. A lost settlement acknowledgment
leaves enough evidence to reconcile either the original or replacement schedule. The
[transfer checks](../../dev/certwright/tests/orders/mtc/races.rs) cover extension during signing,
after the debit and during resolution. Test the signed POST and both nonce methods. Before transport
the attempt records a debit with no handoff. During resolution the handoff is preserved but no
connection is made. Neither case sends an HTTP request with the old decision.

The [isolated Pebble test](../../dev/scripts/pebble/README.md) at `c5c533c` ran on both Linux
toolchains. Each run checked 58 ACME exchanges with required hybrid TLS, including the unsigned ARI
request and issuing-account revocation, and 12 exchanges with the compatible default and EAB. The
test independently checked five chains and cleaned up each synthetic TXT owner. This is classical
certificate issuance with an explicit ACME transport policy.

## Scope

These loopback responses test the ACME exchange and the client's interpretation of supplied
verification results. The syntax fixtures do not establish proof validity. The
[independent lab](phase-9.md) records separate proof and TLS credential selection checks. Public
provider support, production storage, MTC renewal and revocation remain separate claims. No public
ACME request or external DNS change was made.
