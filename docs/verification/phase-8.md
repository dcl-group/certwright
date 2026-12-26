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

## Scope

These loopback responses test the ACME exchange and the client's interpretation of supplied
verification results. The syntax fixtures do not establish proof validity. Independent issuance,
relying-party credential selection, public provider support, production storage, MTC renewal and
revocation are separate claims. No public ACME request or external DNS change was made.
