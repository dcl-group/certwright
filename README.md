# certwright

An asynchronous Rust ACME client for DNS identifiers. Register or recover an account, order a
certificate, validate names with DNS-01 and download the ordinary certificate chain. Check renewal
timing, request a replacement and revoke the old certificate. The application controls each network
operation, DNS changes and certificate verification.

## Install

Use [certwright](https://crates.io/crates/certwright) with the bundled HTTPS connector on Rust
1.99.0 or newer. Add [certwright-mock](https://crates.io/crates/certwright-mock) only if your tests
need a scripted loopback server.

```toml
[dependencies]
certwright = { version = "0.1.0", features = ["https"] }

[dev-dependencies]
certwright-mock = "0.1.0"
```

The [client guide](dev/certwright/README.md) explains the transport and signing choices. The
[0.1.0 verification record](docs/verification/0.1.0.md) lists both archive checksums. See the
[client API](https://docs.rs/certwright/0.1.0/certwright/), the
[test server guide](dev/mock/README.md) and the
[test server API](https://docs.rs/certwright-mock/0.1.0/certwright_mock/).

## Local 0.2.0 candidate

The [HTTPS policy](dev/certwright/README.md#choose-the-tls-policy) defaults to hybrid preference.
Applications can require TLS 1.3 with X25519MLKEM768 and inspect the actual version and group per
attempt. Use [`Client::probe_tls`](dev/certwright/README.md#check-a-route-without-sending-http) to
check an approved directory or renewal information origin without sending HTTP. The built-in
connector can also
[report when HTTP never started](dev/certwright/README.md#distinguish-an-early-connection-failure-from-a-missing-response).
This lets a caller avoid an unnecessary delay for other providers at the same origin.

The separate `mtc` feature supports
[Merkle Tree Certificate retrieval](dev/certwright/README.md#retrieve-merkle-tree-certificates),
including delayed optional paths. Verification and trust decisions stay with the application. These
changes require the development sources. The installation instructions above refer to the published
release. To try the candidate, use the [local client](dev/certwright/README.md#add-the-client) and
[local test server](dev/mock/README.md#add-the-test-dependency) from one checkout. Review
[the candidate checks and upgrade notes](docs/verification/0.2.0-http.md) before switching.

Run the [offline example](dev/certwright/examples/mtc/main.rs) from the repository root.

```sh
cargo run --manifest-path dev/Cargo.toml --locked -p certwright --features aws-lc-rs,mtc --example mtc
```

## Try directory discovery

From the repository root, run the [offline example](dev/certwright/examples/directory.rs) on Rust
1.99.0 or newer.

```sh
cargo run --manifest-path dev/Cargo.toml --locked -p certwright --example directory
```

The example injects a synthetic peer and a frozen clock. It checks one committed dispatch, one
acknowledged head, a bounded body, final settlement and a published snapshot. It needs no CA
account, credentials, DNS or socket. The client defaults to a caller-supplied transport.

Enable [`https`](dev/certwright/README.md#bundled-https) for a single-use HTTP/1.1 connector with
explicit roots, bounded name resolution and a caller-owned Tokio runtime. The
[loopback integration tests](dev/certwright/tests/https.rs) show both successful discovery and
injected faults with the independent peer.

The [local cryptography API](dev/certwright/README.md#local-cryptography) checks public keys and
distinguishes JWK thumbprints from SPKI fingerprints. Use your own provider or enable `aws-lc-rs`
for ES256 signing and verification, SHA-256 and provisioned HS256 keys. Use `DnsNames` and
`CheckedCsr` to compare an existing caller-signed PKCS #10 request with an expected DNS set. The
caller verifies the CSR signature and owns the leaf key.

## Recover a registration

Run the [account example](dev/certwright/examples/account/main.rs) with the bundled signing
provider.

```sh
cargo run --manifest-path dev/Cargo.toml --locked -p certwright --features aws-lc-rs --example account
```

An in-memory script interrupts a registration after the server returns a location. The application
keeps the original key, explicitly looks up the account, commits the confirmed binding and checks a
saved record before refreshing the account. The example uses an ephemeral key and makes no network
request. The [loopback tests](TESTING.md#loopback-https-and-worker-loss) independently verify real
signatures and exercise interruption of separate worker processes.

## Try three offline workflows

Run any of these commands from the repository root. They use synthetic inputs and make no network
requests.

```sh
cargo run --manifest-path dev/Cargo.toml --locked -p certwright --features aws-lc-rs --example minimal
cargo run --manifest-path dev/Cargo.toml --locked -p certwright --features aws-lc-rs --example scheduler
cargo run --manifest-path dev/Cargo.toml --locked -p certwright --features aws-lc-rs --example restart
```

- [Minimal issuance](dev/certwright/examples/minimal/main.rs) walks through an order with a new
  in-memory account and an existing signed CSR. A real application must reconcile a possible write
  before starting again.
- [Renewal scheduling](dev/certwright/examples/scheduler/main.rs) separates the selected renewal
  time from polling advice, provider holds and order backoff. The application prepares an explicit
  replacement.
- [Worker recovery](dev/certwright/examples/restart/main.rs) stops a process after download headers.
  A surviving supervisor commits the journal. A second worker finishes the primary, a third restores
  it locally, a fourth gets a separately selected alternate and the fifth restores both chains.

## Try certificate issuance

Run the [combined order test](dev/certwright/tests/orders/dns.rs) against a disposable loopback TLS
server. It exercises the public API with real signatures and synthetic DNS observations. It uses no
external CA or public DNS.

```sh
cargo test --manifest-path dev/Cargo.toml --locked -p certwright --features https \
  --test orders apex_and_wildcard_share_a_txt_set
```

A name and its wildcard can share one TXT owner. Keep both values published until their respective
checks finish. The client produces each value, checks your propagation approval and submits a
separate acknowledgment. After the order becomes ready, submit a caller-signed CSR with an
independent leaf key. The download returns unverified PEM and the original DER blocks in order. The
application selects [alternate chains](dev/certwright/README.md#select-an-alternate-chain) one at a
time under the same grant.

For actual local issuance, the [isolated Pebble test](dev/scripts/pebble/README.md) runs its own DNS
service and checks chains independently with OpenSSL. Its test roots and special media policy are
confined to that fixture.

Use the [client guide](dev/certwright/README.md#issue-a-certificate) for the call sequence. A
service that survives process loss needs a durable [observer](docs/design/10-recovery.md) and key
inventory. Commit each dispatch before sending and record the received headers before reading a
body. A lost response cannot justify repeating a creation, trigger or submission. The
[interruption tests](dev/certwright/tests/order_recovery.rs) keep the journal alive in a supervisor.

After verifying a leaf, use its protected issuance history for a separate unsigned
[renewal check](dev/certwright/README.md#check-renewal-eligibility). The application decides when to
request a replacement and when to stop polling. A separate
[revocation decision](dev/certwright/README.md#revoke-an-issued-certificate) requires the original
issuing account and exact leaf.

The current profile uses ES256 accounts and HS256 external binding. Leaf requests are limited to
uncompressed P-256/P-384 and ML-DSA-44/65/87. See [compatibility](COMPATIBILITY.md) for what has
been exercised with a CA.

## Explore the project

- [Design and operation contracts](docs/design/README.md)
- [Compatibility and evidence](COMPATIBILITY.md)
- [Building and testing](TESTING.md)
- [Security reporting](SECURITY.md)
- [Changes](CHANGELOG.md)

The Rust 2024 workspace under `dev/` contains `certwright` and `certwright-mock`. Run
`cargo test --workspace --locked` from that directory to run the local checks.

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
