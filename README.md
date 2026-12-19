# certwright

An asynchronous Rust client for the ACME certificate management protocol. Discover a directory,
register or look up an account, refresh its status and change contacts. Each exchange needs explicit
approval and records response headers before the client consumes the body. Certificate issuance,
renewal and revocation are planned. There is no release to install.

The workspace has two packages planned for separate publication on crates.io.
[certwright](dev/certwright/README.md) is the client and [certwright-mock](dev/mock/README.md) is
the independent test server. Applications can use the client without installing the mock.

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

## Planned certificate workflow

The design targets applications that need to resume a certificate order after a restart. A scheduler
must durably record each outbound attempt and save the order location before the client consumes the
response body. A one-shot program may choose memory-only observations. After a possible write and
process exit that mode provides no safe way to repeat the intent.

The client will produce DNS-01 challenge material, accept a signed CSR and return unverified
certificate candidates. The application controls DNS changes, account keys, durable state, renewal
timing and certificate verification. Merkle Tree Certificates are a separate extension.

The proposed first profile uses ES256 accounts and HS256 external binding. Leaf requests are limited
to uncompressed P-256/P-384 and ML-DSA-44/65/87. RSA, Ed25519 and P-521 leaf requests are outside
this milestone. See the [scope](docs/design/README.md#1-scope-and-ownership).

Start with the [design status](docs/design/README.md) and
[consumer walkthroughs](docs/design/02-public-api.md#23-consumer-walkthroughs). These describe a
proposed API whose names may change. The design requires one admission per HTTP exchange and a key
registry that prevents account-key reuse in certificate requests.

## Explore the project

- [Design and operation contracts](docs/design/README.md)
- [Compatibility and evidence](COMPATIBILITY.md)
- [Building and testing](TESTING.md)
- [Security reporting](SECURITY.md)
- [Changes](CHANGELOG.md)

The Rust 2024 workspace under `dev/` contains `certwright` and `certwright-mock`. Run
`cargo test --workspace --locked` from that directory to run the local checks.

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
