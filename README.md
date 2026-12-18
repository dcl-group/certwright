# certwright

An asynchronous ACME client for Rust, under development. The client checks local policy and the
independent test server can replay scripted HTTPS responses on loopback. There is no release to
install.

The workspace has two packages planned for separate publication on crates.io.
[certwright](dev/certwright/README.md) is the client and [certwright-mock](dev/mock/README.md) is
the independent test server. Applications can use the client without installing the mock.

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
