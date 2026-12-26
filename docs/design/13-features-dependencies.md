# 13. Features and dependencies

## 13.1 Current build and proposed matrix

The Rust 2024 workspace uses resolver 3 and tests Rust 1.99.0 and stable. Both manifests have empty
default features. The client implements `aws-lc-rs` independently of the bundled connector. Enable
`https` for both that provider and an opt-in transport for
[discovery](06-directory-accounts.md#61-discovery), account operations, orders, DNS-01,
[ordinary certificate paths](08-certificates.md),
[renewal information, replacement and issuing-account revocation](09-renewal-revocation.md). TLS
selects AWS-LC explicitly. The [hybrid policy](04-transport.md#tls-key-exchange-policy) uses the
existing provider. The optional [MTC decoder](11-mtc.md) adds no dependencies. Only `tracing` in the
table is a future feature.

| Selection   | Intended capability                                                                                                                                                                      |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No features | ACME with caller transport, clock, signing and crypto. Include an explicit in-memory observer, a single-account registry and a never-cancel signal for isolated examples.                |
| `aws-lc-rs` | Provider-backed SHA-256, ES256 signing and verification, HS256 with an already provisioned key handle                                                                                    |
| `https`     | Includes `aws-lc-rs`, TokioClock and Tokio/rustls with explicit roots. HTTP/1.1 only, one connection per exchange, no pooling or proxies. HTTP/2-only endpoints need a custom transport. |
| `mtc`       | Versioned extended PEM and properties, independent of bundled HTTPS                                                                                                                      |
| `tracing`   | Redacted events without a subscriber or global installation                                                                                                                              |
| `https,mtc` | Bundled connector plus explicit opt-in to negotiation per order                                                                                                                          |

The [minimal example](../../dev/certwright/examples/minimal/main.rs) explicitly opts into
memory-only state. It cannot safely reopen a lost key inventory or recover dispatches across exits.
A durable consumer supplies both its observer and registry. The
[restart example](../../dev/certwright/examples/restart/main.rs) uses the provider without the
connector. A surviving supervisor runs separate workers. The
[integration tests](../../dev/certwright/tests/restart.rs) use the same worker with bundled HTTPS
and explicit roots. Both paths use the same [adapter contracts](02-public-api.md#24-adapter-shape).
The library uses no ambient proxy, credentials, platform roots, global crypto installation, external
executables, database or DNS SDK. Keep parsing libraries private. Runtime and build dependencies are
separate concerns.

## 13.2 Candidates for the first implementation

The table records the December 18, 2026 study and subsequent feature reductions. The
[client manifest](../../dev/certwright/Cargo.toml) and [workspace lockfile](../../dev/Cargo.lock)
identify implemented dependencies. Discovery uses only the core wire packages and Jiff. Structural
visitors and civil date arithmetic need neither Serde derive nor Jiff's time zone database. Recheck
versions, default features, advisories and resolved dependencies when adding each capability.

| Build surface         | Candidate packages and features                                                                                                                                                                                      | Acceptance condition                                                                                                  |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Core wire             | serde 1.0.230 (alloc), serde_json 1.0.157 (alloc), iri-string 0.7.16 (alloc)                                                                                                                                         | [Structural JSON pass](14-layout.md#142-json-boundary), exact URI spelling and bounded inputs                         |
| Core DNS              | [idna 1.1.0](https://docs.rs/idna/1.1.0/idna/fn.domain_to_ascii_strict.html) with alloc and compiled_data                                                                                                            | Strict UTS #46 ASCII round trip. Review Unicode tables and version changes.                                           |
| Core syntax           | x509-cert 0.3.2 and its der 0.8.3 / spki 0.8.1 dependencies, pem-rfc7468 1.0.0, base64ct 1.8.3                                                                                                                       | Exact DER consumption, independent PEM boundaries, no builder or additional crypto backend                            |
| Core time and secrets | jiff 1.1.1 (no default features), secrecy 0.10.3, zeroize 1.9.2 (alloc)                                                                                                                                              | Strict timestamp grammar, fallible bounded buffers and controlled access                                              |
| `aws-lc-rs`           | [aws-lc-rs 1.20.0](https://docs.rs/aws-lc-rs/1.20.0/) with aws-lc-sys                                                                                                                                                | Fixed-width signing, verify returned signatures and qualify [key import](05-crypto-jose.md#mac-adapter) independently |
| `https`               | Tokio 1.54.2 (net, time, io-util, rt), tokio-rustls 0.26.6, [rustls 0.23.49](https://docs.rs/rustls/0.23.49/) (std, aws_lc_rs, tls12), hyper 1.13.1 (client, http1), hyper-util 0.1.22 (tokio), http-body-util 0.1.5 | One authoritative framing implementation, explicit provider and no hidden request replay                              |
| `mtc`                 | Reuse core DER and PEM machinery plus bounded TLS vectors                                                                                                                                                            | No verifier or trust bootstrap dependency                                                                             |
| `tracing`             | tracing 0.1.45 (std)                                                                                                                                                                                                 | Marker tests for redaction including nested failures                                                                  |

The bundled transport and `TokioClock` require a live Tokio runtime with I/O and time enabled. Use
[Builder::enable_all](https://docs.rs/tokio/1.54.2/tokio/runtime/struct.Builder.html#method.enable_all)
or the two corresponding driver settings. Tokio exposes presence of a runtime but no stable query
for each driver. A missing runtime fails closed. A disabled driver can panic in Tokio. Supply a
correctly configured runtime for the full lifetime of the operation, including journal commits. The
client starts no runtime and installs no global provider.

The optional [prepared store constructor](04-transport.md#explicit-https-trust) exposes the rustls
0.23 `RootCertStore` type. DER input has no such public dependency. The caller chooses the root
source. No root catalog is a dependency of the client. On a connector upgrade, recheck both input
paths and the mapping from the
[handshake error](https://docs.rs/tokio-rustls/0.26.6/src/tokio_rustls/common/mod.rs.html#109-116)
to the
[certificate category](https://docs.rs/rustls/latest/rustls/enum.Error.html#variant.InvalidCertificate).

Disable default features in the dependency declarations. Use hyper-util only for the Tokio I/O
bridge and http-body-util for one-shot request bodies and frame access. Do not select the legacy
client. Hyper uses httparse internally. No second decoder operates on the response. See the
[decision and limits](16-decisions.md#163-http-connector).

The isolated dependency study compiled the candidate selections, including all features, on macOS
arm64 with Rust 1.99.0 and 1.100.1. The all-feature HTTP variant added nine active normal/build
packages compared with direct httparse 1.10.1, counting distinct versions across all targets. This
comparison excludes the mock. The study graph contained two syn versions. A lockfile entry for ring
was inactive in the inspected normal and build features. These historical figures describe a
candidate. The current client imports public keys, parses PKCS #10 with borrowed `der` readers and
uses `idna` for DNS validation. The mock explicitly depends on the provider, base64ct, serde and
serde_json for independent signature checks. Keep the provider-only client independent of Tokio,
rustls and Hyper. Check normal and build edges separately from test feature unification.

AWS-LC also requires native build tools. Check C compiler, assembler and any platform-specific CMake
or bindgen requirements against the
[pinned build guidance](https://github.com/aws/aws-lc-rs/blob/v1.20.0/README.md) before claiming
target support.

## 13.3 Dependency policy

The [client and mock](../../dev/deny.toml) and the [isolated harness](../../dev/fuzz/deny.toml)
share ten approved SPDX terms. They are `MIT`, `MIT-0`, `Apache-2.0`,
`Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib` and
`BSL-1.0`. The client and mock retain their own `MIT OR Apache-2.0` license.

Review `MPL-2.0`, `CC0-1.0`, `Unlicense`, `CDLA-Permissive-2.0` and `NCSA` individually. Only the
harness permits `NCSA`, solely for `libfuzzer-sys@=0.4.13`. Keep all other terms outside the
allowlist pending approval. Each exception must name an exact locked version and be used by that
workspace. See the [policy decision](16-decisions.md#1626-dependency-license-checks).

Before adoption and on every upgrade, review changes to SPDX expressions, native source and prebuilt
object provenance, build scripts and notices. Each required group in a license expression must have
an approved option. The last group in the
[aws-lc-sys 0.48.0 expression](https://github.com/aws/aws-lc-rs/blob/e322e42f8a70793b80699be5cfba8addb5ab66f1/aws-lc-sys/Cargo.toml#L9)
allows Apache-2.0, ISC or MIT-0. Apache-2.0 satisfies that group. A separate group requires MIT.

Reject ring, OpenSSL, native-tls and RustCrypto rsa. Fail on duplicate versions at the cryptography,
DER and HTTP boundaries. Enforce the named set in both the deny policy and the
[resolved-tree check](../../dev/scripts/verify.py), including `http-body`, `http-body-util` and the
mock certificate generator's `yasna` DER writer. Revisiting one package through several feature
edges is valid. Review other duplicates individually, including procedural macro tooling. Inspect
normal, build, development and target-specific feature edges, not just package names in a lockfile.
Check the downstream application separately and repeat both locked and fresh resolution before
release.
