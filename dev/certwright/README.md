# certwright

An asynchronous Rust ACME client for DNS identifiers, under development. The first public types
check resource limits, identifiers, HTTP product names and target URLs. The client cannot issue,
renew or revoke certificates.

## Address policy

Construct a `DirectoryUrl` with the active `Limits` and bind it to a provider ID and generation with
`Scope::new`. A `RoutingPolicy` starts with that exact directory, its origin for advertised
endpoints and conservative public address ranges. A second origin needs explicit approval per
purpose. Address pins replace the public range for that origin and purpose. Even a loopback test
needs an explicit pin.

Supply a bounded `Resolver` that returns a complete candidate set and stops on drop. The client
ships no implicit system resolver. A connector must check the actual peer against the selected
address before TLS. The application remains responsible for blocking routes or network address
translation that conceal the ultimate destination.

## Planned use

Choose an account key, configure trusted HTTPS roots and provide a signer. The client will expose
individual ACME exchanges and DNS-01 challenge material. The application will publish TXT values,
retain recovery state and supply a signed CSR. All downloads will be unverified candidates. Verify
identity and trust independently before installation.

The first profile targets [ACME](https://www.rfc-editor.org/rfc/rfc8555) with ES256 accounts, HS256
external account binding and [renewal information](https://www.rfc-editor.org/rfc/rfc9773). Leaf
requests are limited to uncompressed P-256/P-384 and ML-DSA-44/65/87. RSA, Ed25519 and P-521 leaf
requests, other challenge solvers and automatic terms acceptance are outside this scope.

## Build status

Rust 2024, MSRV 1.99.0. Only the empty default feature set exists. The proposed HTTPS feature is
HTTP/1.1-only with explicit roots and a fresh connection per exchange. AWS-LC, tracing and Merkle
Tree Certificate parsing are planned separately. No provider or feature combination has been
qualified.

Version 0.1.0 is unpublished and carries no API compatibility promise. The minimal design takes a
caller-supplied transport. See `docs/design/README.md` at the repository root for proposed
operations. The design is outside the crate archive.

Licensed under MIT OR Apache-2.0.
