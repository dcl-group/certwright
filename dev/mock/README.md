# certwright-mock

Test-only Rust library in design. This is an empty scaffold. There is no runnable server yet.

The planned controller starts an isolated loopback TLS server, scripts responses by operation and
occurrence, and exposes barriers before and after CA effects. A harness may host it in a separate
process to preserve CA state while the client restarts. A bounded raw writer will allow framing
errors and truncated bodies that normal HTTP handlers cannot produce.

Compare safe request and effect counts with the client's own observations. Use synthetic accounts
and ephemeral test roots. Never point the harness at a public CA or production DNS. A separate
crates.io release is planned after the mock passes its own API and safety review.

Rust 2024, MSRV 1.99.0. The only feature set is an empty default. Version 0.1.0 is unpublished and
has no API compatibility promise. The planned server exercises the client through its
caller-supplied transport or a separate HTTPS connector. The controller design in
`docs/design/14-layout.md` at the repository root is outside this crate archive.

Licensed under MIT OR Apache-2.0.
