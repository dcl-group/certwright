# certwright-mock

A scriptable loopback HTTPS peer for client tests. Queue exact responses, pause delivery at specific
offsets and compare the server's counters with a client's journal. Each instance has a fresh test
root, an ephemeral loopback port and one joined worker. It serves one request per connection. Use a
separate instance for each independent scenario.

## Add the test dependency

For the unpublished 0.2.0 candidate, point Cargo at the same local checkout as the client. This
example assumes a sibling directory named `certwright`.

```toml
[dev-dependencies]
certwright-mock = { path = "../certwright/dev/mock", version = "=0.2.0" }
```

Use the server only with synthetic requests and test keys. It has no dependency on the `certwright`
client and does not issue trusted certificates.

## First script

```rust
use certwright_mock::{Barrier, MockServer, Step};

fn script() -> Result<MockServer, certwright_mock::MockError> {
    let peer = MockServer::start()?;
    let step = Step::new(
        "GET", &peer.authority(), "/directory",
        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Type: application/problem+json\r\nContent-Length: 8\r\n\r\n",
        b"ab",
    )?.status(429)?.pause_at(Barrier::AfterHead)?.abrupt();
    peer.enqueue(step)?;
    Ok(peer)
}
```

Pin the test client to `peer.addr()`, the original hostname and `peer.root_der()` for this instance.
Drive it on a separate thread or in a child process. The synchronous controller can wait for
`Barrier::AfterHead` on connection 1 with a finite timeout. Release the barrier to deliver two of
the eight announced bytes and drop TLS abruptly. Check the client retained its hold, then compare
its attempt count with `peer.shutdown()?.requests`. A server write does not prove a client read.

Use `expect_header` for exactly one occurrence with a specified value. Use `expect_no_header` to
reject any occurrence, including an empty field. Both share the 16-name limit. For example, an
unauthenticated renewal check can require an empty body and the absence of `Authorization`, `Cookie`
and `Replay-Nonce` under [RFC 9773 §4.1](https://www.rfc-editor.org/rfc/rfc9773#section-4.1).

## Checking TLS key exchange

The group controls are new in the 0.2 development tree.

Use `MockServer::start_with_group(TlsGroup::X25519MlKem768)` for a TLS 1.3 peer that accepts only
[X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024#section-7.1) (4588). Use `TlsGroup::X25519`
with the same constructor to require [X25519](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.7)
(29) alone. Both fixtures offer HTTP/1.1 and disable resumption. For a version mismatch, use
`MockServer::start_with(TlsVersion::Tls12)`. The other constructors retain their default groups.

Check `event.tls` and `event.group` together. The server records the negotiated values after TLS
completes, before reading HTTP. Both are absent on handshake failure. A resumed TLS 1.2 session has
no new key exchange and reports no group. Use `group.iana_id()` to compare the exact registry value,
including other groups negotiated by the default peer. `TlsGroup::Other` is for reporting only. An
observed group says nothing about the certificate's signing algorithm.

For a TLS-only check, require `event.close_notify_before_request == Some(true)` and zero request
bytes. An abrupt disconnect on that first read yields `Some(false)`. Both cases retain
`Outcome::Disconnected`. The field stays absent when any request byte arrives or the first read
never completes.

## Checking signed requests

Use the signed step builders for a script that must check an ACME request before recording its
effect. A raw script continues to work without signing assumptions.

1. Give the HEAD or GET reply one `Replay-Nonce` and call `issue_nonce` with that exact unpadded
   base64url value. The grant belongs to one worker. It becomes usable after the final response head
   has been flushed. A later repeat cannot refresh a spent value.
2. On the POST, use `expect_jwk` for lookup or registration, or `expect_kid` for an account-bound
   request. Supply the exact protected URL, a trusted 65-byte uncompressed P-256 public point, the
   expected nonce and the decoded payload. Supply the account URL for `kid`. The mock checks the
   original ES256 segments, key identity, HTTP authority, target and media type. A zero-byte
   POST-as-GET payload and `{}` are different.
3. For an external account binding, include the inner JWS in the expected payload and append
   `expect_eab`. Declare a direct `aws-lc-rs` dependency resolving to this crate's version (tested
   with `1.20.0`, defaults off and `aws-lc-sys` enabled). Supply an owned synthetic
   `aws_lc_rs::hmac::Key` for `HMAC_SHA256`. Attest its actual decoded key length, at least 32
   bytes. Keep the handle outside the script's diagnostics.
4. To model [badNonce](https://www.rfc-editor.org/rfc/rfc8555#section-6.5), give the first signed
   step a complete HTTP 400 problem and `issue_nonce` with the new value. Omit `effect`. Queue a
   second signed step for that exact replacement and the same payload. Call `effect` on the
   accepting step only. Two matching POSTs should produce exactly one effect.

A complete mismatched signed request cannot reach `BeforeEffect`. An attempted use spends its
presented nonce, even if the signature fails. An ambiguous envelope forfeits its scripted value.
Once the declared body is complete, the grant is spent even if surplus bytes arrive in the same
read. The peer rejects observed surplus before the effect. A truncated body never reaches the
verifier. Inspect `Journal` for requests, effects and terminal categories. The mock does not derive
account state, retry eligibility or certificate issuance from a script.

The wire rules follow
[RFC 8555 sections 6.2–6.5](https://www.rfc-editor.org/rfc/rfc8555#section-6.2) and
[§7.3.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4).

## Limits and safety

- The next accepted connection consumes the next queued step, including failed handshakes. Use
  `start_with` to constrain tests to TLS 1.2 or 1.3. Use `start_with_large_chain` to exercise a
  multi-record handshake with a valid intermediate larger than 32 KiB. Never install a test root
  globally. Use `start_with_alpn` to omit ALPN or offer only HTTP/2. The latter is a negotiation
  fixture. It closes immediately on HTTP/2 selection and never runs an HTTP/2 server.
- The default address is IPv4 loopback. `start_ipv6` binds only `::1` and includes it in the fresh
  certificate. Use `start_with_resumption` for a separate IPv4 peer that accepts session reuse.
  Other modes disable it. The comparison cache holds up to eight sessions for that instance. No mode
  accepts early data. The event records `sni_present` and `resumed` without retaining names or
  tickets.
- A step can match exact decoded header values and body bytes. It compares DNS server names without
  regard to ASCII case. It can trigger one synthetic effect or break the connection at a barrier.
  The server independently decodes requests and writes raw responses. The supplied status and
  purpose are local scenario labels. Only an explicit signed expectation enables signature checks.
- The mock refuses both an `Upgrade` field and an `upgrade` token in any `Connection` list. It
  accepts at most one fixed-length request. Surplus plaintext present when the request completes
  makes that request invalid. The mock checks the current buffer and polls once for one more byte.
  It never waits for the client to close before sending a response. During a `BeforeEffect` pause
  the worker continues to watch for one additional octet. After a delayed write, use
  `wait_request_bytes` to confirm that the peer observed that octet before releasing the pause. A
  completed request remains counted. Surplus detected before the effect prevents it. Later data
  cannot undo an effect or trigger another request.
- Use `Step::await_client_close` to wait for the requester to stop after a scripted fragment.
  `Outcome::ClientClosed` records stream termination, including an unauthenticated disconnect. Extra
  plaintext, server timeout and server shutdown have distinct outcomes. Use
  `Step::notify_then_await_client_close` to flush an authenticated TLS end while holding TCP open. A
  close-delimited response must complete without waiting for the server to send FIN.
- Use only synthetic inputs. The bounded journal contains counters and event categories. Controller
  shutdown interrupts pending waits and joins the worker. Keep the controller outside a client
  process that may be killed during a recovery test.
- Each instance allows 128 connections and 16 MiB of scripts. Each reply is limited to 4 MiB.
  Requests allow a 64 KiB head, 256 fields and a 1 MiB fixed-length body. Set an exchange timeout up
  to 60 seconds. The default is 10 seconds. An encoded JWS must fit the whole body limit. Nonce
  grants and spent values share a ledger of at most 128 entries per worker.

Rust 2024, MSRV 1.99.0. Building the explicit AWS-LC provider requires a native toolchain.

Licensed under MIT OR Apache-2.0.
