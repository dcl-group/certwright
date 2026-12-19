# certwright-mock

A scriptable loopback HTTPS peer for client tests. Queue exact responses, pause delivery at specific
offsets and compare the server's counters with a client's journal. Each instance has a fresh test
root, an ephemeral loopback port and one joined worker. It serves one request per connection. Use a
separate instance for each independent scenario.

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
  purpose are local scenario labels. No server routine validates an ACME signature, issues a
  certificate or interprets a response for the client.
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
  to 60 seconds. The default is 10 seconds.

Rust 2024, MSRV 1.99.0. Building the explicit AWS-LC provider requires a native toolchain. This
library is independent of the client. Version 0.1.0 is unpublished and carries no API compatibility
promise.

Licensed under MIT OR Apache-2.0.
