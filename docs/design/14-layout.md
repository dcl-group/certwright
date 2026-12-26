# 14. Repository layout

The repository root holds the project README, dual licenses, release history, security process,
compatibility table, testing instructions and CI. The Cargo workspace is under
[dev/](../../dev/Cargo.toml). Its lockfile covers the client and the test peer. Both packages
inherit version, edition, MSRV, license, repository URL, publication guard and lints. Each has its
own package README and licenses so extracted archives stand alone.

| Location           | Responsibility                                                       |
| ------------------ | -------------------------------------------------------------------- |
| dev/certwright/src | Client facade, policy and exchange code.                             |
| dev/mock/src       | Independent test server with no production dependency on the client. |
| dev/scripts/pebble | Explicit local CA, DNS and independent certificate checks            |
| dev/fuzz           | Independent parser campaigns, seeds and allocation checks            |
| docs/design        | Numbered design, decisions and open questions                        |
| docs/vectors       | Synthetic and published inputs with provenance                       |
| docs/verification  | Development and release evidence                                     |
| live               | Opt-in external checks                                               |
| todo               | Active tasks only                                                    |

## 14.1 Module boundaries

The [client root](../../dev/certwright/src/lib.rs) exports the public interface. The `client` module
owns configuration and publication order. `exchange` drives the journal and concurrency slots.
`transport` binds each head and body to its dispatch. `protocol` interprets HTTP fields, directory
and problem documents and provides the shared JSON boundary. Keep each resource's wire grammar
beside its typed operations, as in the [account codec](../../dev/certwright/src/account/wire.rs).
[Order plans](../../dev/certwright/src/order/plan.rs) bind signed actions before admission.
`validation` owns authorization freshness and DNS-01. `listing` tracks search history. `certificate`
decodes ordinary chains and optional extended representations. Its shared graph tracks sources, leaf
constraints, active visits and pending polls. The `tls` module holds transport policy and
per-dispatch evidence. The [observer ledger](../../dev/certwright/src/exchange/volatile.rs)
serializes their local updates. The [record codec](../../dev/certwright/src/resume.rs) shares
structural checks and UTC arithmetic. `routing` handles URI syntax and peer authorization. A checked
clock domain is shared only within the owning client. The private modules can evolve without
exporting their layout.

Expose a small client facade and crate-owned domain types. Keep JSON wire DTOs and conversions
private. Separate validation and normalization from I/O. Group operations by directory, account,
order, authorization, challenge, certificate, renewal and revocation. Centralize URL, limits, error,
scope and resume validation to keep restored resources on the same path as new ones. Group JOSE
encoding separately from signer and registry adapters. Isolate the connector from the observation
and admission wrapper. Compile extended properties only with the MTC feature.

Unit tests belong beside invariants. Integration tests and examples use the public API. Keep the
[offline fuzz workspace](../../dev/fuzz/README.md) outside both package archives. A pure fake
transport belongs with client tests. A stateful loopback server belongs in the mock crate and must
independently decode requests to avoid confirming a client bug with the same encoder. Share neither
runtime protocol code nor a dependency cycle.

## 14.2 JSON boundary

Use one private structural validation pass over immutable, size-limited UTF-8 bytes. A
[Serde DeserializeSeed](https://docs.rs/serde/latest/serde/de/trait.DeserializeSeed.html) visitor
carries the shared element, member, key-byte and depth budget. Visit every map and sequence
recursively, including unknown values. Never use IgnoredAny to skip an unchecked subtree. Before
descending into a container reject an attempted level 33, counting the root container as one. Keep
the parser's own recursion defense enabled.

For each active object maintain a set of decoded field names. Check aggregate and per-key lengths
before inserting an owned name. Exact Unicode scalar equality after JSON unescaping detects
duplicate known, unknown and dynamic map members, including `type` versus `t\u0079pe`. Do not fold
case or normalize Unicode. Reject duplicates before conversion to a map can discard them.
[RFC 8259 §4](https://www.rfc-editor.org/rfc/rfc8259#section-4) recommends uniqueness. This client
requires it. Require one complete value with only JSON whitespace afterward.

Charge a numeric scalar once, even when another crate enables `serde_json/arbitrary_precision`.
Apply the parser's finite binary64 range to unknown numbers in either configuration, as allowed by
[RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259#section-6). In serde_json 1.0.157 the
[number adapter](https://github.com/serde-rs/json/blob/v1.0.157/src/number.rs#L659-L698) can present
a scalar as a one-entry map. Distinguish it by the deserializer event for a
[real object key](https://github.com/serde-rs/json/blob/v1.0.157/src/de.rs#L2397-L2405). Never
exempt a key by spelling. That would let input select its own budget. Test the distinction under
both feature sets on dependency upgrades. This avoids an additional JSON lexer.

Deserialize the typed DTO from the same immutable bytes with the same JSON parser only after the
structural pass. Skip validated unknown noncritical values at that point. With ordered sets and
bounded key lengths the work is O(n log m) for n input bytes and at most m members per object. The
body cap bounds parser scratch space. Active name storage is bounded by the aggregate decoded-key
and member limits. Include escaped strings, unknown subtrees, duplicate profile names and trailing
documents in tests.

## 14.3 Independent mock server

The test-only library provides a synchronous controller and explicit shutdown. See the
[mock guide](../../dev/mock/README.md) for executable controls, resource limits and a first script.
A harness can host it in a separate loopback process so client termination leaves CA state and
counters intact. No public listener, ambient trust, external DNS update or live key is required.
Each test supplies a deterministic clock, isolated state, private loopback endpoints and synthetic
TLS identities. Generate ephemeral roots and server keys in the harness, supply only the chosen test
root to the client and rotate to an unrelated root for negative tests. Never publish a fixture key
or install a system root.

| Controller operation                      | Observable effect                                                                                       |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Start with a scenario                     | Return explicit endpoints, test trust material and an isolated scenario handle                          |
| Queue a fault by operation and occurrence | Select deterministic response bytes or a barrier, with a bounded use count                              |
| Pause and release                         | Stop before processing, after effect, after headers or after a selected body offset. Require a timeout. |
| Inspect the journal                       | Return ordered synthetic event IDs, purpose, status, body byte count and effect counters                |
| Reset or stop                             | Release barriers, join connection workers, clear state and drop ephemeral material                      |

Keep independent ledgers for received requests, accepted effects, issued certificates and delivered
bytes. Correlate using scenario-local aliases. Never store raw signatures, bodies, headers, tokens,
names or account URLs in the journal. Verify JWS and consume each nonce independently of the client.
A fault after acceptance must preserve the effect after the client disconnects. Use an explicit
bounded raw-byte writer for split informational heads, conflicting framing in either order,
coalesced body bytes, truncation and early connection closure. A normalizing server framework cannot
substitute for these cases.

The peer binds an ephemeral port on IPv4 or IPv6 loopback only. Keep the
[no-resumption client rule](04-transport.md#42-routing-and-tls) observable. One comparison server
can enable a bounded instance-local cache and two
[TLS 1.3 tickets](https://www.rfc-editor.org/rfc/rfc8446#section-4.6.1). Prove a second handshake
can resume with a caching control client. Require two fresh handshakes for the bundled client on
both TLS versions. Never enable early data. Record only the negotiated version and whether a server
name and a resumed session were observed. Require the exact Host and no
[SNI on literal IP targets](https://www.rfc-editor.org/rfc/rfc6066#section-3).

Apply a local one-request profile. Reject any Upgrade field and any case-insensitive upgrade option
in a [Connection list](https://www.rfc-editor.org/rfc/rfc9110#section-7.6.1) before matching a
script. A lone option does not establish a protocol switch under
[RFC 9110 §7.8](https://www.rfc-editor.org/rfc/rfc9110#section-7.8). Rejecting it catches an
unexpected client configuration. At the
[request boundary](https://www.rfc-editor.org/rfc/rfc9112#section-6.3), reject surplus plaintext in
the same read or immediately available to one additional nonblocking read. During a scripted pause
before the effect, continue polling for one extra byte until release. Expose its arrival through the
bounded request byte counter. The controller can wait for that observation to avoid racing network
delivery. Preserve the completed request count, reject the extra byte and suppress the effect. Do
not wait for EOF before replying. A later write cannot invalidate a committed effect. Use the
explicit close observation to detect extra plaintext after the reply. Never interpret it as a new
request.

For a close-delimited reply, distinguish a TLS alert from a TCP half-close. One step can send
[close_notify](https://www.rfc-editor.org/rfc/rfc8446#section-6.1) and wait for the requester with
TCP still open. Check independently that the client can complete before TCP EOF. Compare against an
abrupt end without the alert on both TLS versions.

The peer uses Tokio, rustls with an explicit AWS-LC provider, httparse for HTTP/1 parsing and rcgen
for ephemeral test identities. The [signed step](../../dev/mock/src/server/signed.rs) verifies the
original ES256 segments against a script-owned public point. It checks the exact protected URL, the
JWK or account URL, the decoded payload and any required nested HS256 binding under
[RFC 8555 §6.2](https://www.rfc-editor.org/rfc/rfc8555#section-6.2) and
[§7.3.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4). It has no client dependency. The
client and peer share the underlying provider in HTTPS tests. Compare their results with
independently signed fixtures and the [offline checker](../vectors/check.mjs).

An explicit [nonce grant](../../dev/mock/src/server/nonce.rs) takes effect on flushing its final
head. Up to 128 distinct values can be granted or spent on a worker. For a signed expectation the
mock spends the presented nonce before signature verification. An undecodable header costs its
scripted grant. Verify exactly the declared body as soon as it is complete, even if the read also
contains surplus data. A surplus rejection prevents the effect and leaves the grant spent. This
avoids a different result when TLS fragments the same input differently. A truncated body does not
reach verification. Repeating a grant cannot revive a previously spent value. An early request
cannot be authorized by a later grant. These deterministic test rules extend the protocol's
[single-use requirement](https://www.rfc-editor.org/rfc/rfc8555#section-6.5). Raw scripts can still
send unparseable response fields without entering this grant path.

Scripted effects are synthetic. ACME account state and certificate issuance remain separate
integration work. Keep mock-only dependencies separate and subject the whole workspace to the same
license and provider checks. Publish the mock as a separate crate only after two independent
consumers exercise its controls and redaction and the maintainer authorizes the
[release](16-decisions.md#162-version-and-release-discipline). Shared versions do not require
simultaneous publication.
