# 12. Threat model

This model covers discovery and signed operations. See the [design overview](README.md) for the
current implementation scope. The [signing checks](../verification/phase-3.md#scope) cover local key
validation, ES256 signing, EAB and replay protection. The
[account tests](../../dev/certwright/tests/accounts.rs) exercise the public methods. The
[account](../../dev/certwright/tests/account_recovery.rs) and
[issuance](../../dev/certwright/tests/order_recovery.rs) worker suites check the effect of worker
loss with a surviving supervisor. Separate
[coordination tests](../../dev/certwright/tests/finalization.rs) exercise ownership transfers. The
caller owns custody, DNS, policy, storage durability and certificate acceptance. Check
[the measured limits](../verification/README.md) before relying on any of these results.

## 12.1 Assets and assumptions

Protect account authorization, external binding secrets, DNS challenge values, private resource
URLs, issued identity, availability and the caller's quota ledger. Assume that response bodies,
headers, link targets, DNS answers, redirects, persisted input and nested errors can be hostile. A
trusted TLS session authenticates the endpoint under configured roots. It does not prove that a
downloaded certificate matches an order. A [TLS-only check](04-transport.md#tls-only-checks) uses
the same approved destinations and limits. It confers no authority to read a resource or reuse a
connection. Enforce the full policy again on every later exchange.

The caller must authenticate durable records, supply accurate time and current policy, enforce
exclusive reservations and provide trustworthy signer, registry, observer and transport
implementations. A compromised process or adapter can violate these assumptions. The client cannot
recover unobserved evidence, guarantee exactly-once CA behavior or provide TLS trust policy.

## 12.2 Abuse cases and obligations

| Threat                                          | Control                                                                                                             | Negative check                                                                                 |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Forged resume URL becomes a signing request     | Authenticate records, validate scope and endpoints, confirm signer                                                  | Cross-account restore with same host never signs                                               |
| Endpoint resolves to private or mixed addresses | Explicit origin and address policy with peer check                                                                  | Rebinding, mixed answers, proxy without target proof                                           |
| Challenge read triggers validation              | Separate payload types and approval                                                                                 | Empty versus object bytes on the same target                                                   |
| Wrong identifier charged for a failed order     | Bind the [diagnostic read](07-orders-dns01.md#diagnosing-an-invalid-order) to the current member, name and wildcard | [Mixed, repeated and conflicting replies](../../dev/certwright/tests/orders/dns/inspection.rs) |
| Concurrent workers spend one permit twice       | Atomic dispatch, operation generation and one-use attempt ID                                                        | Expire a lease during signing                                                                  |
| Leaf key used for account lookup                | Require an existing matching role before signing                                                                    | Historical leaf and unavailable registry stop before admission                                 |
| Different CSRs race on one order                | [Order revision and dispatch fence](07-orders-dns01.md#order-finalization-fence) shared by all workers              | Lose one response and try a fresh operation ID                                                 |
| Unrelated journal releases a pin                | Compare the complete authenticated allocation                                                                       | Colliding local attempt IDs in one registry                                                    |
| Lost response duplicates an order               | Provisional location and uncertainty survive cancellation                                                           | Kill after headers and count actual orders                                                     |
| Account key reused in a CSR                     | Canonical identity and serialized purpose reservations                                                              | Current, retired, purged and racing keys                                                       |
| Forged or stale certificate path                | Unverified candidates, independent verifier and immutable primary                                                   | Wrong entry, changed key or stale trust data                                                   |
| Exhaustion via malformed responses              | Limit wire sizes, nesting, references, work and lifetime                                                            | Chunked overflow, endless graph and integer wrap                                               |
| Forged MTC hints or inconsistent proof          | Require explicit pinned dialect and independent trust and checkpoint verification                                   | A stale or wrong path cannot replace an accepted primary                                       |
| Hostile error reveals a credential              | Safe allowlist for formatting and telemetry                                                                         | Echo each protected value in CA and connector failures                                         |

## 12.3 Disclosure controls

The implementation must use
[reviewed secret wrappers](13-features-dependencies.md#132-candidates-for-the-first-implementation)
with deliberate accessors and zeroizing owned temporary buffers. Minimize copies. Do not promise to
erase memory owned by the caller, OS or cryptographic provider. Never derive unrestricted Debug on
protected request, response or resume containers. Implement intentionally redacted Debug or document
a narrow local lint exception for a type that must have no formatter. The workspace lint enforces a
decision. Negative tests must verify the actual output. Display, Debug, error sources, panic output,
tracing and metrics must exclude key material including accidental PKCS #8 or PEM input,
Replay-Nonce values, EAB identifiers, MACs, JWS bodies, tokens, TXT values, raw account data,
sensitive URLs and arbitrary bodies. Retain only bounded, explicitly accessed remote detail. Treat
caller-supplied correlation values as sensitive unless validated for the sink. The
[issuance diagnostics test](../../dev/certwright/tests/orders/dns/diagnostics.rs) checks application
output from a failed DNS-01 acknowledgment with a returned TXT value. Callers must keep explicitly
accessed values out of their own telemetry.

Allowlist safe categories, operation, stage, status and durations. Never use a remote string as a
log template, metric label or executable link. Store only the
[permitted projection](10-recovery.md#101-durable-records). Record nonce validity without the value.
Prevent lower-level dependency diagnostics from bypassing the allowlist. Keep reproduction fixtures
synthetic. See [private reporting](../../SECURITY.md).

The HTTPS adapter gives Hyper a shared, wiping owner for the bounded request body. Each slice keeps
the allocation alive until its last user releases it. A response field copy has similar drop
protection. Partial body collection wipes on interruption and the completed body passes to the
parser without an additional copy. This covers the client's transient byte buffers. Decoded objects,
third-party HTTP and TLS buffers, private adapter copies, operating system buffers and crash dumps
have separate lifetimes. Abrupt process termination does not run Rust destructors.

## 12.4 Error and allocation boundaries

Convert transport, OS, crypto, JSON and caller-adapter errors at the boundary into a finite set of
safe categories. `Failure::source()` may return only an audited, redacted cause or None. Never chain
the original error, its formatted text, a captured request or a nested dynamic error. Guard against
echoed secrets even in unknown problem types and malformed headers. A correlation token is an opaque
caller value of 1–64 ASCII letters, digits or `._:-`. Restrict its syntax to avoid control injection
and omit it from default formatting, tracing and metrics. The caller can retrieve it explicitly for
correlation.

Compute checked upper bounds for protected headers, JWS and EAB inputs, key authorization, TXT and
MAC buffers. Use fallible allocation and write to preallocated, capacity-limited zeroizing storage.
A writer must refuse overflow without growing the buffer. Avoid temporary owned strings, serializer
buffers that grow by reallocation and unredacted copies in errors. Wipe scratch space on success,
error and ordinary cancellation. Document the limits of cleanup on process loss. Test allocation
refusal and a writer with one byte too little.

The [address policy](04-transport.md#42-routing-and-tls) also applies to alternate and restored
targets. Deliberately separating an address allowlist from the authority to sign prevents a
permitted network route from granting access to an account.

## 12.5 Extension boundaries

Keep `mtc` inactive unless the build and the specific order select [MTC-09 and TAI-08](11-mtc.md).
Treat anchor IDs, link relations and proof inputs as untrusted. Never bootstrap trust or extend the
verifier's anchor set from a response. Require freshness and consistency with authenticated
checkpoints. Keep the primary on every optional-path failure. A successful download or offline proof
check cannot establish TLS selection. Test the actual handshake separately. No public CA has client
qualification evidence.
