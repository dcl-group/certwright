# Phase 3 verification

## Scope

The [unsigned connector](phase-2.md) now carries signed POSTs through the same admission and
observation boundary. The executor is private. The public additions include key and DNS identity,
provider attachment, PKCS #10 preflight, the registry protocol, role evidence and nonce diagnostics.
Discovery remains the only public network operation. Account consent, account recovery, orders,
finalization and issuance each require their own integration evidence.

This is a development record. The integrated pre-review workspace at
`bc0d01f45465e5f2e7b2eec1309cc69115d2417f` includes the independent signed peer and package checks.
The case descriptions below explain the acceptance assertions. Final build, package and platform
evidence must identify the revision tested. No external CA or real account participates.

### Initial measurements

The pre-review commit above passed 426 all-feature workspace checks on Rust 1.99.0 on macOS arm64,
including 47 in the mock. The two private loopback tests and the optional check with OpenSSL 4.1.1
ran in separate temporary projects on both Rust 1.99.0 and 1.100.1 during integration. Those local
runs predate the final package verification.

The same client at `e09920777c070a971a740f0263fdcf40f8eed364` rejected 95 invalid consumer examples
on each compiler. A positive control first compiled against the extracted client. This supplementary
local check originally used temporary inputs. The
[contract runner](../../dev/scripts/test_consumer_contract.py) now preserves the positive control
and 95 distinct invalid examples. The compile-fail examples in the source remain independently
repeatable.

## Reproduction

Run [the workspace checks](../../TESTING.md#local-checks-and-ci), including both archive consumers.
From `dev/` the following commands separate the principal checks for this phase.

```sh
cargo test --frozen -p certwright --no-default-features --lib jose::
cargo test --frozen -p certwright --no-default-features --lib nonce::
cargo test --frozen -p certwright --no-default-features --lib registry::
cargo test --frozen -p certwright --all-features --lib exchange::tests::signing::
cargo test --frozen -p certwright --features aws-lc-rs --test crypto --test names --test csr --test registry
cargo test --frozen -p certwright-mock --test signed
python3 -I -B scripts/test_consumer_contract.py 1.99.0
python3 -I -B scripts/test_consumer_contract.py 1.100.1
python3 -I -B scripts/test_provider_consumer.py 1.99.0
python3 -I -B scripts/test_provider_consumer.py 1.100.1 --lint
python3 -I -B scripts/test_signed_peer.py 1.99.0 --node
python3 -I -B scripts/test_signed_peer.py 1.100.1 --lint --node
```

Repeat the Cargo commands with `+1.99.0` and `+1.100.1` after `cargo`. Use a host with both loopback
families and the [pinned toolchain and native build requirements](../../TESTING.md). For the
additional OpenSSL comparison use the
[fresh request procedure](../../TESTING.md#fresh-certificate-requests).

## Key identity and signatures

- [Public key checks](../../dev/certwright/tests/crypto.rs) compare JWK and canonical SPKI forms. A
  JWK thumbprint and a key inventory fingerprint have different types and digest inputs.
  [Provider tests](../../dev/certwright/tests/crypto/aws_lc.rs) cover the bundled implementation. A
  [separate application](../../dev/scripts/provider_consumer.rs) uses ephemeral P-256 and HS256
  handles with both extracted packages. It tests the concrete constructors, signing and verification
  without starting a server. The credential supplier is responsible for the original HMAC key length
  and provisioning.
- [JOSE checks](../../dev/certwright/src/jose/tests.rs) compare the exact protected target,
  exclusive key reference, signing input and unpadded flattened output. They cover a zero-byte
  POST-as-GET, literal braces, fixed-width ES256, an inner HS256 binding and the complete request
  ceiling. The [offline checker](../vectors/check.mjs) verifies seven fixed signed requests
  independently. The [fixture signer](../../dev/certwright/tests/support/jws_vectors.rs) requires
  the Rust encoder to supply the original signing input exactly once. AWS-LC verifies the recorded
  signature. Compare all seven complete envelopes to the fixed spelling used by the fixtures.
  Compare the three encoded strings of each HS256 binding independently. The operation-specific
  payloads are opaque in this test. Randomized signatures need to verify over the original segments.
- A [separate recipient](../../dev/scripts/jws_reference.mjs) reconstructs the inputs for
  [fresh ES256 signatures](../../dev/certwright/tests/support/jws_reference.rs). It derives each
  nonce from 1–384 zero bytes. This spans all 384 canonical widths through 512 symbols. Check JWK
  and account URL authorization, whitespace, zero-byte reads and literal braces. Two more records
  exercise simultaneous 8,192-byte target and account URLs and a 1,048,576-byte wire body. A changed
  message must fail verification. A one-byte payload increase at the ceiling must fail before
  output.
- [DNS inputs](../../dev/certwright/tests/names.rs) cover ASCII case, wildcard separation, the
  service-owner length and A-label round trips. [CSR tests](../../dev/certwright/tests/csr.rs) cover
  exact DER, original SET ordering, the DNS union across common names and subjectAltName, algorithm
  parameters and the public key. An organization field can coexist with matching DNS names. A
  [fresh consumer](../../dev/scripts/csr_interop.rs) compares DER, SPKI and independent hashes for
  15 OpenSSL requests per run. OpenSSL checks the CSR signature. The client checks signature syntax
  and key compatibility. The caller retains responsibility for proof of possession.
- [Key inventory tests](../../dev/certwright/src/registry/tests.rs) cover competing claims, repeated
  calls, stale witnesses, permanent role history, closure before reservation and cross-store
  binding. The [schedule model](../../dev/certwright/src/registry/tests/model.rs) checks 7,776
  five-step schedules. The isolated registry does not import historical keys, coordinate across
  processes or restore lost state. A finalization test still needs the actual order and checked CSR.

## Replay and admission

The [pool checks](../../dev/certwright/src/nonce/tests.rs) cover per-partition and client capacity,
exclusive checkout, expiry, out-of-order completion, concurrent use, drop and revision changes.
[Signed exchange cases](../../dev/certwright/src/exchange/tests/signing/cases.rs) exercise a
one-slot client. The admitted parent occupies no slot while a nonce child runs. A HEAD followed by a
fallback GET spends two independent credits. A caller with only two credits cannot dispatch the
parent. For [GET errors](../../dev/certwright/src/exchange/tests/signing/acquisition.rs), test
65,536 and 65,537 bytes with and without a declared Content-Length. The in-memory adapter hands over
one buffer. These cases distinguish refusal at the head from refusal at completion. They do not
establish incremental TLS delivery. An error never refills the pool.

Only a complete HTTP 400 badNonce with a durably acknowledged rejection and a fresh response nonce
can qualify for an automatic retry. Keep that value exclusive through settlement and pin release. At
the 64-entry cache limit, verify one HEAD and two signed POSTs. Check that the retry uses the
replacement and that all eight partitions still return their eight original values exactly once.
Separately, with 1,024 active reservations including the rejected nonce, require a local capacity
failure with the rejection intact and no additional fetch. Test the six-POST ceiling independently
of the caller budget. A concurrent confirmation, retirement or purge between rejection and the next
reservation leaves one signature and no additional POST. The rejected attempt settles, and the
refused successor has a separate fence. Replacing and then restoring the same endpoint URL
invalidates the old revision. Refreshing an identical map preserves eligible cached values.

The [retry checks](../../dev/certwright/src/exchange/tests/signing/retry.rs) include both JWK lookup
and account URL authorization without a registration pin. Check the full decoded JWK or exact
account URL and the decoded payload of each attempt. Count two calls to the test signer and two
admissions for the distinct POSTs. The independent TLS cases verify real signatures. For a signed
registration waiting on the only slot, change the account role, refresh the directory or expire the
nonce. Each case must fence the unsent attempt and discard the signature without a debit. Cancel
while the rejection is being recorded or during settlement. An expired replacement or missing
release acknowledgment must also stop the retry.

## Signed diagnostics

The [application diagnostic test](../../dev/certwright/src/exchange/tests/signing/privacy.rs) runs a
caller in its own process with a synthetic EAB and a rejected POST. Check that the caller can
explicitly read the problem, operator reference and nested identifier. Verify that Display, both
Debug styles and nested evidence omit the markers, and that Failure has no error source. Verify the
markers against the three actual encoded segments of the outer JWS and the three of the nested
binding. The child then deliberately calls `expect` on that result. Its captured output must include
the caller's stop message and the rejection classification. Neither output stream may include the
synthetic account, key, grant, correlation, encoded segment or problem markers. The application
triggers this panic. The library returns an error. This test does not inspect arbitrary host
telemetry or memory owned by a connector.

## Independent loopback peer

The [server verification tests](../../dev/mock/tests/signed.rs) use a separate TLS consumer and
pre-signed synthetic requests. The [signed test runner](../../dev/scripts/test_signed_peer.py) also
drives the client's private executor through the bundled HTTPS adapter. It adds test modules to a
temporary workspace. No production module or client package dependency changes. The test observer
simulates successful durable acknowledgments in memory. The two crates share the native cryptography
provider. The mock owns its decoder, expected public point, grant ledger and exact payload
comparisons.

For each TLS version the [wire test](../../dev/certwright/tests/support/signed_peer.rs) checks the
following counts. Discovery is included. The initial HEAD returns 405 and an approved GET
returns 204. The server verifies both signatures in a bound request before any effect.

| Scenario                                                 | HTTP requests | Synthetic effects | Expected observation                                                                      |
| -------------------------------------------------------- | ------------: | ----------------: | ----------------------------------------------------------------------------------------- |
| Durable retry through the second registration POST       |             5 |                 1 | Definitive refusal, fresh pin, fresh admission, new outer signature and identical payload |
| Same scenario through two additional account-bound POSTs |             8 |                 3 | Cold account partition followed by checkout of a successful response nonce                |
| Sixth POST accepted after five definitive refusals       |             9 |                 1 | Six distinct signed attempts and six individually released reservations                   |
| Sixth POST rejected with a fresh replacement             |             9 |                 0 | Rejected, no seventh POST despite remaining credit                                        |
| Four credits with two rejected POSTs                     |             5 |                 0 | Budget exhausted, no third POST despite a valid replacement                               |
| Volatile refusal                                         |             4 |                 0 | Acknowledged refusal ends the operation                                                   |
| Disconnect after accepting the first POST                |             4 |                 1 | Unknown outcome, zero response bytes on the final connection, no automatic retry          |

The first two rows are checkpoints in one scenario. The other rows use independent peer instances.
The two six-POST scenarios have ten credits in the signed operation. Discovery has its own budget.
For the table, compare every allocation, admission, HTTP debit and settlement with the peer count.
Check parent references on the two nonce children, the chain of rejected predecessors, distinct pin
IDs, release acknowledgments and the decisive attempt. For the volatile refusal verify the rejection
acknowledgment and released pin. For the lost reply require no acknowledged head and retain the
unresolved pin even after settlement. The synthetic resources are sufficient for wire verification
only. The script does not implement ACME account policy or issue a certificate.

### Empty paths and the header receipt

[The signed peer](../../dev/certwright/tests/support/signed_peer.rs) also tests an empty path with
no query, an empty query and repeated query keys with mixed-case escapes. The HTTP origin-form gains
one slash. The ES256 and nested HS256 protected URLs keep the absolute spelling, including the
absence of that slash. See [RFC 9112 §3.2.1](https://www.rfc-editor.org/rfc/rfc9112#section-3.2.1)
and [RFC 8555 §6.4](https://www.rfc-editor.org/rfc/rfc8555#section-6.4).

Send the whole short registration response in one scripted TLS write. Pause the observer before it
acknowledges the POST headers. The peer finishes with three requests and one effect. The only call
to the connector's body reader so far belongs to directory discovery. Dropping the operation at this
point leaves the POST unsettled. Releasing the observer permits one more read and settlement. Repeat
both branches for all three targets over both TLS versions. This counts explicit body reads. It does
not measure bytes buffered inside TLS or the HTTP decoder.

### Nonce GET body limits

Separate TLS cases serve a problem document of 65,535, 65,536 or 65,537 bytes, once with
Content-Length and once with chunked coding. Vary write sizes independently from the chunk sizes.
Repeat on TLS 1.2 and 1.3. Up to the limit require the complete problem. Above it require
InvalidResponse without a completed body. Even a valid badNonce problem on this unsigned GET cannot
establish rejection of the signed request. Each of the 12 cases admits four exchanges, including
discovery and the signed parent. The parent stays unsent and releases its pin on the acknowledged
fence. Three requests reach the peer, all three settle and no effect is recorded.

## Worker loss

The [signed interruption test](../../dev/certwright/src/exchange/tests/signing/recovery.rs) uses a
file-backed event prefix and an in-memory wire script. At each of 28 events, kill the worker after
the append and sync. Check the exact prefix before and after the kill and reopen it in two
successive processes. The trace spans the initial allocation and pin, nonce acquisition, signed
POST, definitive badNonce rejection, settlement and release, then a new allocation and pin, a second
signed POST and its terminal release. Each restart must reach the journal's allocation fence exactly
once and refuse the prior intent before another reservation, signature or dispatch.

A 29th scenario tests a lost reservation reply. The worker asks the parent to pin a single
predefined binding. The parent commits the reservation in its isolated inventory and kills the
worker before acknowledging it. Only the allocation has reached the journal. Both restarts leave the
pin in force. Repeating the original reservation in the inventory returns the same witness, a new
attempt for that owner defers and a different owner receives `KeyConflict`.

After those two refusals the parent checks the single allocated attempt, the recorded prefix and the
death of the only possible owner. It writes and synchronizes a dispatch fence before releasing the
pin. Two more workers verify the fenced prefix and refuse to allocate the original intent again. The
surviving registry rejects the old witness and the closed binding. Repeating the release works, and
the old proof cannot close a new reservation. This fixture models the inventory owner's
administrative cleanup with a private test proof. A caller cannot construct a release proof from a
saved attempt ID.

The inventory stays in a live process throughout this last test. It provides no evidence of
inventory restoration, remote reconciliation, storage authentication or power loss tolerance. The
[nine discovery scenarios](phase-2.md#worker-loss) remain separate and keep their TLS peer alive
across worker loss.
