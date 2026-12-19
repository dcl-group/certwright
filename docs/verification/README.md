# Verification records

[Unsigned discovery and transport](phase-2.md) covers the directory, local peer and HTTP parser
campaigns. [Signing and key identity](phase-3.md) covers internal signed requests, replay
protection, key reservations, worker loss and local CSR preflight. [Account operations](phase-4.md)
covers the public methods, approval, activation, saved records and original-key recovery.
[Orders and ordinary issuance](phase-5.md) records the current review inputs, local DNS-01, worker
recovery and remaining qualification work.

No release has been verified. Create one file per release with the source revision, package
checksums, dependency inventory, feature matrix, toolchains, gates and failures. For external checks
record the environment, server build, dialect, verifier, fixture provenance, observations and
cleanup. Include negative results. Omit raw logs, credentials, resource URLs and real names.

## Development checks

The [verification plan](../design/15-testing.md) defines each check. A pass here covers only the
listed operations and build selections. Partial results leave the remaining cases open. The
[open points](../design/17-open-points.md) still govern qualification.

| Check                         | Result                         | Tested scope and remaining work                                                                                                                                                                                                                            |
| ----------------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BUILD                         | Passed locally through phase 4 | [Discovery](phase-2.md#reproduction), [signing](phase-3.md#build-matrix) and [account builds](phase-4.md#build-matrix) on both toolchains. Hosted CI remains unverified.                                                                                   |
| GATES, SCOPE                  | Partial                        | [Client scope](phase-2.md#evidence-by-boundary), [key roles](phase-3.md#key-identity-and-signatures), [restored accounts](phase-4.md#worker-loss) and [issuance records](phase-5.md#public-issuance-checks). Production storage and migration remain open. |
| EXCHANGE, CUT                 | Partial                        | [Unsigned exchanges](phase-2.md#exchange-observations), [signed attempts](phase-3.md#replay-and-admission) and [finalization ownership](phase-5.md#public-issuance-checks). Check each later operation.                                                    |
| TARGET, BOUNDS                | Partial                        | [Exact targets](phase-2.md#single-use-https), [signed requests and GET limits](phase-3.md#replay-and-admission), [ordinary primary accounting](phase-5.md#public-issuance-checks). Alternate traversal remains open.                                       |
| DIRECTORY                     | Passed for discovery           | [Endpoint revisions, duplicate checks and optional fields](phase-2.md#exchange-observations). [Selection and approvals](phase-4.md#account-checks) are separate checks.                                                                                    |
| RETRY, LINK                   | Partial                        | [Delay advice, provider holds and Link parsing](phase-2.md#exchange-observations). Path traversal and renewal scheduling remain open.                                                                                                                      |
| RESTART                       | Partial                        | [Discovery](phase-2.md#worker-loss), [signing](phase-3.md#worker-loss), [account](phase-4.md#worker-loss) and [order](phase-5.md#worker-loss) worker loss. Production storage remains open.                                                                |
| REDACT                        | Partial                        | [HTTP diagnostics](phase-2.md#evidence-by-boundary), [credentials](../../dev/certwright/tests/crypto/credentials.rs) and [signed caller output](phase-3.md#signed-diagnostics). Later resource and application telemetry checks remain open.               |
| FUZZ                          | Partial                        | [Initial nine campaigns](phase-5.md#parser-campaigns) cover order, authorization and ordinary certificate parsing alongside earlier targets. Property parsing and extended runs remain open.                                                               |
| PACKAGE                       | Partial                        | [Previous extractions](phase-4.md#package-identity) and [issuance consumers](phase-5.md#package-checks). Scheduler, persistent storage and release qualification remain open.                                                                              |
| JOSE                          | Partial                        | [Fixed and fresh envelopes](phase-3.md#key-identity-and-signatures), [account integration](phase-4.md#account-checks) and [issuance](phase-5.md#public-issuance-checks). Later methods remain open.                                                        |
| NONCE                         | Partial                        | [Acquisition](phase-3.md#replay-and-admission), [bounded retries](phase-3.md#independent-loopback-peer), [account partitions](phase-4.md#account-checks) and [finalization retry ownership](phase-5.md#public-issuance-checks). Later methods remain open. |
| KEYS                          | Partial                        | [Role history, races and caller-signed requests](phase-3.md#key-identity-and-signatures), [CSR submission](phase-5.md#public-issuance-checks). Registry migration remains open.                                                                            |
| ACCOUNT, CONSENT              | Passed for accounts            | [Signed operations and approval](phase-4.md#account-checks), [worker recovery](phase-4.md#worker-loss) and [local account checks](phase-4.md#local-account-interoperation).                                                                                |
| PROFILE                       | Partial                        | [Directory selections](../../dev/certwright/tests/approval.rs), [order defaults and echoes](phase-5.md#public-issuance-checks) and [local issuance](phase-5.md#isolated-dns-01). Provider-specific behavior remains open.                                  |
| DNS, LIST, PATH               | Partial                        | [Explicit triggers, read-only search and primary bytes](phase-5.md#public-issuance-checks), [independent local chain checks](phase-5.md#isolated-dns-01). Alternate paths and application trust remain open.                                               |
| ARI, REPLACE, REVOKE          | Unimplemented                  | Renewal, replacement and issuing-account revocation                                                                                                                                                                                                        |
| OPTIONAL, PROPERTIES, DIALECT | Unimplemented                  | Alternate paths and versioned extensions                                                                                                                                                                                                                   |
| PEBBLE                        | Partial                        | [Accounts](phase-4.md#local-account-interoperation), [strict DNS-01 and reuse](phase-5.md#isolated-dns-01). ARI, replacement and revocation remain open.                                                                                                   |
| DURABLE_CONSUMER, INTEROP     | Not run                        | [Environment gates](../design/15-testing.md#153-environment-gates)                                                                                                                                                                                         |
