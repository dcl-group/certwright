# Verification records

[Unsigned discovery and transport](phase-2.md) covers the directory, local peer and HTTP parser
campaigns. [Signing and key identity](phase-3.md) covers internal signed requests, replay
protection, key reservations, worker loss and local CSR preflight. [Account operations](phase-4.md)
covers the public methods, approval, activation, saved records and original-key recovery.

No release has been verified. Create one file per release with the source revision, package
checksums, dependency inventory, feature matrix, toolchains, gates and failures. For external checks
record the environment, server build, dialect, verifier, fixture provenance, observations and
cleanup. Include negative results. Omit raw logs, credentials, resource URLs and real names.

## Development checks

The [verification plan](../design/15-testing.md) defines each check. A pass here covers only the
listed operations and build selections. Partial results leave the remaining cases open. The
[open points](../design/17-open-points.md) still govern qualification.

| Check                             | Result                         | Tested scope and remaining work                                                                                                                                                                                                              |
| --------------------------------- | ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BUILD                             | Passed locally through phase 3 | [Discovery](phase-2.md#reproduction) and [signing](phase-3.md#build-matrix) on both toolchains. Hosted CI remains unverified.                                                                                                                |
| GATES, SCOPE                      | Partial                        | [Client scope](phase-2.md#evidence-by-boundary), [key roles and identity](phase-3.md#key-identity-and-signatures). Restored resources remain open.                                                                                           |
| EXCHANGE, CUT                     | Partial                        | [Admission and interruption](phase-2.md#exchange-observations), [signed attempts and storage failures](phase-3.md#replay-and-admission). Order fencing remains open.                                                                         |
| TARGET, BOUNDS                    | Partial                        | [Exact request targets](phase-2.md#single-use-https), [signed requests and GET limits](phase-3.md#replay-and-admission). Collection limits remain open.                                                                                      |
| DIRECTORY                         | Passed for discovery           | [Endpoint revisions, duplicate checks and optional fields](phase-2.md#exchange-observations). [Selection and approvals](phase-4.md#account-checks) are separate checks.                                                                      |
| RETRY, LINK                       | Partial                        | [Delay advice, provider holds and Link parsing](phase-2.md#exchange-observations). Path traversal and renewal scheduling remain open.                                                                                                        |
| RESTART                           | Partial                        | [Discovery](phase-2.md#worker-loss), [signed interruptions](phase-3.md#worker-loss) and [account worker loss](phase-4.md#worker-loss). Order and production storage evidence remains open.                                                   |
| REDACT                            | Partial                        | [HTTP diagnostics](phase-2.md#evidence-by-boundary), [credentials](../../dev/certwright/tests/crypto/credentials.rs) and [signed caller output](phase-3.md#signed-diagnostics). Later resource and application telemetry checks remain open. |
| FUZZ                              | Partial                        | [Five short campaigns](phase-3.md#parser-campaigns), including nonce diagnostics. Certificate, property and extended runs remain open.                                                                                                       |
| PACKAGE                           | Partial                        | [Local extractions](phase-3.md#package-identity) and [offline consumers](phase-3.md#build-matrix). Scheduler, restart and release qualification remain open.                                                                                 |
| JOSE                              | Partial                        | [Fixed and fresh envelopes](phase-3.md#key-identity-and-signatures) and [account integration](phase-4.md#account-checks). Issuance remains open.                                                                                             |
| NONCE                             | Passed for private signing     | [Acquisition and checkout](phase-3.md#replay-and-admission) and [bounded retry over TLS](phase-3.md#independent-loopback-peer). Confirm through each public signed operation.                                                                |
| KEYS                              | Partial                        | [Role history, registry races and caller-signed requests](phase-3.md#key-identity-and-signatures). Finalization and registry migration remain open.                                                                                          |
| ACCOUNT, CONSENT                  | In qualification               | [Signed account methods, original-key recovery and operator decisions](phase-4.md#account-checks).                                                                                                                                           |
| PROFILE                           | Partial                        | [Directory selections](../../dev/certwright/tests/approval.rs) are local. Order defaults and echoes remain open.                                                                                                                             |
| DNS, LIST, PATH                   | Unimplemented                  | Issuance, order recovery and certificate validation                                                                                                                                                                                          |
| ARI, REPLACE, REVOKE              | Unimplemented                  | Renewal, replacement and issuing-account revocation                                                                                                                                                                                          |
| OPTIONAL, PROPERTIES, DIALECT     | Unimplemented                  | Alternate paths and versioned extensions                                                                                                                                                                                                     |
| PEBBLE, DURABLE_CONSUMER, INTEROP | Not run                        | [Environment gates](../design/15-testing.md#153-environment-gates)                                                                                                                                                                           |
