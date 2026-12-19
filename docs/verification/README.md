# Verification records

[Unsigned discovery and transport](phase-2.md) covers the directory, local peer and HTTP parser
campaigns. [Signing and key identity](phase-3.md) covers the private signing path, replay
protection, key reservations, worker loss and local CSR preflight.

No release has been verified. Create one file per release with the source revision, package
checksums, dependency inventory, feature matrix, toolchains, gates and failures. For external checks
record the environment, server build, dialect, verifier, fixture provenance, observations and
cleanup. Include negative results. Omit raw logs, credentials, resource URLs and real names.

## Development checks

The [verification plan](../design/15-testing.md) defines each check. A pass here covers only the
listed operations and build selections. Partial results leave the remaining cases open. The
[open points](../design/17-open-points.md) still govern qualification.

| Check                             | Result                          | Tested scope and remaining work                                                                                                                                          |
| --------------------------------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BUILD                             | Passed for implemented features | [Local compiler and feature matrix](phase-2.md#reproduction), [dependency inventory](phase-2.md#dependency-inventory). Hosted CI remains open.                           |
| GATES, SCOPE                      | Partial                         | [Client scope](phase-2.md#evidence-by-boundary), [key roles and identity](phase-3.md#key-identity-and-signatures). Restored resources remain open.                       |
| EXCHANGE, CUT                     | Partial                         | [Admission and interruption](phase-2.md#exchange-observations), [signed attempts and storage failures](phase-3.md#replay-and-admission). Order fencing remains open.     |
| TARGET, BOUNDS                    | Partial                         | [Exact request targets](phase-2.md#single-use-https), [signed requests and GET limits](phase-3.md#replay-and-admission). Collection limits remain open.                  |
| DIRECTORY                         | Passed for discovery            | [Endpoint revisions, duplicate checks and optional fields](phase-2.md#exchange-observations). No account decisions.                                                      |
| RETRY, LINK                       | Partial                         | [Delay advice, provider holds and Link parsing](phase-2.md#exchange-observations). Path traversal and renewal scheduling remain open.                                    |
| RESTART                           | Partial                         | [Discovery](phase-2.md#worker-loss) and [12 signed interruption points](phase-3.md#worker-loss). Remote reconciliation remains open.                                     |
| REDACT                            | Partial                         | [HTTP diagnostics](phase-2.md#evidence-by-boundary), [keys and credentials](../../dev/certwright/tests/crypto/credentials.rs). Operation-wide output checks remain open. |
| FUZZ                              | Partial                         | [Five short parser campaigns](phase-2.md#parser-campaigns). Certificate, property and extended runs remain open.                                                         |
| PACKAGE                           | Partial                         | [Both extractions and offline consumers](phase-2.md#packaging-and-dependencies). Scheduler, restart and release qualification remain open.                               |
| JOSE                              | Partial                         | [Envelope and binding verification](phase-3.md#key-identity-and-signatures), [independent peer](phase-3.md#independent-loopback-peer). Public operations remain open.    |
| NONCE                             | Partial                         | [Acquisition, reuse, cancellation and retry](phase-3.md#replay-and-admission). Confirm through each public signed operation.                                             |
| KEYS                              | Partial                         | [Role history, registry races and caller-signed requests](phase-3.md#key-identity-and-signatures). Finalization and registry migration remain open.                      |
| ACCOUNT, CONSENT, PROFILE         | Unimplemented                   | Account operations, approval and profile selection                                                                                                                       |
| DNS, LIST, PATH                   | Unimplemented                   | Issuance, order recovery and certificate validation                                                                                                                      |
| ARI, REPLACE, REVOKE              | Unimplemented                   | Renewal, replacement and issuing-account revocation                                                                                                                      |
| OPTIONAL, PROPERTIES, DIALECT     | Unimplemented                   | Alternate paths and versioned extensions                                                                                                                                 |
| PEBBLE, DURABLE_CONSUMER, INTEROP | Not run                         | [Environment gates](../design/15-testing.md#153-environment-gates)                                                                                                       |
