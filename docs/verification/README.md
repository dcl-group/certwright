# Verification records

[Unsigned discovery and transport](phase-2.md) records development checks, including tests against
the local peer, worker loss, parser campaigns and limits of the evidence.

No release has been verified. Create one file per release with the source revision, package
checksums, dependency inventory, feature matrix, toolchains, gates and failures. For external checks
record the environment, server build, dialect, verifier, fixture provenance, observations and
cleanup. Include negative results. Omit raw logs, credentials, resource URLs and real names.

## Development checks

The [verification plan](../design/15-testing.md) defines each check. A pass here covers only the
listed operations and build selections. Partial results leave the remaining cases open. The
[open points](../design/17-open-points.md) still govern qualification.

| Check                             | Result                          | Tested scope and remaining work                                                                                                                                |
| --------------------------------- | ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BUILD                             | Passed for implemented features | [Local compiler and feature matrix](phase-2.md#reproduction), [dependency inventory](phase-2.md#dependency-inventory). Hosted CI remains open.                 |
| GATES, SCOPE                      | Partial                         | [Local limits, one provider and generation](phase-2.md#evidence-by-boundary). Signed capabilities and account and parent bindings are untested.                |
| EXCHANGE, CUT                     | Partial                         | [Admission, concurrency and interruption](phase-2.md#exchange-observations). No signed operations.                                                             |
| TARGET, BOUNDS                    | Partial                         | [Approved routes](phase-2.md#evidence-by-boundary) and [single-use HTTPS](phase-2.md#single-use-https) for discovery. Signed and collection cases remain open. |
| DIRECTORY                         | Passed for discovery            | [Endpoint revisions, duplicate checks and optional fields](phase-2.md#exchange-observations). No account decisions.                                            |
| RETRY, LINK                       | Partial                         | [Delay advice, provider holds and Link parsing](phase-2.md#exchange-observations). Path traversal and renewal scheduling remain open.                          |
| RESTART                           | Partial                         | [Nine directory journal reopens](phase-2.md#worker-loss). No mutation recovery.                                                                                |
| REDACT                            | Partial                         | [Local identifiers, headers and problem diagnostics](phase-2.md#evidence-by-boundary). No signer, account or credential handling.                              |
| FUZZ                              | Partial                         | [Five short parser campaigns](phase-2.md#parser-campaigns). Certificate, property and extended runs remain open.                                               |
| PACKAGE                           | Partial                         | [Both extractions and offline consumers](phase-2.md#packaging-and-dependencies). Scheduler, restart and release qualification remain open.                     |
| JOSE, NONCE, KEYS                 | Unimplemented                   | Signing, replay prevention and key exclusion                                                                                                                   |
| ACCOUNT, CONSENT, PROFILE         | Unimplemented                   | Account operations, approval and profile selection                                                                                                             |
| DNS, LIST, PATH                   | Unimplemented                   | Issuance, order recovery and certificate validation                                                                                                            |
| ARI, REPLACE, REVOKE              | Unimplemented                   | Renewal, replacement and issuing-account revocation                                                                                                            |
| OPTIONAL, PROPERTIES, DIALECT     | Unimplemented                   | Alternate paths and versioned extensions                                                                                                                       |
| PEBBLE, DURABLE_CONSUMER, INTEROP | Not run                         | [Environment gates](../design/15-testing.md#153-environment-gates)                                                                                             |
