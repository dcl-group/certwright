# 17. Open points

The [operation signatures](api-contract.rs) are a design check. They establish neither API stability
nor runtime guarantees. The following gates require evidence at the indicated stage.

The [discovery record](../verification/phase-2.md) covers the unsigned connector, scoped routes,
bounded response handling and a test-only journal. The
[verification index](../verification/README.md) separates local signing, account and issuance
evidence from unresolved storage, public service and release gates. Continue to apply the checks
below to every new operation and adapter. The connector is opt-in. The default build still requires
a supplied transport.

## Before accepting implementations

| Gate         | Required evidence                                                                                                                                  | Safe default                                                                                                                    |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Connector    | A raw peer tests conflicting fields in both orders, aggregate 1xx size, split CRLF, chunks, TLS EOF, body read-ahead and cancellation.             | Keep the connector opt-in. Require the [framing and input tests](04-transport.md#45-http1-response-processing) on every change. |
| Routing      | Test mixed addresses, translation, literal forms, redirect refusal, IPv6 failure and query preservation against a controlled resolver.             | Reject any unprovable path.                                                                                                     |
| Parsing      | Exercise depth, duplicate names, Unicode escapes, strict A-label round trips and all wire limits under allocation pressure.                        | Keep unknown inputs inert and fail on ambiguous bindings.                                                                       |
| Key adapter  | Test the exact algorithm and encoding profile, HMAC handle provisioning and wiping buffers with provider failures.                                 | No raw EAB import or fallback algorithm.                                                                                        |
| Dependencies | Repeat the candidate resolution for actual features and targets, including the mock. Verify active provider, notices, MSRV and duplicate versions. | Add only dependencies required by a tested feature.                                                                             |

## Before freezing the API

| Gate                          | Required evidence                                                                                                                                                                                                                                                 | Safe default                                                                               |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Consent and lost registration | Verify the signed boolean, preflight of account roles and EAB identifiers, authorized lookup without consent or EAB, delayed registration and credential consumption.                                                                                             | Require current approval and the original key. A miss alone never authorizes registration. |
| Dispatch ownership            | Exercise the wrapper with one volatile and one durable observer. Kill with only a saved intent and replay a lost acknowledgment.                                                                                                                                  | Debit once in the observer. No transport-side debit, no replay after loss.                 |
| Adapter coordination          | Implement both one-store and separate-store exclusion. Check conflicting namespaces, typed conflicts and deferrals, pending retries, pin-free children, distinct proofs and fenced dispatch deferrals. Kill at allocation, pin, dispatch, settlement and release. | Preserve unresolved pins, forbid reuse and stop before sending on doubt.                   |
| Order coordination            | Race different CSRs under separate operation IDs. Retain the fence across a ready reread and process loss. Verify atomic owner and revision checks with the debit and recover an abandoned retry reservation.                                                     | Block finalize while any submission remains unresolved.                                    |
| Clock and cancellation        | Compare cooperative signals against hard drop during each observer callback. Test foreign deadlines, skew, timer wakeups, finite commit timeouts and stale permits.                                                                                               | An uncertain write requires reconciliation.                                                |
| Recovery                      | Round-trip every v1 kind, maximum order records, profile byte boundaries and parent revisions. Reject inflated budgets and stale generations. Recover after dropped headers and repeated pages with a fresh account read.                                         | No implicit adoption or mutation.                                                          |
| Collection budget             | Race partial byte grants, deferral, nonce dispatches, process loss, pending-to-ordinary targets and independent optional expiry. Verify ledger joins. Round-trip [completed downloads](10-recovery.md#completed-downloads) through two independent stores.        | Forfeit uncertain allowances and preserve the primary.                                     |
| Minimal consumer              | Compile and run packaged examples for both toolchains. Check memory-only and durable consumers with injected adapters.                                                                                                                                            | Reconsider public trait count and ownership before stabilization.                          |
| CA behavior                   | Test canonical nonce encoding on normal and badNonce responses, method fallback, no-store, listing availability, contacts, EAB echoes, profiles, ARI serials, URL spelling and replacement reuse per CA.                                                          | No implicit retries outside the documented nonce case.                                     |
| Caller evidence               | Exercise connector identity, reliable 429/503 refusals, contact discrepancies and quarantine across restart.                                                                                                                                                      | Preserve holds and conflicts. Never infer mutation success.                                |
| Revocation                    | Verify revocation-only refresh, roles, reasons and alreadyRevoked statuses, including whether a particular CA uses 409.                                                                                                                                           | Recognize the documented 400 form only, preserve other problems.                           |

## Before support claims or publication

The [two-path MTC experiment](../verification/phase-9.md) covers synthetic issuances under fixed
trust data. For a provider support claim require a separate run with the provider's pinned dialect,
named verifier, log, trust data and proof failures. Qualify ARI and revocation targets separately.
These checks do not block conventional releases.

Verify that the [selected repository](16-decisions.md#162-version-and-release-discipline) is
publicly reachable and that both package archives point to it. Check package name availability,
intended owners, documentation URLs, keywords, categories, licenses and release authorization for
each package separately. Confirm [private report delivery](../../TESTING.md#private-reporting-check)
and list supported versions. For the 0.1.0 and 0.2.0 releases, verify the setting before publication
and record reporter access and delivery separately afterward. The mock also needs journal redaction
and raw-fault API stability evidence. Record resolved choices in [section 16](16-decisions.md) and
resulting provider claims in [compatibility](../../COMPATIBILITY.md).
