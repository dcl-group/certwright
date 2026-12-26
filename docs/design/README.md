# certwright design

**Development preview.** This document specifies the full target behavior. The implemented
[directory operation](../../dev/certwright/examples/directory.rs) exercises the exchange boundary.
The [local APIs](../../dev/certwright/README.md#local-cryptography) validate names, keys and
caller-signed requests. The [account example](../../dev/certwright/examples/account/main.rs)
exercises explicit registration, original-key lookup and refresh after a local record check.
[Public client tests](../../dev/certwright/tests/accounts.rs) also cover contacts, EAB, consent and
account eligibility with the [independent peer](../../dev/mock/README.md).
[Order tests](../../dev/certwright/tests/orders.rs) exercise DNS-01, diagnostic reads on invalid
orders, finalization, listing and ordinary primary download. The
[isolated Pebble fixture](../../dev/scripts/pebble/README.md) checks local issuance, renewal,
replacement and revocation. Separate tests exercise
[ARI and replacement](../../dev/certwright/tests/orders/renewal.rs) and
[issuing-account revocation](../../dev/certwright/tests/revocation.rs).
[Ordinary alternate tests](../../dev/certwright/tests/orders/alternates.rs) exercise individual
visits under a shared grant. The [restart example](../../dev/certwright/examples/restart/main.rs)
keeps primary and alternate representations across worker exits. The
[replacement recovery tests](../../dev/certwright/tests/replacement_recovery.rs) check which actions
a new worker may take after an interrupted order. The
[MTC example](../../dev/certwright/examples/mtc/main.rs) retrieves ordinary and extended
representations with separate caller verification. The
[TLS policy](04-transport.md#tls-key-exchange-policy) applies to all HTTPS requests and to the
[optional connection check](04-transport.md#tls-only-checks) independently of certificate format.
Names and signatures may change before API stabilization. Consult the
[verification records](../verification/README.md) for tested scope.

## 1. Scope and ownership

The unit of work is one explicit ACME operation. A caller can stop between operations, keep a
trusted record of a resource and continue after a restart. One operation can require several HTTP
exchanges. Each has its own admission, observation and accounting.

| Owner                | Responsibilities                                                                                 |
| -------------------- | ------------------------------------------------------------------------------------------------ |
| Client               | Wire validation, JOSE, nonce use, resource bindings, DNS-01 material, parsing and safe evidence  |
| Application          | Key custody, consent, network permissions, durable state, retry budgets, renewal timing, cleanup |
| DNS operator         | Publish individual TXT values, observe propagation and remove the right values                   |
| PKI and TLS consumer | Generate leaf keys, sign CSRs, verify identity, paths and proofs, choose deployments             |

The conventional milestone covers DNS identifiers, EAB, profiles, ARI and revocation by the issuing
account. A pre-signed ML-DSA CSR is independent of the order's certificate format. The MTC extension
has its own readiness criteria.

Excluded are IP identifiers, HTTP-01 and TLS-ALPN-01 solvers, account key rollover, device
attestation, automatic terms acceptance, managed accounts, built-in DNS clients, issuance logs,
trust distribution and server or daemon operation. The mock is test tooling. Never substitute a
different account, challenge, CA, algorithm, profile or format to make a request succeed.

The first profile uses ES256 account signing and HS256 External Account Binding (EAB). Leaf CSRs may
use named P-256 or P-384 with uncompressed points, or ML-DSA-44, 65 or 87. RSA, Ed25519, P-521 and
compressed EC leaf keys are outside the initial profile. This restriction does not apply to issuers
in downloaded chains. Other account algorithms, HS384/HS512 EAB, revocation by a leaf key or another
authorized account, account and authorization deactivation, preauthorization, and requesting
notBefore/notAfter are out of scope. Preserve relevant observed statuses, validity bounds and
capability names. Explicitly reject unsupported input before network access.

## Contract precedence

This design governs implementation. Treat source notes, investigations and issue reports as
historical input. Record any change in the relevant section and [decision log](16-decisions.md). The
[signature appendix](api-contract.rs) illustrates the proposed Rust surface. Contract changes remain
possible until the [consumer gates](17-open-points.md) pass.

| Question                               | Controlling rule                                                                                                                                                                    |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Who charges a request?                 | The [client wrapper](04-transport.md#41-one-permit-one-exchange) invokes one observer transaction. Only its receipt permits the transport to start.                                 |
| Which key can perform a lookup?        | Require an [existing account claim](05-crypto-jose.md#account-key-preflight) in the shared inventory.                                                                               |
| Who can finalize a ready order?        | The owner of a [checked order revision](07-orders-dns01.md#order-finalization-fence) after atomic revalidation at dispatch.                                                         |
| When can a registration be sent?       | Use [current consent](06-directory-accounts.md#63-consent-and-external-binding) and the original key. A miss after a lost registration cannot authorize another send by itself.     |
| Which attempts can survive restart?    | Only [authenticated durable facts](10-recovery.md#102-crash-boundaries) provide restart evidence. An absent volatile record proves nothing about dispatch.                          |
| Which operation may repeat internally? | Only a [confirmed badNonce rejection](05-crypto-jose.md#52-replay-protection) with durable acknowledgment, the fresh response nonce and a new permit.                               |
| What does a Location authorize?        | A [scoped order read](04-transport.md#42-routing-and-tls) or an original-key account comparison. A [confirmed conflict](03-semantics.md#32-result-contract) revokes read authority. |

## Reading paths

- For an application, start with [2. Operations](02-public-api.md),
  [3. Bindings and errors](03-semantics.md) and [10. Recovery](10-recovery.md).
- To implement a connector or signer, read [4. Transport](04-transport.md),
  [5. Cryptography](05-crypto-jose.md) and [12. Threat model](12-security.md).
- Follow an issuance through [6. Accounts](06-directory-accounts.md),
  [7. Orders](07-orders-dns01.md), [8. Downloads](08-certificates.md) and
  [9. Renewal and revocation](09-renewal-revocation.md).
- For optional representations, see [11. MTC](11-mtc.md).
- For development, see [13. Features](13-features-dependencies.md), [14. Layout](14-layout.md),
  [15. Verification](15-testing.md), [16. Decisions](16-decisions.md) and
  [17. Open points](17-open-points.md).

Section numbers are stable references for code and tests. Put Rust declarations and compiling
examples in rustdoc when implemented. Keep rationale, cross-module invariants and failure sequences
here.
