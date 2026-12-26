# 3. Resource bindings and errors

## 3.1 Identity

A scope is an opaque caller identifier plus a configuration generation and exact directory URL.
Compare the entire tuple. Two providers can use the same directory with different accounts, roots
and quotas. Each client handles exactly one such scope. A generation change invalidates pending
permits and cached nonces. Migrating a known account to a new generation requires explicit
revalidation by the caller.

| Handle          | Required evidence beyond scope                                                               |
| --------------- | -------------------------------------------------------------------------------------------- |
| Account         | Validated account URL, registry namespace, account claim and matching public key fingerprint |
| Order           | Account, order URL, expected identifier set, profile and replacement binding                 |
| Authorization   | Account and membership of its URL in the observed order                                      |
| Challenge       | Authorization, type and URL from its challenge list                                          |
| Certificate     | Account, valid order, certificate URL and selected dialect                                   |
| Additional path | Original issuance, source response, relation and approved resolved URL                       |

An authorization may be reused across orders. Keep the parent association on the handle used by this
operation. Never derive membership by matching a DNS name. Validate bindings before calling a
signer. The current policy must also authorize resolution and connection.

The client alone issues live confirmations. The caller can construct a trusted reference for refresh
after [checking its store](10-recovery.md#resume-v1). An owned snapshot records what the CA said at
a particular time. Reading an updated snapshot leaves earlier data intact. A later
[inactive or conflicting result](16-decisions.md#1612-account-confirmation-lifetime) can withdraw
permission to act on an earlier observation. A stale snapshot cannot override a newer application
generation. A provisional location permits reconciliation only. A provisional order allows an
admitted order read. A provisional account location is a comparison value for a lookup with the
original key. Evidence exposes these as separate types. A provisional account cannot be converted to
an account binding or used as a signing target.

## 3.2 Result contract

Each ACME operation and local `resume_account` call returns a typed value or failure with its
operation ID and caller correlation token. Local constructors and configuration checks such as
`confirm_operator_action` have no operation context. The observer sees every exchange including
auxiliary attempts. The result names the decisive attempt and exposes its available metadata.
Success and failure both carry the [same evidence type](api-contract.rs). Keep an ordered summary
for every allocated attempt, including deferred and unsent attempts, parent IDs for auxiliary work,
separate stages, status when received, observer results, definitive rejections and the final
decision. Preserve allocation order even when a child is dispatched before its parent. Record the
HTTP method or `Method::TlsProbe` and distinguish `parent` on an unsigned nonce acquisition from
`retry_of` on a signed successor. On attempts requiring a pin, keep the registry ID, any confirmed
pin ID and the acknowledged release kind. A missing pin ID can conceal a lost reservation reply. A
local refusal has no fabricated HTTP status. For accepted heads, metadata includes observed time,
purpose, scope reference, operation, attempt, status, media type, safe validated links and location,
retry advice and bounded diagnostics. Access to sensitive fields must be explicit. In the
implemented API, `ReceiptMetadata::scope` preserves the provider, generation and directory through
body failures. Keep it together with the purpose and attempt ID in `AttemptSummary` and the
operation ID in `Evidence`. A [framing refusal](04-transport.md#framing-and-recovery) exposes only
bounded status and hold evidence with local attempt metadata.

Keep the HTTP write boundary separate from the stage. `AttemptSummary::http_write()` reports
`HttpWrite::NotStarted` before handoff, during a [TLS-only check](04-transport.md#tls-only-checks)
or on a proven stop in the [bundled connector](04-transport.md#41-one-permit-one-exchange).
Otherwise it reports `HttpWrite::Possible`, including after delivery. A handoff followed by a proven
pre-HTTP stop retains the original debit, byte accounting and mutation certainty. The new fact
narrows only the possibility of a missing response hold.

Report the error category, last observed stage and certainty of the mutation independently. A nonce
fetch can have an HTTP response while the intended order was never sent. A complete 201 whose
validated identifier set differs from the request must produce `BindingMismatch` and
`BindingConflict::Confirmed` together. The effect of the requested creation remains Unknown. The
confirmed conflict requires quarantine even when a Location was recorded. A confirmed rejection of
one attempt does not settle a later attempt.

| Last observation                                                     | Effect of the requested mutation         | Next step                                                                                              |
| -------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Admission refused or nonce fetch failed before the signed request    | Unsent                                   | Resolve the prerequisite and request fresh admission                                                   |
| Dispatch recorded, response lost                                     | Unknown                                  | Reconcile using the recorded intent and attempt ID                                                     |
| Order headers acknowledged, 201 with a validated Location, body lost | Unknown, provisional reference available | Read that order through the original account                                                           |
| Complete 201 with a validated but different identifier set           | Unknown, confirmed conflict              | Quarantine. Do not read the recorded Location.                                                         |
| Complete, definitive badNonce rejection                              | Rejected for this attempt                | The client records it before applying the [bounded retry rule](05-crypto-jose.md#52-replay-protection) |
| Complete, validated order returned                                   | Confirmed by the CA                      | Commit the snapshot before following authorizations                                                    |

The last row describes the running process. After a crash the next worker can rely only on
[committed evidence](10-recovery.md#102-crash-boundaries).

The [Rust appendix](api-contract.rs) defines `FailureKind`, `Stage` and `Certainty`. Stage is the
furthest established fact for the decisive attempt. Local is valid with no attempt. Effect concerns
the requested mutation. Use NotApplicable for a pure read, Unsent before any possible effect,
Unknown after a possible effect, Rejected on definitive refusal and Confirmed on verified success. A
recorded dispatch is a recovery boundary. Even if the wrapper never started transport, Unsent after
that boundary requires [committed no-handoff evidence](04-transport.md#41-one-permit-one-exchange).
A failed settlement in that branch leaves the mutation Unknown. The durable ledger can lag the
running process. A failed settlement after a confirmed effect is still an error with Confirmed
certainty.

| Failure kinds                                                      | Caller action                                              |
| ------------------------------------------------------------------ | ---------------------------------------------------------- |
| InvalidInput, Unsupported, PolicyDenied, KeyConflict               | Correct prerequisites. No substitution.                    |
| Deferred, PermitExpired, BudgetExhausted                           | Reconsider time and credit. Preserve holds.                |
| Registry, Signer, Crypto, Transport, Observer, Cancelled, Deadline | Inspect stage and effect before further work.              |
| TlsCertificate                                                     | Check the HTTPS identity and trust policy. Keep the debit. |
| InvalidResponse, BindingMismatch                                   | Reconcile provisional evidence or quarantine a conflict.   |
| Acme, RateLimited, Unavailable                                     | Apply operation-specific policy and retry advice.          |

`TlsCertificate` identifies a
[local HTTPS validation failure](04-transport.md#explicit-https-trust). An issuer's
`ValidationProblemKind::Tls` concerns its own validation of an identifier. Keep these observations
separate. Neither an ordinary transport failure nor a local certificate failure changes the evidence
required to determine a dispatched mutation's effect.

An `Ok(Observed<AccountSnapshot>)` confirms a valid observation. For
[unconfirmed contact updates](06-directory-accounts.md#contact-update-results) the decisive attempt
still has Unknown effect. Its origin records the discrepancy. A successful account read has
NotApplicable effect.

For order creation and subsequent `read_order` calls record disagreements in the response in
`Evidence::binding_conflict`. `BindingConflict::Provisional` describes inconsistent response
evidence requiring a separate read. A missing or wrong profile or replacement echo alone stays
provisional. `BindingConflict::Confirmed` requires positive evidence of a conflict, such as a
complete, validated identifier set different from the one requested or an authoritatively
established foreign account. A truncated or malformed object cannot establish that conflict. This
includes an [invalid order validity interval](07-orders-dns01.md#71-names-and-order-membership). A
confirmed conflict takes precedence over `Certainty::Unknown` in
[`Failure::creation_action`](../../dev/certwright/src/order/reference.rs). Quarantine the evidence
even if it includes a previously recorded Location. Preserve the conflict if an observer failure
masks the original error. Await `observe` with `ObservationKind::Quarantine` to invalidate read
authority across workers and restarts. Include the observing attempt, original creation journal and
attempt, and any validated order reference. On reread, bind the observing attempt to that original
record through its plan. A reread keeps NotApplicable effect even on a confirmed conflict. A failed
commit blocks further work until the evidence has been reconciled. Permit no automatic read,
adoption or mutation through that reference.

A [competing read](07-orders-dns01.md#72-state-transitions) can finish with
`FailureKind::BindingMismatch` because the local revision changed. When the complete response is
consistent with the starting observation, with matching profile and no positive disagreement against
the winning read, report `Stage::BodyComplete`, `Certainty::NotApplicable` and no binding conflict.
Place the checked fields in `IssuanceEvidence::superseded_order()`. Leave `order()` empty.
Settlement must preserve the [submission restrictions](10-recovery.md#finalization-record) even if
no live view was returned. Two distinct server-selected profiles on concurrent first reads give a
provisional conflict. Keep the delayed fields as well, suspend the winning view and require a
separate read before use. A positive disagreement on an immutable target still takes precedence.

When a structurally valid, correctly bound order names a target outside routing policy, return
`FailureKind::PolicyDenied` and preserve its fields in `IssuanceEvidence::superseded_order()`. This
applies to creation, an authenticated order read and finalization. Retain the checked status and
positive bindings for reconciliation without publishing a snapshot or following the target. A denied
route alone is no binding conflict. The attempt keeps its ordinary effect classification. See the
[publication decision](16-decisions.md#1618-overlapping-order-reads).

On an accepted HTTP 200 head for an existing order read or a finalization, compare a single usable
Location with the exact original order URL. A different value is an independent provisional
discrepancy. Withdraw the old views immediately, including when a later body is lost or malformed.
The observer suspends their use in the header transaction identified by
[`Observation::conflicting_order_location`](../../dev/certwright/src/exchange/authority.rs). A
complete decoded order with that discrepancy confirms a conflict. Otherwise, reconcile only by a
freshly authorized read of the original order. Never derive a new reference, release an unresolved
CSR or restore the earlier view. Missing, invalid and duplicate fields supply no comparison. A
listing inspection grants no authority to withdraw or replace an order. See
[the decision](16-decisions.md#1615-order-location-evidence).

The operation handles eligible badNonce retries internally. A later success includes every earlier
rejection. Stop on any failed prerequisite, cancellation, invalid nonce or exhaustion, returning the
decisive cause and prior evidence. A failed attempt to acquire a fresh permit after a rejection does
not convert that rejection into an unknown write. Never replay a different problem type.

Pending is a successful typed alternate outcome. Every parsed certificate candidate is unverified.
Neither requires parsing an error message. Preserve ACME problem type identifiers, status,
subproblems and affected identifiers, including unknown types under limits. Keep hostile detail and
instance URLs outside ordinary formatting. Unknown resource states block progression.

Attach a validated problem to the originating `AttemptSummary`. Keep it through a later successful
retry or a parent cleanup failure. `Failure::problem` shares only the decisive attempt's problem.
For example, if fencing a registration fails after its nonce GET returned a complete problem, the
registration is decisive and the problem stays on the GET. This prevents a caller from treating a
child's response as a rejection of the requested mutation. A shared, immutable projection avoids
copying sensitive text. Body, subproblem and attempt ceilings apply independently.

For an [account observation](06-directory-accounts.md#62-account-outcomes), inspect
`AttemptSummary::account_status`. The client records a complete, bound response's status before
checking whether the account can still be used. Keep this evidence even on a failed retired refresh
or a lost settlement acknowledgment. A nonce, a problem or an incomplete account body supplies no
account status. Only a fresh eligible account operation can grant a live view.

For an embedded [order error](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3) inspect
`AttemptSummary::issuance` through `IssuanceEvidence::order_error()`. A decoded order may retain
this diagnostic when publication or delivery fails. A listed candidate also exposes the embedded
error through `CandidateEvidence::error()`. Keep these separate from an HTTP problem, including when
cancellation wins during settlement. They cannot establish a hold, retry or rejection and must stay
out of portable records and logs.

Parse a single Content-Type under
[RFC 9110 §8.3.1](https://www.rfc-editor.org/rfc/rfc9110#section-8.3.1). Compare type, subtype and
parameter names case-insensitively. For application/json and application/problem+json allow no
parameters or a single UTF-8 charset, case-insensitive and optionally quoted. Validate actual UTF-8.
An empty [parameter slot](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.6) supplies no
parameter. Ignore empty slots within the field budget. Reject duplicate parameters, unknown
charsets, other parameters and ambiguous or missing required media types. Certificate formats accept
no parameters in the ordinary profile.
[The isolated local fixture](08-certificates.md#81-primary-candidate) has a separate, explicit
exception for one wire spelling. No media type is required for a successful bodyless response.
[Check the entire JSON structure](14-layout.md#142-json-boundary) before interpreting fields.

An action based on a problem requires the expected operation, HTTP status, a complete
application/problem+json document and one exact top-level type. Compare decoded field names and
reject duplicates even through JSON escapes. A subproblem, conflicting status, wrong media type or
unknown type cannot trigger replay, prove account absence or establish terminal revocation. Require
400 for badNonce on a signed exchange and for accountDoesNotExist on lookup only. Apply
[403 userActionRequired](06-directory-accounts.md#63-consent-and-external-binding),
[400 invalidProfile](06-directory-accounts.md#61-discovery),
[403 orderNotReady and 400 badCSR](07-orders-dns01.md#74-finalization),
[409 alreadyReplaced and 400 malformed](09-renewal-revocation.md#92-replacing-a-predecessor),
[rateLimited on 4xx or 5xx](04-transport.md#44-time-and-retries) and the
[revocation status policy](09-renewal-revocation.md#93-revocation) in their respective contexts. A
missing optional problem status is valid. A present status must agree with the HTTP status to drive
an action. Header holds remain effective independently. Allow a single bounded subproblems array
with per-item identifiers.

Require an explicit, nonempty URI reference as `type` on the top-level problem and every
[subproblem](https://www.rfc-editor.org/rfc/rfc8555#section-6.7.1). This local profile is stricter
than the [about:blank default](https://www.rfc-editor.org/rfc/rfc7807#section-3.1). A missing or
empty type invalidates the complete problem for decisions, including a body-only hold. A status hold
remains mandatory. Reject explicit nulls for typed optional members, a top-level identifier and, as
a local complexity limit, nested subproblems. Redact even unknown types and expose only a sanitized
error source.

`Problem::validation_kind` and `Subproblem::validation_kind` classify a small set of exact
[validation problem types](https://www.rfc-editor.org/rfc/rfc8555#section-6.7) for diagnostics.
Unknown types and unrelated problems map to `Other`. Keep the original in protected evidence.
Neither a problem type nor its text establishes a terminal authorization or identifies a failed
member. In particular a processing challenge can include an error from an earlier attempt under
[section 8.2](https://www.rfc-editor.org/rfc/rfc8555#section-8.2).

## 3.3 Capability order

Validate build support, input, scope and cached directory capabilities before side effects. When a
build feature is absent, fail before network or key access. Discovery is a separate operation. A
missing remote capability blocks the corresponding mutation. A missing optional endpoint and a
malformed advertised endpoint produce different results. A policy change can tighten admission
between discovery and dispatch.
