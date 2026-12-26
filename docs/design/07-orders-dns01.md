# 7. Orders and DNS-01

## 7.1 Names and order membership

Accept a nonempty set of ASCII DNS names. Strip at most one literal leftmost `*.` for validation.
Retain the wildcard bit in the order identity. Reject an empty base, any other asterisk, trailing
dot, IP literal, whitespace, underscore or empty label. Lowercase ASCII before comparing requests,
echoes, authorizations and CSR names. A host label is 1–63 octets of letters, digits or hyphens
without a leading or trailing hyphen. Reserve positions three and four both hyphens for validated
xn-- labels only. Apply strict [UTS #46](https://www.unicode.org/reports/tr46/) processing with
STD3, hyphen, Bidi and joiner checks and require the exact lowercased ASCII round trip. A failed or
fake A-label is invalid. This profile does not claim general Unicode input or every IDNA2008
registration check. Conversion of user-supplied Unicode remains an application step.

Require the complete DNS-01 owner to fit
[RFC 1035 §2.3.4](https://www.rfc-editor.org/rfc/rfc1035#section-2.3.4) before newOrder.
`_acme-challenge.` adds 16 ASCII octets, leaving 237 octets for the base under the 253-octet
presentation limit (255 wire octets including the root). Check the order name and generated owner
independently. Never feed the service label into host-name IDNA. A single label is syntactically
possible for private deployments. The caller decides public suffix, registrability and name policy,
including wildcards over a single label. Reject normalized duplicates and compare echoed sets
independent of order.

Create with identifiers and only the selected advertised profile and eligible replacement ID.
Require 201 and a usable Location. A complete validated identifier mismatch requires both Unknown
effect and [confirmed conflict](03-semantics.md#32-result-contract). Quarantine it before any read.
Return control before authorization reads. Bind the order to its original account, request and
stable echoes. Check order expiry and required fields for the observed status. Require expires on
pending and valid orders. If both `notBefore` and `notAfter` appear, require a strictly increasing
interval after UTC conversion. This local structural rule applies before using the body as evidence
of a conflicting identity. Reject an empty or reversed interval without promoting an independent
header suspension to permanent quarantine. A new 201 may start pending or ready. Unexpected
processing or valid before this intent supplied a CSR is an anomaly requiring reconciliation.
Preserve terminal failures. Record the validated absolute finalize URL and authorization URL set at
the first trustworthy read. Require exact stability on reread as a local anti-substitution rule.
Quarantine changes before any CSR submission. Capture the latest known fields and the local
permission in one step when a read starts. Compare both these fields and the supplied reference
before returning a weaker echo or route error. Retaining an earlier provisional Location cannot
erase a complete observation. A newly forbidden target is never followed. If an otherwise consistent
order reports `valid` but the certificate origin is denied, keep the terminal status and exact
certificate binding as [evidence](03-semantics.md#32-result-contract). Withdraw any earlier ready
permission. The caller has no certificate handle from that response. See
[RFC 8555 §7.1.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3) and
[§7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4).

## 7.2 State transitions

| CA state   | Permitted action                                                                                                     |
| ---------- | -------------------------------------------------------------------------------------------------------------------- |
| pending    | Read the listed authorizations. Reuse valid ones. Surface terminal states, expiry and problems.                      |
| ready      | Require both the key reservation and the [order fence](#order-finalization-fence) before submitting the checked CSR. |
| processing | Read this order again after the indicated delay.                                                                     |
| valid      | Require a validated certificate URL. Permit repeat downloads after restart.                                          |
| invalid    | Stop issuance. Keep the order problem and [inspect members](#diagnosing-an-invalid-order) independently.             |
| unknown    | Preserve the bounded status and stop.                                                                                |

On an active order an omitted optional `expires` field cannot extend the last known deadline. Keep
the actual response intact, including the absence of that field. Use the retained deadline when
admitting dependent operations. An independent authorized order read may supply an explicit new
expiry. This local policy also covers a ready observation after a pending order. See
[RFC 8555 §7.1.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3).

A delayed response can arrive after issuance started or the order reached a terminal state. Compare
the last accepted observation even when the caller uses an older reference. Under
[RFC 8555 §7.1.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.6), retain `invalid` and
`valid` as terminal states. After `processing` accept only `processing` or a terminal response. On
contradiction suspend active permissions, keep the prior facts and require reconciliation. A status
disagreement alone is provisional. Independent changes to immutable resource bindings still require
quarantine. Apply the same checks to restored records when earlier details are known. Allow skipped
intermediate states and a pending read after `orderNotReady` under
[§7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4).

Overlapping reads check the bindings known when each began. Only the first successful publication
from that revision supplies a live view. Compare positive immutable fields across both responses.
Two distinct certificate URLs require quarantine. An earlier processing response may omit a
certificate URL first learned from the winning valid response. Keep that valid view usable. Retain
the [losing response](03-semantics.md#32-result-contract) as evidence. If it proves processing or a
terminal state, withdraw incompatible permissions immediately. Require a fresh authenticated read
before using a certificate known only from the losing response. Never restore the right to submit a
CSR from an older status. An unknown status or earlier expiry on a delayed response suspends a
winning permission until a fresh read. Preserve the tighter deadline across an omitted field.

A delayed read can add a validity bound to the private comparison state after another read has
started from the winning revision. If the outstanding response omits this new field, retain it as
superseded evidence. Do not quarantine the creation or erase the learned bound. Require the bound on
independent reads started afterward. Two different positive values remain a confirmed conflict.
Apply the same starting comparison to finalization. If concurrent first reads disagree on a
[default profile](06-directory-accounts.md#61-discovery), suspend the ready view until a separate
read confirms the recorded selection.

An order can begin ready. Under
[RFC 8555 §7.1.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3) and
[§7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4), the issuer can already have enough
authorization evidence. A current ready observation permits the
[finalization checks](#order-finalization-fence) without fetching an authorization that the account
has never observed. This also applies when only some members have been read. Check every known
member, including those shared with earlier orders. Once a refresh begins, require a successful
valid observation with time remaining before submitting. An interrupted refresh, unknown status or
missing local journal cannot establish that a member was never observed. See the
[readiness decision](16-decisions.md#1621-ready-orders-and-unread-authorizations).

Do not assume one authorization per name. Retain the original authorization URL set, each expiry and
the wildcard flag. An authorization for a wildcard contains the base name with `wildcard: true`. For
a non-wildcard accept an absent member or `wildcard: false` under
[verified erratum 6364](https://www.rfc-editor.org/errata/eid6364). Reject non-booleans and any
wildcard prefix in an authorization identifier. Compare the resulting pair against the order.

Apply [RFC 8555 §7.1.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.6) to authorizations on
an active order. An expired order or terminal failed authorization blocks progression immediately,
even when a cached order still says ready. Reread the order. Keep the CA's observed status
separately from local ineligibility. A later authorization expiry alone does not revoke a
certificate.

Check the entire set of required authorizations before deriving DNS-01 material and admitting or
dispatching a trigger. The selected authorization must still match its own observation. A different
pending sibling can proceed independently. A terminal failed member, including a failed selected
challenge, withdraws every outstanding propagation decision for orders requiring that member on this
account. This includes decisions made before a sibling was first read. Keep distinct orders without
that member usable. Preserve the terminal fact through subsequent reads and reconcile the original
order. Keep a checked terminal failure even when routing policy denies the selected challenge URL.
The caller can inspect the authorization on the failed attempt. No live challenge reference is
returned in that case.

Compare every known member's name and wildcard bit with the requested set on this order. The first
matching response to a read or inspection under another order can establish a shared URL's name. If
this order did not request that name, withdraw its pending DNS approvals and stop new ones. Apply
this check again at admission, debit and handoff. The binding alone does not invalidate other orders
that requested that name or establish a failed validation.

Use the earliest known order or required authorization expiry. A pending observation that omits an
earlier bound cannot remove it. Invalidate outstanding propagation decisions whose window shrinks.
If the new bound is still in the future, derive material again and require a new propagation
decision. An unknown authorization status, unknown selected challenge status or malformed
authorization pauses triggers until a successful authorization refresh. This refresh never restores
the old approval. See the [window decision](16-decisions.md#1620-dns-approval-windows).

Overlapping reads of one authorization can complete in either order. Only the most recently started
read can supply a live handle. Check the identifier and retain terminal failures and the earliest
reported expiry across both responses. A delayed response cannot extend that deadline. Withdraw a
pending finalization plan if its authorization window shrinks. After an unknown status or malformed
authorization require a new read started after that observation. An already outstanding read cannot
lift the suspension. A fresh, independent read may establish a new explicit deadline. Keep the
issuer's actual fields in the attempt even when the effective window is shorter.

A direct challenge POST-as-GET remains available for reconciliation independently of other members.
Bound it and its nonce child by the order and the **selected member's** retained expiry. Apply late
reductions before handoff and keep an already recorded debit. An omitted expiry never restores
lifetime. To obtain a later bound, refresh the authorization explicitly.

An observer may settle an earlier response after a newer refresh. A tighter limit or suspension in
the journal still applies to an admitted read, acknowledgment or finalization. Check each
[nonce request](https://www.rfc-editor.org/rfc/rfc8555#section-7.2) against its signed parent's
current restrictions. This includes the fallback GET after a nonce HEAD. Apply the same rule to
diagnostic evidence about a member shared with another order.

Retire outstanding material and propagation decisions when the journal shortens their window or
suspends a required member. Recovery can permit a new decision. An approval from before the
restriction remains unusable even if a later deadline matches the original one.

| Authorization                           | Action                                                                               |
| --------------------------------------- | ------------------------------------------------------------------------------------ |
| pending                                 | Require one unambiguous DNS-01 choice to present. Ignore unrelated challenge types.  |
| valid                                   | Require a valid `expires` timestamp in the future before reuse. Skip challenge work. |
| invalid, expired, deactivated, revoked  | Stop issuance for this order, preserve the problem and reconcile.                    |
| unknown, malformed or past local expiry | Stop. Do not assume success or extend an expiry.                                     |

| Selected challenge        | Action                                                                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| pending                   | Bind the observed URL and material. Require a new approval before any acknowledgment.                               |
| processing                | Preserve the TXT value and poll under the caller's policy. No acknowledgment.                                       |
| valid                     | Wait for authoritative authorization status. No acknowledgment.                                                     |
| invalid                   | Terminal. Return the problem even if authorization still says pending. No acknowledgment or challenge substitution. |
| unknown or missing status | Stop.                                                                                                               |

For active pending authorizations without a DNS-01 choice return Unsupported. Multiple DNS-01
choices or a DNS-01 URL shared with a different challenge type are ambiguous. A missing or unusable
choice cannot trigger HTTP-01 or TLS-ALPN-01. Require HTTP 200 for successful order and
authorization reads.

For a complete, matching authorization, bind the name and wildcard bit to the member URL before
reporting a choice error. Keep those token-free facts in the failed attempt. Suspend issuance and
apply any shorter expiry. A missing or ambiguous choice cannot extend an existing deadline. A
subsequent pending read without an expiry cannot erase it. Reject a different name at the same URL.
Malformed representations and identity mismatches provide no checked authorization.

On an active read, check the selected challenge route before lifting any suspension or extending the
window. A refusal at `Stage::BodyComplete` preserves those restrictions even when the response names
a unique DNS-01 challenge and a later expiry. Retain the identity, terminal failures and tighter
bounds. Route denial alone says nothing about a sibling's status. An independently eligible sibling
can still proceed within the shorter window after a new propagation decision.

### Diagnosing an invalid order

The order can become invalid between polls. Its embedded problem may be absent, refer to CAA or give
no reliable per-name result. [RFC 8555 §7.1.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3)
identifies each authorization by its immutable URL. Use a separate
[signed POST-as-GET](https://www.rfc-editor.org/rfc/rfc8555#section-6.3) to inspect one such member
under the [original account](https://www.rfc-editor.org/rfc/rfc8555#section-7.5). Require the
current invalid revision, original creation and journal, exact membership, approved route, account
and scope. Check the observed DNS name including its wildcard bit against the requested names and
any previous identity at this URL. A different usable Location fails comparison.

An inspection can outlive the order's issuance deadline. Expiry itself can cause failure, and the
issuer may already have removed the resource under
[section 7.1.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.6). Keep the caller's operation
deadline, admission, holds, cancellation, limits and debit for every exchange. Use the same
`Purpose::ReadAuthorization` route and distinguish `Issuance::InspectAuthorization` in the observer.
A nonce child must match its admitted parent.

Return an `AuthorizationObservation` with the observed name, status, expiry and challenge details.
Never select a challenge, require a challenge route, return a token or enable validation. Do not
reopen an invalid order. As with other reads, invalidate old permissions on the same account and
member. Keep terminal failures, shorter deadlines and suspensions across orders sharing that member.

Apply the same uniqueness rule to pending observations in the client and the journal. Keep the
entire list for diagnosis. An invalid, uniquely identifiable DNS-01 challenge stops issuance even
while the authorization is pending. A missing or ambiguous choice suspends issuance until a
successful active refresh started after the observation. This includes late replies that arrive
after another read has completed. An individual failure in an ambiguous list cannot establish which
challenge failed for this client. A terminal authorization status still applies regardless of the
list, and a later read cannot erase an established terminal failure. See the
[integration decision](16-decisions.md#1627-diagnostic-authorization-reads).

## 7.3 Present, observe, acknowledge

For `example.org` and `*.example.org`, two pending challenges can produce distinct TXT values at
`_acme-challenge.example.org`. A read never submits an answer. Under
[RFC 8555 §8.4](https://www.rfc-editor.org/rfc/rfc8555#section-8.4) the token is a literal ASCII
string in the alphabet `[A-Za-z0-9_-]`. Apply a length screen of 22–256 octets. Twenty-one such
symbols cannot carry 128 bits. The lower bound does not establish server entropy. The upper bound is
client policy. Preserve the exact token, including lengths congruent to one modulo four and final
symbols with nonzero low bits. Never decode it as a byte array, trim, normalize or insert padding.
Hash the ASCII token, a period and the bound account JWK thumbprint with SHA-256. Supply the
validated `AccountKey` from `Signer::public()` to `dns01`. Verify its canonical SPKI fingerprint
against the order's account identity first. Compute the
[RFC 7638 thumbprint](https://www.rfc-editor.org/rfc/rfc7638#section-3) from the public JWK,
including fixed-width coordinates under [erratum 7565](https://www.rfc-editor.org/errata/eid7565).
Never substitute the registry fingerprint or a persisted thumbprint. On restore obtain the current
public key and repeat the binding check. This local operation requests no signature or nonce.

Return the unpadded base64url digest as the TXT value and the exact owner. The value becomes public
on publication. Exclude it and the token from routine diagnostics even after publication. See the
[separate nonce rule](05-crypto-jose.md#52-replay-protection).

Before exposing DNS material, match the base identifier and wildcard flag to a requested name.
Reject out-of-scope authorizations. Bind the caller's propagation approval to the scoped account,
order, authorization, challenge URL and wildcard flag. Include the exact owner and TXT string
returned by `dns01` and the literal token from that challenge. Compare all three byte for byte
before acknowledgment. A second hash is unnecessary. A matching owner alone cannot distinguish the
apex and wildcard challenges. A change to any bound field invalidates the approval. Keep it in
memory only. After restore obtain a new observation, check propagation and require fresh approval.

The caller publishes each value independently, proves propagation and explicitly authorizes one
logical acknowledgment. An internal [badNonce retry](05-crypto-jose.md#52-replay-protection) must
preserve that binding and recheck approval. Never transfer approval to a second operation. Skip a
processing or valid challenge. If the reply is lost, read both challenge and authorization before
considering another acknowledgment. Apply the
[uncertain mutation rule](10-recovery.md#103-reconciling-mutations). A stale propagation check
cannot be reused. Do not remove a sibling value when cleaning up.

Require HTTP 200 and a consistent updated challenge on acknowledgment or direct read. Check any up
relation against the bound authorization after resolution. A conflicting or ambiguous up relation
blocks progression. Absence never permits inferring a parent from a URL. An unusable Link list, an
applicable up target for a different authorization or a different usable Location on the 200 head
withdraws the selected challenge before the client waits for the observer or reads a body. The
observer commits the suspension with the affected authorization observation identified by
[`Observation::conflicting_challenge`](../../dev/certwright/src/exchange/authority.rs). Require a
new authorization observation and independent propagation approval. A lost or contradictory response
cannot clear a prior trigger or exclude delayed acceptance.

A processing challenge can include an error during a validation retry. Keep the TXT value in place
and follow authorization status. Require a challenge status and distinguish a retry hint on a
challenge from an authorization polling interval. Review
[RFC 8555 errata](https://www.rfc-editor.org/errata/rfc8555) 5729, 5732, 6364, 7565 and 8883 when
updating the corresponding vectors.

## 7.4 Finalization

The caller checks the CSR signature, algorithm, all requested names and ownership of the reserved
leaf key, including any application-specific SAN requirements. The client also checks the
[exact DER and key separation](05-crypto-jose.md) and preflights the identifiers before any nonce
request. Under [RFC 8555 §7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4) compare the union
of the following DNS values with the normalized order set. Order is immaterial.

- Read every commonName in the
  [PKCS #10 subject](https://www.rfc-editor.org/rfc/rfc2986#section-4.1), including distinct names
  in separate RDNs. Require each to be an unambiguous ASCII DNS name after decoding. Validate the
  structure of other subject fields, such as organizationName, but exclude them from DNS comparison.
- Read every [dNSName](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6) from the
  subjectAltName extension in extensionRequest under
  [RFC 2985 §5.4.2](https://www.rfc-editor.org/rfc/rfc2985#page-17). That attribute is
  single-valued. Locally reject multiple extensionRequest attributes, repeated extension OIDs, an
  empty SAN or a SAN GeneralName of any other type. Never choose one of two conflicting extension
  sets.

Accept CN only, SAN only or both. Count a name present in both sources once. Apply
[the DNS name rules](#71-names-and-order-membership) to each source separately. Reject malformed
encodings, normalized duplicates within one source, missing names and extra names before nonce
acquisition. CA or application policy may impose stricter subject and SAN rules. This syntactic
comparison cannot prove possession or satisfy application SAN or trust policy. POST to the exact
validated `finalize` URL from the ready order using the bound account. Put the original DER in `csr`
as unpadded base64url. Never regenerate it. Expect HTTP 200 with an updated order, possibly already
valid.

The [local preflight](../../dev/certwright/src/csr.rs) accepts DER only. Check the original ordering
of SET OF members before a decoder can sort them. The Common Name limit is 64 characters under
[RFC 5280 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1). Longer names belong in
SAN. Support UTF8String, PrintableString, the ASCII subset of TeletexString, BMPString and
UniversalString for common names. After decoding, the same strict ASCII checks still apply. Other
attributes and extensions receive structural checks. Unrecognized schemas cannot establish a name or
a permission.

#### Open values in a request

Apply a local nesting limit of 32 constructed elements to
[open values](../../dev/certwright/src/csr/syntax/open.rs). Each extension OCTET STRING contains one
complete DER value. Walk constructed values recursively, enforce encoded SET OF ordering and reject
unsupported tags. Treat primitive application, context-specific and private fields as opaque. For
universal primitive tags the structural reader supports BOOLEAN, INTEGER, ENUMERATED, BIT STRING,
OCTET STRING, NULL, OBJECT IDENTIFIER, RELATIVE-OID, UTCTime, GeneralizedTime and the UTF8, IA5,
Printable, Teletex, BMP, Numeric and Visible string types. The dedicated subject DirectoryString
reader also accepts UniversalString. An open value with that tag is unsupported. These checks cover
a subset of DER. The caller must enforce the field's own schema and semantics.

For an object identifier inside an open value, check minimal, complete base-128 subidentifiers.
Under [X.690 §8.19.4](https://www.itu.int/rec/T-REC-X.690-202102-I/en), the first number encodes two
arcs. Numbers 0–39 start at arc 0, 40–79 at arc 1 and all larger numbers at arc 2. For example, the
octets `06 02 78 01` encode `2.40.1`. Identifiers used as attribute types and extension IDs follow
the narrower [typed profile](16-decisions.md#165-reading-a-caller-signed-request). See the
[request checks](../../dev/fuzz/src/csr.rs).

#### Signature syntax

Require a parameter-free [ECDSA with SHA-2](https://www.rfc-editor.org/rfc/rfc5758#section-3.2)
identifier and two minimal positive integers fitting the curve width, or the matching
[ML-DSA](https://www.rfc-editor.org/rfc/rfc9881#section-3) identifier and signature width. Require
zero unused bits. The caller must independently verify the signature, prove key possession and apply
algorithm and extension policy. The client preserves the original bytes and their digest.

### Order finalization fence

A `ReadyOrder` is a snapshot. A leaf pin protects the key's purpose. Neither gives exclusive
permission to finalize. All workers and clients able to finalize this order must use the same
authoritative order record through their observer. Key it by the stable provider, directory, bound
account and exact order URL. Resolve aliases to one record or refuse coordination. Do not partition
it by generation, operation, CSR, key, worker or journal. A single-process example may keep the
record in memory only for its isolated lifetime.

1. At `Observer::admit` atomically compare the plan with the latest committed ready revision,
   generation, account, order expiry, known authorization status and expiry, order URL and finalize
   target. Claim that revision for the journal, attempt, operation, leaf fingerprint and digest of
   the immutable CSR. Deny a stale view. Defer a competitor without a permit, even with an identical
   CSR. Fence only the losing allocation and release only its own pin.
2. At `Observer::dispatch` compare the owner and all bindings again with current state. Mark the
   order in flight in the same transaction that consumes the permit and records the debit. Refuse on
   any change, including a newer ready revision. Never hold a database lock across signing, a nonce
   exchange or other I/O. Nonce children cannot move the order fence.
3. Keep the [finalization record](10-recovery.md#finalization-record) across worker loss, failed
   commits and new reads. A later ready response, a lease timeout or a new operation ID cannot clear
   an unresolved dispatch. Without shared atomic coordination, refuse finalization before sending. A
   successful response blocks resubmission while the updated order awaits commitment.

Apply the following rules to a settled refusal or an uncertain result.

- For 403 `orderNotReady` reread the saved order. After a fresh ready observation the caller may
  approve a separately admitted submission of the same checked CSR.
- For a [400 profile refusal](06-directory-accounts.md#61-discovery), close this submission only
  after acknowledged rejection and settlement. Keep the original profile. Require a later ready
  read, the identical CSR and a new caller decision before resubmission. Stop if the issuer no
  longer accepts the selected profile.
- For a verified
  [403 `userActionRequired`](06-directory-accounts.md#63-consent-and-external-binding) the server
  refused the request pending an operator decision. Keep mutations suspended. Require both
  resolution of the original challenge and a fresh ready read after the refusal. Only then may the
  caller approve a new submission of the identical CSR. A directory refresh alone, an incomplete
  challenge or a read allocated before the refusal cannot grant this authority.
- For a definitive `badCSR` refusal, recognize HTTP 400 as local policy. The RFC recommends leaving
  the order ready. Reread it. An amended CSR requires a new caller decision and full validation,
  including a new exclusion witness, on a ready order. Keep the original reservation history.
- After an uncertain submission, a ready read cannot exclude delayed issuance. Preserve the exact
  CSR and apply [section 10.3](10-recovery.md#103-reconciling-mutations). While the earlier effect
  remains unresolved, block all finalize POSTs, including the same CSR. After evidence excludes a
  delayed effect, require a fresh ready revision, explicit approval and the identical CSR and key. A
  processing or valid result needs no submission. A polling deadline never creates a new order.
