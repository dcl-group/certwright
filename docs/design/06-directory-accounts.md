# 6. Directory and accounts

## 6.1 Discovery

Fetch an approved directory by HTTPS GET. Require HTTP 200 with a JSON object and unique validated
`newNonce`, `newAccount` and `newOrder` endpoints. Local policy requires the three mandatory URLs to
have distinct exact spellings. Parse `revokeCert` and `renewalInfo` independently. An advertised
[renewal base](09-renewal-revocation.md#91-renewal-information) cannot contain even an empty query.
Validate each executable URL against its own active route. Retain the observation time, terms
reference, website, CAA identities, external account requirement, profile descriptions and bounded
unknown capability names. Apply a local ASCII hostname check to each CAA issuer name. Require 1–63
bytes per label, no leading or trailing hyphen and at most 253 bytes total. Preserve the advertised
spelling. Skip unknown noncritical values. Reject duplicate security-sensitive members before
mapping into a dictionary. Validate `keyChange` and `newAuthz` as endpoint URLs if present. Expose
both as unsupported capabilities and never follow them. Document a missing keyChange as a directory
deviation from [RFC 8555 §7.1.1](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.1) without
enabling rollover or blocking the supported operations. newAuthz is optional. Keep human references
separate from executable endpoints. For website, terms, help, explanation and problem instance
metadata, expose a display URL only for bounded absolute HTTPS references without credentials,
fragments, controls or invalid escapes. Keep other references inert and visibly unavailable for
navigation. Do not perform network discovery or automatic fetching. An inert profile description
confers no authority.

[Profiles draft 03 sections 3–4](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles-03#section-3)
defines URL descriptions, including data URLs. Treat them as inert, bounded metadata. A legacy plain
string is a local compatibility exception. Flag it as nonstandard and never render, parse as markup
or fetch it. Require an advertised name for an explicit request. This deliberately excludes private
unadvertised profiles. Omit an unspecified request profile.

Apply one local name rule to every key in `meta.profiles`, the requested name and every order echo,
including a server-selected default. Require 1–256 UTF-8 bytes after JSON unescaping, excluding
Unicode control characters (category `Cc`) and subject to
[lower active limits](04-transport.md#43-bounds). Compare exact decoded names without trimming, case
folding or Unicode normalization. The descriptor has a separate limit. The draft specifies short
names without a numeric maximum.

Reject a malformed directory before caching it. Reject an invalid caller selection before admission
or nonce acquisition. Require an exact echo of an explicit request and save the selected value even
when the server chose it. `DirectorySnapshot::select_profile` records the advertised spelling and
observation. Use `ProfileSelection::check` against the current directory and limits before acting.
Recreate an explicit selection after any refresh, even if the name is still present. An invalid or
conflicting echo fails validation. Preserve any safe provisional Location for reconciliation. Never
truncate a name or silently drop a profile. As a local binding policy, require a recorded selection
to stay stable on later reads. Expose `invalidProfile` at creation or finalization without fallback.

[Profiles draft 03 §4](https://www.ietf.org/archive/id/draft-ietf-acme-profiles-03.html#section-4)
specifies the refusal type. For a definitive rejection, this client additionally requires HTTP 400,
a complete top-level `urn:ietf:params:acme:error:invalidProfile` problem with matching optional
status and no subproblems. Require an explicitly requested profile on creation or an observed
selected profile on the ready order for finalization. Treat compound or inconsistent problems
conservatively. A rejected creation supplies no order, even with a Location field. Record and settle
the rejection before any independent decision. Never retry without the profile.

### Endpoint revision

Within a provider generation, the endpoint revision identifies the validated map of executable
directory names to exact URLs, including presence or absence of optional endpoints. Compare the full
map independent of JSON order. Advance a non-wrapping revision on each change, including a change
back to older values. A later observation time alone never changes it. Serialize publication and
prevent a stale refresh from replacing a newer one. Flush the old nonce partitions and invalidate
permits when the revision changes. An unchanged map preserves only unexpired nonces. Recheck terms,
policy and other capabilities separately. An endpoint revision is distinct from a resource's
snapshot revision.

The client orders directory refreshes by a checked sequence reserved at entry. It publishes only
after validation, acknowledged settlement and a final stop check. Cancellation during settlement
leaves the validated stage and debit in evidence. It cannot replace the cache. Only a separate
caller-authorized refresh can issue another request. Compare the three mandatory endpoints and the
optional revokeCert and renewalInfo URLs. An initial success has revision one. Metadata, unsupported
capabilities and observation time alone leave the revision unchanged. If a later refresh has already
published, the superseded call returns PolicyDenied with its exchange evidence. A failed refresh
never clears a valid snapshot. These counters belong to one client. Never use their numeric values
to compare different clients or restore a journal.

Each client owns a live marker for its current endpoint map. A snapshot holds a weak reference. An
unchanged map keeps this marker. A change drops the only strong reference to the old marker. The
client checks the issuing directory at allocation, at the debit decision and before handoff.
Transport checks include the same marker before writes. An old address returning under a later
revision cannot revive an earlier decision. This process-local check complements the journal's
cross-worker generation check. It conveys no consent or account authority.

## 6.2 Account outcomes

See [RFC 8555 §7.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.3).

| Request                                               | Valid result                                                    | Failure boundary                                                                              |
| ----------------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Lookup with public JWK and `onlyReturnExisting: true` | 200 with usable Location and account                            | Only HTTP 400 with exact `urn:ietf:params:acme:error:accountDoesNotExist` establishes absence |
| Explicit registration                                 | 201 created or 200 existing with validated Location and account | Missing location, unusable success or lost response requires reconciliation                   |
| Read by account URL                                   | HTTP 200 with account status, contacts and listing capability   | Binding failure blocks all mutations                                                          |
| Contact update                                        | HTTP 200 with updated account under the same URL                | Verify the requested change against the observed contacts                                     |

Registration and lookup use `Purpose::NewAccount` at the directory endpoint. Validate the returned
Location with `Purpose::ReadAccount`. Require `Purpose::UpdateContacts` separately at that same
account URL for a replacement or clear. An approved listing URL uses `Purpose::ListOrders`. These
route checks apply independently of account authorization. In particular, explicit pins for a
private deployment have to cover each operation that uses them.

Construction and lookup never register. Apply the
[inventory preflight](05-crypto-jose.md#account-key-preflight) before signing a lookup under
[RFC 8555 §7.3.1](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.1). A miss changes neither the
role nor the authority to register. The exchange settles the matching 400 with `FailureKind::Acme`
at `Stage::BodyComplete`. Only the typed lookup interprets the problem as `AccountLookup::Absent`
after acknowledgment. A lost acknowledgment leaves the outcome unresolved. A complete hit with an
inactive or unknown status yields `Found` without a usable confirmation. Compare a lookup hit to any
previously confirmed URL. Quarantine a conflict. After a validated hit or registration, the caller
must record the URL against that existing claim before further account use. Serialize that commit
with registration decisions. While the result awaits commitment, block competing registrations.
Preserve the observed evidence on a failed commit. A complete account object requires a status under
[RFC 8555 §7.1.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.2). A validated Location
without a complete account appears as `Evidence::provisional_account`. Persist it in the attempt
only for comparison with original-key lookup. Recovery always uses the same key. Rollover is
unsupported. Authenticate a fresh account read after restore. A revoked, deactivated or unknown
account cannot authorize further operations. A
[deactivated account](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.6) will receive 401
unauthorized on POST, including revocation. Local retirement is a caller policy and can preserve
revocation access while the CA account remains valid.

Before local retirement, deny new work in shared policy while the original account is still active.
Restrict ongoing work to approved, recorded operations on known orders. Recheck the original claim,
creation and operation under that policy at admission and at dispatch, including nonce children.
Keep unresolved effects in the journal. Complete required reads before retirement. The
[retired view](09-renewal-revocation.md#93-revocation) cannot resume issuance.

[RFC 8555 §7.1.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.2) requires the orders URL. For
interoperability, expose an omitted field as unavailable listing and retain the authenticated
account for known-order reads. Report a malformed field separately and never follow it. See
[discovery and inspection](10-recovery.md#104-missing-order-location). The status must fit the same
1–256 UTF-8 bytes as a v1 text field, without Unicode controls. An unknown value remains visible as
inert text.

Within a client, remember the first eligible Location for comparison before waiting on a header
acknowledgment, including when a caller drops the future. Compare against any active inventory URL
and any authenticated provisional location, even on the first lookup after restart. A checked 200
Location on a read or contact update must also match its KID. A conflict at the head quarantines the
claim immediately and still requires header acknowledgment. No body is needed to establish that
conflict. For reads and updates, an absent, invalid, denied or ambiguous Location supplies no
reference. Preserve its diagnostic and validate the representation against the authenticated KID
under [RFC 8555 §6.3](https://www.rfc-editor.org/rfc/rfc8555#section-6.3) and
[§7.3.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.2). Registration and lookup still
require a unique usable Location. An error's Location provides no account evidence.

Supply a provisionally stored location with `AccountIdentity::with_provisional`. This restricts the
identity to lookup in the same journal and requires an exact match. A retained observation can never
substitute for the independently confirmed URL in an inventory.

A newly observed inactive account withdraws earlier views. An unknown status requires fresh
confirmation. A deactivated or revoked account and a binding conflict block further use on this
client. [Decision 16.12](16-decisions.md#1612-account-confirmation-lifetime) covers concurrent work,
capacity and the shared checks that remain necessary.

For registration, omit `contact` when the caller provides no list or an empty list. A nonempty list
uses the validated contact array. Never serialize an empty registration array or null. This local
choice uses the optional member in
[RFC 8555 §7.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.3). Skipping a change means no
update request. `update_contacts` sends only an explicit replacement array under
[RFC 8555 §7.3.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.2). Treat an empty array as a
request to clear only with explicit caller intent and an approved provider rule. The RFC does not
guarantee deletion semantics. For example,
[Pebble v2.10.3](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L1086-L1126)
distinguishes an omitted slice from a supplied empty one. Verify each provider independently.

For outbound contacts, use one validated absolute URI per entry. The initial caller profile allows
mailto only, with exactly one addr-spec, no query or fragment, and no literal or percent-encoded
controls. Validate escapes and delimiters before signing. See
[RFC 8555 §7.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.3). Treat contacts as sensitive,
never follow them and apply [field limits](04-transport.md#43-bounds). Preserve other
server-supplied schemes as inert metadata.

The mailto profile splits literal delimiters before decoding escapes once
([RFC 3986 §2.4](https://www.rfc-editor.org/rfc/rfc3986#section-2.4),
[RFC 6068 §2](https://www.rfc-editor.org/rfc/rfc6068#section-2)). It accepts
[UTF-8 local parts](https://www.rfc-editor.org/rfc/rfc6532#section-3.2) with the URI escaping still
required. An address inside a quoted local part must escape data delimiters. Require a nonempty
escaped domain literal or a DNS domain accepted under
[UTS #46 §4.2](https://www.unicode.org/reports/tr46/#ToASCII) with STD3, hyphen and DNS length
checks. Validate the name without substituting the converted spelling. This deliberately narrows
[RFC 5322 §3.4.1](https://www.rfc-editor.org/rfc/rfc5322#section-3.4.1). For example, an underscore
in a mail domain rejects the entire observation. The same mailto rules apply to incoming and
outgoing contacts. An accepted URI carries no guarantee of delivery.

### Contact update results

A valid HTTP 200 returns the observed account snapshot. Compare contacts locally as a multiset of
exact decoded URI strings. Ignore order, preserve duplicate counts and perform no URI normalization.
Preserve the observed list in response order. This comparison policy is local.
[RFC 8555 §7.3.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.2) requires the resulting
account object.

| Echo                                                            | `AccountOrigin` and evidence                                                       |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Present and equal, including an explicitly requested empty list | `Updated` with Confirmed effect.                                                   |
| Omitted                                                         | `UpdateUnconfirmed(ContactDiscrepancy::Missing)`, contacts absent, Unknown effect. |
| Different, including an unexpected empty list                   | `UpdateUnconfirmed(ContactDiscrepancy::Different)`, actual list, Unknown effect.   |

For either unconfirmed result, preserve the account binding subject to its status. Reconcile the
change with a separately admitted read. Never automatically resubmit. A malformed field or wrong
account binding fails validation. Do not copy the requested contacts into the snapshot or
diagnostics. If another read also omits the field, keep the last confirmed list, the requested
change and both observations separate. The
[account example](../../dev/certwright/examples/account/main.rs) shows this case for removal of the
final contact.

## 6.3 Consent and external binding

On an approved new registration with published terms include the JSON boolean
`"termsOfServiceAgreed": true` in the signed payload under
[RFC 8555 §7.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.3). No matching approval means zero
registration requests, including when a nonce is cached. Omit the member for absent terms, lookup
and account updates. A later account update cannot record agreement. The revision is optional caller
evidence, such as a trusted policy version. RFC 8555 supplies no standard revision field. When terms
are published, require an explicit consent receipt bound to provider, directory, terms reference and
the observed revision if available. Use `TermsConsent::approve` to compare an exact reviewed
reference. An optional trusted revision has a local limit of 1–256 UTF-8 bytes and excludes Unicode
control characters. In its absence retain the reference and observation time. Compare against
current trusted evidence immediately before sending. Refresh stale evidence via explicit discovery.
A change invalidates approval. Track publication, a bounded inert identity of the exact reference
and revision, and an optional validated HTTPS display URL separately. Unsafe or unrecognized
references block registration. For a pinned local test fixture only, allow explicit out-of-band
consent to the exact pre-reviewed inline terms under
[the test policy](15-testing.md#153-environment-gates). Never fetch, execute or render embedded
content. This exception cannot satisfy a later operator-action challenge.

A verified [403 userActionRequired](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.3) on any
signed request invalidates prior approval. Under this client's local policy, suspend all mutations
in its provider scope, including registration and contact updates. Discovery, original-key lookup
and authenticated reads remain available subject to their own permissions. A blocked change cannot
acquire a nonce. Require one validated `terms-of-service` Link and a separate validated problem
instance for operator action. If either is missing, ambiguous or unsafe, keep the operation blocked
and report the incomplete challenge. A wrong status or malformed problem cannot prove a change of
terms or authorize a retry. Never fetch either reference, render embedded content or sign acceptance
automatically.

On a signed attempt, `Evidence::operator_action()` returns the client's original challenge. A
classification reconstructed from a head and problem is for inspection only. After the operator
completes the action, discover again and explicitly approve the same HTTPS terms. Call
`Client::confirm_operator_action` with the original complete challenge and the fresh receipt. A new
publication alone cannot clear the block. An incomplete challenge requires independent operator
resolution and a new approved configuration or a later complete challenge. No local confirmation
changes the shared ledger. Persist the withdrawal and require a current shared approval at dispatch
in every worker. [Decision 16.11](16-decisions.md#1611-withdrawing-consent) explains the scope.

Before any EAB capability probe, check the operation context, the claim's provider and directory,
the registry and journal identities and the credential binding. A capability check can inspect a
provisioned handle. It therefore requires the same credential checks as MAC generation. Match the
credential's trusted provider, generation, directory, exact registration target and pending key
fingerprint to this request. Never export a reflected binding in resume data. Recheck the consent
revision and binding at dispatch.

Use the [nested EAB signature](05-crypto-jose.md) only for the approved registration. If required
credentials are absent, stop locally. After a definitive badNonce rejection, retain the same pending
claim, registration target and exact payload, including any nested EAB. Follow the
[retry prerequisites](05-crypto-jose.md#52-replay-protection) and
[registration pin rules](05-crypto-jose.md#role-identity-and-repeated-calls). Recheck consent and
credential eligibility before retrying. A conflict or changed prerequisite stops the retry.

Registration requires the same published directory observation through dispatch and transport
checks. Each successful publication invalidates a separate marker for that observation. The signed
parent and any unsigned nonce child carry its weak reference. A newer observation, even with
unchanged executable endpoints, requires the caller to recheck registration inputs. Before a debit,
reject stale authority and fence the attempt. After a debit but before handoff, settle with no
handoff and retain the charge. Once transport starts, a local stop cannot establish that the request
was unsent.

Using only the endpoint revision here would miss updates to terms or EAB policy. Flushing every
nonce and blocking ordinary lookup on every refresh would discard valid same-map state. A separate
marker leaves an unchanged nonce partition intact. This check is local to the client. The caller
must still enforce consent and generation in the shared dispatch transaction. Compare the parent's
`Plan::terms_consent` with the trusted revision and use `Plan::uses_external_binding` to recheck the
operation's protected credential reference. A nonce child must recheck the parent by its attempt ID.
No automatic acceptance, discovery or fallback follows a failed check.

### Lost registration

Reconcile only by separately admitted lookup with the original pending key. A 200 with a validated
account and matching binding retires the pending secret. Preserve a location conflict for
investigation. An uncertain lookup permits only more lookup. Even a verified
[400 accountDoesNotExist](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.1) describes the
instant of lookup. Delayed registration can still succeed.

The single-account in-memory journal blocks a second registration from the first debit. Settlement
can lift this block only after confirmed no handoff or acknowledged definitive rejection of that
same attempt. A separate 200 lookup head blocks registration even if its body is lost. A stale
settlement cannot clear that newer evidence. Releasing a key pin alone cannot prove that a new
enrollment is safe. This journal offers no operator override for an unresolved dispatch.

A miss cannot authorize another registration. Require an audited operator decision, fresh admission,
current consent, the same pending key and documented provider assurance that a new submission is
safe despite the earlier attempt, including safe reuse of any pending credential. Keep the prior
charge. Without that assurance stop. A consumed or rejected EAB requires operator resolution. Never
clear evidence, switch keys or silently resubmit.

Under [RFC 8555 §7.3.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4) a failed binding check
requires rejection. The converse does not follow. A generic HTTP 403 does not identify a failed
binding check or establish whether a credential remains usable. The
[refusal test](../../dev/certwright/tests/accounts/binding.rs) preserves the reservation through an
original-key lookup miss.

For a new account created with verified EAB, require the exact protected, payload and signature
strings in the reflected flattened JWS. Ignore outer JSON member order and whitespace. Reject
duplicate, additional or unprotected fields. Never reserialize the signed segments. Missing required
reflection or a mismatch leaves the binding unconfirmed. Preserve the location. A 200 for an
existing account or successful recovery lookup proves account access only. If the application
requires external association, block use until proven.
