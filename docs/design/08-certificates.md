# 8. Certificate responses

## 8.1 Primary candidate

Download only from a validated valid-order certificate URL by authenticated POST-as-GET. Declare the
accepted media types. Parse the actual response type and parameters before decoding. Ordinary
issuance uses `application/pem-certificate-chain` under
[RFC 8555 §7.4.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.4.2). For `Purpose::Download` the
adapter sends the single Accept field from `Dispatched::accept`. It omits that field on auxiliary
nonce requests. Under `Formats::PemChain` a parameter on a successful chain media type prevents
decoding. Empty parameter slots follow [the general field rule](03-semantics.md#32-result-contract).

[The pinned local Pebble build](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L2590)
adds an unregistered parameter. For this test fixture only, opt in with `Formats::LocalPebble`
before starting the collection. It accepts the ordinary representation or exactly
`application/pem-certificate-chain; charset=utf-8` after outer HTTP whitespace removal. The latter
is reported as `MediaType::PebblePemChain`. The wire Accept list, DER checks, clock and ledger stay
identical. Require the exact inline fixture terms, a current directory, explicit loopback pins for
discovery, nonce, registration and download, and a certificate target on the directory origin. The
caller pins the isolated test TLS root. Reject a policy change within the collection. This
compatibility setting has no v1 persistence or alternate traversal. See
[the decision](16-decisions.md#1614-isolating-the-local-certificate-media-exception).

[Verified erratum 5983](https://www.rfc-editor.org/errata/eid5983) places the next BEGIN boundary
immediately after the previous block's terminating line ending. There is no blank line. The final
line ending is part of each
[strict RFC 7468 message](https://www.rfc-editor.org/rfc/rfc7468#section-3).

For ordinary PEM only, deliberately deviate from the erratum by also accepting exactly one empty
line between adjacent certificates. This accommodates the original
[RFC 8555 §9.1 grammar](https://www.rfc-editor.org/rfc/rfc8555#section-9.1). Reject two or more
empty lines, whitespace-only lines and leading or trailing blank lines. The
[extended format](11-mtc.md#113-property-decoding) always requires direct adjacency, including after
the properties block. Recognize LF, CRLF and CR as line endings per RFC 7468. Require a final line
ending. Use exact labels, 64 base64 characters on nonfinal lines and canonical padding on the last
line. Require at least one certificate and complete, bounded DER objects. Reject extra data,
unexpected labels, private keys, invalid base64, malformed lengths, empty chains and a negotiated
format mismatch.

Return the original bounded representation, ordered DER blocks (leaf first), media type, source,
relation, links, observation and any path properties together. Keep the candidate explicitly
unverified. For restart, preserve each completed representation in an
[authenticated artifact](10-recovery.md#completed-downloads). Only the consumer can check signature
chains, trust anchors, SANs, validity, usage, issuer and the reserved public key. An order status is
insufficient evidence. The caller can download again using the saved order without another DNS
challenge.

## 8.2 Link traversal

For an ordinary collection, choose a `PathRef` from `Primary::paths()` or `Alternate::paths()`. The
[client](../../dev/certwright/src/certificate.rs) binds that edge to its advertising attempt, exact
target, original primary, order observation and grant. Each `download_alternate` needs its own
operation and admission. Retain the protected receipt and artifact from each settlement. Only a
delivered result supplies live edges. The
[in-process graph](../../dev/certwright/src/certificate/graph.rs) shares visits across copies. A
duplicate in flight yields a deferral. After a successful visit, use `fetched_by()` to join the
existing artifact and `incoming_sources()` to inspect all accepted advertisers. The application must
serialize the corresponding decisions across workers. For a restart,
[rebuild the graph](10-recovery.md#rebuilding-an-ordinary-graph) and call `resume_paths` with fresh
account and order observations before selecting another destination.

Parse every [RFC 8288](https://www.rfc-editor.org/rfc/rfc8288#section-3) field as a list, respecting
angle brackets, quoted strings, escaped characters and relation lists. As a local restriction,
refuse a link list containing repeated `rel` or `anchor` parameters on a link. This is stricter than
[RFC 8288 §3.3](https://www.rfc-editor.org/rfc/rfc8288#section-3.3) for duplicate `rel` parameters,
where a generic parser ignores later occurrences. Never use a later value to grant additional
authority. Match complete registered relation tokens case-insensitively. Ignore an unsupported
anchor context. Never split blindly on commas. Validate each resolved target under the original
scope.

For `alternate` under [RFC 8555 §7.4.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.4.2) the
client requires byte-identical end-entity DER. Intermediates can differ. This rule cannot establish
trust. The distinct [optional relation](11-mtc.md#112-download-sequence) has meaning only in the
selected MTC dialect. For a classic order leave it inert.

Bind one ordered Accept list to the account, issuance and collection. Require the exact same list on
every request and after restore. A flexible MTC list can accept either representation. Record the
actual media type separately. A different list cannot reuse this collection or silently refresh its
budget.

Keep the [edge records](10-recovery.md#resume-v1) separately from the set of fetched targets. For
each accepted source response record its attempt ID, destination and relations. Before adding a
directed edge, reject a self-link or any target that already reaches its source through accepted
edges. Serialize this check and insertion across workers. Rebuild this bounded graph on restart. A
target shared by two branches is allowed. Retain both incoming edges and deduplicate the fetch
within the collection using the exact resolved URL. Never auto-follow a link.

Preserve every applicable relation constraint. An ordinary edge cannot be downgraded by also
advertising it as optional. For a target with both relations require the same leaf, consumer
identity verification and ordinary status rules. Recheck a prior result against new constraints
before using it via a new edge. A pending optional result cannot satisfy an ordinary edge. Reject
ambiguous or unauthorized references before dispatch. If two ordinary sources require different leaf
DER at the same unfetched destination, retain both source observations but decline the visit through
every incoming edge. Apply this check to the rebuilt graph on restart as well.

Serialize relation changes and visits by collection and exact target. Allow one in-flight fetch per
target. If a new ordinary edge reaches an optional target that already returned 202, keep the same
path slot and the target's existing poll delay, expiry, holds and charges. When due, a separately
admitted fetch may reuse that slot with a fresh HTTP and byte grant under the stricter ordinary
rules. A new 202 then fails that path. Retire the earlier pending row with the failure, keeping its
attempt history. Never fork a timer, shorten the delay or bypass a missing-advice decision through
another edge. Recheck all current constraints before attaching an in-flight result. Preserve the
primary and previously validated paths on failure. If a sibling completes during settlement and
invalidates the outgoing edges of a candidate, the volatile observer retains the original charge.
Only explicit rejection at attachment permits another independently admitted visit to that slot.
Cancellation or loss of the result cannot reopen it. A durable observer must serialize its own graph
checks and publication in the protected store.

On cancellation or deadline expiry after handoff of an alternate, the volatile observer closes that
destination regardless of decoding progress. Reject visits through any alias before allocating
another attempt. The volatile journal withholds the visit from settlement through the last
publication check. Losing the settlement acknowledgment or dropping the operation during this
interval leaves the destination closed. A decoded 202 can retain its timing evidence without
authorizing another request. Retain the measured body charge or forfeit the unread grant.
Independent destinations can use the remaining credit if no scope-wide hold applies. A caller with
durable records must reconcile uncertainty in its own store.

The [live timer](../../dev/certwright/src/certificate/poll.rs) carries a paired UTC and monotonic
observation. For the first visit pass no approval. For a later visit call `PathRef::pending`, apply
the caller's policy and use `PollSchedule::approve` with the chosen UTC instant. Compare the
attempt, collection, destination and timer again before using that decision. A forward UTC
correction cannot shorten the monotonic interval. A backward correction can delay dispatch or stop
transport handoff. Approval commits a scheduling floor for this response within the current client.
The caller may extend it. Approving the same instant preserves outstanding permits. A later choice
withdraws earlier approvals. Check the decision again after dispatch and during resolution,
including any requests for a nonce. Withdrawal cannot undo a write or refund an admitted attempt.
Reject attempts to lower the committed floor. Inspect the advice before approving a time. An
obsolete graph cannot extend a current wait.

On recovery compute the remaining interval from trusted UTC once in a fresh client clock domain.
Rebinding the same pending attempt in that client preserves its first monotonic floor and requires a
new approval. A successful MTC rebind retires the earlier path handles on that order, including
attempts still waiting to dispatch. This also applies when outstanding reservations leave no credit
and the rebind returns no handles. Recheck all source and poll digests before committing even an
empty result. A still-current certificate from a plan can be used for this check. Replace its path
generation only, preserving all other restrictions.

Stage the timing origins privately and install them with the new path generation after the final
authority checks. A failed rebind changes neither. An overlapping rebind or 202 that updates the
same order first invalidates the earlier proposal. Keep the committed timing origin and at most one
observed successor per destination in the bounded order lineage. Decoding a replacement 202 does not
retire the previous origin. Successful publication or authenticated reconciliation selects the
response to keep. Persist the original advice and caller decision separately. Never serialize ticks,
transfer an approval between clients or infer an immediate poll from missing advice. A provider hold
is independent and can stop the entire scope.

Charge a collection for primary and subsequent path retrievals. Bound unique paths, elapsed time,
bytes and admitted attempts including retries. Persist visited targets and remaining budgets across
restarts. A permitted re-poll of a pending target consumes attempts and bytes without expanding the
graph again. Preserve an accepted primary even on a loop, oversize optional path, invalid property
list or exhausted optional budget. Never silently substitute an alternate.

Require 200 for a completed certificate response. A 202 on primary or ordinary alternate is a
protocol failure. Only the [MTC extension](11-mtc.md#112-download-sequence) can yield a pending
download. Handle a framing, limit or I/O error independently for each path.

## 8.3 Collection budget

Bind one collection ID to the issuance, scope, visited set, remaining attempt and path counts,
absolute UTC expiry and byte ledger. Primary and alternate downloads, including failed reads,
retries and deferred polls, share the ledger. Auxiliary nonce exchanges charge HTTP attempts and no
path slots. A pending poll reuses the target's slot.

At dispatch reserve a response allowance keyed by collection and attempt. HEAD always reserves zero
and never consumes a body, even on an error. A permitted Content-Length or chunked coding on HEAD is
hypothetical metadata only. GET newNonce reserves up to 64 KiB for errors. Acknowledgment of an
accepted [bodyless head](04-transport.md#framing-and-recovery) proves zero body bytes. On successful
settlement return that byte allowance even when a 204 or 304 cannot satisfy the operation. Keep the
HTTP debit and any visited path. A hypothetical length on 304 never consumes byte credit. Refused
framing, a missing acknowledgment and unread body-bearing responses supply no such proof. Charge
other GET error bodies and every path response, including optional 202 bodies, to the ledger. Bound
each ordinary path response by 1 MiB or its smaller granted share.

Reserve path slots and bytes atomically with dispatch. Settled charges plus outstanding allowances
cannot exceed 8 MiB. When all remaining bytes are temporarily reserved, defer without a recorded
dispatch. At admission return `Admission::Defer`. At dispatch return `Dispatch::Deferred` with the
fenced proof, no debit and no remaining permit for that attempt. Recheck after settlement under the
original deadline using a fresh attempt and admission. BudgetExhausted means the available budget
has been irreversibly consumed. If partial headroom remains, grant no more than that share or defer
before dispatch. Enforce the allowance on declared and streamed content. A full-size reservation is
not evidence that bytes were actually read.

The observer returns the committed allowance with the dispatch acknowledgment. Pass it to the
transport as a hard bound and report consumption to the observer before continuing. A declared
excess or streaming failure has no authority to exceed that bound.

Settle a completed attempt once using its measured consumption, returning only proven unused bytes.
On crash or uncertain consumption retain the entire allowance as spent. Replaying a settlement
cannot refund twice. Restore the ledger and original expiry before admitting more work. Compute the
local monotonic deadline from the remaining trusted UTC interval and the caller's shorter deadline.
Stop on expiry or unreliable time. Never reset a budget on restart or discard an accepted primary
when the collection ends.

The [two-worker check](../../dev/certwright/tests/restart/bounds.rs) exercises a single writer
serving two independent processes. After 7 MiB of charges it serializes two competing 1 MiB
requests, assigning 768 KiB and 256 KiB. It retains the full first allowance after interrupted
delivery. The second worker accounts for the received bytes. Reopening the file and processing the
same settlement again leaves the committed revision unchanged. The writer retains its key and
current ordinal throughout.
