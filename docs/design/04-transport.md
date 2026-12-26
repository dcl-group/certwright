# 4. HTTP exchange contract

## 4.1 One permit, one exchange

A [TLS-only check](#tls-only-checks) shares planning, admission, dispatch and settlement. It omits
signing, HTTP transmission and response processing.

1. **Plan.** Check build support, inputs, scope, capability, cancellation, deadline and
   prerequisites. Classify the exchange by its own purpose. Only the signed registration and
   finalization POSTs need a registry pin. For those attempts prepare the key binding before the
   observer [allocates the attempt ID](10-recovery.md#101-durable-records). Pass `None` for the pin
   intent on all other exchanges, including account lookup. Still enforce the
   [read-only account key check](05-crypto-jose.md#account-key-preflight) for lookup and
   bound-account requests. Bind the plan to intent, purpose, resource, scope, generation, snapshot
   revision, method, exact target, correlation token, deadline and any collection ID. Exclude
   credentials. Obtain the [key witness](05-crypto-jose.md#55-reservation-lifetime) when required.
2. **Admit.** Ask the observer for a single-use permit, deferral or denial. No traffic for a refused
   attempt. For a finalize POST, claim the
   [order revision](07-orders-dns01.md#order-finalization-fence) atomically at admission. No
   exclusive HTTP slot, socket or final credit is held by a permit. Only an admitted signed attempt
   may fetch a nonce or check one out for signing. A replacement set aside at rejection stays
   unavailable for signing until fresh admission. Each auxiliary
   [newNonce request](#nonce-exchanges) has its own ID and permit. A single available exchange slot
   must suffice.
3. **Sign.** Skip signing and nonce checkout for unsigned requests. Before each signature, including
   a retry, recheck any [shared budget](#nonce-exchanges). Sign at most once per attempt. On expiry
   before dispatch, close that attempt as unsent and discard checked-out nonce and signature. Return
   PermitExpired. Any later admission uses a new ID and fresh signature. Never re-admit a denied,
   deferred or expired permit. A changed generation also invalidates the snapshot and cached nonces.
4. **Dispatch.** Acquire one exchange slot under the deadline. The wrapper calls
   `Observer::dispatch`. Atomically recheck generation, holds, expiry, attempt budget, target,
   method and the attempt's own witness when required. For finalize, compare the current order
   revision and owner and mark the order in flight in this transaction. Consume the permit,
   [reserve collection bytes](08-certificates.md#83-collection-budget) and record the debit once.
   Only `Dispatch::Recorded` with an acknowledged receipt allows construction of a Dispatched
   request. `Unsent` and `Deferred` irreversibly fence this attempt and return an unsent proof with
   no debit, slot or outstanding allowance. Use that proof for
   [pin release](05-crypto-jose.md#55-reservation-lifetime). On the recorded branch, check
   cancellation and the deadline. If stopped before handoff, keep the debit and settle with evidence
   that the transport never started. For a mutation, acknowledged no-handoff settlement yields
   Cancelled or Deadline with Unsent effect. On a failed or timed-out commit, return Observer with
   Unknown effect until the journal confirms settlement. Retain the debit, any pin and order fence.
   Neither branch starts the transport. If still authorized to proceed, start the transport exactly
   once. Only the transport may begin DNS or connection work, after it receives the dispatch
   receipt. The connector cannot charge again. Resolve a lost commit acknowledgment by ID. Presume a
   possible write after handoff unless proven otherwise.

   Check the transport's side-effect-free local preflight before allocating and immediately before
   handing over the recorded request. A known missing runtime can fail with no attempt. Recheck any
   UTC expiry from `Plan::expires_at`, including on a nonce child. For a time-bound resource, check
   its window both before and after sampling cancellation and the monotonic clock. Use the same
   monotonic reading for the effective deadline and any input nonce. Check the directory guard after
   every host callback used for this decision. An additional clock read for nonce age alone could
   observe an elapsed deadline and still permit transfer. An adapter's own `Dispatched::check` must
   also enforce both time bounds and reject a refresh during its local callbacks. A scheduled path
   visit and its nonce children carry the live approval in the same guard. Extending an approved
   wait after debit stops handoff. Extending it during resolution stops the connection. Invoking
   `start` transfers the capability. An adapter can write and then fail in its first poll. The
   timing or category of that error cannot prove that no handoff occurred.

   For [hold recovery](10-recovery.md#102-crash-boundaries), distinguish handoff from the first
   possible HTTP write. Only the bundled HTTPS connector and a fixed `EitherTransport` selection of
   that connector track the entire interval. When the connector returns a ready stream, recheck
   operation authorization and then the original connection deadline. The connection timeout bounds
   setup through this handoff. The exchange and operation deadlines apply throughout, including the
   first and all later HTTP driver turns. Record a per-dispatch marker before passing the request to
   the HTTP driver. Never reset it, including on a failed or partial write. DNS, TCP, authentication
   and application protocol selection precede that boundary. The connection carries no HTTP early
   data. A custom transport may already have written before forwarding to HTTPS. Treat all its
   handoffs as possible writes.

5. **Observe headers.** Apply [framing rules](#45-http1-response-processing). Use the
   [separate refusal path](#framing-and-recovery) for a reliably observed invalid head. For an
   accepted head deliver allowed facts with the attempt, effective URL, receipt time, status, media
   type, links, Location, retry advice and field errors. The observer commits provisional references
   and 429/503 holds before acknowledging. Never poll the returned body stream before
   acknowledgment. Suspend the connector while awaiting it. On failure close the connection and
   return uncertainty. Limited buffering by TLS and the HTTP decoder is separate from application
   consumption. Do not expose, parse or act on buffered body data.
6. **Complete.** Read only an accepted representation with a permitted body, within the committed
   byte allowance. Validate the body and bindings. Before returning, await `observe(BodyLimit)` on a
   top-level rateLimited problem even without 429/503 or Retry-After. Merge any existing hold
   idempotently. Await `observe(Rejected)` on a definitive badNonce even if retry is impossible.
   Settle usage once for every dispatched attempt, including failures. Follow the
   [finalize retry decision](10-recovery.md#closing-a-finalization-retry) at settlement. A failed or
   uncertain commit blocks automatic progress. The caller commits the final snapshot and next work.
   Release the slot on all exits, before any subsequent attempt.

Check a [renewal approval](09-renewal-revocation.md#91-renewal-information) against the protected
predecessor at admission and dispatch. A signed replacement's nonce attempts keep the same cutoff
and link to their parent. For [revocation](09-renewal-revocation.md#93-revocation) and retired
account refresh, require explicit observer support. Compare `Plan::revocation` with the authorized
purpose, role, target, reason and original issuance on the parent and each child. A successful
`check_revocation` inquiry spends no credit. Check again in the debit transaction.

All network operations, including renewalInfo, pages and additional paths, follow this sequence. The
transport never replays on disconnect, redirect, timeout, protocol upgrade or a stale connection. No
request has an automatic retry, including GET and POST-as-GET, except for
[confirmed badNonce](05-crypto-jose.md#52-replay-protection) on a signed attempt. The specified
newNonce method fallback is a distinct exchange.

### Choosing an adapter

Select one transport at construction. The choice is fixed for the lifetime of the client. Forward
the selected adapter's framing and TLS policies, route check and preflight, then its single start
and any authorized read. Preserve the binding, head fields, refusal, retry evidence and grant
unchanged. Keep the suspended body opaque until the matching read after header acknowledgment. A
refusal never reaches a reader. Dropping the outer future drops the inner work. Never start the
other adapter on an error or interruption. See the
[composition decision](16-decisions.md#1628-transport-composition).

### Nonce exchanges

A HEAD and a permitted fallback GET are separate unsigned exchanges under
[RFC 8555 §7.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.2). Allocate each with
`pin = None`. Include the waiting signed attempt's ID in both plans. Record the link at admission.
Obtain a separate permit for each child and dispatch it with `witness = None`. Apply the same
observation, deadline and settlement rules. Each committed dispatch spends one HTTP credit,
including any applicable collection credit. Neither request acquires a nonce for itself.

For a list page, candidate inspection or download, use `Observer::check_budget` on the admitted
parent before allocating each nonce child and before signing. Compare its original grant against all
dispatches and outstanding reservations. A child can spend the last shared HTTP credit even when
this operation has attempts remaining. In that case fence the unsent parent and return
`BudgetExhausted` before any fallback or signature. For temporary contention report the deferral
separately. The inquiry uses the permit deadline and is safe to cancel. It cannot grant a second
permit or spend credit. Dispatch still checks and debits atomically.

Keep the parent's existing pin throughout nonce acquisition. A child never creates, replaces or
releases a registry pin. Its settlement or unsent proof cannot close the parent. Release the child
slot and recheck the parent's permit, available budget and any existing witness after each exchange,
including before a fallback GET. Revalidate any required witness again at parent dispatch. Only the
[specified HEAD outcomes](05-crypto-jose.md#52-replay-protection) allow fallback. If a parent check
fails or nonce acquisition ends without a usable nonce, stop, discard any checkout and fence the
unsent parent separately under [section 5.5](05-crypto-jose.md#pin-state-transitions). Preserve the
child's charge if its outcome is uncertain. A badNonce retry uses the replacement directly.

Record the child connection or exchange timeout as `Deadline` at settlement. When that transaction
completes, recheck the parent's authority. The parent reports `Deadline` while the permit is still
live. Report `PermitExpired` when that permit has expired, including during settlement, and the
operation itself remains live. An elapsed operation deadline takes precedence. The failed child is
decisive when parent cleanup succeeds. If an unconfirmed parent fence or pin release determines the
failure, select that parent for recovery. Preserve the child ID, status, stage, charge and any
settlement in its own row.

The in-process journal links to a single
[shared registry](05-crypto-jose.md#55-reservation-lifetime) at construction. It stores a primary
record and up to two independently charged nonce children per operation. Require an admitted, live
parent and the same endpoint revision. A GET can follow only a settled eligible HEAD. The journal
and wrapper each check the operation's credit ceiling. This isolated observer retains at most 1,024
attempts in total. It never accepts a signed retry.

### Cancellation and commits

Check cancellation and deadline at admission, after signing, after resolution and TLS, before the
first request write, and while waiting on transport or signer work. Drop the driver, socket and body
together on interruption. Never hold a storage lock over a network call or signer wait.

Once dispatch, evidence observation, fencing, settlement or a registry transition starts,
cooperative cancellation cannot interrupt its commit. Use a separate finite caller-supplied commit
timeout. Stop new network work at the operation deadline. If cancellation arrives during a commit,
await its bounded outcome, record known facts and stop before additional I/O. If the head or a
decisive body fact is already available, acknowledge it even on this exit. Cancellation cannot undo
a write. A ready result from a poll already in progress is evidence. A wake alone is not. Never poll
network work again to see what might be ready after a stop. A definitive refusal before allocation
yields to a concurrent stop. An uncertain allocation remains an observer failure. After a ready
read, retain delivered facts and recheck the exchange deadline at the end of validation. A complete
late body can establish an effect or a hold but cannot publish a fresh directory. Settlement has its
own timer. A response validated within the exchange interval can settle after that interval.
Publication still requires an unexpired operation and a final cancellation check.

Cap internal intervals and permit lifetimes at the operation deadline. If adding a positive permit
lifetime would overflow the clock, the operation deadline necessarily comes first. Reject zero
lifetimes and an unrepresentable operation deadline.

Drop, process death or a commit timeout can still lose an acknowledgment. Recover by attempt ID,
preserve holds and uncertain charges, and fence late workers. Never depend on an async destructor.

## 4.2 Routing and TLS

These requirements apply to every adapter. Even without bundled HTTPS, reject non-HTTPS URLs and
disallowed literal addresses locally before dispatch. The connector must enforce the same policy on
resolution, connected peers and actual requests.

Use HTTPS, explicit trust roots, hostname and chain validation, finite connect and overall
deadlines. Disable redirects, ambient proxies, ambient credentials, automatic decompression, TLS
early data and protocol upgrades. Missing or empty trust roots fail closed. Send
`Accept-Encoding: identity`. Prefer an absent Content-Encoding.
[RFC 9110 §8.4](https://www.rfc-editor.org/rfc/rfc9110#section-8.4) discourages sending `identity`
there. Accept a sole `identity` token as a local compatibility exception. Reject other codings
before body parsing. Keep independently valid holds and locations from a well-framed response.

For [content codings](https://www.rfc-editor.org/rfc/rfc9110#section-8.4.1) and
[transfer codings](https://www.rfc-editor.org/rfc/rfc9112#section-7), trim only outer SP and HTAB
and compare tokens ASCII case-insensitively. Where a coding is allowed, require one field with a
single token. Reject duplicates, lists, parameters, quotes, internal whitespace and empty values.
Enforce the separate [framing rules](#framing-and-recovery).

[RFC 8555 §6.1](https://www.rfc-editor.org/rfc/rfc8555#section-6.1) requires a User-Agent and
recommends identifying both products. This profile requires both. At construction provide
`TransportIdentity` for the installed connector, including custom transports. It contains a required
connector `ProductVersion` and an optional caller `ProductVersion`. Validate each before
constructing the client. Require nonempty name and version separated by one slash, each part using
only ASCII letters, digits, dot, underscore and hyphen. Limit each pair to 64 bytes including the
slash. Reject whitespace, controls, extra separators and missing components before admission.

The wrapper builds one [User-Agent](https://www.rfc-editor.org/rfc/rfc9110#section-10.1.5) from
`certwright/` followed by the package version, then the connector and optional caller pairs in that
order, separated by single spaces. Bind it to the request before admission. Require the transport to
emit it unchanged, without appending another field. Never include account identifiers or
credentials.

### Explicit HTTPS trust

The bundled connector accepts either a nonempty set of DER certificates or a nonempty
[prepared root store](https://docs.rs/rustls/latest/rustls/struct.RootCertStore.html). A failed DER
import rejects the entire set.
[Anchor extraction](https://docs.rs/rustls-webpki/latest/webpki/fn.anchor_from_trusted_cert.html)
assumes a trusted input. The caller must validate and approve the source in either form. For
prepared anchors the caller supplies the complete trusted input, including the subject, public key
and any constraints. Preserve those fields as supplied. See
[RFC 5280 §6.1.1](https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1) and
[§6.2](https://www.rfc-editor.org/rfc/rfc5280#section-6.2). Use the same verifier, protocol
versions, ALPN and connection limits for both forms. Add no ambient roots. The caller must fence
prior generations even when switching back to a previously used root set.

Report `AdapterError::TlsCertificate` only when the local verifier rejects the certificate or
service identity, including a [name mismatch](https://www.rfc-editor.org/rfc/rfc9525#section-6.6).
The bundled adapter checks the typed rustls error at the handshake boundary. An alert from the other
peer, a lost connection and matching text alone cannot establish that result. A resolver may itself
use TLS. During address resolution map its certificate failure to `AdapterError::Failed`. The ACME
peer has not been contacted at that point. Keep the ordinary transport category in the absence of
more specific evidence. Preserve timeout and cancellation checks. See the
[API decision](16-decisions.md#1629-prepared-https-roots-and-certificate-failures).

### TLS key exchange policy

Set one `TlsPolicy` on [the route](../../dev/certwright/src/routing.rs) shared by the client and
connector. Require equality before allocation and throughout the exchange. This includes every
approved origin, directory, nonce request, signed attempt, retry, alternate and renewal query.
Change the scope generation and fence earlier work when changing policy.

- `PreferHybrid` is the default. Put X25519MLKEM768 first when the provider supports it and keep the
  provider's other groups and TLS 1.2 compatibility in one handshake.
- `RequireHybrid` offers only TLS 1.3 and X25519MLKEM768. Fail construction if the provider lacks
  that group. Verify the actual pair after authentication and before HTTP. A failed negotiation ends
  this dispatch. Never try another group, version, address or adapter after TLS.

See [RFC 8446 §4.2.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.1),
[§4.2.7](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.7),
[§4.2.8](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8) and the
[group assignment](https://www.rfc-editor.org/rfc/rfc10024#section-7.1). Preserve the same trust
verifier, ALPN, exact destination and cumulative byte and time limits in both modes. The mandatory
combination is a local deployment policy. ACME account and certificate algorithms remain
independent.

Bind the negotiated protocol version and group code to this dispatch once. Expose that pair in
`AttemptSummary::tls` and `Receipt::tls()`. Keep a completed selection through later HTTP failures,
including framing refusal. An incomplete handshake and a reconstructed download head have no such
evidence. Neither a preference nor a previous connection supplies a missing value. A custom adapter
is trusted to constrain its actual offer and call `Dispatched::record_tls` before writing. The
default method on `Transport` allows only the compatible policy. In required mode reject even a
reliable status if the adapter omitted or contradicted its report.

### TLS-only checks

`Client::probe_tls` is an explicit connection check under the `https` feature. Accept the exact
configured directory or a target allowed by the caller's routing policy for the supplied resource
class. For example, check the
[advertised ARI base](https://www.rfc-editor.org/rfc/rfc9773#section-3) as `Purpose::RenewalInfo`
without appending a certificate identifier. Reject any query for this purpose, including a trailing
empty query, before allocation. An advertised URL alone grants no permission. Reject unsupported
`KeyChange` and `NewAuthz` purposes. Only the bundled connector and its selection through
`EitherTransport` support this check.

Use the operation's full scope, one initial allocation, a single-use permit, the shared slot, the
ordinary hold checks and one dispatch debit. Record `Method::TlsProbe` with the routing purpose.
Never interpret the purpose as a resource operation. Pass no account claim, resource binding,
registry reservation, nonce, signature or application payload. Never publish or replace a directory
snapshot. The observer sees zero body allowance and no HTTP observations.

Use the same bounded resolver, address and peer checks, SNI, trust roots, TLS policy and
[explicit HTTP/1.1 ALPN](https://www.rfc-editor.org/rfc/rfc7301#section-3.2) as an ordinary
exchange. TCP failures may advance the original address plan. Start at most one TLS handshake. After
success, send `close_notify` within the original connection budget
([RFC 5246 §7.2.1](https://www.rfc-editor.org/rfc/rfc5246#section-7.2.1) and
[RFC 8446 §6.1](https://www.rfc-editor.org/rfc/rfc8446#section-6.1)). Do not wait for a reply.
Cancellation stops further network work. Drop the stream before settlement.

At connector handoff record `Stage::TlsProbe`. Keep `HttpWrite::NotStarted` and
`Certainty::NotApplicable` throughout. Preserve the authenticated TLS pair in the attempt even if
ALPN, shutdown, cancellation or settlement prevents delivery. Success requires acknowledged
settlement and a live operation. For each single unsigned operation, recheck the operation after
returning the slot, since waking a queued task can cancel delivery or advance the clock. The result
describes one connection only. A later ACME call requires its own authorization, resolution and
handshake.

### Targets and links

Require absolute HTTPS URLs for directory and ACME JSON endpoints. Apply the
[URI grammar](https://www.rfc-editor.org/rfc/rfc3986#section-2). Reject literal double quotes,
invalid escapes, controls, spaces, non-ASCII wire URLs, userinfo, backslashes, fragments, ambiguous
numeric hosts, zone IDs, port zero, out-of-range ports and missing hosts. Reject absolute paths with
literal or percent-encoded dot segments, including mixed forms. Reject encoded path delimiters that
an intermediary could reinterpret as separators. For relative HTTP references, resolve literal dot
segments once under [RFC 3986 §5](https://www.rfc-editor.org/rfc/rfc3986#section-5), reject encoded
dot segments before resolution and revalidate the result. Never decode and re-encode the query.
Preserve repeated keys, escape spelling and empty query markers.

The local HTTP profile accepts ASCII host labels of 1–63 bytes and at most 253 bytes in the undotted
name. Require letters, digits or hyphens, with no leading or trailing hyphen. Reject a trailing root
dot, a numeric or hexadecimal final label, noncanonical IPv4 text and unbracketed IPv6 literals. A
complete canonical IPv4 address is a literal. Do not feed it to a name resolver. See
[RFC 3986 §7.4](https://www.rfc-editor.org/rfc/rfc3986#section-7.4). This restriction concerns HTTP
hosts. Apply separate [DNS identifier rules](07-orders-dns01.md) to orders. In paths, reject encoded
slash, backslash, question mark, number sign and ASCII controls before resolution. Reject adjacent
escaped octets that start a non-shortest UTF-8 encoding, including legacy five- and six-byte
prefixes, under the [local path policy](16-decisions.md#163-http-connector). Leave escaped query
octets intact.

Keep the exact resolved absolute URL for the JWS. Compare origins separately by scheme, normalized
host and effective port. Use the original authority for Host. An empty absolute path maps to the
required slash in [origin-form](https://www.rfc-editor.org/rfc/rfc9112#section-3.2.1) without
changing the JWS string. Verify this mapping before signing and the effective target after dispatch.
No other transport rewrite is allowed.

Resolve HTTP Location and Link only against the actual response URL. An
[empty Link target](https://www.rfc-editor.org/rfc/rfc8288#section-3.1) inherits the path and query
under [RFC 3986 §5.2.2](https://www.rfc-editor.org/rfc/rfc3986#section-5.2.2). Observe
self-references and apply the [cycle checks](08-certificates.md#82-link-traversal) before any
traversal. As a local restriction, reject an empty or whitespace-only Location. It provides no
distinct resource reference and could bind a creation endpoint to itself.

A single validated Location can produce a provisional order read reference on newOrder 201. For
registration 200/201 or lookup 200 it supplies provisional account evidence for original-key lookup
only. Never sign a request to an unconfirmed account Location. A complete matching account response
can establish a binding. A pagination next link is actionable only on a successful orders page.
Certificate alternate relations are actionable only on a successful matching certificate resource. A
challenge up link validates the existing parent. The client checks order Locations under
`Purpose::ReadOrder` and a challenge's up link under `Purpose::ReadAuthorization`, even when the
submitter has a different origin. An index mixed with an applicable up or next relation is
ambiguous. Reject that link list before confirming a challenge or consuming the page. Other links,
redirects and error locations never confer signing authority. Display-only references follow
[section 6](06-directory-accounts.md).

### Directory index links

On a well-framed response for a non-directory ACME resource described in
[RFC 8555 §7.1](https://www.rfc-editor.org/rfc/rfc8555#section-7.1), check the `index` relation in
the bounded [Link list](08-certificates.md#82-link-traversal). Resolve its target against the actual
response URL and apply the [link context](https://www.rfc-editor.org/rfc/rfc8288#section-3.2) rules
before comparison. Ignore a link describing another context, a fragment or an unsupported scheme.
For an index with an HTTPS or relative anchor that fails local safety or size checks, record an
invalid diagnostic and ignore the entire link value. Never treat it as unanchored. Compare the exact
validated absolute spelling with the configured directory, even for an allowed secondary origin. Do
not fetch it.

Record one bounded diagnostic per head. Distinguish a match, absence, malformed or unsafe reference,
distinct competing targets and a well-formed mismatch. Repeated identical references count once for
comparison and separately toward the Link limit. Expose only the already known directory on a match.
Keep foreign or invalid targets out of index evidence. A valid target can independently provide
inert `help` or `terms-of-service` metadata under [section 6](06-directory-accounts.md). If an
applicable index target cannot be retained, keep only the presence of its competing terms relation.
An operator challenge cannot use another terms link as unique in that case. An unrelated invalid
index cannot invalidate a separate terms link. This diagnostic alone cannot fail a valid response,
authorize a request, change the scope or replace the directory. Apply independent constraints on
other relations. Never promote an index target into an actionable next, up or alternate link. A
single link combining index with an actionable relation is ambiguous and grants no authority. If
another certificate relation names that same resolved target on this response, reject the resource
list in either order. Otherwise an ordinary leaf constraint could disappear behind a separate
optional advertisement. A mixed index on an unrelated target remains inert. Do not require an index
on the directory itself. For the diagnostic, unsafe or malformed index data takes precedence over
ambiguity, then mismatch. An otherwise well-formed HTTPS reference to another directory is a
mismatch, even on a different host.

### Address policy

Default to the directory origin. Additional origins require a provider, generation and resource
purpose. An allowed ARI host gains no account access. No link selects another directory, account or
root set. Apply the same checks to address literals, every resolution and the connected peer. Reject
mixed approved and forbidden answers. Normalize IPv4-mapped IPv6 to IPv4 first.

The following conservative default deliberately blocks even globally reachable special-use
subranges. Review the
[IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)
and
[IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml)
registries when updating this policy. These are local restrictions, not an assertion that all these
addresses are unroutable.

| Family                                | Default exclusions                                                                                                                                                                                           |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| IPv4 local and shared                 | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`                                                                                               |
| IPv4 special, tests and documentation | `192.0.0.0/24`, `192.0.2.0/24`, `192.31.196.0/24`, `192.52.193.0/24`, `192.88.99.0/24`, `192.175.48.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`                                              |
| IPv4 multicast and reserved           | `224.0.0.0/4`, `240.0.0.0/4` including limited broadcast                                                                                                                                                     |
| IPv6                                  | Outside `2000::/3` after mapped-address handling. This excludes unspecified, loopback, compatible, local, multicast, link-local and the well-known `64:ff9b::/96` and `64:ff9b:1::/48` translation prefixes. |
| IPv6 exceptions inside global unicast | `2001::/23` including Teredo, `2001:db8::/32`, `2002::/16`, `2620:4f:8000::/48`, `3fff::/20`                                                                                                                 |

An explicit pin set replaces the public range for its purpose and origin. Add each approved address
separately. Permit an exception to the public policy only for exact loopback, RFC 1918 private IPv4
and RFC 4193 unique local IPv6 addresses. Require explicit loopback pins for `localhost` and its
subdomains under [RFC 6761 §6.3](https://www.rfc-editor.org/rfc/rfc6761#section-6.3). Resolve those
names locally. A pin for the directory does not extend to an account endpoint.

Private or loopback deployments require a narrow explicit provider policy. Reject unsupported
proxies and translation paths whose final destination cannot be authorized. Callers must also block
local routes and network-specific translation prefixes invisible to the library. Use a resolver that
limits answer count, work and lifetime. A truncation, incomplete classification or excess answer
count blocks the attempt. A system resolver returning a subset of addresses cannot prove a policy
covering every DNS record. Apply the rule to the complete candidate set supplied by the approved
resolver, including literal hosts. Bound and cancel the lookup itself or require a caller-supplied
resolver with that guarantee. Resolve once per attempt. Pin approved addresses without another
lookup. Try distinct addresses alternating families within one connection deadline. A failed TCP
connect before any HTTP write may fall back to another approved address. Stop on peer mismatch, TLS
validation failure or possible write. Verify the actual peer before TLS and retain the original DNS
name for SNI.

## 4.3 Bounds

These are mandatory ceilings for the proposed profile, including custom transports. Callers may
lower them. Use checked arithmetic and reject excess on declaration and while streaming. Concurrency
is independently configurable from one through 64 slots per client, default four. Share a caller
admission ledger across clients for a global limit. Keep every committed attempt debit. Return only
[proven unused byte allowances](08-certificates.md#83-collection-budget). KiB and MiB are binary
units.

The client queues at most 1,024 slot waiters in FIFO order in addition to active slots. Exhaustion
closes the unsent attempt. The one-shot observer retains at most 1,024 operation records. It never
evicts a debit. Reusing an operation ID fails. An unresolved handoff or a required hold without a
usable time blocks the affected scope. Configured connect, exchange and commit intervals and local
deferrals must be positive and no longer than `u32::MAX` seconds. This does not truncate server
advice. Reject local action when a delay cannot be represented.

Keep at most 1,024 [account claims](16-decisions.md#1612-account-confirmation-lifetime) per client.
This process-local capacity is independent of the operation ledger. Release an empty entry at
capacity only when it has no bound URL, quarantine or outstanding observer, call or permission.

| Item                                                                                    | Maximum                                                            |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| Directory URL / decoded directory body                                                  | 512 bytes / 64 KiB                                                 |
| Other decoded body / aggregate response headers per exchange                            | 1 MiB / 64 KiB                                                     |
| Links per response / unique fetched paths per collection                                | 32 / 16                                                            |
| [Resume v1](10-recovery.md#resume-v1) order JSON / any other resume JSON object         | 1,152 KiB / 1 MiB                                                  |
| Directed source-target edges in one collection                                          | 512                                                                |
| Total body bytes across a collection                                                    | 8 MiB                                                              |
| Other URL, including expanded references / serialized request body                      | 8 KiB / 1 MiB                                                      |
| CSR DER / certificate DER in a revocation request                                       | 512 KiB each                                                       |
| A and AAAA answers combined / connection attempts                                       | 32 / 4                                                             |
| Accepted informational responses / exposed field occurrences across all heads           | 4 / 256                                                            |
| HTTP/1 cumulative plaintext credit P, including all framing                             | H until body admission, then H + B + 64 KiB if a body is permitted |
| One pre-acknowledgment plaintext read                                                   | 8 KiB                                                              |
| Inbound TLS bytes since connection start                                                | 256 KiB + 2 × P, at most 2,560 KiB                                 |
| GET newNonce error body / nonce header value / DNS token                                | 64 KiB / 512 bytes / 256 bytes                                     |
| Nonces per partition / per client / age                                                 | 8 / 64 / 5 minutes                                                 |
| Identifiers / authorizations per order / challenges per authorization                   | 128 / 128 / 32                                                     |
| Decoded EAB key identifier / connector or caller product-version pair                   | 1,024 / 64 ASCII bytes                                             |
| Contacts / bytes per contact                                                            | 16 / 2,048                                                         |
| Profiles / decoded UTF-8 bytes per profile name / bytes per descriptor / CAA identities | 128 / 256 / 4,096 / 128                                            |
| HTTP attempts per operation, listing or collection                                      | Separate finite caller budgets, checked as u32                     |
| Orders per page / visited pages / distinct candidates per search                        | 256 / 32 / 1,024                                                   |
| Problem type / title / detail / instance                                                | 2 KiB / 1 KiB / 4 KiB / 8 KiB                                      |
| Subproblems, total / nested subproblem arrays                                           | 64 / 1 level                                                       |
| JSON container depth / total values / members in one object                             | 32 / 32,768 / 1,024                                                |
| Decoded JSON key / aggregate decoded key bytes                                          | 1 KiB / 128 KiB                                                    |
| PEM certificates per path / properties / group patterns                                 | 16 / 256 / 256                                                     |

The 256-byte profile name limit is a local restriction in addition to the generic JSON key limit.
Apply the smaller active limit after unescaping, both to the directory key and to the value in an
order. Use the same rule for [stored profiles](10-recovery.md#resume-v1).

Apply each attempt budget at its own scope. One dispatch consumes one credit from each applicable
budget in a single transaction. An operation's allowance cannot replenish the listing or collection
allowance. The [signed retry limit](05-crypto-jose.md#52-replay-protection) also applies. Recheck
[restored limits](10-recovery.md#restoring-budgets) before any new work.

H is the effective cumulative head limit and B is the smaller of the applicable response limit and
the dispatch grant. Bound every signed response plan by `body_bytes` before admission. Keep the
separate directory success allowance. For an error representation also cap B at `body_bytes`, even
on a directory request. Reject a larger declared length before the first body poll. Apply the same B
to storage, plaintext and TLS credit when streaming. Settlement preserves the original granted
allowance. The 256 KiB TLS allowance covers negotiation and fixed overhead. The factor of two allows
for record framing, padding and moderate fragmentation. This is a local resource policy. Highly
fragmented streams or large handshakes can fail even when each
[TLS record](https://www.rfc-editor.org/rfc/rfc8446#section-5.2) is legal. With the default H,
pre-acknowledgment and bodyless traffic is limited to 384 KiB of inbound TLS data. A maximum body
grant raises that ceiling to 2,560 KiB only after acknowledgment. Reject overflow before a socket
read. Raising a ceiling never resets a counter. Test the constants with real TLS records before
connector qualification.

An initial JSON object counts as depth one. Count keys after unescaping. Bound wire bytes, decoded
bytes and all length additions independently. A smaller caller ceiling always wins. Require
deadlines and positive budgets for discovery and collection work.

For a DER input of n bytes use checked unpadded expansion `B(n) = ceil(4n / 3)`. The signed payload
field needs `B(json_overhead + B(n))` bytes, plus the outer JWS fields, protected header, signature
and delimiters. Check raw DER and a conservative bound using actual escaped URL lengths and the
largest allowed nonce before any nonce request. Recheck the exact serialized size before dispatch.
Apply to both finalize and revoke.

## 4.4 Time and retries

Inject UTC observation time and monotonic deadline time. The transport delivers clock-independent
`RetryEvidence` for accepted and refused heads. For each of Retry-After and Date preserve Missing,
Multiple or the single field value within the aggregate head allowance. Use Unavailable when field
values must be discarded. Never read a connector wall clock to interpret this evidence. The wrapper
samples `Clock::utc()` once on receipt before any observer wait and resolves both fields against
that instant. Only the resolved advice, observation time and permitted diagnostics enter the
receipt. Discard transient field bytes. Multiple Date fields provide no usable server clock.

Parse unsigned decimal delay seconds or an HTTP date per
[RFC 9110 §10.2.3](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3). Accept IMF-fixdate,
obsolete RFC 850 and asctime dates. Interpret a two-digit year against the injected observation time
using the [rolling fifty-year rule](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.7). Choose
the latest matching year at most fifty years ahead, comparing the entire date and time before
validating the weekday. For a leap-day observation whose fiftieth anniversary falls in a non-leap
year, use February 28 at the same UTC time as the inclusive upper bound. This calendar choice is
local policy. Apply the
[year and weekday constraints](https://www.rfc-editor.org/rfc/rfc5322#section-3.3). Require years
1900–9999 and seconds 00–59. Reject impossible dates and leap seconds. The latter restriction keeps
the local UTC representation unambiguous. Preserve missing, invalid, duplicate and overflowing
advice separately from a zero delay. Accumulate unsigned seconds in u64 with overflow checks. A
delay whose absolute deadline would exceed year 9999 also overflows the
[resume format](10-recovery.md#resume-v1). When the fifty-year rule selects a year beyond 9999,
check the [weekday](https://www.rfc-editor.org/rfc/rfc3339#appendix-B) and
[calendar](https://www.rfc-editor.org/rfc/rfc3339#appendix-C) one 400-year Gregorian cycle earlier.
A valid Retry-After date outside the representable range yields `Overflow` with source `HttpDate`.
It supplies no retry instant. A wrong weekday or impossible date yields `Invalid`. An
unrepresentable Date header provides no usable server clock. Never substitute the earlier year as
advice.

For an absolute retry time R received at local UTC L, use max(0, R − L). When there is one valid
server Date D, also include R − D in the maximum. Server time may lengthen a wait but cannot shorten
it. Treat untrusted extreme delays or unreliable clock evidence as a reason to defer to the caller.
Never clamp a valid delay to the operation deadline. Record observation, source and absolute
earliest retry once. Use a monotonic timer in-process and recompute from trusted UTC after restart.
Delay seconds start at receipt and do not depend on Date.

Commit a hold on 429 or 503 before body consumption. It survives body failure. Also commit a hold
for a validated top-level [rateLimited problem](https://www.rfc-editor.org/rfc/rfc8555#section-6.6)
on another 4xx or 5xx before returning. A subproblem alone is insufficient. Merge by attempt ID and
scope without shortening any hold. Missing or invalid advice requires a finite positive fallback
specified by the caller or an explicit blocked state until review. Never substitute zero. A
successful ARI interval is polling advice for that certificate. A 202 interval applies only to the
optional path.

## 4.5 HTTP/1 response processing

Every HTTP/1 adapter must meet the input, acknowledgment and evidence guarantees below. Custom
adapters may implement equivalent bounds with another decoder or stricter observable framing checks.
The [bundled connector](../../dev/certwright/src/https.rs) uses one direct TLS connection per
exchange with the low-level
[Hyper 1.13.1 HTTP/1 client](https://docs.rs/hyper/1.13.1/hyper/client/conn/http1/index.html).
Require explicit [ALPN](https://www.rfc-editor.org/rfc/rfc7301#section-3.1) selection of `http/1.1`
over TLS 1.2 or 1.3. This local policy excludes servers that omit ALPN. Disable TLS resumption. Send
one request in origin-form, an explicit Host, Content-Length for a known request body and
`Connection: close`. Reject HTTP/0.9, unexpected versions, upgrades and tunnels. No pool,
pipelining, HTTP/2, forwarded response, proxy mode or detached task. Drop the sender, driver, unread
data and socket together. The [trade-offs](16-decisions.md#163-http-connector) are part of the
contract.

### Bounded input before the final head

Use one HTTP decoder. Keep permissive switches for invalid names, whitespace before the colon,
obsolete folding and ignored fields off. Set
[per-head limits](https://github.com/hyperium/hyper/blob/v1.13.1/src/client/conn/http1.rs#L490-L519)
for fields and bytes. A buffer size is neither a cumulative limit nor a substitute for one. For
small caller caps, respect the library's minimum buffer size and lower the I/O allowance.

1. Bound ciphertext reads from the socket, including TLS negotiation. Apply a separate plaintext
   counter between TLS and Hyper. Until the final head is returned, supply at most H bytes in total,
   where H is the effective header ceiling. Count every byte delivered, including status lines,
   delimiters, interim responses and read-ahead. Do not scan for delimiters, parse fields or reset
   the counter at a 1xx.
2. Allow at most one successful read of up to min(8 KiB, remaining credit) per driver turn. Yield to
   the response future before granting another. At zero credit suspend reads, give the ready final
   head priority, and fail if the decoder still needs input for that head. Never turn exhaustion
   into EOF. A head ending exactly at H can succeed.
3. [on_informational](https://github.com/hyperium/hyper/blob/v1.13.1/src/ext/informational.rs#L18-L27)
   records only bounded counts and a sticky refusal flag. Reject excess responses or fields, invalid
   versions and forbidden framing fields on 1xx. Never use interim nonces, locations or links. A
   callback cannot stop Hyper from processing more bytes already buffered. Check the flag before
   more reads and before exposing a final head, even when the final response arrived in the same
   read. Reject 101 separately.
4. Hold the connection while the observer commits. For HEAD, 204, 304 or an accepted head with a
   suppressed body, retain the suspended owner even when no read grant is possible. Close after
   observing the final head without resuming the driver, increasing either credit or polling a body.
   A failed header commit or hard drop also releases the owner. For an accepted response permitted
   to carry a body, resume within the [phase limits](#43-bounds). Raise total plaintext credit to
   H + B + 64 KiB measured from the first byte. Count coalesced bytes once. Enforce B separately on
   declared length and every delivered data frame before storage or parsing. A frame crossing B
   fails and consumes the remaining grant. Bound wire work even for tiny chunks, extensions and
   empty data. This policy specifies total bytes, without claiming exact chunk counts or exact
   overhead measurements from a decoded stream.

The bundled connector drains ready channel events and polls the connection at most once per body
poll. Permit one successful plaintext read per turn. Return to the client's cancellation and
exchange deadline checks before another turn, even when frames are continuously available. If a
request write or flush fails without a response, report a transport failure. Keep the possible-write
stage. An I/O failure alone cannot prove that the request was unsent.

### Framing and recovery

Apply [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3) to the message exposed by
the decoder. Require exactly one decimal Content-Length field, a single Transfer-Encoding field
containing only [case-insensitive](#42-routing-and-tls) `chunked`, or permitted close delimiting for
a body. Refuse even identical repeated lengths, comma lists, combined codings, unannounced upgrades
and any visible conflict. Reject a Trailer declaration and any trailer frame, even after valid data.
Require end of message before returning parsed content. For close delimiting require authenticated
TLS closure. If the adapter cannot distinguish truncation, reject this form. Never reuse surplus
bytes.

When a decoder exposes repeated or comma-separated decimal lengths, refuse the head even when the
values agree. If every value is valid and numerically equal, preserve independent retry advice.
Different or invalid values require discarding field evidence under
[RFC 9112 §6.3 step 5](https://www.rfc-editor.org/rfc/rfc9112#section-6.3). Compare large decimals
without converting them to a machine integer. A single valid length over the body grant suppresses
body access while preserving well-framed header evidence.

HEAD, informational, 204 and 304 responses have no body. On HEAD, including HEAD 200, and on 304
accept one valid Content-Length or a sole `Transfer-Encoding: chunked` as hypothetical GET metadata
unless the status forbids it. Neither indicates actual bytes to read or charge. This also applies
when the decoder exposes only the coding. A 304 cannot satisfy an operation that requires 200.
Status prohibitions take precedence even for HEAD. Reject Content-Length and Transfer-Encoding on
1xx and 204 under [RFC 9110 §8.6](https://www.rfc-editor.org/rfc/rfc9110#section-8.6) and
[RFC 9112 §6.1](https://www.rfc-editor.org/rfc/rfc9112#section-6.1). Never poll a bodyless stream.
Reject observable body data where forbidden and close unconditionally. Buffered surplus bytes can be
invisible to the caller.

| Observation                                                                     | Evidence allowed                                                                                                 |
| ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Missing final head, decoder error, interim refusal or exceeded header allowance | No actionable metadata. Close and retain the dispatch record.                                                    |
| Complete final head with a detectable framing violation                         | No body poll, reference or nonce. A reliable 429 or 503 requires a hold.                                         |
| Accepted head with one independent field invalid                                | Keep independently valid facts. Duplicate Location yields no reference. Invalid Retry-After cannot waive a hold. |
| Accepted head with an incomplete or invalid body                                | Keep provisional Location and holds. No confirmed success, retry from a problem, or promotion of a reference.    |

Return an opaque [`Received`](../../dev/certwright/src/transport.rs) for a reliable final status.
Use `Dispatched::respond` to submit the head and suspended stream for the common framing check. If
the adapter or wrapper rejects a complete head, stop the driver and discard the unpolled body.
Retain only the expected framing policy, per-connection TLS evidence, status and
[clock-independent retry evidence](#44-time-and-retries). The wrapper creates a `RefusalReceipt`
with the status, policy, UTC receipt time and resolved advice. Associate it with the original
attempt and scope. A refusal takes the place of the ordinary header event. Exclude all URLs, links,
nonces, other fields and body data. Await `observe(FramingRefused)`, commit the
[429 or 503 hold](#44-time-and-retries) and settle usage before returning InvalidResponse. Preserve
uncertainty of any possible mutation. A failed commit returns Observer and blocks progress until
recovery.

Use `Dispatched::refuse_local` for a complete head rejected by a stricter adapter rule and
`Dispatched::refuse` for mandatory field discard. For example, repeated identical Content-Length
fields can reach the client but violate local policy. An
[HTTP/1.0 final response](https://www.rfc-editor.org/rfc/rfc9112#section-2.3) also violates local
policy. Honor independently valid Retry-After on either refusal. Discard fields for
[HTTP/1.0 with Transfer-Encoding](https://www.rfc-editor.org/rfc/rfc9112#section-6.1), which
indicates faulty framing. If the decoder requires the response to be discarded under
[RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3), never use its field values.
With a reliably exposed final 429 or 503 apply only local fallback or blocking. An adapter error
without a reliable final head carries no status or advice. Never reconstruct either from raw bytes,
debug text or a second HTTP parser.

Hyper
[removes Content-Length](https://github.com/hyperium/hyper/blob/v1.13.1/src/proto/h1/role.rs#L1176-L1181)
when Transfer-Encoding is present. A sole exposed chunked coding therefore includes wire messages
that carried both fields. The bundled profile explicitly follows transfer coding precedence in this
case. It cannot certify raw field absence or strict CRLF
([RFC 9112 §2.2](https://www.rfc-editor.org/rfc/rfc9112#section-2.2) allows LF). A connector that
exposes both fields must reject the conflict. Report the decoder policy in evidence. Never claim
that a normalized head passed a raw-field check.

Even on an accepted chunked 201, Location can authorize only the scoped reconciliation read in
[section 4.2](#42-routing-and-tls). Require the correct operation, account, origin, generation and
fresh admission. Confirm the returned resource and intent before any mutation. Never persist raw
headers, relay the response or derive authority from a redirect.
