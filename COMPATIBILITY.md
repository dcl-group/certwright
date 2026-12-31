# Compatibility

Status as of 2026-12-31. See the [published 0.2.0 pair](docs/verification/0.2.0.md) for the release
revision, archive hashes and compiler checks. The
[migration checks](docs/verification/0.2.0-tls.md#migration-checks) describe the differences from
0.1.0.

[Account operations](docs/verification/phase-4.md#local-account-interoperation),
[ordinary issuance](docs/verification/phase-5.md#isolated-dns-01),
[renewal, replacement and revocation](docs/verification/phase-6.md#local-issuance-and-renewal) and
[diagnosis after an invalid order](docs/verification/phase-7.md#local-issuance-and-renewal) have
been exercised with local Pebble v2.10.3 in strict mode. The project verification suite uses no
public CA.

| Surface                                       | Wire baseline                                                                                                                                                                                          | Client evidence                                                                                                                                                     |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Account registration and maintenance          | [RFC 8555 §7.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.3) with ES256 accounts and optional HS256 EAB                                                                                         | [Scripted TLS peer](dev/certwright/tests/accounts.rs) and [local Pebble](docs/verification/phase-4.md#local-account-interoperation)                                 |
| DNS-01 and ordinary primary                   | [RFC 8555 §§7.4 and 8.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4) with ES256 accounts and optional HS256 EAB                                                                                | [Scripted issuance](dev/certwright/tests/orders.rs) and [isolated DNS](docs/verification/phase-5.md#isolated-dns-01)                                                |
| Account order listing                         | [RFC 8555 §7.1.2.1](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.2.1), explicit read-only search                                                                                                 | [TLS pagination and recovery](dev/certwright/tests/orders/listing.rs)                                                                                               |
| Ordinary alternate chains                     | [RFC 8555 §7.4.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.4.2), byte-identical leaf                                                                                                           | [Loopback visits](dev/certwright/tests/orders/alternates.rs) and [v1 graph recovery](dev/certwright/tests/orders/alternates/recovery.rs)                            |
| Certificate revocation by the issuing account | [RFC 8555 §7.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.6)                                                                                                                                    | [Active and retired accounts on loopback TLS](dev/certwright/tests/revocation.rs)                                                                                   |
| ACME Renewal Information (ARI)                | [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773), AKI and serial content octets                                                                                                                      | [Published ID vectors](dev/certwright/tests/ari_identifier.rs), [GET and explicit replacement on loopback](dev/certwright/tests/orders/renewal.rs)                  |
| Profiles                                      | [ACME Profiles 03](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles-03), exact advertised names                                                                                          | Exact selection, request and echo with scripted and local issuers                                                                                                   |
| ML-DSA leaf CSR                               | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), caller-signed DER                                                                                                                                  | [Local checks](TESTING.md#fresh-certificate-requests)                                                                                                               |
| MTC paths                                     | [MTC 09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09), [TAI 08](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08), strict PEM with properties | [Local negotiation](dev/certwright/tests/mtc_consumer.rs), [properties](dev/certwright/tests/mtc_properties.rs) and [restart](dev/certwright/tests/mtc_recovery.rs) |

[Directory discovery](dev/certwright/tests/discovery.rs) exercises an unsigned GET with an injected
transport. [Response checks](dev/certwright/tests/protocol.rs) cover metadata and error handling
with synthetic inputs. [Loopback HTTPS checks](dev/certwright/tests/https/directory.rs) confirm the
same cache, metadata, problem size and hold behavior through the bundled connector. The
[negotiation tests](dev/certwright/tests/https.rs) cover both supported TLS versions and reject
missing or incompatible ALPN. Literal IPv4 and IPv6 loopback connections omit SNI and bypass the
resolver. A [comparison peer](dev/mock/tests/transport.rs) resumes a session for a caching control
client. The bundled connector performs a fresh handshake on each call. These checks establish no
support for a CA or profile.

The [bundled connector](dev/certwright/src/https.rs) accepts DER certificates and a caller-prepared
rustls 0.23 root store. [Loopback tests](dev/certwright/tests/https.rs) check name constraints,
empty input, malformed DER and an unusable prepared key. An unrelated issuer or a mismatched name
produces `TlsCertificate`. [Connection tests](dev/certwright/tests/https/connection.rs) distinguish
this from a resolver's own certificate failure, a dropped handshake and expiry of the connection
deadline. [Registration tests](dev/certwright/tests/https/registration.rs) check that failure on a
nonce leaves the parent unsent. Failure on the registration retains the unresolved pin and prevents
a second registration. The caller chooses and maintains the trust set.
[Rotation tests](dev/certwright/tests/trust_rotation.rs) exercise both input forms.

[TLS policy tests](dev/certwright/tests/https/tls.rs) compare the negotiated version and group to
the independent peer's observation. The default `PreferHybrid` accepts TLS 1.2 and TLS 1.3 with
X25519 alone. `RequireHybrid` accepts only TLS 1.3 with
[X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024#section-7.1). On both incompatible peers
the strict connector opened one connection and wrote no HTTP bytes. This evidence concerns the ACME
transport. It establishes no server support outside the loopback tests and says nothing about the
issued key or certificate format.

[Signed exchange checks](TESTING.md#loopback-https-and-worker-loss) exercise ES256 with both account
key forms, a nested HS256 binding and the exact badNonce replacement over TLS 1.2 and 1.3. The
independent mock checks each signed request before recording an effect. Both peers use AWS-LC for
those exchanges. The [fixed vectors](docs/vectors/README.md) and
[fresh envelope checks](dev/scripts/jws_reference.mjs) use a separate verification path. The
[signing record](docs/verification/phase-3.md#implementation-measurements) identifies the tested
source, toolchains and package contents.

[Transport choice tests](dev/certwright/tests/exchange/either.rs) use a synthetic adapter and the
bundled connector with the same client type. They check preflight, different suspended body types,
refusal evidence and interruption before the body is available. The choice has no fallback.

[Account tests](dev/certwright/tests/accounts.rs) distinguish a verified new external binding from
an existing account. A lookup miss after a lost registration cannot safely authorize another
creation. The [worker tests](dev/certwright/tests/account_recovery.rs) model delayed acceptance and
conflict under a surviving supervisor. The contact profile requires one mailbox per outgoing URI.
Empty-array removal requires prior provider-specific approval.
[The local server](docs/verification/phase-4.md#local-account-interoperation) omitted the empty
contact field. The update stayed unconfirmed and the client did not resubmit it.
[Scripted contact checks](dev/certwright/tests/accounts/contacts.rs) keep the last confirmed list
after a second omission. [Binding checks](dev/certwright/tests/accounts/binding.rs) preserve the
pending enrollment after a generic 403 and a subsequent lookup miss. Neither mail delivery nor
behavior at a public CA is established. [Profile selection](dev/certwright/tests/approval.rs) checks
advertised names and withdrawal locally. [Order tests](dev/certwright/tests/orders/creation.rs)
compare the actual profile echo and requested identifier set. An incorrect profile alone needs
reconciliation. A confirmed set conflict requires quarantine even on HTTP 201.

[Denied certificate routes](dev/certwright/tests/orders/read.rs) preserve terminal evidence while
withholding the download handle.
[Reversed settlements](dev/certwright/tests/order_concurrency/settlement.rs) check that a delayed
ready transaction cannot reopen submission.

On a [ready order](docs/design/07-orders-dns01.md#72-state-transitions) the client can submit a
checked CSR without fetching every listed authorization.
[TLS checks](dev/certwright/tests/orders/dns/eligibility.rs) cover an authorization reused by two
orders, a different unread sibling and refusal at the shared member's exact expiry. A previously
observed failure blocks only orders that require that member.
[Overlapping authorization reads](dev/certwright/tests/order_concurrency/authorization.rs) check
both completion orders, suspension through an independent refresh and withdrawal of a signed
finalization when a shorter deadline arrives. A withdrawal before the debit costs no request. After
the debit, the journal retains the charge and records that no CSR reached the transport.
[Sibling checks](dev/certwright/tests/order_concurrency/sibling.rs) exercise old propagation
approvals while another read is pending and again after both reads finish.

[Diagnostic reads](dev/certwright/tests/orders/dns/inspection.rs) use a current member of an invalid
order. The fixtures distinguish a failed wildcard from a valid sibling, a CAA refusal, expiry and an
unavailable member. A diagnostic read cannot authorize a trigger or finalization. An independent
read on another live order can establish eligibility for a shared valid member.
[Overlapping reads](dev/certwright/tests/parallel_orders/authorization.rs) preserve a late terminal
failure on that member. A late ambiguous or missing DNS-01 choice suspends use until another active
refresh. The application decides which proven failures count against its quota.
[Selection checks](dev/certwright/tests/orders/dns/selection.rs) bind a member's name and retain the
earlier deadline even when the initial active read cannot select a challenge. A denied challenge
route cannot lift a suspension. [Sibling checks](dev/certwright/tests/orders/dns/eligibility.rs)
verify the tighter deadline at admission and dispatch for a separately eligible sibling.
[Shared names](dev/certwright/tests/parallel_orders/membership.rs) are compared with each order's
requested set before approval and at the debit. An incompatible wildcard withdraws only the affected
order's permissions. Direct challenge reads keep the selected member's earlier deadline, including
on the nonce child. [Delayed settlements](dev/certwright/tests/order_concurrency/windows.rs) can
also tighten the journal's deadline after a newer refresh. The tests cover the original request,
nonce HEAD and fallback GET through handoff.
[Clock checks](dev/certwright/tests/orders/dns/handoff.rs) advance UTC independently of the
monotonic timer. An expired member stops the signed read, acknowledgment, finalization or nonce
after debit, including a GET after a completed nonce HEAD. If UTC reaches expiry during local
resolution, the HTTPS adapter stops before TCP. The caller still sees an uncertain outcome for a
mutation already handed to the adapter. A ready response that omits an earlier order expiry
preserves that cutoff on the next authorization read and finalization, even when the authorization
lasts longer. [Nonce admission](dev/certwright/tests/order_concurrency/authorization.rs) also checks
the parent order and member read again before granting a permit. In the isolated journal, a delayed
suspension withdraws a recorded member read through handoff. Earlier sibling approvals remain
unusable after recovery from a suspension or shorter window.

The [isolated issuance harness](dev/scripts/pebble/README.md) verifies real DNS-01 validation for an
ordinary name, a wildcard and the combined set, plus a rejected TXT answer and authorization reuse.
The [order-first case](dev/scripts/pebble/diagnosis.rs) checks which member failed when both were
last observed as pending. Across the successful cases, the harness checks five independently
generated P-256 requests and chains. Ordinary `Formats::PemChain` rejects the
[extra charset sent by this build](docs/design/16-decisions.md#1614-isolating-the-local-certificate-media-exception).
All five successful reads explicitly selected `Formats::LocalPebble`. Do not extrapolate this result
to other issuers or treat the fixture profile as a production media fallback. See
[ordinary issuance](docs/verification/phase-5.md) and
[renewal and recovery](docs/verification/phase-6.md) for the earlier results. The
[current verification record](docs/verification/phase-7.md) covers the source, extracted packages
and [diagnostic worker checks](docs/verification/phase-7.md#worker-loss).

In the final pair the [host](dev/scripts/pebble/proof.py) checks each certificate before the client
records its use. One unsigned ARI request precedes the replacement order. The client matches the
predecessor on creation, reads and finalization. After revocation with reason 4, the management
service reports the original revoked and the replacement still valid. This covers the local issuer's
active account and default profile only.

[Replacement workers](dev/certwright/tests/replacement_recovery.rs) preserve the predecessor across
a lost Location acknowledgment and require a matching echo on an independent read. They distinguish
an acknowledged refusal from an incomplete body or unknown write.

[Worker tests](dev/certwright/tests/restart.rs) compare the packaged application journal with an
independently controlled TLS peer. The supervisor survives worker loss. A
[separate two-worker check](docs/verification/phase-6.md#two-simultaneous-workers) confirms that an
interrupted download retains its charge across journal reopens.
[Root rotation](dev/certwright/tests/trust_rotation.rs) requires the caller to update its generation
and invalidate cached observations, including after a return to the original root set.

The [PKCS #10 consumer](dev/scripts/csr_interop.rs) compares fresh OpenSSL requests for both EC
curves and all three ML-DSA parameter sets. OpenSSL checks the signature. The client checks its
encoding, the identifier set, the original SPKI and the two SHA-256 digests. Neither check
establishes ACME acceptance of a leaf profile or support for ML-DSA account keys.

## Initial restrictions

ES256 is the sole account signing algorithm and HS256 is the sole EAB algorithm. The first leaf
profile permits uncompressed named P-256/P-384 and pre-signed ML-DSA-44/65/87 requests. RSA,
Ed25519, P-521 and compressed EC leaf requests are unsupported. This says nothing about issuer keys
or CA acceptance. The bundled transport requires the server to select HTTP/1.1 via ALPN. Use a fresh
connection for each request. Extra providers, algorithms and formats require their own evidence.

An account lookup requires a
[known dedicated account key](docs/design/05-crypto-jose.md#account-key-preflight). Importing an
existing installation requires trustworthy key history. An imported key without a URL supports
lookup only. A retired issuer needs a
[revocation-only refresh](docs/design/09-renewal-revocation.md#93-revocation). An EAB key identifier
must contain 1–1,024 printable ASCII bytes in this profile. An account update with a missing or
different [contact echo](docs/design/06-directory-accounts.md#contact-update-results) remains
unconfirmed.

The [nonce profile](docs/design/05-crypto-jose.md#52-replay-protection) requires unpadded base64url
that decodes to nonempty octets and round-trips exactly. Values with nonzero unused bits or length
one modulo four cannot be used. Test each CA, including replacement nonces on badNonce. DNS-01
challenge tokens use a separate literal alphabet rule.

[ARI derivation](docs/design/09-renewal-revocation.md#91-renewal-information) limits serial INTEGER
content to 20 octets, including any leading zero. For example, a private issuer using all 160 random
bits with the high bit set would require 21 DER content octets. This profile rejects that serial
under the [RFC 5280 issuer requirement](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2). The
[issuer syntax checks](dev/certwright/tests/ari_identifier/issuer.rs) cover all nine name forms,
even when the key identifier is absent. EDI and X.400 checks cover structure and field bounds. The
caller verifies issuer identity and the meaning of open values.

A [CSR](docs/design/07-orders-dns01.md#74-finalization) can identify every ordered name through DNS
common names, DNS SANs or both. Other subject metadata does not change this comparison. The local
profile rejects non-DNS alternative names. A CA can apply stricter subject and SAN policy. For a
flexible MTC collection,
[preserve each actual format](docs/design/10-recovery.md#completed-downloads) and its original
representation. [Two test stores](dev/certwright/tests/mtc_recovery/stores.rs) exercise interrupted
publication and [a fresh client](dev/certwright/tests/orders/mtc/restart.rs) recovers the original
grant and timer. No production store is bundled.

[Profile names](docs/design/06-directory-accounts.md#61-discovery) are limited to 1–256 decoded
UTF-8 bytes throughout discovery, ordering and recovery. This local limit is independent of the
description length. Reject larger names without truncation.

[Ordinary PEM](docs/design/08-certificates.md#81-primary-candidate) accepts adjacent certificate
blocks and, as a compatibility exception, one empty line between them. Extended PEM permits no blank
separators.

Account and authorization deactivation, account rollover, preauthorization and explicit order
validity requests are outside this profile. See
[scope](docs/design/README.md#1-scope-and-ownership). The
[single-use connector design](docs/design/16-decisions.md#163-http-connector) accepts Hyper's
normalized chunked framing. It cannot certify raw Content-Length absence.

[Boulder documents missing account order listings](https://github.com/letsencrypt/boulder/blob/v0.20261214.0/docs/acme-divergences.md#section-712).
The design treats discovery as unavailable and preserves reads of known orders. A
[Boulder reuse path](https://github.com/letsencrypt/boulder/blob/v0.20261214.0/ra/ra.go#L2277-L2304)
can return a pending order. Never infer a replacement from matching names. Verify the exact replaces
echo before continuing.

[Issuing-account revocation](docs/design/16-decisions.md#1623-issuing-account-revocation) requires a
complete HTTP 200 response with an empty body to confirm success. A nonempty 200 leaves the effect
unknown. The distinct `AlreadyRevoked` result requires a complete HTTP 400 with the matching
top-level problem and acknowledged rejection and settlement. A
[well-formed HTTP 409 problem](dev/certwright/tests/revocation/outcomes.rs) with the same type
remains an ACME failure. Record actual behavior per build.

The [mock tests](dev/mock/tests/transport.rs) use ephemeral test roots and independent request
decoding. They cover TLS versions, request matching, raw response faults and process interruption.
The [client tests](dev/certwright/tests/https.rs) use real loopback sockets on both TLS versions.
They verify refusal before resolution, exact request bytes, cancellation, input limits and holds
across response loss. A [process test](dev/certwright/tests/recovery.rs) checks committed reads
across abrupt exit. The mock implements no account, order or certificate authorization logic.

### TLS checks without HTTP

The optional [connection check](dev/certwright/README.md#check-a-route-without-sending-http) uses
the selected built-in HTTPS connector, including through nested `EitherTransport` choices. The
[loopback cases](dev/certwright/tests/https/probe.rs) cover both policies, a separate ARI origin,
address restrictions, certificate verification and ALPN. On the
[tested revision](docs/verification/0.2.0-tls.md#observable-behavior), both IPv4 and IPv6 literals
skipped DNS and SNI. The [observer checks](dev/certwright/tests/https/probe_journal.rs) cover the
separate method, zero body grant, existing holds and unconfirmed settlement. Custom adapters return
`Unsupported` before allocation. Applications that enable the check must handle `Method::TlsProbe`
and `Stage::TlsProbe` in the journal. Ordinary ACME calls never trigger it.

### HTTP write evidence

The
[bundled connector](dev/certwright/README.md#distinguish-an-early-connection-failure-from-a-missing-response)
can rule out an HTTP write even after transport handoff. This applies to the direct connector and to
its selection through `EitherTransport`. A custom transport retains the conservative result. Store
the settlement's lost-hold decision before relying on it across restarts. Earlier ambiguous records
retain their original recovery requirements. See the
[decision](docs/design/16-decisions.md#1634-http-write-evidence-and-missing-holds).

## Dependency license checks

The [shared license policy](docs/design/13-features-dependencies.md#133-dependency-policy) passed
with the checked-in and freshly resolved offline dependency graphs for both workspaces on Rust
1.99.0 and 1.101.0. Both compilers chose the same fresh versions. Those versions differ from the
pins in the repository. The
[candidate inventory](docs/verification/0.2.0-candidate.md#dependency-checks) records the changes
and the additional `windows-link` version.

The [phase 6 experiment](docs/verification/phase-6.md#dependencies) recorded a Zlib rejection under
the previous policy. Repeating the [optional JSON check](TESTING.md#dependency-license-checks) with
the same four additional packages confirmed that cargo-deny 0.20.2 accepted `foldhash 0.2.0` under
`Zlib`. The original follow-up ran 812 tests on each compiler. The
[phase 7 repeat](docs/verification/phase-7.md#dependencies) passed the expanded set of 915 tests on
each compiler. The [0.2.0 release](docs/verification/0.2.0.md#build-and-installation) passed 1,015
cases on each compiler, including the MTC workflows, HTTP write evidence and TLS-only checks. The
client and mock do not enable `serde_json/preserve_order` themselves.

## Provider evidence

Record one row per environment, build, feature set, profile, algorithm and dialect. Move from
untested to fixture-tested only when the client passes independent vectors. Mark verified only for a
named environment with a reproducible [record](docs/verification/README.md).

| Environment             | Intended check                                   | Known difference or gap                                                                                                                                                                                                       | Status         |
| ----------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| Boulder v0.20261214.0   | Account recovery and replacement                 | Source review only. Missing listings and pending order reuse require distinct recovery tests.                                                                                                                                 | Untested       |
| Local Pebble v2.10.3    | ES256 accounts, no EAB                           | [Registration, lookup, restore, contact changes](docs/verification/phase-4.md#local-account-interoperation). No order profile requested.                                                                                      | Fixture-tested |
| Local Pebble v2.10.3    | ES256 accounts, HS256 EAB required               | [Creation, credential reflection and refresh](docs/verification/phase-4.md#local-account-interoperation). No order profile requested.                                                                                         | Fixture-tested |
| Local Pebble v2.10.3    | Default profile, ES256, P-256 CSR                | [Ordinary and combined DNS-01](dev/scripts/pebble/main.rs), strict media rejection, explicit fixture read, wrong-answer control, [invalid order diagnosis](docs/verification/phase-7.md#local-issuance-and-renewal) and reuse | Fixture-tested |
| Local Pebble v2.10.3    | Short-lived profile, ES256, HS256 EAB, P-256 CSR | [Wildcard issuance and independent verification](dev/scripts/pebble/proof.py)                                                                                                                                                 | Fixture-tested |
| Local Pebble v2.10.3    | Default profile, ES256, P-256 replacement        | [Unsigned ARI, explicit replacement and revocation of the original](dev/scripts/pebble/README.md#renew-and-revoke-the-original)                                                                                               | Fixture-tested |
| Let's Encrypt staging   | Classic issuance only                            | Treat staging as a live CA. Each run requires [explicit authorization and an isolated plan](live/README.md).                                                                                                                  | Untested       |
| Offline two-path lab    | MTC 09 common subset and TAI 08                  | [One issuance per pair](docs/verification/phase-9.md), standalone and landmark proofs, signed checkpoint, explicit test trust, independent TLS selection.                                                                     | Fixture-tested |
| Independent two-path CA | MTC 09 and TAI 08                                | Require [both representations](docs/design/15-testing.md#153-environment-gates), a pinned server, independent verifier, log and authenticated trust data.                                                                     | Untested       |

For MTC 09,
[compare the authenticated CA and log entry](docs/design/11-mtc.md#issuance-identity-and-path-selection)
across representations. Path-specific trust anchor IDs may differ. ARI is unavailable pending
evidence of the RFC identifier and provider acceptance. Revocation of either representation remains
unqualified. Preserve the primary DER. Record accepted DER, coverage, fixture provenance and known
differences before enabling either operation.

See the [build matrix](docs/design/13-features-dependencies.md),
[limits](docs/design/04-transport.md), [reference vectors](docs/vectors/README.md) and
[draft upgrade policy](docs/design/11-mtc.md).
