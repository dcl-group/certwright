# 9. Renewal and revocation

## 9.1 Renewal information

Derive the [RFC 9773 §4.1](https://www.rfc-editor.org/rfc/rfc9773#section-4.1) identifier from the
issued leaf certificate DER. Encode the Authority Key Identifier extension's keyIdentifier octets
and the serial INTEGER content octets separately as unpadded base64url. Join with a period. Retain
the required leading sign octet. Require an exactly consumed certificate, one AKI extension at most
and one keyIdentifier at most. A present keyIdentifier must contain 1–64 octets (local bound).
Reject duplicate extensions, zero, negative, nonminimal, truncated or overlong serials. For this
derivation require a positive serial with at most 20 content octets including any sign octet,
following the [RFC 5280 issuer profile](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2). A
missing AKI or a well-formed AKI without keyIdentifier yields `Ok(None)` from
`AriIdentifier::from_leaf_der`. This pure constructor accepts at most 1 MiB and returns a typed
local error for oversized or malformed input. Apply any smaller caller limit before invoking it. An
absent identifier or endpoint makes renewal information unavailable without a GET. Deriving an ID
alone cannot establish predecessor eligibility or authorize a request. See the
[published example](../vectors/README.md).

The [issuer and its serial](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1) must occur
together. Check each [issuer name](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6) even when
the key is absent. Require complete, minimal object identifiers and exactly one explicit value in
each `otherName`. Check the EDI party and the
[X.400 fields and collection bounds](https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1). The
reader checks the DER structure of open values. It cannot infer their type-specific meaning or
authenticate an issuer. A certificate envelope error can precede the AKI check, including for an
invalid universal object identifier inside the extension. Neither kind of error supplies a renewal
identifier.

Bind the identifier to the predecessor's expiry and the caller's current replacement state. The
scheduler must stop checks at expiry or replacement and recheck eligibility at dispatch. Reject
renewalInfo bases containing queries or fragments. Append a literal slash and the ID under §4.1,
preserving the original base. An existing trailing slash therefore yields two slashes. Never
collapse them, infer another endpoint on failure or follow redirects. Recheck the expanded URL
length and policy. Use an unauthenticated HTTPS GET with its own admission. Send no JWS, account
credentials or nonce. Never follow the explanation URL. Validate it as an inert display reference.

Use `Predecessor::from_trusted` with the original authenticated classic issuance, leaf bytes,
verified DNS set and certificate expiration. Check the original DER digest and compare the
certificate's [notAfter](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5) with the supplied
UTC instant before interpreting the AKI. Retain the identity for historical order reads. Call
`approve` only after confirming the current inventory still permits renewal. Share the same identity
across tasks. The caller commits replacement and calls `withdraw` on that identity. All its copies
observe withdrawal. After a restart independently authenticate the current inventory before issuing
a new approval. Neither serialized bytes nor a matching identifier prove that polling remains
authorized.

The [observer](04-transport.md#41-one-permit-one-exchange) uses `Plan::predecessor` to check the
same decision at admission and dispatch. A nonce child retains the original cutoff and follows the
parent's current authorization without exposing its certificate. The client also checks local
withdrawal on the transport path. An unsigned GET carries `Accept: application/json` under
[RFC 9773 §4.1](https://www.rfc-editor.org/rfc/rfc9773#section-4.1) and cannot supply the next
signed exchange with a nonce. An absent endpoint reports `Unsupported` before allocation.

After releasing the slot, sample cancellation and the operation deadline before checking the
predecessor and the retained endpoint guard again. The predecessor can expire or lose approval
during settlement, a queued waiter's wakeup or a cancellation callback, even when the signal returns
false. Withhold the window, preserve the original evidence and leave the acknowledged charge in
place. A [TLS-only check](04-transport.md#tls-only-checks) uses the same query-free base rule but
requests no certificate information.

Require HTTP 200 with a JSON object and an ordered RFC 3339 window with start strictly before end.
Missing or invalid window data is a failed response. Return a valid window as
`Ok(Observed<RenewalInfo>)` even with missing or unusable Retry-After. Expose Valid, Missing,
Invalid, Ambiguous or Overflow advice separately. The window remains actionable. Unusable polling
advice is a long-term polling error per
[RFC 9773 §4.3.3](https://www.rfc-editor.org/rfc/rfc9773#section-4.3.3). The application chooses a
randomized renewal instant under [§4.2](https://www.rfc-editor.org/rfc/rfc9773#section-4.2). If that
instant has passed, renewal is due now subject to current holds and error backoff. The caller bounds
polling intervals, backs off transient failures and applies a long-term polling error interval (six
hours by default under [§4.3](https://www.rfc-editor.org/rfc/rfc9773#section-4.3)). The library
returns the window and advice immediately. A successful interval never creates a provider-wide hold.

## 9.2 Replacing a predecessor

Include `replaces` only on explicit request with advertised ARI and an eligible predecessor. Require
the same provider and account and at least one identical canonical identifier including its wildcard
marker. A wildcard and a covered host do not count as a shared identifier. Revalidate eligibility
before admission is consumed. Never infer quota exemptions. Check the echo on creation and every
read under [§5](https://www.rfc-editor.org/rfc/rfc9773#section-5). Missing or inconsistent echoes on
success require reconciliation. A 409 `alreadyReplaced` and a `malformed` problem are distinct
rejections. Neither authorizes automatic removal of the hint. The caller may budget a separate new
order after definitive rejection.

Use `OrderInput::replacing` to select the predecessor. Require the directory observation that
advertised ARI on the creation and any auxiliary exchanges. An authenticated original `OrderIntent`
records the historical predecessor independently of its current approval. On restoration use
`with_replacement` with the original certificate binding and compare the canonical v1 field. Require
the exact echo also on a response to finalization. A missing or changed echo is provisional unless a
separate confirmed resource conflict requires quarantine.

On an explicit replacement request recognize only a complete top-level 409 `alreadyReplaced` or a
400 `malformed` with matching optional status for these two refusal categories. A `malformed`
response does not establish which request field the issuer rejected. See
[the decision](16-decisions.md#1622-predecessor-history-and-renewal-approval).

## 9.3 Revocation

Require a caller-authenticated issuance record binding the provider generation, directory, account
URL and key fingerprint, issuance identity, dialect and approved DER digest. Check it against the
selected bytes and signer before nonce acquisition or signing. Name overlap or authorization for all
names cannot establish the original issuing account. Reject any mismatch or missing evidence even if
the CA would accept a different authorized signer.

Use [RFC 8555 §7.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.6) with the issuing account and
exact selected certificate DER encoded in unpadded base64url. Preserve original primary DER
regardless of the preferred deployment path. For an active confirmed account, narrow the binding
with `Confirmed::as_revocation_only()`. Retirement invalidates that view. Reject ordinary
`read_account` on a retired role with KeyConflict before traffic.

For a locally retired issuer, require explicit caller authorization and a trusted issuance record
before `read_account_for_revocation`. Check the known account URL, claim, generation, fingerprint
and issuance before admitting that POST-as-GET. Expose a distinct refresh purpose to the observer.
Only a complete matching, CA-valid account yields `RevocationOnly`, bound to that retirement state
and issuance. It grants no order, challenge, contact or registration authority. Only `revoke`
accepts this account state. Its unconfirmed view can be used for another authorized refresh. At
revocation recheck the role, access purpose, issuance, exact DER and current approval before signing
and again at dispatch. No refresh or narrowed handle can replace these checks.

CA deactivation blocks this route under
[§7.3.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.6). Before deactivation the caller needs
a separate revocation plan. Never fall back to a leaf signer or another account.

Omit the reason unless explicitly selected. Validate against
[RFC 5280 §5.3.1](https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1). Exclude unused 7 and
removeFromCRL 8. The caller restricts this set to reasons meaningful for its leaf and CA. The client
cannot infer that policy from the directory. Expose remote badRevocationReason without changing the
reason. An empty HTTP 200 and a definitive alreadyRevoked problem give distinct terminal outcomes.
Initially recognize the exact top-level alreadyRevoked type on HTTP 400 as in the RFC example. Other
statuses, including 409, remain typed failures with the original problem until qualified. The 400
restriction and the empty success body are
[local policies](16-decisions.md#1623-issuing-account-revocation). A lost reply remains uncertain.
The application independently decides whether to remove a local installation.

Use `IssuanceRecord::from_trusted_classic` only with the separately authenticated account, issuance
and original leaf digest. An observer must opt in with `supports_revocation` and implement
`check_revocation`. Recheck `Plan::revocation` in the same transaction that records dispatch.
Include the account URL and fingerprint, generation, retirement state, exact target, purpose,
reason, issuance and digest. Keep unresolved writes blocked across operation IDs. A nonce child
carries the signed parent's intent for these checks and consumes its own HTTP credit.
