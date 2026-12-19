# Phase 4 verification

## Scope

The client implements account lookup, registration, authenticated refresh, contact changes and the
account root of the provisional v1 format. These
[public operations](../../dev/certwright/src/account/operations.rs) share the
[signed executor](phase-3.md#replay-and-admission) and [transport](phase-2.md#single-use-https). The
public API remains provisional. The full source, consumer and independent review checks for the
integrated revision are in progress.

## Account checks

The [account suite](../../dev/certwright/tests/accounts.rs) uses an independent scripted HTTPS peer.
It checks signed JWK and KID requests, exact URL spellings, empty read payloads, current consent and
nested external binding on TLS 1.2 and 1.3. The application commits the account URL to the inventory
in a distinct step. A 200 on registration gives no proof of association.
[Contact tests](../../dev/certwright/tests/accounts/contacts.rs) distinguish a missing echo, an
empty list and exact multiplicities. They compare the effect in the returned evidence with the one
committed by the observer.

[Directory decisions](../../dev/certwright/tests/approval.rs) bind a selected profile and reviewed
terms to one observation. The
[controlled signer](../../dev/certwright/src/exchange/tests/signing/consent.rs) also permits a
policy change during signing, dispatch or retry. A separate
[loopback check](../../dev/certwright/tests/support/signed_peer.rs) uses a simulated durable
observer. It requires one exact external binding across five rejected signatures and an accepted
sixth POST. A separate continuation checks the subsequent KID partition and a pin-free contact
update after a single nonce rejection. The peer accepts exactly one change. The
[lookup and read sequence](../../dev/certwright/tests/support/account_retry.rs) rejects each initial
read once. The JWK lookup reuses the fresh registration response nonce and proves no association.
The KID read uses a separate pool, signs an empty payload and preserves the original proof. The
verifier parses independently. Both sides use AWS-LC for those exchanges. See
[the commands](../../TESTING.md#loopback-https-and-worker-loss).

## Worker loss

The [recovery consumer](../../dev/certwright/tests/account_recovery.rs) keeps the synthetic account
key, inventory, journal and independent peer alive in a supervisor while workers terminate. The
delayed-acceptance case models one verified submission waiting in a queue. An intervening negative
lookup cannot authorize replay. A later hit must match the original location when known. An
unconfirmed contact update permits a separate authenticated read. The peer also accepts an update
and withholds its reply until the worker dies. The supervisor denies work during a synthetic
60-second recovery hold. At expiry, only the separately approved reconciliation can read the
account. Reusing the original operation or choosing another ID cannot repeat the change. A separate
worker inherits quarantine on conflicting account locations.

The [record tests](../../dev/certwright/tests/resume.rs) check exact URL, UTC, inventory and
revision binding against independent caller inputs. Neither a saved status nor a retained Location
authorizes a new mutation. The [offline example](../../dev/certwright/examples/account/main.rs)
exercises the caller's choices inside one process.

## Limits

The peer uses synthetic effects. The supervisor survives worker exit. Neither proves durable
storage, rollback resistance, distributed coordination or provider interoperability. Profile echoes
require order tests. Certificate issuance, ARI, revocation, public CA behavior and release
qualification remain open.
