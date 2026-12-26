# Isolated DNS-01 issuance, renewal and revocation

This opt-in test uses [Pebble v2.10.3](https://github.com/letsencrypt/pebble/tree/v2.10.3), the
public client with `https` and fresh synthetic identities. It needs no public account, DNS provider,
resolver configuration or network route. The runner accepts a local Unix Docker socket, immutable
image IDs and preloaded dependencies. It cannot select another ACME service.

## Local inputs

Use Python 3.12 or later, Git, OpenSSL 3 with a working `/dev/stdin`, a local Docker Engine
supporting platform-specific image inspection and about 10 GiB of container memory. The tested host
ran Linux/amd64 clients under emulation with native Linux/arm64 peers. Check local image
availability before running. The driver never pulls an image.

| Input                                 | Tested identity                                                                                                   |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Pebble                                | `ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef`              |
| DNS peer                              | `ghcr.io/letsencrypt/pebble-challtestsrv@sha256:0152c8cb506e2ecba2900ed47d23932e27e3e6575a7d2c8ef93c7719ee3dea4c` |
| Source for both peers                 | `5caaab384f267491d407b1ecaf2286cb69078fc4`                                                                        |
| Client base for a mounted tool bundle | `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`                          |

Prepare one of the following offline build environments.

- Supply the exact local image ID of a trusted Linux/amd64 client with Bash, coreutils, cmp, tar,
  gzip, the selected Rust and Cargo, a C/C++ toolchain, CMake, Make and Perl. Install the tools on
  the [host script](host.sh) search path for uid 65534. No interactive rustup installation, writable
  home or credentials are inherited.
- With the pinned Debian base, supply a trusted gzip tar archive and its independently verified
  SHA-256. It expands under `/work` with relocatable toolchains under `tools/<version>/bin` and
  build tools under `tools/bin`. The [host script](host.sh) also accepts the Debian tool paths under
  `tools/cc/`. The archive is local provisioning material and stays out of Git.

Run from [dev](../../Cargo.toml). The first command uses your own preloaded client. The second runs
both compilers in fresh environments with the bundle.

```sh
python3 -I -B scripts/pebble/run.py --rust 1.101.0 --client-image "$LOCAL_IMAGE_ID"
python3 -I -B scripts/pebble/run.py --tools "$TOOL_ARCHIVE" --tools-sha256 "$EXPECTED_SHA256"
```

Choose a local commit with `--revision`. The default is `HEAD`. Run that commit's driver. Supply
`--socket` for a different local socket or repeat `--registry` for additional local Cargo registry
directories containing `cache/` and `index/`. Without this option the driver uses
`~/.cargo/registry`. Populate it with the complete [workspace lockfile](../../Cargo.lock) before
disconnecting. [Input preparation](inputs.py) checks the source against Git blobs and verifies the
public package archives and sparse entries against the lock. Cargo runs frozen. The temporary test
copy uses the same workspace manifests, lints and dev-dependencies.

## What must pass

Each client starts with an empty resolver file, only loopback, no default route and no published
ports. The [driver](run.py) starts a DNS-only fixture and three strict servers inside that same
network namespace. The [fixture client](fixture.rs) pins the test HTTPS root and reads the issuing
root from the separate
[management listener](https://github.com/letsencrypt/pebble/blob/v2.10.3/README.md#management-interface).
The normal system trust store is unchanged.

- The [connector wrapper](wire.rs) forwards the chosen TLS policy. The ordinary, combined, failure,
  reuse and renewal cases require TLS 1.3 with X25519MLKEM768. The short-lived EAB case uses the
  compatible default. Check the actual version and group in every
  [receipt and attempt](receipts.rs), including nonce acquisition and the unsigned ARI request. An
  incompatible handshake ends the test without changing policy.
- [Ordinary and combined](main.rs) orders use the default profile. A wildcard-only order requires
  EAB and selects the short-lived profile. The final pair shares a valid authorization and uses
  distinct leaf keys under the same account. The [local settings](../../../docs/vectors/pebble.json)
  disable random nonce rejection.
  [Validation delay](https://github.com/letsencrypt/pebble/blob/v2.10.3/README.md#testing-at-full-speed)
  is disabled. Validation stays enabled.
- [TXT publication](dns.rs) checks the complete answer over UDP before approval. The apex and
  wildcard coexist at one owner. Count new issuer lookups in the
  [request history](https://github.com/letsencrypt/pebble/blob/v2.10.3/cmd/pebble-challtestsrv/README.md#request-history)
  with no intervening client queries. Verify removal after all siblings finish. In a separate
  negative case replace the checked answer before acknowledgment and require an invalid
  authorization and order with no CSR submission.
- [Order-first diagnosis](diagnosis.rs) starts with two pending names. Change the TXT answer and
  acknowledge only the wildcard. Read the order until invalid before refreshing either member.
  Pebble
  [rejects the order when one authorization fails](https://github.com/letsencrypt/pebble/blob/v2.10.3/core/types.go#L59-L68)
  and
  [reports a TXT mismatch as unauthorized](https://github.com/letsencrypt/pebble/blob/v2.10.3/va/va.go#L309-L342).
  Check both members by URL and repeat the failed read. Require three distinct debits, one pending
  sibling and one distinct failed name. No extra acknowledgment or CSR may follow.
- [Wire checks](wire.rs) compare the actual request envelope, target and payload with independent
  expectations. Pair each account signature with exactly one POST using a digest of the signing
  input. Match each [receipt](receipts.rs) to its handoff, including the nonce child when present.
  Reconcile attempts by purpose. Explicit caller polls can vary in number. The fixture's
  parameterized Content-Type must fail the strict ordinary profile before a separate
  [fixture-only read](../../../docs/design/08-certificates.md#81-primary-candidate) succeeds.
- [OpenSSL checks](proof.py) independently verify five CSR signatures, leaf public keys, exact SAN
  sets, ordered DER bytes, TLS server purpose, validity and chains against the appropriate
  management roots. After the five checks pass, require specific failures with a different leaf key
  for the same DNS name, an incomplete SAN expectation, reversed DER blocks and a root from another
  local issuer. Approval of a local fixture does not establish public trust or application policy.

## Renew and revoke the original

The [client](history.rs) pauses after each download in the final pair. The host checks the original
PEM, ordered DER, reserved key, exact names and issuing path with OpenSSL before releasing each
decision. The decision binds the case and digests of the original leaf, chain and management root.
The client checks the issuing account and the management service's copy of that leaf before
recording history. Only public certificates and verification data cross this boundary. The account
signer stays in memory. A missing decision stops the run.

1. For case 5, derive the [RFC 9773 §4.1](https://www.rfc-editor.org/rfc/rfc9773#section-4.1)
   identifier independently on the host. Require one unsigned GET to the advertised base plus a
   literal slash and that identifier. Check the
   [default window](https://github.com/letsencrypt/pebble/blob/v2.10.3/core/types.go#L237-L268) and
   [six-hour polling advice](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L1775-L1815).
   The test explicitly chooses early replacement. It never schedules another poll.
2. Case 6 requests [replacement](https://www.rfc-editor.org/rfc/rfc9773#section-5) with that exact
   identifier. Check the signed request and require the client's validated echo on creation, each
   order read and finalization. A missing echo must stop progress. Commit replacement and withdraw
   the original approval only after independent verification of the second issue.
3. Use the narrowed issuing account for one
   [RFC 8555 §7.6](https://www.rfc-editor.org/rfc/rfc8555#section-7.6) POST with the exact original
   DER and [superseded reason 4](https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1). Require a
   settled empty HTTP 200 and a separate
   [management status check](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L433-L479).
   The original must change from valid to revoked with that reason. Its replacement must stay valid.

Pebble
[uses the serial's numeric value](https://github.com/letsencrypt/pebble/blob/v2.10.3/core/types.go#L207-L219)
for lookup. Server acceptance alone cannot demonstrate preservation of a required leading sign
octet. The host restores it when constructing the expected identifier. The
[issuing-account check](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L2721-L2754)
and local status observations provide no evidence about other signers, CRLs or OCSP.

The pinned [nonce handler](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L600-L626)
uses the
[shared cache policy](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L2608-L2610). It
omits the `no-store` directive required by
[RFC 8555 §7.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.2). The
[client policy](../../../docs/design/05-crypto-jose.md#52-replay-protection) records this diagnostic
and still requires a usable nonce. The fixture never caches HTTP responses.

The driver prints aggregate counters and keeps generated keys out of Git. Each disposable container
has a unique `certwright.fixture` label. The driver checks removal after normal completion and on
handled failures. A timed-out create can still finish inside the daemon. The driver waits up to 60
additional seconds for that label and preserves the original timeout. It never repeats creation.
Removal requires one full container ID. Multiple matches stop cleanup before any removal. If lookup,
removal or final confirmation fails, the diagnostic identifies the step and the original label. When
several cleanups fail, the driver lists each unconfirmed fixture as it closes the peers and host.
Check each label before any manual cleanup. A daemon or machine failure can interrupt this process.
No test root, DNS record or key should be installed on the host.
