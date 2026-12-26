# Offline parser fuzzing

This unpublished workspace has its own lockfile and shares the
[dependency license policy](../../docs/design/13-features-dependencies.md#133-dependency-policy)
with the client and mock. The [NCSA exception](deny.toml) applies only to the pinned fuzz engine.
The harness enables `mtc` by default and forwards it to the client. The published crates keep their
own feature defaults. Use `--no-default-features` on the harness to replay the conventional cases
alone. No test starts a socket, resolves a name or loads credentials.

The [harness](src/lib.rs) also compiles the client's
[protocol module](../certwright/src/protocol.rs) and
[decoded field checks](../certwright/src/transport/fields.rs) and
[renewal body parser](../certwright/src/ari/renewal.rs) by path. This lets the harness vary the
response context without exposing a request constructor or a client feature. Keep the four parser
dependencies aligned with the [workspace](../Cargo.toml). The ordinary Rust tests exercise the same
input handlers as libFuzzer and also run the included modules' own tests. The path target uses the
public client's recovery types.

Use Python 3.12 or newer, cargo-deny 0.20.2, cargo-fuzz 0.13.2, Clang and a nightly Rust toolchain
that supports AddressSanitizer. From [dev](../Cargo.toml), install and fetch dependencies once.

```sh
rustup toolchain install nightly-2026-12-17 --profile minimal
cargo +1.101.0 install cargo-fuzz --version 0.13.2 --locked
cargo +1.99.0 fetch --manifest-path fuzz/Cargo.toml --locked
(cd fuzz && cargo +1.99.0 deny --locked check)
```

Run the following offline. The runner checks the locked graph, builds instrumented binaries and
fails if the lockfile changes. It exercises all 14 targets by default. Use `--target properties` or
`--target extended` to select one new representation target. The minimum run is 60 seconds per
target. Use `--seconds 1800` for each pre-release campaign.

```sh
cargo +1.101.0 fmt --manifest-path fuzz/Cargo.toml --all --check
cargo +1.101.0 clippy --manifest-path fuzz/Cargo.toml --all-targets --frozen -- -D warnings
cargo +1.99.0 test --manifest-path fuzz/Cargo.toml --lib --frozen -- --test-threads=1
cargo +1.99.0 test --manifest-path fuzz/Cargo.toml --no-default-features --lib --frozen -- --test-threads=1
cargo +1.101.0 test --manifest-path fuzz/Cargo.toml --lib --frozen -- --test-threads=1
python3 -B fuzz/run.py --toolchain nightly-2026-12-17
```

## What the inputs mean

- [`csr`](src/csr.rs) checks one PKCS #10 DER input for the public P-384 key and DNS set in
  [the signed flow](../../docs/vectors/flow.json). Every input also selects a generated request with
  the same SANs in one of two orders. The extra extension contains a DER object identifier. Vary its
  first subidentifier independently of the DNS set. Compare the exact DER, SPKI, requested names and
  both digest inputs. The provider returns distinct sentinel digests. The generated cases check
  syntax only. They neither sign nor verify requests. The harness accepts inputs through 524,289
  bytes to test the first byte over the client limit.
- [`account`](src/account.rs) treats the input as a NUL-separated contact list, a v1 record under
  synthetic trusted coordinates and an HTTP 200 account body. It checks exact strings, multiplicity,
  canonical re-encoding, revision binding and preservation of UTC. Each input also generates a valid
  record with a fixed-day time calculation and an HTTP 201 example. Both response bodies go through
  `Client::register_account` with an [in-memory peer](src/account/wire.rs), fresh inventory, a fixed
  caller contact and inert signer and provider. The checks cover status, caller requirements for
  external association, listing availability, omitted versus empty contacts, observed order and
  duplicates, account binding and the complete v1 projection. The inventory stays pending. The 8 MiB
  allocation check includes both registration workflows. Only accepted input bodies get a separate
  JSON tree after measurement. Both sides use Serde, so the tree alone cannot detect duplicate
  names. The oracle shares URI syntax checks and the client's general URL parser. The profile lowers
  both body and record limits to 64 KiB. The public integration suite covers the full 1 MiB record
  ceiling.
- [`order`](src/issuance/order.rs) sends the input separately as an order creation response and an
  [authorization](src/issuance/order/authorization.rs) on known pending and invalid orders. Each
  script starts with a fresh, explicitly confirmed synthetic account. Compare accepted fields with a
  separate Serde value tree, including exact URL spellings, the apex and wildcard set, status,
  challenge order and eligibility for local DNS-01 material. Compare the token-free facts retained
  when the choice is missing or ambiguous or routing denies a selected challenge. On an invalid
  order check the signed empty payload, exact member after reordering, reported problem categories
  and absence of any DNS digest input. Direct byte tests cover escaped duplicate names that the tree
  cannot distinguish. A generated sequence varies the order status, profile and URL echoes,
  challenge status and position, wildcard flag, expiry and literal token. Check original creation
  and later observation IDs, quarantine, ready and certificate handles and the exact digest input
  for [literal tokens](../../docs/vectors/tokens.json). Distinct sentinel digests distinguish the
  public JWK from the SPKI. The script never publishes DNS or acknowledges a challenge.
- [`replacement`](src/issuance/replacement.rs) supplies the input as a replacement order creation
  response and as each [v1 order record](src/issuance/replacement/records.rs). The caller supplies
  the synthetic issuer account, prior leaf, original attempt, Location and record versions
  separately. Compare the protected target and actual
  [replacement payload](https://www.rfc-editor.org/rfc/rfc9773#section-5), exact echo, creation
  outcome and reconciliation or quarantine decision. Each input must also produce a successful
  replacement, round-trip both record kinds and allow an explicit order read after local withdrawal
  of the predecessor. Only the generated complete record reaches that read. Selected cases add a
  missing or changed echo or a conflicting authorization URL. Check exact history, DNS sets,
  timestamps and canonical re-encoding. An ordinary intent must reject either replacement record. No
  script authenticates storage, polls ARI or repeats a creation.
- [`chain`](src/issuance/chain.rs) reconciles a valid order before passing the input to
  `Client::download` as an ordinary PEM response. Inputs starting with the DER SEQUENCE tag through
  48,000 bytes also get a strict PEM wrapper. Compare accepted PEM and the digest input byte for
  byte and independently re-encode every returned DER block in order. Each input must also produce
  an accepted two-block chain with varied line endings, separator and opaque signature bytes. The
  script selects two
  [ordinary alternate visits](../../docs/design/08-certificates.md#82-link-traversal) under the same
  grant. Check the exact signed targets, empty payloads, advertising and fetch attempts, cycle
  exclusion and shared destination. Require acceptance of the original leaf with a different
  intermediate. For the other visit, change one signature octet or supply the raw body again and
  compare the first DER block with the primary. Keep previous results on failure. The runner also
  wraps the public leaf and issuer from [the signed flow](../../docs/vectors/flow.json). No
  certificate, signature or trust path is verified.
- [`properties`](src/properties.rs) supplies raw binary lists to `CertificateProperties::parse` and
  frames up to 255 input bytes as one group pattern. For every accepted list, independently
  re-encode the ID components, inclusive bounds, infinity markers and opaque entries in type order.
  Compare the complete result with the original input. Require a generated list with a wide bound,
  reserved type 2 and an empty unknown entry to succeed, then reject a nonminimal ID. The
  [replay tests](src/properties/tests.rs) cover all
  [property vectors](../../docs/vectors/properties.json), 256-entry and 256-pattern ceilings and the
  65,537-byte maximum including the length. The campaign allows one extra byte to exercise
  rejection.
- [`extended`](src/issuance/extended.rs) selects a synthetic profile and a matching
  `Formats::MtcStrict` capability. It supplies raw PEM through `Client::download` and wraps inputs
  through 47,000 bytes as the leading binary list before a synthetic leaf. Compare the wrapped
  result with the direct parser, which shares the client's property reader. Independently rebuild
  the property and certificate blocks without gaps, check the exact response, digest input and
  recorded evidence, and require a generated two-certificate chain to succeed. Reject a missing,
  misplaced or repeated list, a blank line or a missing final line ending. The
  [replay tests](src/issuance/extended/tests.rs) include the extended
  [HTTP cases](../../docs/vectors/http.json) and the original flow certificates. These are
  [syntax and delivery checks](../../docs/design/11-mtc.md#113-property-decoding). They establish no
  trust or proof validity.
- [`path`](src/issuance/path.rs) supplies each input to `PathRecord::decode` and
  `CollectionRecord::decode_with_paths` under the same
  [ordinary v1 history](src/issuance/path/history.rs). The caller supplies the pinned certificate,
  grants, links, attempts, ledger and immutable bodies separately. The primary advertises a
  completed alternate. The alternate advertises an unfetched destination differing only in percent
  escape case. The alternate fetch sorts before its publisher by attempt ID. Compare the
  [path](seeds/path.json) and [collection](seeds/collection.json) fields, UTC instants, canonical
  re-encoding, publication order, distinct targets, original PEM, ordered DER and both charges.
  Every input also varies the synthetic leaf, round-trips both projections and changes one protected
  fact to require rejection. Separate tests check decoded duplicate keys, which the Serde comparison
  tree cannot distinguish. The time comparison shares the client's calendar. Distinct sentinel
  digests recognize the exact fixture bytes. The harness assumes authenticated, complete caller
  history under one certificate revision. It cannot prove freshness, durability, cryptographic
  validity or trust, and never resumes a visit.
- [`ari`](src/ari.rs) processes raw DER and JSON separately. Generated certificates vary the key
  identifier and positive serial from
  [RFC 9773 §4.1](https://www.rfc-editor.org/rfc/rfc9773#section-4.1). Decode the resulting path
  components independently. Vary [issuer names](src/ari/issuer.rs) with and without a key. Preserve
  the result for a valid pair, then reject an incomplete or nonminimal object identifier or a
  malformed explicit value after a valid first name. Compare generated window instants and the
  display reference. The harness limits renewal JSON to 64 KiB and certificate DER to 1 MiB.
- [`url`](src/references.rs) checks exact spelling, reference resolution, route authorization and
  lowered limits. A separate RFC 3986 comparison covers dot-segment-free paths, including empty
  queries and network-path references. It also requires acceptance for a known-valid subset. The
  [workspace comparison](../certwright/tests/support/uri_reference.rs) exercises dot segments.
- [`json`](src/documents.rs) supplies the same bytes to directory and error decoders, then checks
  every accepted endpoint, metadata member, problem and identifier against a separate JSON value
  tree. Only the top-level type with a compatible HTTP status can establish a body rate limit. This
  tree uses the same JSON library and cannot prove duplicate detection. Independent tests exercise
  repeated decoded keys, including within a subproblem.
- [`link`](src/links.rs) supplies NUL-delimited Link occurrences. Empty input omits the field. The
  public directory GET and a separate resource inspection use the same effective URL. In the
  resource case the configured directory is at `/directory`. Check exact index spelling, anchor
  context, diagnostic precedence and separation of human and resource relations. Adding a matching
  index must preserve independent resource links unless it exceeds a limit.
- [`retry`](src/delay.rs) supplies Date followed by zero or more Retry-After occurrences with the
  same delimiter. Use `@0\0` to omit Date and `@2\0` to supply two dates. A separate grammar and
  Gregorian day count check multiplicity, source, calendar, overflow, skew and exact time. The clock
  is fixed at 2026-12-18T00:00:00Z. Its inclusive fiftieth anniversary is in 2076.
- [`framing`](src/framing.rs) accepts an optional NUL-terminated tag. Use `G` for GET or `H` for
  HEAD followed by `200`, `204`, `304`, `429` or `503`. Untagged inputs still select GET 200. Each
  remaining NUL-delimited occurrence starts with a selector for Content-Length (`L`),
  Transfer-Encoding (`T`), Content-Encoding (`C`), Connection (`A`), Upgrade (`U`), Trailer (`R`),
  Retry-After (`W`), Date (`D`) or Replay-Nonce (`N`). The nonce check covers whitespace removal,
  order and multiplicity through field transfer. A separate alphabet and pad-bit check compares each
  accepted receipt with the rules in
  [RFC 4648 §3.5](https://www.rfc-editor.org/rfc/rfc4648#section-3.5) and
  [the nonce policy](../../docs/design/05-crypto-jose.md#52-replay-protection). Other selectors
  supply an ignored field. For example, `H503\0W17\0L2\0L02` describes a local refusal with 17
  seconds of advice. Changing the last field to `L3` requires discarding the advice. The selected
  method reaches the framing parser. The public exchange remains a GET at the selected status and
  checks the actual receipt and body reads. For a 204 or 304 compare a proven zero count on accepted
  heads with an unknown count on refusal. The harness sees only decoded fields. Raw socket cases
  require the loopback tests.

The [runner](run.py) derives seeds from [wire fixtures](../../docs/vectors/README.md) and synthetic
boundaries. It prints compiler and tool versions, seed and the SHA-256 digest of each initial
corpus. Hash sorted distinct inputs, each preceded by its four-byte big-endian size. Save the source
revision, target, time, execution count, digest and peak RSS with the result.

The single-threaded parser checks count cumulative Rust allocations after test setup, including
positive growth by reallocation. Enforce 16 MiB per exchange and 8 MiB from body delivery through
validation, settlement and publication, per direct field inspection, for URL checks or for a
complete account projection case. The same 8 MiB limit applies separately to each binary property
parse, each CSR preflight and each measured public issuance operation, including the local DNS-01
calculation, predecessor construction and each order, path or collection record projection or decode
with re-encoding. The [issuance scripts](src/issuance.rs) cap response bodies at 65,536 bytes and
accept inputs through 65,537 bytes to check refusal before body delivery. The replacement and path
scripts lower their record limits to 65,536 bytes. The scripts build response and record comparison
trees, property and PEM encodings outside the measured calls. The intervals include client
bookkeeping and the in-memory peer's checks of outgoing replacement and download requests. They
exclude corpus construction, libFuzzer and the surrounding process. Wire and object limits apply
independently. libFuzzer sets separate ceilings of 1,024 MiB process RSS, 64 MiB per allocation and
two seconds per input.

A failing run leaves its corpus, log and any reproducer inside the printed directory under
`target/`. Minimize there, reproduce without instrumentation and add a synthetic regression in the
owning module. Never publish raw diagnostics or copy credentials into the seed corpus.
