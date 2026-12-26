# 11. Merkle Tree Certificates

## 11.1 Dialect and selection

Pin
[MTC-09 §9](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-9)
and
[Trust Anchor IDs-08 §7](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-7)
together. Use
[MTC §9.2](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-9.2)
and [TAI §7.4](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-7.4)
for ACME content negotiation. The MTC property pointer to TAI §7.5 does not match this revision.
That section describes PEM credential lists. Decode the property list and its PEM representation
under
[TAI sections 7–7.3](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-7).
Use [MTC §8](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-8)
for path-specific identifiers and TLS selection. Store both revisions on the order with the verified
provider capability, directory, profile, algorithm and chosen formats. Require explicit selection.
Neither a profile name, a media type nor an ML-DSA leaf alone identifies this dialect.

The caller can disable new MTC requests while keeping old decoders for pending work. A build without
the decoder must reject an MTC request before key access or traffic. Ordinary issuance and
account-authorized revocation using approved original DER remain independent. An incompatible draft
requires a new capability, reviewed wire diff, fresh vectors and explicit migration. Never decode
persisted data using a newer dialect by default.

Enable the `mtc` feature and build an [MtcCapability](../../dev/certwright/src/order/mtc.rs). Both
`Client::with_mtc` and `OrderInput::with_mtc` are required for new orders. Check the advertisement
in the current directory and require the exact profile echo. Bind the caller-signed CSR to the
selected algorithm. `Client::without_mtc` leaves existing requests under their original policy.
Preserve [that binding](10-recovery.md#rebuilding-an-mtc-graph) across workers. The
[ACME transport policy](04-transport.md#tls-key-exchange-policy) is independent of MTC.

## 11.2 Download sequence

[MTC-09 §9.1](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-9.1)
defines `acme-optional-alternate`. It is separate from the ordinary `alternate` relation. This
client additionally requires the caller's verifier to establish the same issuance before attaching
it. If both relations name the same target, require both identity checks, one retrieval, identical
leaf DER and ordinary success status. Do not convert a 202 there to Pending.

1. Retrieve the primary candidate by signed POST-as-GET for the valid order. Advertise
   `application/pem-certificate-chain-with-properties` in Accept on every path. The draft recommends
   the extended format. In a flexible request also advertise `application/pem-certificate-chain` and
   report absent negotiation data on that response. When the caller requires properties, fail that
   retrieval on ordinary PEM. This local restriction does not turn an issued order into a failed
   issuance.
2. Return the primary and scoped link references immediately. Absence of optional links is valid.
   The consumer verifies and commits the primary without waiting for another path.
3. Admit a separate authenticated read for an exclusively optional target. A 202 returns Pending
   with valid, missing or invalid delay advice. Bound, charge and discard any body without treating
   it as a certificate. A 429 or 503 follows normal hold handling. Persist pending work under its
   own deadline. Never spend the primary issuance deadline on it.
4. After restart restore [completed representations](10-recovery.md#completed-downloads) and
   validate the original ledger. Leave unresolved charges intact. For a pending target only, when
   due, obtain a new permit and fresh nonce for a new POST-as-GET under the original collection
   expiry. A complete 200 response is another unverified candidate. An optional path need not be
   landmark-relative. Require evidence before classification. Keep ordinary links separate.

Use `Formats::MtcStrict` for the extended type only and `Formats::MtcFlexible` for the ordered pair
above. Call `Client::download` for the primary and `Client::download_mtc_path` for one selected
destination. Use no approval on the first fetch. For `MtcPath::Pending` recheck `PathRef::pending`
and [approve the current schedule](../../dev/certwright/src/certificate/poll.rs). Only a new
operation with a matching approval can revisit the target. For `MtcPath::Complete` retain the
original bytes and actual response metadata alongside the primary.

## 11.3 Property decoding

Enforce
[TAI §7.3](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-7.3)
strict PEM. Require exactly one leading `CERTIFICATE PROPERTIES` block, followed by the leaf and any
intermediates in path order, with the trust anchor omitted. No commentary or extra blocks. The
verifier checks issuer relationships and anchor omission. Never strip invalid properties to accept a
damaged response.

Decode a big-endian uint16 byte length followed by entries with uint16 type, uint16 data length and
those bytes. Consume every boundary exactly. Require strictly increasing numeric types, including
unknowns. Keep unknown data opaque. Type 2 has no legacy semantics here. A decoded empty list
(hex 0000) is distinct from absent metadata. See [property inputs](../vectors/properties.json).

- Type 0, `trust_anchor_id`, carries 1–32 relative OID content octets directly, without tag or inner
  length. Require at least one complete minimal big-endian base-128 component. Reject 0x80 at the
  start of any component and a final continuation bit. Zero is encoded as 0x00. See
  [TAI §4](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-4).
- Type 1, `trust_anchor_groups`, carries a nonempty uint16-length list of uint8-length patterns.
  Validate minimal base-128 bounds and the upper-bound infinity sentinel under
  [TAI §5.3.1](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-5.3.1).
  Each pattern consists of complete lower/upper pairs. A single 0x80 at the start of an upper bound
  means infinity and consumes one byte. It cannot start a lower bound. Reject odd or truncated pairs
  and finite upper bounds smaller than the lower bound. Compare finite values by encoded length,
  then unsigned lexicographic bytes. Never narrow arbitrary components to machine integers. The
  [TAI §7.2 vector](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-7.2)
  allows a zero-length pattern. This profile rejects it as unusable for a nonempty ID, a deliberate
  restriction. Preserve reserved type 2 as opaque bytes.

Expose typed and original serialized properties together with the exact path. Reject conflicting
metadata. These are selection hints. Never import them as trust.

The [decoder](../../dev/certwright/src/certificate/properties.rs) reads at most 65,537 bytes
including the two-byte length. Enforce at most 256 entries and 256 group patterns under the
[local ceilings](04-transport.md#43-bounds). Preserve the exact list once and iterate over borrowed
entries. Use `TrustAnchorPattern::contains` on a complete group identifier. Every component must fit
its range and both sequences must end together.

## 11.4 Consumer verification

The client reports syntax and provenance. The consumer supplies independent authenticated trust
data, policy, freshness checks and time. Require ordinary identity, name, key, usage and validity
checks alongside
[MTC proof verification](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-7.2).
A standalone case needs an accepted cosigner policy. A landmark-relative case needs an authenticated
current subtree and matching inclusion proof. A failed matching subtree cannot be repaired by
ignoring it.

After external verification bind an
[MtcVerification](../../dev/certwright/src/certificate/identity.rs) to the observed fetch, SHA-256
of the entire response representation, proof class and `MtcIdentity`. The latter includes SHA-256 of
the exact DER TBSCertificate and the verified public key fingerprint in addition to the
authenticated entry coordinates. Compare the standalone primary and an additional path using
`Primary::compare_mtc` or, after recovery, `CollectionRecord::compare_mtc`. Matching reports cannot
authenticate their source.

A current subtree must also be consistent with authenticated checkpoints satisfying cosigner policy.
Require evidence locally or from a trusted updater under
[MTC-09 §7.4](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-7.4).
Reject a mismatched subtree hash even with valid cosignatures.

### Issuance identity and path selection

Compare the authenticated
[CA ID](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-5.1)
from the verified issuer, log number, entry index, reconstructed entry hash and certified contents,
including the public key. Under
[MTC §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-5.2)
the log ID includes the CA ID, component 0 and log number. Equal log numbers and indices under
different CAs cannot establish one issuance. Obtain the entry hash from the independent
[§7.2 verification](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-7.2),
including the proof's entry extensions. Do not compare whole signatures or proof bytes.

Separately validate and retain any path's trust anchor ID and group patterns. Check them against
that path's authenticated issuer and proof, applying the appropriate group rules. Never derive the
issuing CA by stripping components from a hint. In the
[MTC-09 §8.2.1 example](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-8.2.1),
both representations have CA ID `32473.100` and log number 8. The
[standalone](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-8.1)
trust anchor ID is `32473.100`. The
[landmark-relative](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-8.2)
trust anchor ID for landmark 42 is `32473.100.1.8.42`. The relying party's group ID
`32473.100.2.8.42` selects both. These identifiers have different purposes. Equality of path hints
is neither required nor sufficient to attach an optional representation.

Reject stale, revoked, mismatched or untrusted material without damaging accepted paths. Keep
original DER and verified issuance identity. The
[ordinary alternate rule](08-certificates.md#82-link-traversal) still requires identical leaf DER.

Each dialect and provider record must identify supported ARI derivation and acceptance, the exact
DER accepted for revocation and its coverage. Default to unavailable when unknown. Never infer a
target from a different path. Require [independent evidence](15-testing.md) for both
representations. TLS selection requires a separate handshake test.
