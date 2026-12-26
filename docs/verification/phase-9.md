# Independent MTC interoperability

## What the experiment checks

The test starts with one synthetic issuance per run. It compares a standalone and a
landmark-relative representation of that same issuance. Independent software checks the proofs and
trust inputs before the ACME client sees the pair. The
[repository driver](../../dev/scripts/mtc/README.md) binds the supplied evidence to a caller-signed
request, both original responses and the stored artifacts after restart. A separate relying-party
TLS experiment checks the selected credential.

The ACME peer is a local scriptable server. It serves the externally generated material and checks
the actual ACME requests. It does not issue the certificates. No public ACME directory, account or
DNS service participates.

## Independent inputs

Use the
[MTC draft 09 §8.2.1](https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.html#section-8.2.1)
example IDs. Keep CA 32473.100, witness 32473.101 and the ML-DSA-44 subject key separate. The client
authenticates to the mock with an ES256 account. Each run uses a newly signed request for one
synthetic DNS name. The test clock is December 26, 2026 at 12:00 UTC. The pinned issuer, witness and
time are explicit test policy. The first profile uses ML-DSA-44 for both issuer and witness. The
second uses ML-DSA-65 for each. OpenSSL checks the request signature and public key before issuance.
Java and the relying-party TLS callback enforce the test time.

1. Use the
   [working group generator](https://github.com/ietf-plants-wg/merkle-tree-certs/tree/f99228887d21c084b004465ef4c6cabbf6c4b968/demo)
   on log 8. The 76-entry tree contains 75 null entries and one certificate entry at index 66. The
   standalone subtree covers `[66, 68)`. Landmark 41 ends at 64 and landmark 42 ends at 72. The
   selected landmark subtree covers `[64, 68)`. A third signed representation for the full `[0, 76)`
   checkpoint is a verification input only. Never serve it as a third path.
2. With
   [Bouncy Castle 1.87](https://github.com/bcgit/bc-java/tree/r1rv87/pkix/src/main/java/org/bouncycastle/cert/plants),
   check the pinned issuer, witness signatures, log coordinates, name, key usage, validity and
   subject SPKI. Recompute the entry hashes from the tile, reconstruct the landmark certificate and
   require byte equality. Validate the checkpoint signatures and a nonempty three-node consistency
   proof before accepting the referenced subtree. Reject a missing witness, a cosignature from an
   earlier batch, absent consistency evidence, a conflicting hash and a landmark without trust data.
   Test the wrong subtree with the original signed checkpoint and the same three-node proof. Make
   the test landmark expire one minute after the original verification, while the certificate
   remains valid. At that boundary the caller must select the checked standalone representation.
3. Independently validate the signed inputs with the working group Go verifier. Check that the
   relative representation requires the approved subtree. For a negative control, provision another
   authenticated test authority at `32473.102` with its own witness. Keep the subject public key,
   log number and index fixed. Verify its standalone proof separately and require the issuer
   identity comparison to fail. Its bytes never enter the original pair.
4. Repeat with ML-DSA-65 for issuer and witness while keeping ML-DSA-44 for the subject. This
   permits an additional implementation,
   [mtc-works 0.2.1-rc2](https://docs.rs/mtc-works/0.2.1-rc2/merkle_works/), which explicitly pins
   draft 09. It runs in its own toolchain and dependency graph on Rust 1.101.0 and relies on the
   earlier caller checks for validity time. Compare log tiles, inclusion, subtree consistency,
   authenticated subject key, issuer and serial on both paths. Check rejection with missing trust,
   an unrelated hash or log, an excluded serial, a different entry, missing consistency evidence and
   a different checkpoint. The exclusion exercise is a local verifier policy check. It makes no
   claim about revocation by an ACME server.

Use a fresh private directory for each run. After verification, record the digest of the twelve
public inputs and the full inventory of permitted evidence before starting the client. Check the
same bytes through delivery, TLS selection and archival. Keep a separate copy of the receipt. The
generation process retains no private input in the test set. Repeated runs have distinct keys and
signatures. Digest comparison cannot establish the authenticity of the source.

## Delivery and selection

For each pair exercise both an ordinary and an extended primary. Compare the exact DER
TBSCertificate, public key, serial and issuer. The replay binds both identities to one entry hash
authenticated by the independent verifier. Preserve the different path hints. The standalone
identifies the CA and allows groups `32473.100.2.*.*` with any log and landmark. The relative
representation identifies `32473.100.1.8.42` and allows groups on log 8 from landmark 42 onward.
Group `32473.100.2.8.42` matches both under
[Trust Anchor IDs draft 08 §5.3.1](https://www.ietf.org/archive/id/draft-ietf-tls-trust-anchor-ids-08.html#section-5.3.1).
An older group must not match the landmark path. Reject the other path's anchor even with a matching
group and reject the same group coordinates under another issuer. Reconstruct the client without
enabling new MTC orders. Poll after the original delay. Require an authenticated 200 to attach the
optional representation. Retire that client and revalidate the completed collection with a third
client. Rebuild the graph with one byte and one attempt left. Check both original fetches, exact
bytes, proof roles and identity agreement. No destination remains to fetch. In separate loopback
responses, change just the advertised landmark from 42 to 41 or the group range from log 8 to 9. The
caller's selection predicate returns `false` for each changed hint after decoding and recovery. The
original primary bytes and digest remain unchanged. The empty path list means that both destinations
were already fetched. These controls stop before verification comparison or TLS credential selection
on the altered metadata.

In another run, authenticate a caller decision for the standalone primary before restart. After the
optional request is refused and the grant is exhausted, select the original primary under the same
policy. Require rejection under a changed generation. The decision key remains with the surviving
test supervisor. The driver reports a single named test. It runs both representations over each
transport profile and compares successful pairs with nine controls that vary one binding or proof
role at a time.

The ACME transport's key exchange is a separate [phase 8](phase-8.md) check. For end-to-end TLS
credential selection, use
[BoringSSL f24cd3c](https://github.com/google/boringssl/tree/f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3)
on both sides of fresh TLS 1.3 handshakes over paired memory BIOs. Give the server the relative,
standalone and unconditional standalone fallback credentials, in that order. Compare the object
reported by
[`SSL_get0_selected_credential`](https://github.com/google/boringssl/blob/f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3/include/openssl/ssl.h#L969-L982)
during the server handshake with the configured credential. This distinguishes the two standalone
choices even though they have identical certificate bytes and keys. Check actual extension bytes,
the certificate received by the client, the match indication and advertised available anchor IDs.
Use an explicit verification callback with the upstream PKI verifier, application trust policy and
pinned subject key. Exchange application data in both directions after each successful handshake.

| Client signal or trust case                                           | Observed selection  | Result                      |
| --------------------------------------------------------------------- | ------------------- | --------------------------- |
| Absent, empty or unrelated IDs                                        | Standalone fallback | Three completed connections |
| CA ID or older group                                                  | Standalone          | Two completed connections   |
| Landmark ID, both IDs with CA first, or matching group                | Landmark            | Three completed connections |
| Landmark without a trusted subtree                                    | Landmark            | Rejected                    |
| Explicit new connection with the trusted CA after the missing subtree | Standalone          | Completed                   |
| Conflicting subtree                                                   | Landmark            | Rejected                    |
| Missing witness or distrusted anchor                                  | Standalone          | Two rejections              |

Each profile completed nine connections and rejected four. The separate connection in this matrix is
a caller decision on a relying-party test endpoint. The ACME transport never retries a failed TLS
negotiation with weaker requirements.

## Limits

The working group generator and BoringSSL name draft 07, Bouncy Castle names 08, and the additional
Rust verifier names 09. The common proof sections 7.1–7.4 agree on the exercised inputs. BoringSSL
references the earlier Trust Anchor IDs draft 06 and used the extension code 51764 defined in
[draft 08 §5.1](https://www.ietf.org/archive/id/draft-ietf-tls-trust-anchor-ids-08.html#section-5.1).
Use the draft 08 property list without a legacy type 2 interpretation. This exercise covers the
shared subset, empty log entry extensions and a fixed authenticated checkpoint. It does not cover a
production landmark publisher, independent witness operators, continuously updated trust feeds,
default TLS stack behavior or public provider support. The test runner and independent verifiers are
outside the library and package archives.
