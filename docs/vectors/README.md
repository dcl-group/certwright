# Offline reference inputs

Run `node docs/vectors/check.mjs` from the repository root with the
[pinned Node.js version](../../.node-version). The [checker](check.mjs) uses Node built-ins, no
credentials, CA or dependency installation. These are public or synthetic test values. Never use
them as credentials. The checks validate specific examples, independently of the planned Rust
parser. They cannot establish client conformance or interoperability.

## Signing and key identity

- [Classic inputs](classic.json) use the public point and original ES256 signing segments from
  [RFC 7515 A.3](https://www.rfc-editor.org/rfc/rfc7515#appendix-A.3). The checker verifies the
  published signature and rejects a bit flip. Compute the
  [RFC 7638 thumbprint](https://www.rfc-editor.org/rfc/rfc7638#section-3) over compact UTF-8 of
  exactly crv, kty, x and y in that order. Apply SHA-256 then unpadded base64url.
- [Token and nonce cases](tokens.json) distinguish the literal
  [DNS-01 token](https://www.rfc-editor.org/rfc/rfc8555#section-8.4) from
  [encoded nonce octets](https://www.rfc-editor.org/rfc/rfc8555#section-6.5.1). The classic token is
  a 22-character ASCII string. Hash its exact characters, a period and the thumbprint. Use unpadded
  base64url for the published TXT value. Strip the wildcard marker only from the owner. Cases
  include a 25-character token and a changed final symbol. The local canonical nonce screen rejects
  both. No syntax test establishes entropy. The [P-256 case](keys.json) retains the required leading
  zero in y under [verified erratum 7565](https://www.rfc-editor.org/errata/eid7565). Removing it
  changes the DNS-01 answer.
- The [checker](check.mjs) generates synthetic
  [profile names](../design/06-directory-accounts.md#61-discovery) as JSON keys and order values,
  then round-trips both resume fields. Cases include escapes, control characters and 255, 256 and
  257 UTF-8 bytes after decoding. The 256-byte cap is local.
- The [size check](boundaries.mjs) builds an order that fits the HTTP cap but exceeds 1 MiB after
  adding Location and local metadata. It tests the [storage cap](../design/10-recovery.md#resume-v1)
  separately from the wire cap and measures a projection with all URL and name slots full.
- For [EAB](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4), encode the compact protected
  object with keys alg, kid, url in lexicographic order and the compact public JWK separately.
  Authenticate the ASCII segments joined by a period with HMAC-SHA256 using synthetic bytes 00
  through 1f. Compare all three signed strings exactly. Outer object order and whitespace do not
  change them.
- [Challenge requests](requests.json) use the same test account and URL with distinct nonces.
  Compare the POST-as-GET payload with zero bytes and the acknowledgment with the two bytes 7b 7d
  under [RFC 8555 §6.3](https://www.rfc-editor.org/rfc/rfc8555#section-6.3) and
  [§7.5.1](https://www.rfc-editor.org/rfc/rfc8555#section-7.5.1).
- [Signed operation examples](flow.json) use an independent ephemeral P-256 account. Verify lookup,
  registration with a nested EAB and a boolean terms receipt, newOrder with profile and replaces,
  finalize with a real PKCS #10 request and revocation of the exact issued leaf. See
  [RFC 8555 §7](https://www.rfc-editor.org/rfc/rfc8555#section-7),
  [Profiles 03 §4](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles-03#section-4) and
  [RFC 9773 §5](https://www.rfc-editor.org/rfc/rfc9773#section-5). Node generated and signed the
  account requests. OpenSSL generated the offline issuer, predecessor, P-384 CSR and leaf. No
  private keys were retained. Signatures are fixed inputs. Regeneration with new ephemeral keys will
  produce different bytes.

The [fixture serializer](fixture.mjs) recursively sorts the ASCII object keys used here, preserves
array order and adds no whitespace or newline. This fixes a reproducible spelling for these examples
only. Verify received signatures over their original encoded segments. Never infer a JWS
serialization requirement from the fixture serializer.

## DER and identifiers

The [DER checks](der.mjs) inspect the signed CSR, independently verify its signature, check its
common name, requested DNS SANs and leaf key, and verify both leaf signatures under the synthetic
issuer. No time-based trust decision is involved. For ARI derive the AKI keyIdentifier and serial
content octets directly from the
[RFC 9773 Appendix A DER](https://www.rfc-editor.org/rfc/rfc9773#appendix-A) in the classic file.
Preserve the leading sign octet and reproduce
[§4.1](https://www.rfc-editor.org/rfc/rfc9773#section-4.1). The replacement request uses the
separate synthetic predecessor.

[Public key inputs](keys.json) cover
[fingerprint v1](../design/05-crypto-jose.md#54-encoding-profile). The leading-zero P-256 point is
from
[the comparison draft B.2](https://datatracker.ietf.org/doc/html/draft-le-comparing-derived-identifiers-02#appendix-B.2).
The P-384 key comes from the signed operation examples. OpenSSL supplied the compressed forms. Their
mathematical points are equivalent, but the local profile rejects their wire encoding. The three
public ML-DSA SPKIs come from [RFC 9881 C.2](https://www.rfc-editor.org/rfc/rfc9881#appendix-C.2).
Python and OpenSSL cross-check the fixture generation. Node verifies algorithm bytes, lengths, exact
re-encoding and SHA-256 digests. No ML-DSA signing capability is implied.

## Contract boundaries

The [boundary examples](boundaries.mjs) exercise printable EAB identifiers, bounded User-Agent
products and mixed-case coding tokens. They include local restrictions from
[sections 4.2](../design/04-transport.md#42-routing-and-tls) and
[5.1](../design/05-crypto-jose.md#51-signing-contract). The
[MTC-09 §8.2.1 example](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-8.2.1)
supplies two trust anchor IDs and a group ID. The checker decodes synthetic type-0 properties for
the two paths and compares synthetic verifier results. The index and entry labels are invented test
values. No inclusion proof, trust decision or TLS selection is tested.

## HTTP, PEM and property data

[HTTP inputs](http.json) and their [reference checks](http.mjs) use a fixed clock, synthetic origin
and generated text around the public DER. They exercise all three
[HTTP-date forms](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.7), clock skew, the February 29
anniversary rule, overflow, [Link lists](https://www.rfc-editor.org/rfc/rfc8288#section-3), repeated
fields, quoted commas, anchor context and dual relations. Additional generated
[index cases](../design/04-transport.md#directory-index-links) check matching, missing, duplicate,
unsafe and foreign links. A mixed index and alternate link yields no path. PEM cases cover
[ordinary and extended profiles](../design/08-certificates.md#81-primary-candidate), line endings,
strict wrapping, labels and trailing input.
[Erratum 5983](https://www.rfc-editor.org/errata/eid5983) places adjacent blocks one line ending
apart. Ordinary PEM also accepts exactly one empty line between adjacent certificates as a
compatibility exception. Extended PEM rejects an empty line after properties and between any
certificates. Both profiles reject leading, trailing, whitespace-only and repeated blank lines.
These are syntax checks. The synthetic issuer does not establish trust. A generated wrong-label
block contains one zero byte. It holds no key.

[Property cases](properties.json) are checked by an independent [binary reader](properties.mjs).
Every positive case must yield its exact typed result or preserved opaque bytes. Every negative case
must fail for its stated reason. The complete
[TAI-08 §7.3](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08#section-7.3)
sample contains ID 32473.1 and two group patterns. Check its published bytes independently of
decoding. Cases include large bounds, reserved type 2, inverted ranges, infinity, duplicates,
ordering, length errors and the
[local empty-pattern restriction](../design/11-mtc.md#113-property-decoding). Neither the sample nor
the generated PEM demonstrates an MTC proof.

[Pebble settings](pebble.json) pin the
[v2.10.3 inline terms](https://github.com/letsencrypt/pebble/blob/v2.10.3/wfe/wfe.go#L180), decoded
text, reference digest and both
[test configurations](../design/15-testing.md#153-environment-gates). Checking the file does not run
Pebble or authorize registration.
