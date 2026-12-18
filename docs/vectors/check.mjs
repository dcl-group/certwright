// Independent checks of public and synthetic fixtures. No account or network is needed.
import assert from 'node:assert/strict';
import { createHmac, verify } from 'node:crypto';
import {
  compact,
  decodeExact,
  digest,
  dnsTxt,
  encode,
  load,
  publicPoint,
  validNonce,
} from './fixture.mjs';
import { ari as identify, checkAri, checkCsr, checkKeys } from './der.mjs';
import { checkProperties } from './properties.mjs';
import { checkHttp } from './http.mjs';
import { checkBoundaries } from './boundaries.mjs';

const { canonicalJwk, thumbprint, dns01, eab, payloads, ari } = load('classic');

// RFC 7515 Appendix A.3. Verify the original encoded segments without reserializing the payload.
const key = publicPoint(canonicalJwk);
const input = Buffer.from(
  'eyJhbGciOiJFUzI1NiJ9.' +
    'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ',
);
const signature = decodeExact(
  'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q',
  'base64url',
  64,
);
const options = { key, dsaEncoding: 'ieee-p1363' };
assert(verify('sha256', input, options, signature));
input[input.length - 1] ^= 1;
assert(!verify('sha256', input, options, signature));

// RFC 7638 §3 and RFC 8555 §§6.3, 7.3.4, 8.4.
assert.equal(digest(compact(canonicalJwk)), thumbprint);
assert.equal(dns01.token.length, 22);
assert.equal(dnsTxt(dns01.token, thumbprint), dns01.txt);

// RFC 8555 section 8.1, verified erratum 7565. RFC 7518 section 6.2.1 requires full width.
const { jwk: zeroKey } = load('keys').p256;
const y = decodeExact(zeroKey.y, 'base64url', 32);
assert.equal(y[0], 0);
const txtWithZero = dnsTxt(dns01.token, digest(compact(zeroKey)));
assert.equal(txtWithZero, 'rhGGkR7SmEsr_5FQFRD0sP3nl3yZjCIH-3i-Qpid5uM');
const shortened = { ...zeroKey, y: encode(y.subarray(1)) };
assert.notEqual(dnsTxt(dns01.token, digest(compact(shortened))), txtWithZero);
const accountSpki = key.export({ type: 'spki', format: 'der' });
assert.notEqual(dnsTxt(dns01.token, digest(accountSpki)), dns01.txt);
assert.equal('_acme-challenge.' + dns01.identifier.replace(/^\*\./, ''), dns01.owner);
const tokens = load('tokens').cases;
assert.equal(tokens.length, 17);
assert.equal(new Set(tokens.map((c) => c.value)).size, tokens.length);
for (const { value, nonce, txt } of tokens) {
  assert.equal(validNonce(value), nonce);
  assert.equal(dnsTxt(value, thumbprint), txt);
}
assert(tokens.some((c) => c.value.length === 22 && c.txt && !c.nonce));
assert(tokens.some((c) => c.value.length === 25 && c.txt && !c.nonce));
assert.equal(encode(''), payloads.postAsGet);
assert.equal(encode('{}'), payloads.acknowledge);

// Local profile limits in design sections 4.3, 6.1 and 10.1. Measure the decoded
// directory key, then round-trip it as an order value and both resume fields.
const escaped = '\\u00e9'.repeat(127);
const profileCases = [
  ['', 0, false],
  ['p', 1, true],
  ['a'.repeat(256), 256, true],
  ['a'.repeat(257), 257, false],
  [escaped + 'x', 255, true],
  [escaped + 'xy', 256, true],
  [escaped + 'xyz', 257, false],
  ['é'.repeat(128), 256, true],
  ['\\ud83d\\ude00'.repeat(64), 256, true],
  ['a\\u0000b', 3, false],
  ['\\u0085', 2, false],
  ['\\u007f', 1, false],
  ['\\u2028', 3, true],
];
for (const [wire, expectedBytes, valid] of profileCases) {
  const [name] = Object.keys(JSON.parse('{"' + wire + '":"data:,fixture"}'));
  const order = JSON.parse('{"profile":"' + wire + '"}');
  const stored = JSON.parse(
    JSON.stringify({ requested_profile: name, selected_profile: order.profile }),
  );
  for (const value of [name, order.profile, stored.requested_profile, stored.selected_profile]) {
    const bytes = Buffer.from(value, 'utf8');
    assert.equal(bytes.length, expectedBytes);
    assert.equal(bytes.toString('utf8'), name);
    assert.equal(bytes.length > 0 && bytes.length <= 256 && !/\p{Cc}/u.test(value), valid);
  }
}

const macKey = decodeExact(eab.syntheticKeyHex, 'hex', 32);
assert.deepEqual(eab.header, {
  alg: 'HS256',
  kid: 'fixture',
  url: 'https://ca.example/new-account',
});
function checkBinding(binding, jwk) {
  assert.deepEqual(Object.keys(binding).sort(), ['payload', 'protected', 'signature']);
  assert.equal(binding.protected, encode(compact(eab.header)));
  assert.equal(binding.payload, encode(compact(jwk)));
  const mac = createHmac('sha256', macKey);
  assert.equal(
    mac.update(binding.protected + '.' + binding.payload).digest('base64url'),
    binding.signature,
  );
}
const { protected: header, payload, signature: tag } = eab;
checkBinding({ signature: tag, payload, protected: header }, canonicalJwk);

// RFC 8555 sections 6.2–6.5. Verify the signed bytes independently of object comparisons.
function checkSigned(req, jwk, expectedHeader, expectedPayload, nonces) {
  assert.deepEqual(Object.keys(req).sort(), ['payload', 'protected', 'signature']);
  assert.equal(req.protected, encode(compact(expectedHeader)));
  assert.equal(req.payload, encode(expectedPayload));
  assert(validNonce(expectedHeader.nonce));
  assert(!nonces.has(expectedHeader.nonce));
  nonces.add(expectedHeader.nonce);
  const bytes = Buffer.from(req.protected + '.' + req.payload);
  const opts = { key: publicPoint(jwk), dsaEncoding: 'ieee-p1363' };
  const sig = decodeExact(req.signature, 'base64url', 64);
  assert(verify('sha256', bytes, opts, sig));
  sig[0] ^= 1;
  assert(!verify('sha256', bytes, opts, sig));
}

// RFC 8555 sections 6.3 and 7.5.1. Same target, distinct payloads and nonces.
const challenge = load('requests');
const nonces = new Set();
for (const name of ['postAsGet', 'acknowledge']) {
  const request = challenge[name];
  const { nonce } = JSON.parse(decodeExact(request.protected));
  checkSigned(
    request,
    challenge.publicKey,
    { alg: 'ES256', kid: challenge.kid, nonce, url: challenge.url },
    decodeExact(payloads[name]),
    nonces,
  );
}

checkAri(ari);
checkKeys();
const flow = load('flow');
const register = JSON.parse(decodeExact(flow.requests.register.payload));
const { externalAccountBinding } = register;
checkBinding(externalAccountBinding, flow.jwk);
assert.throws(() => checkBinding({ ...externalAccountBinding, header: {} }, flow.jwk));
assert.throws(() => checkBinding(externalAccountBinding, canonicalJwk));
const csr = JSON.parse(decodeExact(flow.requests.finalize.payload)).csr;
checkCsr(decodeExact(csr), flow);
const replaces = identify(decodeExact(flow.predecessorDer)).id;
assert.notEqual(replaces, identify(decodeExact(flow.leafDer)).id);
const expected = {
  lookup: ['new-account', { onlyReturnExisting: true }],
  register: [
    'new-account',
    { externalAccountBinding, termsOfServiceAgreed: true, contact: ['mailto:test@example.org'] },
  ],
  newOrder: [
    'new-order',
    {
      identifiers: [
        { type: 'dns', value: 'example.org' },
        { type: 'dns', value: '*.example.org' },
      ],
      profile: 'fixture',
      replaces,
    },
  ],
  finalize: ['orders/20/finalize', { csr }],
  revokeCert: ['revoke', { certificate: flow.leafDer, reason: 4 }],
};
assert.deepEqual(Object.keys(flow.requests).sort(), Object.keys(expected).sort());
for (const [name, [target, data]] of Object.entries(expected)) {
  const identity = target === 'new-account' ? { jwk: flow.jwk } : { kid: flow.kid };
  const protectedHeader = {
    alg: 'ES256',
    ...identity,
    nonce: encode('fixture-' + name),
    url: 'https://ca.example/' + target,
  };
  checkSigned(flow.requests[name], flow.jwk, protectedHeader, compact(data), nonces);
}
assert.equal(nonces.size, 7);

// Pebble v2.10.3 wfe/wfe.go. These values never authorize a real account.
const pebble = load('pebble');
assert.equal(pebble.termsReference, 'data:text/plain,Do%20what%20thou%20wilt');
assert.equal(pebble.referenceDigest, digest(pebble.termsReference));
assert.equal(pebble.plainText, decodeURIComponent(pebble.termsReference.split(',')[1]));
assert.deepEqual(pebble.fresh, { PEBBLE_WFE_NONCEREJECT: '0', PEBBLE_AUTHZREUSE: '0' });
assert.deepEqual(pebble.reuse, { PEBBLE_WFE_NONCEREJECT: '0', PEBBLE_AUTHZREUSE: '100' });
const total = checkProperties();
const httpCases = checkHttp();
const boundaryCases = checkBoundaries();
console.log(
  'Verified 7 signed ACME requests, 5 SPKIs, CSR, ARI, Pebble settings, ' +
    tokens.length +
    ' token and nonce cases, ' +
    profileCases.length +
    ' profile name cases, ' +
    total +
    ' property cases, ' +
    httpCases +
    ' HTTP and PEM cases, ' +
    boundaryCases +
    ' EAB ID, product and coding cases, order size limits and MTC anchor examples.',
);
