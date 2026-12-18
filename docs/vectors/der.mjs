// Read only the DER structures represented in these public fixtures. No path validation.
import assert from 'node:assert/strict';
import { createPublicKey, ECDH, verify, X509Certificate } from 'node:crypto';
import { compact, decodeExact, digest, encode, load, publicPoint } from './fixture.mjs';

const exportSpki = (key) => key.export({ type: 'spki', format: 'der' });
const readSpki = (key) => createPublicKey({ key, type: 'spki', format: 'der' });

// X.690 sections 8.1 and 10.1. All fixture tags fit one byte and lengths fit two.
function fields(bytes) {
  const values = [];
  let at = 0;
  while (at < bytes.length) {
    const start = at;
    assert(at + 2 <= bytes.length);
    const tag = bytes[at++];
    assert.notEqual(tag & 31, 31);
    let len = bytes[at++];
    if (len >= 128) {
      const width = len & 127;
      assert(width === 1 || width === 2);
      assert(at + width <= bytes.length && bytes[at] !== 0);
      len = bytes.readUIntBE(at, width);
      assert(len >= 128);
      at += width;
    }
    const end = at + len;
    assert(end <= bytes.length);
    values.push({ tag, value: bytes.subarray(at, end), der: bytes.subarray(start, end) });
    at = end;
  }
  return values;
}

function only(items) {
  assert.equal(items.length, 1);
  return items[0];
}

function value(item, tag) {
  assert.equal(item.tag, tag);
  return item.value;
}

function sequence(der) {
  return fields(value(only(fields(der)), 0x30));
}

function bits(item) {
  const bytes = value(item, 3);
  assert.equal(bytes[0], 0);
  return bytes.subarray(1);
}

// RFC 9773 section 4.1 and RFC 5280 sections 4.1.2.2, 4.2.1.1.
function identifier(serial, extensions) {
  assert(serial.length > 0 && serial.length <= 20 && serial[0] < 128);
  assert(serial[0] !== 0 || (serial.length > 1 && serial[1] >= 128));
  const candidates = extensions.filter((ext) => value(ext[0], 6).toString('hex') === '551d23');
  if (candidates.length === 0) return null;
  const aki = sequence(value(only(candidates).at(-1), 4));
  const ids = aki.filter(({ tag }) => tag === 0x80);
  if (!ids.length) return null;
  const key = only(ids).value;
  assert(key.length >= 1 && key.length <= 64);
  return {
    akiHex: key.toString('hex'),
    serialContentHex: serial.toString('hex'),
    id: encode(key) + '.' + encode(serial),
  };
}

export function ari(der) {
  assert.deepEqual(new X509Certificate(der).raw, der);
  const tbs = sequence(sequence(der)[0].der);
  const serial = value(tbs[tbs[0].tag === 0xa0 ? 1 : 0], 2);
  const extended = tbs.filter(({ tag }) => tag === 0xa3);
  if (!extended.length) return identifier(serial, []);
  const extensions = sequence(only(extended).value).map((ext) => sequence(ext.der));
  return identifier(serial, extensions);
}

export function checkAri({ certificateDer, ...reference }) {
  const der = decodeExact(certificateDer);
  assert.deepEqual(ari(der), reference);
  assert.equal(reference.id, 'aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE');
  assert.throws(() => ari(Buffer.concat([der, Buffer.of(0)])));
  const tbs = sequence(sequence(der)[0].der);
  const extension = sequence(only(tbs.filter(({ tag }) => tag === 0xa3)).value).map((ext) =>
    sequence(ext.der),
  );
  const positive = Buffer.of(1);
  assert.throws(() => identifier(positive, [...extension, ...extension]));
  assert.equal(identifier(positive, []), null);
  const withData = (hex) => [[extension[0][0], { tag: 4, value: Buffer.from(hex, 'hex') }]];
  assert.throws(() => identifier(positive, withData('3006800101800102')));
  assert.throws(() => identifier(positive, withData('30028000')));
  assert.equal(identifier(positive, withData('3000')), null);
  for (const hex of ['', '00', '80', '0001', '01'.repeat(21), '00' + '80'.repeat(20)]) {
    assert.throws(() => identifier(Buffer.from(hex, 'hex'), extension));
  }
  assert(identifier(Buffer.alloc(20, 1), extension));
  assert(identifier(Buffer.from('00' + '80'.repeat(19), 'hex'), extension));
}

// RFC 5480 section 2 and RFC 9881 sections 2 and 4. Fixed AlgorithmIdentifiers,
// with named curves for EC and absent parameters for all ML-DSA keys.
const algorithms = {
  p256: ['301306072a8648ce3d020106082a8648ce3d030107', 65, 'prime256v1'],
  p384: ['301006072a8648ce3d020106052b81040022', 97, 'secp384r1'],
  mlDsa44: ['300b0609608648016503040311', 1312],
  mlDsa65: ['300b0609608648016503040312', 1952],
  mlDsa87: ['300b0609608648016503040313', 2592],
};

function fingerprint(der, [algorithm, width, curve]) {
  const children = sequence(der);
  assert.equal(children.length, 2);
  assert.equal(children[0].der.toString('hex'), algorithm);
  const key = bits(children[1]);
  assert.equal(key.length, width);
  if (curve) assert.equal(key[0], 4);
  const rebuilt = exportSpki(readSpki(der));
  assert.deepEqual(rebuilt, der);
  return digest(rebuilt);
}

export function checkKeys() {
  const keys = load('keys');
  const seen = new Set();
  for (const [name, params] of Object.entries(algorithms)) {
    const entry = keys[name];
    const der = decodeExact(entry.spki);
    assert.equal(fingerprint(der, params), entry.fingerprint);
    assert(!seen.has(entry.fingerprint));
    seen.add(entry.fingerprint);
    if (params[2]) {
      const compressed = decodeExact(entry.rejectedCompressedSpki);
      assert.throws(() => fingerprint(compressed, params));
      const [alg, point] = sequence(compressed);
      assert.equal(alg.der.toString('hex'), params[0]);
      const raw = bits(point);
      assert([2, 3].includes(raw[0]));
      // Demonstrate equivalent mathematical points while rejecting compressed wire input.
      assert.deepEqual(
        ECDH.convertKey(raw, params[2], undefined, undefined, 'uncompressed'),
        bits(sequence(der)[1]),
      );
    }
  }
  const { jwk, spki, thumbprint } = keys.p256;
  assert.equal(decodeExact(jwk.y)[0], 0);
  assert.deepEqual(exportSpki(publicPoint(jwk)), decodeExact(spki));
  assert.equal(digest(compact(jwk)), thumbprint);
  assert.equal(thumbprint, 'WZsjbh58q8kl1WsGShqtiycImZtCgGbukDn4RAacMig');
  assert.throws(() => publicPoint({ ...jwk, y: encode(decodeExact(jwk.y).subarray(1)) }));
  assert.notEqual(keys.p256.fingerprint, thumbprint);
}

// RFC 2986 section 4, RFC 8555 section 7.4. Inspect the signed request and the issued leaf.
export function checkCsr(csr, flow) {
  assert.equal(digest(csr), flow.csrDigest);
  const [info, alg, sig] = sequence(csr);
  assert.equal(alg.der.toString('hex'), '300a06082a8648ce3d040303'); // ECDSA with SHA-384
  const [version, subject, spki, attrs] = sequence(info.der);
  assert.equal(value(version, 2).toString('hex'), '00');
  const cn = sequence(only(fields(only(sequence(subject.der)).value)).der);
  assert.equal(value(cn[0], 6).toString('hex'), '550403');
  assert.equal(cn[1].value.toString(), 'example.org');
  const [oid, set] = sequence(only(fields(value(attrs, 0xa0))).der);
  assert.equal(value(oid, 6).toString('hex'), '2a864886f70d01090e'); // extensionRequest
  const [sanOid, octets] = sequence(only(sequence(value(set, 0x31))).der);
  assert.equal(value(sanOid, 6).toString('hex'), '551d11');
  assert.deepEqual(
    sequence(value(octets, 4)).map((item) => value(item, 0x82).toString()),
    ['example.org', '*.example.org'],
  );
  const key = readSpki(spki.der);
  assert(verify('sha384', info.der, key, bits(sig)));
  assert.equal(fingerprint(spki.der, algorithms.p384), flow.spkiDigest);
  assert.equal(load('keys').p384.spki, encode(spki.der));
  const ca = new X509Certificate(decodeExact(flow.issuerDer));
  const leaf = new X509Certificate(decodeExact(flow.leafDer));
  const previous = new X509Certificate(decodeExact(flow.predecessorDer));
  assert(leaf.verify(ca.publicKey) && previous.verify(ca.publicKey));
  assert.equal(leaf.subjectAltName, 'DNS:example.org, DNS:*.example.org');
  assert.equal(previous.subjectAltName, 'DNS:example.org');
  assert.deepEqual(exportSpki(leaf.publicKey), spki.der);
  assert.notDeepEqual(exportSpki(publicPoint(flow.jwk)), spki.der);
}
