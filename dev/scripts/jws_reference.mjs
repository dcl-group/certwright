// An independent receiver for the synthetic records in tests/support/jws_reference.rs.
// RFC 7515 sections 5.1, 7.2.2 and Appendix C, RFC 7518 §3.4 and RFC 8555 sections 6.2–6.5.
import { createPublicKey, verify } from 'node:crypto';
import { createInterface } from 'node:readline';

const encode = (text) => Buffer.from(text).toString('base64url');
function check(expression) {
  if (!expression) throw new Error('JWS reference check failed');
}

// Derive the inputs independently. The sending process supplies no expected segment or digest.
function* inputs() {
  const url = 'https://CA.example:443?x=%2F&x=%2f';
  const kid = 'https://ca.example/A?x=%2f&x=%2F';
  const lookup = '{ "onlyReturnExisting": true }\r\n';
  for (let size = 1; size <= 384; size++) {
    const nonce = Buffer.alloc(size).toString('base64url');
    const kind = nonce.length % 3;
    yield [url, kind === 0 ? null : kid, [lookup, '', '{}'][kind], nonce];
  }
  // Design §4.3. These limits apply after the exact URL spelling has been preserved.
  yield [
    'https://CA.example:443/UP?x=%2F&x=%2f&value='.padEnd(8192, 'x'),
    'https://ca.example/acct?x='.padEnd(8192, 'x'),
    '{}',
    'AwQ',
  ];
  yield [url, null, '{}'.padEnd(785620, ' '), 'A'.repeat(512)];
}

async function receive() {
  const records = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const expected = inputs();
  let jwk;
  let key;
  let count = 0;
  let maximum = 0;
  for await (const wire of records) {
    if (!key) {
      jwk = JSON.parse(wire);
      check(jwk.kty === 'EC' && jwk.crv === 'P-256');
      check(wire === JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y }));
      key = createPublicKey({ format: 'jwk', key: jwk });
      continue;
    }
    const [url, kid, message, nonce] = expected.next().value;
    const { payload, protected: header, signature } = JSON.parse(wire);
    check(wire === JSON.stringify({ payload, protected: header, signature }));
    const reference = kid === null ? { jwk } : { kid };
    check(header === encode(JSON.stringify({ alg: 'ES256', ...reference, nonce, url })));
    check(payload === encode(message));
    const signatureBytes = Buffer.from(signature, 'base64url');
    check(signatureBytes.length === 64 && encode(signatureBytes) === signature);
    const input = Buffer.from(header + '.' + payload, 'ascii');
    const options = { key, dsaEncoding: 'ieee-p1363' };
    check(verify('sha256', input, options, signatureBytes));
    // The negative control uses a different message with the same public key and signature.
    check(!verify('sha256', Buffer.concat([input, Buffer.from('A')]), options, signatureBytes));
    count++;
    maximum = Math.max(maximum, Buffer.byteLength(wire));
  }
  check(expected.next().done && count === 386 && maximum === 1048576);
}

// Never put input records or lower-level errors in routine output.
receive().catch(() => {
  process.exitCode = 1;
});
