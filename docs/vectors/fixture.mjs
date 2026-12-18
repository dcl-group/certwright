// Helpers for the offline fixtures only. These routines are not client implementations.
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const load = (name) =>
  JSON.parse(readFileSync(new URL('./' + name + '.json', import.meta.url), 'utf8'));
export const encode = (input) => Buffer.from(input).toString('base64url');
export const digest = (input) => createHash('sha256').update(input).digest('base64url');

// Deterministic compact spelling for these fixtures. Arrays retain their original order.
export const compact = (value) =>
  JSON.stringify(value, (_, item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
    return Object.fromEntries(
      Object.keys(item)
        .sort()
        .map((key) => [key, item[key]]),
    );
  });

// Node decoders can silently ignore whitespace, padding or an incomplete hex octet.
export function decodeExact(value, encoding = 'base64url', expectedLength) {
  assert.equal(typeof value, 'string');
  const bytes = Buffer.from(value, encoding);
  assert.equal(bytes.toString(encoding), value);
  if (expectedLength !== undefined) assert.equal(bytes.length, expectedLength);
  return bytes;
}

export function publicPoint(jwk) {
  assert.deepEqual(Object.keys(jwk).sort(), ['crv', 'kty', 'x', 'y']);
  assert.equal(jwk.kty, 'EC');
  assert.equal(jwk.crv, 'P-256');
  decodeExact(jwk.x, 'base64url', 32);
  decodeExact(jwk.y, 'base64url', 32);
  return createPublicKey({ key: jwk, format: 'jwk' });
}

export function validNonce(value) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 512 &&
    Buffer.from(value, 'base64url').toString('base64url') === value
  );
}

export function dnsTxt(token, thumbprint) {
  if (token.length < 22 || token.length > 256 || /[^A-Za-z0-9_-]/u.test(token)) return null;
  return digest(token + '.' + thumbprint);
}
