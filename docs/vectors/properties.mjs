// TAI-08 sections 5.3.1 and 7. A reference reader for synthetic cases and the published sample.
import assert from 'node:assert/strict';
import { decodeExact, load } from './fixture.mjs';

class InvalidProperty extends Error {}
function reject(reason) {
  throw new InvalidProperty('reject-' + reason);
}

class Cursor {
  constructor(bytes) {
    this.bytes = bytes;
    this.at = 0;
  }
  get left() {
    return this.bytes.length - this.at;
  }
  take(size, reason) {
    if (size > this.left) reject(reason);
    const start = this.at;
    this.at += size;
    return this.bytes.subarray(start, this.at);
  }
  byte(reason) {
    return this.take(1, reason)[0];
  }
  word(reason) {
    return this.take(2, reason).readUInt16BE();
  }

  // X.690 subidentifiers need arbitrary precision. Only an upper bound admits infinity.
  component(context) {
    const id = context === 'id';
    const reason = id ? 'truncated-id' : 'incomplete-bound';
    let part = this.byte(reason);
    if (part === 0x80) {
      if (context === 'upper') return null;
      reject(id ? 'nonminimal-id' : 'infinite-lower');
    }
    let value = BigInt(part & 0x7f);
    while (part & 0x80) {
      part = this.byte(reason);
      value = (value << 7n) | BigInt(part & 0x7f);
    }
    return value;
  }
}

function anchorId(bytes) {
  if (!bytes.length) reject('empty-id');
  if (bytes.length > 32) reject('long-id');
  const cursor = new Cursor(bytes);
  const parts = [];
  while (cursor.left) parts.push(cursor.component('id'));
  return parts.join('.');
}

function groups(bytes) {
  const values = new Cursor(bytes);
  const length = values.word('groups-length');
  if (length !== values.left) reject('groups-length');
  if (!length) reject('empty-groups');
  const patterns = [];
  while (values.left) {
    if (patterns.length === 256) reject('too-many-patterns');
    const size = values.byte('truncated-pattern');
    // TAI allows an empty pattern. The selected local profile excludes it.
    if (!size) reject('empty-pattern');
    const pattern = new Cursor(values.take(size, 'truncated-pattern'));
    const pairs = [];
    while (pattern.left) {
      const min = pattern.component('lower');
      if (!pattern.left) reject('unpaired-lower');
      const max = pattern.component('upper');
      if (max !== null && min > max) reject('inverted-range');
      pairs.push([min, max]);
    }
    patterns.push(pairs);
  }
  return patterns;
}

export function parseProperties(bytes) {
  const input = new Cursor(bytes);
  const length = input.word('missing-length');
  if (length < input.left) reject('trailing-octet');
  if (length > input.left) reject('truncated-list');
  let previous = -1;
  const entries = [];
  while (input.left) {
    if (entries.length === 256) reject('too-many-properties');
    const type = input.word('truncated-entry');
    const size = input.word('truncated-entry');
    const data = input.take(size, 'truncated-value');
    if (type === previous)
      reject(type === 0 ? 'duplicate-id' : type === 1 ? 'duplicate-groups' : 'duplicate-unknown');
    if (type < previous) reject('unsorted');
    previous = type;
    const value = type === 0 ? anchorId(data) : type === 1 ? groups(data) : data.toString('hex');
    entries.push([type, value]);
  }
  return entries;
}

export function checkProperties() {
  const { cases } = load('properties');
  const expected = new Map([
    ['empty', []],
    ['id-32473.1', [[0, '32473.1']]],
    ['id-zero', [[0, '0']]],
    ['id-32-components', [[0, Array(32).fill('1').join('.')]]],
    ['preserve-unknown', [[0xfffe, 'ab']]],
    ['preserve-reserved', [[2, '01ff']]],
    [
      'id-and-two-groups',
      [
        [0, '32473.1'],
        [
          1,
          [
            [
              [2187n, 2187n],
              [2n, 2n],
              [100n, 200n],
            ],
            [
              [32473n, 32473n],
              [3n, 3n],
              [42n, null],
              [100n, 200n],
            ],
          ],
        ],
      ],
    ],
    ['large-bound', [[1, [[[2n ** 70n, null]]]]]],
    ['finite-upper-128', [[1, [[[0n, 128n]]]]]],
  ]);
  assert.equal(cases.length, 30);
  assert.equal(new Set(cases.map(({ result }) => result)).size, cases.length);
  for (const { hex, result } of cases) {
    const bytes = decodeExact(hex, 'hex');
    if (result === 'id-and-two-groups') {
      assert.equal(
        bytes.toString('base64'),
        'ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==',
      );
    }
    if (result.startsWith('reject-')) {
      assert.throws(
        () => parseProperties(bytes),
        (e) => e instanceof InvalidProperty && e.message === result,
        result,
      );
    } else {
      assert(expected.has(result));
      assert.deepEqual(parseProperties(bytes), expected.get(result), result);
      expected.delete(result);
    }
  }
  assert.equal(expected.size, 0);
  // Exercise both allocation ceilings without a long fixture of repeated fields.
  const word = (n) => Buffer.from([n >> 8, n & 255]);
  const frame = (b) => Buffer.concat([word(b.length), b]);
  for (const n of [256, 257]) {
    const properties = frame(
      Buffer.concat(Array.from({ length: n }, (_, i) => Buffer.concat([word(i + 2), word(0)]))),
    );
    const patterns = frame(
      Buffer.concat([word(1), frame(frame(Buffer.from('020102'.repeat(n), 'hex')))]),
    );
    if (n === 256) {
      assert.equal(parseProperties(properties).length, n);
      assert.equal(parseProperties(patterns)[0][1].length, n);
    } else {
      assert.throws(() => parseProperties(properties), /reject-too-many-properties/);
      assert.throws(() => parseProperties(patterns), /reject-too-many-patterns/);
    }
  }
  return cases.length;
}
