// Synthetic policy checks only. No account data, certificates or network input.
import assert from 'node:assert/strict';
import { decodeExact } from './fixture.mjs';
import { parseProperties } from './properties.mjs';

// RFC 8555 section 7.3.4 requires ASCII. Section 5.1 of this design narrows it locally.
function checkKeyIds() {
  const cases = [
    ['x', true],
    [' a"B\\ ', true],
    ['x'.repeat(1024), true],
    ['x'.repeat(1025), false],
    ['', false],
    ['账号', false],
    ['a\n', false],
    ['\u007f', false],
    [JSON.parse('"\\u00e9"'), false],
  ];
  for (const [kid, valid] of cases) {
    const accepted = kid.length >= 1 && kid.length <= 1024 && !/[^\x20-\x7e]/u.test(kid);
    assert.equal(accepted, valid);
    if (accepted) assert.equal(JSON.parse(JSON.stringify({ kid })).kid, kid);
  }
  return cases.length;
}

// RFC 8555 section 6.1 and RFC 9110 section 10.1.5, with the local product grammar.
function checkProducts() {
  const cases = [
    ['adapter/1.2-rc_1', true],
    ['p/' + '1'.repeat(62), true],
    ['p/' + '1'.repeat(63), false],
    ['/1', false],
    ['adapter/', false],
    ['adapter', false],
    ['adapter/1/2', false],
    ['adapter/1 extra', false],
    ['adapter/1\r\n', false],
  ];
  for (const [value, valid] of cases) {
    const parts = value.split('/');
    assert.equal(
      value.length <= 64 &&
        parts.length === 2 &&
        parts.every((part) => part.length > 0 && !/[^A-Za-z0-9._-]/u.test(part)),
      valid,
    );
  }
  return cases.length;
}

// RFC 9110 sections 5.6.3 and 8.4.1, RFC 9112 section 7. Pre-split field occurrences.
function checkCodings() {
  let total = 0;
  for (const [token, mixed] of [
    ['identity', 'iDenTitY'],
    ['chunked', 'CHunKEd'],
  ]) {
    const cases = [
      [[token], true],
      [[mixed], true],
      [[' \t' + mixed + '\t '], true],
      [[mixed, token], false],
      [[token + ', ' + token], false],
      [[token + ','], false],
      [[token + ';x=1'], false],
      [['"' + token + '"'], false],
      [[token + '\u00a0'], false],
      [[token + '\n'], false],
      [['gzip'], false],
      [[''], false],
    ];
    for (const [fields, valid] of cases) {
      const value = fields[0].replace(/^[ \t]+|[ \t]+$/gu, '');
      assert.equal(
        fields.length === 1 && !/[^a-zA-Z]/u.test(value) && value.toLowerCase() === token,
        valid,
      );
      total++;
    }
  }
  return total;
}

// MTC-09 sections 5.2 and 8.2.1, TAI-08 section 7.1. These are selection hints only.
// Decode the type-0 property separately for each representation of the example.
function checkAnchorIds() {
  const readId = (hex) => parseProperties(decodeExact(hex, 'hex'))[0][1];
  const ca = '32473.100';
  const standalone = readId('00080000000481fd5964');
  const relative = readId('000b0000000781fd596401082a');
  const group = '32473.100.2.8.42';
  assert.equal(standalone, ca);
  assert.equal(relative, ca + '.1.8.42');
  assert.equal(new Set([standalone, relative, group]).size, 3);

  // The verifier supplies authenticated facts independently of either property.
  const primary = { ca, log: 8, index: 17, entry: 'A', anchor: standalone };
  const alternate = { ...primary, anchor: relative };
  const sameEntry = (a, b) => ['ca', 'log', 'index', 'entry'].every((k) => a[k] === b[k]);
  assert(sameEntry(primary, alternate));
  for (const change of [{ ca: '32473.101' }, { log: 9 }, { index: 18 }, { entry: 'B' }]) {
    assert(!sameEntry(primary, { ...alternate, ...change }));
  }
}

// RFC 8555 sections 7.1.3 and 7.4. The Location is outside the response body.
// The local ceilings in sections 4.3 and 10.1 apply to different serialized objects.
function checkOrderSize() {
  const wireLimit = 1024 * 1024;
  const orderLimit = 1152 * 1024;
  const url = (prefix, length) => ('https://ca.example/' + prefix + '/').padEnd(length, 'a');
  const id = (byte) => Buffer.alloc(16, byte).toString('base64url');
  const slots = Array.from({ length: 128 }, (_, i) => i);
  const names = slots.map((i) => 'n' + i + '.example');
  const shared = {
    status: 'pending',
    authorizations: slots.map((i) => url('a' + i, 8150)),
    finalize: url('finalize', 40),
    expires: '2027-01-01T00:00:00Z',
  };
  const wire = {
    ...shared,
    identifiers: names.map((value) => ({ type: 'dns', value })),
  };
  const saved = {
    ...shared,
    schema: 1,
    kind: 'order',
    id: id(1),
    revision: 1,
    scope: id(2),
    generation: 1,
    directory: url('d', 34),
    dialect: 'classic',
    observed_at: '2026-12-18T00:00:00Z',
    parent_id: id(3),
    parent_revision: 1,
    intent: id(4),
    creation_attempt: id(5),
    creation_journal: id(6),
    expected_names: names,
    url: url('o', 8192),
  };
  const size = (object) => Buffer.byteLength(JSON.stringify(object));
  assert.equal(size(wire), 1048480);
  assert.equal(size(saved), 1054142);
  assert(size(wire) <= wireLimit && size(saved) > wireLimit && size(saved) <= orderLimit);
  assert.deepEqual(JSON.parse(JSON.stringify(saved)), saved);

  // Bound the local projection alone, even for combinations too big for one HTTP response.
  const longest = {
    ...saved,
    status: 'valid',
    directory: url('d', 512),
    finalize: url('f', 8192),
    certificate: url('c', 8192),
    authorizations: slots.map((i) => url('a' + i, 8192)),
    expected_names: slots.map((i) =>
      ['*', ('n' + i).padEnd(63, 'a'), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(45)].join('.'),
    ),
    requested_profile: '"'.repeat(256),
    selected_profile: '"'.repeat(256),
    replaces: id(7) + '.AQ',
    not_before: '2026-12-18T00:00:00Z',
    not_after: '2027-03-18T00:00:00Z',
  };
  assert(longest.expected_names.every((name) => name.length === 239));
  assert(size(longest) <= 1114496 && 1114496 < orderLimit);
  const bounded = (json, limit) => (Buffer.byteLength(json) <= limit ? JSON.parse(json) : null);
  for (const [object, limit] of [
    [wire, wireLimit],
    [longest, orderLimit],
  ]) {
    const json = JSON.stringify(object);
    for (const delta of [-1, 0, 1]) {
      const padded = json + ' '.repeat(limit + delta - size(object));
      assert.deepEqual(bounded(padded, limit), delta > 0 ? null : object);
    }
  }
}

export function checkBoundaries() {
  checkOrderSize();
  checkAnchorIds();
  return checkKeyIds() + checkProducts() + checkCodings();
}
