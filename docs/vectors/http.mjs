// Reference checks for the specific synthetic grammar in http.json, never for network input.
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { decodeExact, load } from './fixture.mjs';
import { parseProperties } from './properties.mjs';

const days = 'Sunday Monday Tuesday Wednesday Thursday Friday Saturday'.split(' ');
const months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');

// RFC 9110 section 5.6.7. Avoid host-specific parsing of two-digit years.
function dateSeconds(input, now) {
  const imf = /^([A-Z][a-z]{2}), (\d\d) ([A-Z][a-z]{2}) (\d{4}) (\d\d:\d\d:\d\d) GMT$/.exec(input);
  const old = /^([A-Z][a-z]+), (\d\d)-([A-Z][a-z]{2})-(\d\d) (\d\d:\d\d:\d\d) GMT$/.exec(input);
  const asc = /^([A-Z][a-z]{2}) ([A-Z][a-z]{2}) ( \d|\d\d) (\d\d:\d\d:\d\d) (\d{4})$/.exec(input);
  if (!imf && !old && !asc) return null;
  const [, day, dd, mon, yyyy, time] = imf || old || [null, asc[1], asc[3], asc[2], asc[5], asc[4]];
  const month = months.indexOf(mon);
  const [h, m, s] = time.split(':').map(Number);
  let year = Number(yyyy);
  if (old) {
    const limit = new Date(now * 1000);
    // Local policy keeps a leap-day anniversary in February.
    const lastYear = limit.getUTCFullYear() + 50;
    const lastDay = new Date(Date.UTC(lastYear, limit.getUTCMonth() + 1, 0)).getUTCDate();
    limit.setUTCFullYear(lastYear, limit.getUTCMonth(), Math.min(limit.getUTCDate(), lastDay));
    year += Math.floor(limit.getUTCFullYear() / 100) * 100;
    if (Date.UTC(year, month, +dd, h, m, s) > limit.valueOf()) year -= 100;
  }
  if (month < 0 || h > 23 || m > 59 || s > 59 || year < 100) return null;
  const d = new Date(Date.UTC(year, month, +dd, h, m, s));
  const weekday = days[d.getUTCDay()];
  if (
    d.getUTCMonth() !== month ||
    d.getUTCDate() !== +dd ||
    day !== (old ? weekday : weekday.slice(0, 3))
  )
    return null;
  return d.valueOf() / 1000;
}

function advice({ fields, date }, now) {
  if (!fields.length) return 'missing';
  if (fields.length !== 1) return 'ambiguous';
  const [field] = fields;
  if (/^[0-9]+$/.test(field)) {
    const seconds = BigInt(field);
    return seconds > 2n ** 64n - 1n || BigInt(now) + seconds > 253402300799n
      ? 'overflow'
      : Number(seconds);
  }
  const time = dateSeconds(field, now);
  if (time === null) return 'invalid';
  const server = dateSeconds(date, now);
  return Math.max(0, time - now, server === null ? 0 : time - server);
}

class InvalidFixture extends Error {}
function requireValid(value) {
  if (!value) throw new InvalidFixture();
}

// RFC 8288 section 3. Restrict comparisons to these same-origin synthetic targets.
// URL resolves the simple fixture paths only. It is not the client's wire URL policy.
function linkFacts(fields, base, directory) {
  const targets = new Map();
  const indexes = new Set();
  let malformed = false;
  let ambiguous = false;
  let count = 0;
  for (const field of fields) {
    let rest = field;
    const take = (regex) => {
      const match = regex.exec(rest);
      requireValid(match);
      rest = rest.slice(match[0].length);
      return match;
    };
    do {
      requireValid(++count <= 32);
      const [, path] = take(/^\s*<([^<>]+)>\s*/);
      const params = new Map();
      while (rest.startsWith(';')) {
        const [, name, quoted, token] = take(
          /^;\s*([A-Za-z-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([A-Za-z0-9-]+))\s*/,
        );
        const key = name.toLowerCase();
        requireValid(!params.has(key));
        params.set(key, token ?? quoted.replace(/\\(.)/g, '$1'));
      }
      const anchored = !params.has('anchor') || new URL(params.get('anchor'), base).href === base;
      const relations = (params.get('rel') ?? '').toLowerCase().split(/ +/);
      if (anchored && relations.includes('index')) {
        // RFC 8555 section 7.1. An index is diagnostic, never a path for a signed request.
        const url = URL.canParse(path, base) ? new URL(path, base) : null;
        if (
          !url ||
          url.protocol !== 'https:' ||
          url.username ||
          url.password ||
          /[^\x21-\x7e]|[#\\]|%(?![0-9a-f]{2})/iu.test(path)
        )
          malformed = true;
        else indexes.add(/^https:\/\//i.test(path) ? path : url.href);
        if (
          relations.some((rel) =>
            ['up', 'next', 'alternate', 'acme-optional-alternate'].includes(rel),
          )
        )
          ambiguous = true;
      } else if (anchored) {
        for (const rel of relations) {
          if (!['alternate', 'acme-optional-alternate'].includes(rel)) continue;
          const url = new URL(path, base);
          requireValid(
            url.origin === new URL(base).origin && !url.username && !url.password && !url.hash,
          );
          if (!targets.has(url.href)) targets.set(url.href, new Set());
          targets.get(url.href).add(rel);
        }
      }
      if (!rest) break;
      take(/^,\s*/);
      requireValid(rest.length);
    } while (rest);
  }
  let index = 'missing';
  if (malformed) index = 'invalid';
  else if (ambiguous || indexes.size > 1) index = 'ambiguous';
  else if (indexes.size) index = indexes.has(directory) ? 'match' : 'mismatch';
  return { index, paths: Array.from(targets, ([url, rels]) => [url, ...rels]) };
}

function links(fields, base) {
  return linkFacts(fields, base).paths;
}

function checkIndexes(base) {
  // Synthetic RFC 8288 section 3 links. Compare the configured spelling exactly.
  const directory = 'https://ca.example/directory';
  const match = '</directory>; rel=index';
  const other = '</foreign>; rel=index';
  const cases = [
    [[], 'missing'],
    [[match], 'match'],
    [['<../directory>; rel="INDEX"'], 'match'],
    [[match, match], 'match'],
    [[other], 'mismatch'],
    [['<https://ca.example:443/directory>; rel=index'], 'mismatch'],
    [['<https://other.example/directory>; rel=index'], 'mismatch'],
    [['<http://ca.example/directory>; rel=index'], 'invalid'],
    [['<https://ca.example/%ZZ>; rel=index'], 'invalid'],
    [[match + '; anchor="/other"'], 'missing'],
    [[match, other], 'ambiguous'],
    [['</directory>; rel="index alternate"'], 'ambiguous'],
  ];
  for (const [fields, index] of cases)
    assert.deepEqual(linkFacts(fields, base, directory), { index, paths: [] });
  assert.deepEqual(linkFacts([match, '<8>; rel=alternate'], base, directory), {
    index: 'match',
    paths: [['https://ca.example/certificates/8', 'alternate']],
  });
  return cases.length + 1;
}

function makePem({ blocks, eol = '\n', gap = 0, fault }, flow) {
  const data = {
    leaf: ['CERTIFICATE', decodeExact(flow.leafDer)],
    issuer: ['CERTIFICATE', decodeExact(flow.issuerDer)],
    'wrong-label': ['PRIVATE KEY', Buffer.of(0)],
    properties: ['CERTIFICATE PROPERTIES', Buffer.of(0, 0)],
    groups: [
      'CERTIFICATE PROPERTIES',
      Buffer.from('ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==', 'base64'),
    ],
    damaged: ['CERTIFICATE PROPERTIES', Buffer.of(0, 1)],
  };
  const rendered = blocks
    .map((name) => {
      const [label, bytes] = data[name];
      const raw = fault === 'trailing-der' ? Buffer.concat([bytes, Buffer.of(0)]) : bytes;
      const lines = raw.toString('base64').match(fault === 'short-wrap' ? /.{1,60}/g : /.{1,64}/g);
      if (fault === 'non-base64') lines[0] = '!' + lines[0].slice(1);
      return ['-----BEGIN ' + label + '-----', ...lines, '-----END ' + label + '-----', ''].join(
        eol,
      );
    })
    .join(eol.repeat(gap));
  if (fault === 'no-final-eol') return rendered.slice(0, -eol.length);
  if (fault === 'trailing-text') return rendered + 'extra';
  if (fault === 'leading-blank') return eol + rendered;
  if (fault === 'trailing-blank') return rendered + eol;
  if (fault === 'space-gap' || fault === 'gap-before-issuer') {
    // Change only the separator after the leaf. Leave properties adjacent to it.
    const boundary = '-----END CERTIFICATE-----' + eol;
    assert.equal(blocks.at(-1), 'issuer');
    return rendered.replace(boundary, boundary + (fault === 'space-gap' ? ' ' : '') + eol);
  }
  return rendered;
}

// RFC 7468 section 3, RFC 8555 section 9.1, erratum 5983 and TAI-08 section 7.3.
function pem(text, extended, chain = []) {
  const lines = text.split(/\r\n|\r|\n/);
  requireValid(lines.pop() === '');
  let count = 0;
  let metadata;
  while (lines.length) {
    const property = extended && metadata === undefined;
    const label = property ? 'CERTIFICATE PROPERTIES' : 'CERTIFICATE';
    requireValid(lines.shift() === '-----BEGIN ' + label + '-----');
    const encoded = [];
    while (lines.length && !lines[0].startsWith('-----')) encoded.push(lines.shift());
    requireValid(lines.shift() === '-----END ' + label + '-----');
    requireValid(
      encoded.length &&
        encoded.every(
          (line, i) =>
            line.length >= 1 && (i === encoded.length - 1 ? line.length <= 64 : line.length === 64),
        ),
    );
    const payload = encoded.join('');
    const bytes = Buffer.from(payload, 'base64');
    requireValid(bytes.toString('base64') === payload);
    if (property) {
      metadata = parseProperties(bytes);
    } else {
      requireValid(++count <= 16);
      requireValid(new X509Certificate(bytes).raw.equals(bytes));
      chain.push(bytes);
    }
    // Local exception to erratum 5983 for ordinary chains only (design section 8.1).
    if (!extended && lines.length > 1 && lines[0] === '') lines.shift();
  }
  requireValid(count);
  if (!extended) return 'ordinary';
  return metadata.length ? 'extended-groups' : 'extended-empty';
}

export function checkHttp() {
  const http = load('http');
  const now = Date.parse(http.observed) / 1000;
  const flow = load('flow');
  assert.deepEqual([http.retry.length, http.links.length, http.pem.length], [23, 11, 26]);
  for (const entry of http.retry) {
    const received = entry.observed ? Date.parse(entry.observed) / 1000 : now;
    assert.equal(advice(entry, received), entry.result);
  }
  for (const { fields, result } of http.links) {
    if (result === 'reject') assert.throws(() => links(fields, http.base), InvalidFixture);
    else assert.deepEqual(links(fields, http.base), result);
  }
  assert.throws(() => links(Array(33).fill('<8>; rel=alternate'), http.base), InvalidFixture);
  for (const gap of [0, 1]) {
    const chain = [];
    const text = makePem({ blocks: ['leaf', 'issuer'], gap }, flow);
    assert.equal(pem(text, false, chain), 'ordinary');
    assert.deepEqual(chain, [decodeExact(flow.leafDer), decodeExact(flow.issuerDer)]);
  }
  for (const entry of http.pem) {
    const text = makePem(entry, flow);
    if (entry.result === 'reject')
      assert.throws(
        () => pem(text, entry.extended),
        (e) => e instanceof InvalidFixture || e.message === 'reject-truncated-list',
      );
    else assert.equal(pem(text, entry.extended), entry.result);
  }
  return http.retry.length + http.links.length + http.pem.length + checkIndexes(http.base);
}
