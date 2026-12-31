import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  createScrubber,
  hashValue,
  lineColumn,
  PLACEHOLDER_RE,
  redact,
  redactText,
  Scrubber,
} from '../src/index.js';

const GH = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';
const ANT = 'sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz';

test('redactText returns just the safe string', () => {
  assert.equal(typeof redactText(`x ${GH}`), 'string');
  assert.match(redactText(`x ${GH}`), /^x \[REDACTED:github-token:[0-9a-f]{8}\]$/);
});

test('hashValue is the first 8 hex chars of sha256(secret)', () => {
  const expected = createHash('sha256').update(GH, 'utf8').digest('hex').slice(0, 8);
  assert.equal(hashValue(GH), expected);
  assert.equal(hashValue(GH), hashValue(GH));
});

test('findings carry rule, position, line/column, hash and placeholder', () => {
  const input = `line one\nline two ${GH}`;
  const r = redact(input);
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.equal(f.type, 'github-token');
  assert.equal(f.ruleId, 'github-token');
  assert.equal(f.line, 2);
  assert.equal(f.column, 10);
  assert.equal(f.start, input.indexOf(GH));
  assert.equal(f.end, input.indexOf(GH) + GH.length);
  assert.equal(f.hash, hashValue(GH));
  assert.equal(f.placeholder, `[REDACTED:github-token:${f.hash}]`);
  assert.match(f.placeholder, PLACEHOLDER_RE);
  assert.equal('value' in f, false);
});

test('includeValues exposes the raw secret only on request', () => {
  const r = redact(`x ${GH}`, { includeValues: true });
  assert.equal(r.findings[0].value, GH);
});

test('placeholder can be a function', () => {
  const r = redact(`x ${GH}`, { placeholder: ({ type, hash }) => `<${type}/${hash.slice(0, 4)}>` });
  assert.equal(r.text, `x <github-token/${hashValue(GH).slice(0, 4)}>`);
});

test('allowlist accepts strings and regular expressions', () => {
  assert.equal(redact(`x ${GH}`, { allowlist: [GH] }).text, `x ${GH}`);
  assert.equal(redact(`x ${GH}`, { allowlist: [/^ghp_/] }).text, `x ${GH}`);
  assert.match(redact(`x ${GH} ${ANT}`, { allowlist: [/^ghp_/] }).text, /\[REDACTED:anthropic-key:/);
});

test('disable and only accept a string or an array', () => {
  assert.equal(redact(`x ${GH}`, { disable: 'github-token' }).text, `x ${GH}`);
  assert.equal(redact(`x ${GH}`, { disable: ['github-token'] }).text, `x ${GH}`);
  const only = redact(`${GH} ${ANT}`, { only: 'github-token' });
  assert.equal(only.findings.length, 1);
  assert.equal(only.findings[0].type, 'github-token');
  assert.ok(only.text.includes(ANT));
});

test('redaction is idempotent', () => {
  const doc = [`token ${GH}`, `key=${ANT}`, 'password=hunter2pass', 'Authorization: Bearer x'.replace('x', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')].join('\n');
  const once = redact(doc).text;
  assert.equal(redact(once).text, once);
  assert.equal(redact(once).findings.length, 0);
});

test('a placeholder on its own is left alone', () => {
  const once = redact(`token ${GH}`).text;
  const again = redact(`prefix ${once} suffix`);
  assert.equal(again.findings.length, 0);
  assert.equal(again.text, `prefix ${once} suffix`);
});

test('invalid options throw descriptive errors', () => {
  assert.throws(() => redact('x', { mode: 'bogus' }), /unknown mode/);
  assert.throws(() => redact('x', { only: ['does-not-exist'] }), /no rules matched/);
  assert.throws(() => redact('x', { entropyThreshold: 'nope' }), /entropyThreshold must be a number/);
  assert.throws(() => redact(123), /expects a string/);
  assert.throws(() => redact('x', null), /options must be an object/);
});

test('a scrubber is reusable and keeps its configuration', () => {
  const scrubber = createScrubber({ mode: 'hash' });
  assert.ok(scrubber instanceof Scrubber);
  const a = scrubber.redactText(`a ${GH}`);
  const b = scrubber.redactText(`b ${GH}`);
  assert.equal(a, `a [REDACTED:${hashValue(GH)}]`);
  assert.equal(b, `b [REDACTED:${hashValue(GH)}]`);
});

test('lineColumn counts lines and columns from 1', () => {
  assert.deepEqual(lineColumn('abc\ndef', 0), { line: 1, column: 1 });
  assert.deepEqual(lineColumn('abc\ndef', 4), { line: 2, column: 1 });
  assert.deepEqual(lineColumn('abc\ndef', 6), { line: 2, column: 3 });
});

test('empty and clean text pass through untouched', () => {
  assert.deepEqual(redact('').text, '');
  assert.deepEqual(redact('').findings, []);
  const clean = 'hello world, nothing secret here';
  assert.equal(redact(clean).text, clean);
  assert.equal(redact(clean).findings.length, 0);
});
