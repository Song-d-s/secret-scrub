import test from 'node:test';
import assert from 'node:assert/strict';
import { redact, scanEntropy, shannonEntropy } from '../src/index.js';

const HIGH = 'Xk9fQ2mZ7pL4vR8tW3yB6nJ1cH5sD0aE'; // 32 chars, mixed case + digits
const UUID = '550e8400-e29b-41d4-a716-446655440000';
const SHA = '9fceb02d0ae598e95dc970b74767f19372d61af8';

test('shannonEntropy computes bits per character', () => {
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaa'), 0);
  assert.equal(shannonEntropy('ab'), 1);
  assert.equal(shannonEntropy('abcd'), 2);
  assert.ok(Math.abs(shannonEntropy('0123456789abcdef') - 4) < 1e-9);
});

test('high-entropy token next to a secret keyword is flagged', () => {
  const hits = scanEntropy(`the api key is ${HIGH} ok`);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].value, HIGH);
  const r = redact(`the api key is ${HIGH} ok`);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].type, 'generic-entropy');
});

test('high-entropy token without a keyword context is ignored', () => {
  assert.equal(scanEntropy(`just some value ${HIGH} here`).length, 0);
  assert.equal(redact(`just some value ${HIGH} here`).findings.length, 0);
});

test('UUIDs are never entropy-flagged, even after a keyword', () => {
  assert.equal(scanEntropy(`secret ${UUID}`).length, 0);
  assert.equal(redact(`secret id ${UUID}`).findings.length, 0);
});

test('git hashes and kebab-case slugs are not flagged', () => {
  assert.equal(redact(`commit ${SHA}`).findings.length, 0);
  assert.equal(redact('token some-long-kebab-case-slug-2024').findings.length, 0);
});

test('long lowercase hex next to a keyword is flagged (hex >= 32)', () => {
  const hex32 = 'a3f9c1d7e2b8460f9a1c3e5d7b9f0a2c';
  assert.equal(scanEntropy(`secret ${hex32}`).length, 1);
  assert.equal(scanEntropy(`value ${hex32}`).length, 0);
});

test('threshold raises or lowers sensitivity', () => {
  const text = `token ${HIGH}`;
  assert.equal(scanEntropy(text, { threshold: 3.5 }).length, 1);
  assert.equal(scanEntropy(text, { threshold: 6 }).length, 0);
});

test('entropy can be disabled', () => {
  const text = `the api key is ${HIGH} ok`;
  assert.equal(redact(text).findings.length, 1);
  assert.equal(redact(text, { entropy: false }).findings.length, 0);
  assert.equal(redact(text, { disable: ['generic-entropy'] }).findings.length, 0);
});

test('a specific rule wins when it overlaps the entropy candidate', () => {
  const gh = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';
  const r = redact(`token ${gh}`);
  assert.deepEqual(r.findings.map((f) => f.type), ['github-token']);
});
