import test from 'node:test';
import assert from 'node:assert/strict';
import { hashValue, redactError, redactJson, redactObject } from '../src/index.js';

const GH = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';
const ANT = 'sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz';

test('sensitive keys are redacted, other fields survive', () => {
  const out = redactObject({ user: 'badhon', password: 'p@ssw0rd123', apiKey: 'abcdef123456', note: 'ok' });
  assert.equal(out.user, 'badhon');
  assert.equal(out.note, 'ok');
  assert.equal(out.password, `[REDACTED:sensitive-key:${hashValue('p@ssw0rd123')}]`);
  assert.equal(out.apiKey, `[REDACTED:sensitive-key:${hashValue('abcdef123456')}]`);
});

test('strings inside the object are redacted with the text rules', () => {
  const out = redactObject({ msg: `leaked ${GH}`, list: ['ok', ANT], nested: { deep: [GH] } });
  assert.match(out.msg, /\[REDACTED:github-token:[0-9a-f]{8}\]/);
  assert.equal(out.list[0], 'ok');
  assert.match(out.list[1], /\[REDACTED:anthropic-key:[0-9a-f]{8}\]/);
  assert.match(out.nested.deep[0], /\[REDACTED:github-token:[0-9a-f]{8}\]/);
});

test('numeric values under sensitive keys are redacted too', () => {
  const out = redactObject({ pin: 1234, password: 123456, token: 0 });
  assert.equal(out.pin, 1234);
  assert.match(out.password, /^\[REDACTED:sensitive-key:[0-9a-f]{8}\]$/);
  assert.match(out.token, /^\[REDACTED:sensitive-key:[0-9a-f]{8}\]$/);
});

test('empty strings, booleans and null are left alone', () => {
  const out = redactObject({ password: '', secret: true, token: null });
  assert.equal(out.password, '');
  assert.equal(out.secret, true);
  assert.equal(out.token, null);
});

test('object redaction is idempotent', () => {
  const input = { password: 'p@ssw0rd123', nested: { apiKey: 'abcdef123456', note: `x ${GH}` } };
  const once = redactObject(input);
  const twice = redactObject(once);
  assert.deepEqual(twice, once);
});

test('circular references do not hang and become [Circular]', () => {
  const node = { name: 'root' };
  node.self = node;
  const out = redactObject(node);
  assert.equal(out.self, '[Circular]');
  assert.equal(out.name, 'root');
});

test('Date values are cloned, not redacted', () => {
  const when = new Date('2026-01-02T03:04:05.000Z');
  const out = redactObject({ when, at: when });
  assert.ok(out.when instanceof Date);
  assert.equal(out.when.getTime(), when.getTime());
});

test('Map and Set values are walked', () => {
  const out = redactObject({ map: new Map([['token', 'abc123def456']]), set: new Set([GH]) });
  assert.match(out.map.token, /^\[REDACTED:sensitive-key:/);
  assert.match(out.set[0], /^\[REDACTED:github-token:/);
});

test('Error values become redacted descriptors', () => {
  const err = new Error(`boom ${GH}`);
  const out = redactObject({ err });
  assert.equal(out.err.name, 'Error');
  assert.match(out.err.message, /\[REDACTED:github-token:[0-9a-f]{8}\]/);
  assert.ok(!out.err.stack.includes(GH));
});

test('redactError keeps useful fields and redacts message, stack and cause', () => {
  const cause = new Error(`cause ${ANT}`);
  const err = new Error(`failed with ${GH}`, { cause });
  err.code = 'E_UPSTREAM';
  const out = redactError(err);
  assert.equal(out.name, 'Error');
  assert.equal(out.code, 'E_UPSTREAM');
  assert.ok(!out.message.includes(GH));
  assert.ok(!out.stack.includes(GH));
  assert.ok(!out.cause.message.includes(ANT));
  assert.equal(redactError('plain string').name, 'Error');
});

test('redactJson redacts object-aware and stays compact JSON', () => {
  const input = JSON.stringify({ password: 'p@ssw0rd123', note: `leaked ${GH}`, list: ['ok', ANT] });
  const out = redactJson(input);
  const parsed = JSON.parse(out);
  assert.equal(parsed.password, `[REDACTED:sensitive-key:${hashValue('p@ssw0rd123')}]`);
  assert.match(parsed.note, /\[REDACTED:github-token:/);
  assert.match(parsed.list[1], /\[REDACTED:anthropic-key:/);
  assert.equal(parsed.list[0], 'ok');
  assert.ok(!out.includes('\n'));
  assert.ok(!out.includes(GH));
  assert.ok(!out.includes(ANT));
});

test('redactJson falls back to text redaction for invalid JSON', () => {
  const out = redactJson(`not json password=hunter2pass`);
  assert.match(out, /password=\[REDACTED:sensitive-kv:[0-9a-f]{8}\]/);
});

test('redactJson is idempotent', () => {
  const input = JSON.stringify({ token: 'abc123def456', msg: `x ${GH}` });
  const once = redactJson(input);
  assert.equal(redactJson(once), once);
});
