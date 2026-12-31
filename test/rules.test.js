import test from 'node:test';
import assert from 'node:assert/strict';
import {
  builtinRuleDefs,
  builtinRules,
  compileRule,
  listRules,
  RULES_AUTHOR,
  RULES_VERSION,
} from '../src/index.js';

test('built-in rule ids are unique', () => {
  const ids = builtinRuleDefs.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
});

test('every built-in rule compiles', () => {
  assert.equal(builtinRules.length, builtinRuleDefs.length);
  for (const rule of builtinRules) {
    assert.ok(rule.id);
    assert.ok(rule.category);
    assert.ok(rule.description);
    if (rule.type === 'regex') assert.ok(rule.regex instanceof RegExp);
  }
});

test('rule set covers the main secret families', () => {
  const ids = new Set(builtinRuleDefs.map((r) => r.id));
  for (const expected of [
    'anthropic-key', 'openai-key', 'github-token', 'gitlab-token', 'npm-token', 'pypi-token',
    'aws-access-key-id', 'stripe-key', 'slack-token', 'slack-webhook', 'jwt', 'private-key',
    'sensitive-kv', 'generic-entropy', 'authorization-header', 'basic-auth-url', 'sendgrid-key',
    'discord-webhook', 'telegram-bot-token', 'huggingface-token', 'google-api-key',
  ]) {
    assert.ok(ids.has(expected), `missing rule: ${expected}`);
  }
});

test('listRules returns id, category, description, type', () => {
  const rows = listRules();
  assert.equal(rows.length, builtinRuleDefs.length);
  for (const row of rows) {
    assert.equal(typeof row.id, 'string');
    assert.equal(typeof row.category, 'string');
    assert.equal(typeof row.description, 'string');
    assert.ok(['regex', 'entropy'].includes(row.type));
  }
});

test('rule metadata credits the author', () => {
  assert.equal(RULES_AUTHOR, 'Badhon EditzX');
  assert.equal(RULES_VERSION, '1.0.0');
});

test('compileRule validates its input', () => {
  assert.throws(() => compileRule({ regex: 'abc' }), /needs an "id"/);
  assert.throws(() => compileRule({ id: 'x' }), /needs a regex/);
  assert.throws(() => compileRule({ id: 'x', regex: '(' }), /Invalid regular expression/);
});

test('compileRule accepts RegExp and string regexes', () => {
  const a = compileRule({ id: 'a', regex: /x_[0-9]+/i });
  assert.equal(a.type, 'regex');
  assert.ok(a.regex.flags.includes('g'));
  assert.ok(a.regex.flags.includes('d'));
  const b = compileRule({ id: 'b', regex: 'y_[0-9]+', flags: 'g' });
  assert.ok(b.regex.flags.includes('g'));
});
