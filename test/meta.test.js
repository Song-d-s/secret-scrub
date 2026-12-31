import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (rel) => JSON.parse(readFileSync(new URL(rel, import.meta.url), 'utf8'));

test('python/secret_scrub/rules.json is in sync with rules/patterns.json', () => {
  const jsRules = read('../rules/patterns.json');
  const pyRules = read('../python/secret_scrub/rules.json');
  assert.deepEqual(pyRules, jsRules);
});

test('package.json and pyproject.toml agree on version and author', () => {
  const pkg = read('../package.json');
  const pyproject = readFileSync(new URL('../pyproject.toml', import.meta.url), 'utf8');
  assert.equal(pkg.version, '1.0.0');
  assert.match(pkg.author, /Badhon EditzX/);
  assert.match(pyproject, /^version = "1\.0\.0"$/m);
  assert.match(pyproject, /Badhon EditzX/);
});

test('LICENSE names Badhon EditzX as copyright holder', () => {
  const license = readFileSync(new URL('../LICENSE', import.meta.url), 'utf8');
  assert.match(license, /Copyright \(c\) 2026 Badhon EditzX/);
  assert.match(license, /MIT License/);
});
