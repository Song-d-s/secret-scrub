import test from 'node:test';
import assert from 'node:assert/strict';
import { loadGolden } from '../scripts/lib/golden.mjs';
import { redact, redactJson } from '../src/index.js';

const golden = loadGolden();

test('golden fixture has cases', () => {
  assert.ok(golden.cases.length >= 40);
});

for (const c of golden.cases) {
  test(`golden: ${c.name}`, () => {
    const opts = c.options || {};
    if (c.kind === 'json') {
      assert.equal(redactJson(c.input, opts), c.expect.text);
    } else {
      const r = redact(c.input, opts);
      assert.equal(r.text, c.expect.text);
      assert.deepEqual(r.findings.map((f) => f.type), c.expect.types);
    }
  });
}
