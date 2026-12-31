#!/usr/bin/env node
// Write fixtures/golden.json (expanded, human-inspectable) from fixtures/golden.template.json.
// The expanded file is a local build artifact (gitignored) — tests expand the template at run
// time, so you normally do not need to run this.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { loadGolden } from './lib/golden.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const golden = loadGolden();
const text = `${JSON.stringify({
  note: 'GENERATED from golden.template.json by scripts/build-golden.mjs — local artifact, not committed.',
  author: golden.author,
  cases: golden.cases,
}, null, 2)}\n`;
writeFileSync(join(root, 'fixtures', 'golden.json'), text, 'utf8');
console.log(`wrote fixtures/golden.json (${golden.cases.length} cases)`);
