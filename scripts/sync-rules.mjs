#!/usr/bin/env node
// Copy rules/patterns.json -> python/secret_scrub/rules.json, or verify they match.
// Usage: node scripts/sync-rules.mjs [--check]
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const source = join(root, 'rules', 'patterns.json');
const target = join(root, 'python', 'secret_scrub', 'rules.json');
const text = readFileSync(source, 'utf8');

if (process.argv.includes('--check')) {
  let current = '';
  try {
    current = readFileSync(target, 'utf8');
  } catch {
    current = '';
  }
  if (current !== text) {
    console.error('python/secret_scrub/rules.json is out of date — run: node scripts/sync-rules.mjs');
    process.exit(1);
  }
  console.log('python rules.json is in sync with rules/patterns.json');
} else {
  writeFileSync(target, text, 'utf8');
  console.log('copied rules/patterns.json -> python/secret_scrub/rules.json');
}
