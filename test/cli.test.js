import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/secret-scrub.js', import.meta.url));
const GH = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';

const dir = mkdtempSync(join(tmpdir(), 'secret-scrub-test-'));
test.after(() => rmSync(dir, { recursive: true, force: true }));

function run(args, input) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', input });
}

test('--version prints version and author credit', () => {
  const r = run(['--version']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^secret-scrub 1\.0\.0 \u2014 by Badhon EditzX \(MIT License\)\n$/);
});

test('--help prints usage', () => {
  const r = run(['--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Usage:/);
  assert.match(r.stdout, /--mode <label\|hash\|mask\|plain>/);
  assert.match(r.stdout, /Badhon EditzX/);
});

test('--list-rules lists the built-in rules', () => {
  const r = run(['--list-rules']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /github-token/);
  assert.match(r.stdout, /generic-entropy/);
  assert.match(r.stdout, /private-key/);
});

test('redacts stdin to stdout', () => {
  const r = run([], `token ${GH}\n`);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^token \[REDACTED:github-token:[0-9a-f]{8}\]\n$/);
});

test('redacts one or more files in order', () => {
  const a = join(dir, 'a.log');
  const b = join(dir, 'b.log');
  writeFileSync(a, `first ${GH}\n`, 'utf8');
  writeFileSync(b, 'second password=hunter2pass\n', 'utf8');
  const r = run([a, b]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^first \[REDACTED:github-token:[0-9a-f]{8}\]\nsecond password=\[REDACTED:sensitive-kv:[0-9a-f]{8}\]\n$/);
});

test('--mode hash and -m plain change the placeholder', () => {
  assert.match(run(['--mode', 'hash'], GH).stdout, /^\[REDACTED:[0-9a-f]{8}\]$/);
  assert.match(run(['-m', 'plain'], GH).stdout, /^\[REDACTED\]$/);
  assert.match(run(['--mode=mask'], GH).stdout, /^ghp_\u202678$/);
});

test('--check exits 1 and reports findings on stderr', () => {
  const f = join(dir, 'check.log');
  writeFileSync(f, `ok\nsecret ${GH}\n`, 'utf8');
  const r = run(['--check', f]);
  assert.equal(r.status, 1);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /secret-scrub: 1 secret\(s\) found/);
  assert.match(r.stderr, new RegExp(`${f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:2:8  github-token  \\[[0-9a-f]{8}\\]`));
});

test('--check exits 0 on clean input', () => {
  const r = run(['--check'], 'nothing to see here\n');
  assert.equal(r.status, 0);
  assert.match(r.stderr, /no secrets found/);
});

test('--json prints a machine-readable report', () => {
  const r = run(['--json'], `x\n${GH}\n`);
  assert.equal(r.status, 1);
  const report = JSON.parse(r.stdout);
  assert.equal(report.tool, 'secret-scrub');
  assert.equal(report.version, '1.0.0');
  assert.equal(report.author, 'Badhon EditzX');
  assert.equal(report.total, 1);
  assert.equal(report.files[0].path, '<stdin>');
  assert.equal(report.files[0].findings[0].rule, 'github-token');
  assert.equal(report.files[0].findings[0].line, 2);
  assert.equal(report.files[0].findings[0].column, 1);
  assert.match(report.files[0].findings[0].hash, /^[0-9a-f]{8}$/);
});

test('--sarif prints a valid SARIF 2.1.0 report', () => {
  const f = join(dir, 'sarif.log');
  writeFileSync(f, `token ${GH}\n`, 'utf8');
  const r = run(['--sarif', f]);
  assert.equal(r.status, 1);
  const sarif = JSON.parse(r.stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.$schema.includes('sarif-2.1.0'));
  const driver = sarif.runs[0].tool.driver;
  assert.equal(driver.name, 'secret-scrub');
  assert.equal(driver.version, '1.0.0');
  assert.ok(driver.rules.some((x) => x.id === 'github-token'));
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'github-token');
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 1);
});

test('--rules loads custom rules from a JSON file', () => {
  const rulesFile = join(dir, 'rules.json');
  writeFileSync(rulesFile, JSON.stringify({
    rules: [{ id: 'acme-token', description: 'Acme', regex: 'acme_[A-Za-z0-9]{16}', flags: 'g' }],
  }), 'utf8');
  const r = run(['--rules', rulesFile], 'id acme_AbCdEfGh12345678\n');
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^id \[REDACTED:acme-token:[0-9a-f]{8}\]\n$/);
});

test('--disable and --only filter rules', () => {
  const disabled = run(['--disable', 'github-token'], GH);
  assert.equal(disabled.stdout, GH);
  const only = run(['--only', 'github-token'], 'password=hunter2pass\n');
  assert.equal(only.stdout, 'password=hunter2pass\n');
  const onlyEntropy = run(['--only', 'generic-entropy'], `token ${GH}\n`);
  assert.match(onlyEntropy.stdout, /\[REDACTED:generic-entropy:[0-9a-f]{8}\]/);
});

test('--no-entropy disables generic entropy detection', () => {
  const input = 'the api key is Xk9fQ2mZ7pL4vR8tW3yB6nJ1cH5sD0aE ok\n';
  assert.match(run([], input).stdout, /generic-entropy/);
  assert.equal(run(['--no-entropy'], input).stdout, input);
});

test('bad usage exits 2 with a message', () => {
  const unknown = run(['--bogus']);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown option: --bogus/);

  const missing = run([join(dir, 'nope.log')]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /cannot read/);

  const conflict = run(['--check', '--json'], 'x');
  assert.equal(conflict.status, 2);
  assert.match(conflict.stderr, /choose only one/);

  const badMode = run(['--mode', 'bogus'], 'x');
  assert.equal(badMode.status, 2);
  assert.match(badMode.stderr, /unknown mode/);

  const badNumber = run(['--entropy-threshold', 'abc'], 'x');
  assert.equal(badNumber.status, 2);
  assert.match(badNumber.stderr, /invalid number/);

  const missingValue = run(['--mode']);
  assert.equal(missingValue.status, 2);
  assert.match(missingValue.stderr, /missing value/);
});
