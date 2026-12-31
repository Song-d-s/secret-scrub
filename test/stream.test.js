import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { createStreamScrubber, redact } from '../src/index.js';

const GH = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';
const ANT = 'sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz';
const PEM = '-----BEGIN RSA PRIVATE KEY-----\n' + 'MIIEowIBAAKCAQEA'.repeat(4) + '\n-----END RSA PRIVATE KEY-----\n';

function feedInChunks(text, sizes) {
  const s = createStreamScrubber();
  let out = '';
  let pos = 0;
  for (const size of sizes) {
    out += s.feed(text.slice(pos, pos + size));
    pos += size;
  }
  out += s.feed(text.slice(pos));
  out += s.end();
  return out;
}

test('streaming equals one-shot redaction for every two-cut split', () => {
  const text = `line1\nkey=${ANT}\nline3 ${GH}\n`;
  const expected = redact(text).text;
  for (let a = 0; a <= text.length; a++) {
    for (let b = a; b <= text.length; b++) {
      const s = createStreamScrubber();
      const out = s.feed(text.slice(0, a)) + s.feed(text.slice(a, b)) + s.end(text.slice(b));
      assert.equal(out, expected, `split at ${a}/${b}`);
    }
  }
});

test('char-by-char feeding equals one-shot redaction', () => {
  const text = `a ${GH}\nb password=hunter2pass\nc ${ANT}\n`;
  const out = feedInChunks(text, new Array(text.length).fill(1));
  assert.equal(out, redact(text).text);
});

test('end() flushes text without a trailing newline', () => {
  const s = createStreamScrubber();
  assert.equal(s.feed(`token ${GH}`), '');
  assert.equal(s.end(), `token [REDACTED:github-token:${redact(GH).findings[0].hash}]`);
});

test('a full line is emitted as soon as its newline arrives', () => {
  const s = createStreamScrubber();
  const out = s.feed(`clean line\npartial ${GH}`);
  assert.equal(out, 'clean line\n');
  assert.match(s.end(), /\[REDACTED:github-token:/);
});

test('PEM blocks split across chunks stay intact and get redacted', () => {
  const expected = redact(PEM).text;
  for (let cut = 1; cut < PEM.length; cut++) {
    const s = createStreamScrubber();
    const out = s.feed(PEM.slice(0, cut)) + s.end(PEM.slice(cut));
    assert.equal(out, expected, `pem split at ${cut}`);
  }
  const s = createStreamScrubber();
  const out = feedInChunks(PEM, new Array(Math.ceil(PEM.length / 7)).fill(7));
  assert.equal(out, expected);
});

test('stream() returns a working Transform', async () => {
  const s = createStreamScrubber();
  const chunks = [`first line\n`, `second ${GH}\n`, `third ${ANT}\n`];
  const transform = s.stream();
  const collected = [];
  transform.on('data', (d) => collected.push(d.toString()));
  await new Promise((resolve, reject) => {
    Readable.from(chunks).pipe(transform).on('finish', resolve).on('error', reject);
  });
  const out = collected.join('');
  assert.equal(out, redact(chunks.join('')).text);
});

test('overflowing single lines are flushed at token boundaries without leaking', () => {
  const line = `${'x'.repeat(30)} ${GH} ${ANT} `.repeat(12);
  const s = createStreamScrubber({ maxLineBuffer: 200 });
  const out = s.feed(line) + s.end();
  assert.ok(!out.includes(GH));
  assert.ok(!out.includes(ANT));
  assert.equal(out, redact(line).text);
});
