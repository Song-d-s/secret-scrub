// Run: node examples/demo.mjs
// Demonstrates the Node.js API of secret-scrub — by Badhon EditzX.
import { readFileSync } from 'node:fs';
import { redact, redactObject, redactError, createStreamScrubber } from '../src/index.js';

const GH = 'ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78';

// 1) one-shot text redaction
const r = redact(`token leaked: ${GH}`);
console.log('text     :', r.text);
console.log('findings :', r.findings.map((f) => `${f.type}@${f.line}:${f.column} #${f.hash}`).join(', '));

// 2) JSON-aware object redaction
const safe = redactObject({ user: 'badhon', password: 'p@ssw0rd123', note: `leak ${GH}` });
console.log('object   :', JSON.stringify(safe));

// 3) error descriptor
console.log('error    :', redactError(new Error(`failed with ${GH}`)).message);

// 4) streaming, chunk by chunk
const stream = createStreamScrubber();
const log = readFileSync(new URL('./sample.log', import.meta.url), 'utf8');
let out = '';
for (let i = 0; i < log.length; i += 17) out += stream.feed(log.slice(i, i + 17));
out += stream.end();
console.log(`--- redacted sample.log (${out.split('\n').length - 1} lines) ---`);
console.log(out);
