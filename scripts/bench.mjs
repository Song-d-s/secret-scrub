#!/usr/bin/env node
// Tiny benchmark: redact ~2 MB of synthetic log lines and report throughput.
import { redact } from '../src/index.js';

const lines = [
  '2026-12-31T04:27:08Z INFO request id=8f2c1a9b method=GET path=/api/items status=200 dur=12ms',
  '2026-12-31T04:27:09Z WARN retrying upstream after timeout attempt=2',
  '2026-12-31T04:27:10Z ERROR failed to fetch https://api.example.com/v1/items?page=2',
  '2026-12-31T04:27:11Z DEBUG cache key=user:8821:profile hit=true ttl=300',
];
const secretLines = [
  'auth header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  'token leaked ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78 in log',
  'config password=hunter2pass loaded',
  'api key sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz used',
];
let text = '';
let i = 0;
while (text.length < 2 * 1024 * 1024) {
  text += `${(i % 50 === 0 ? secretLines[i % secretLines.length] : lines[i % lines.length])}\n`;
  i += 1;
}
// warm up
redact(text.slice(0, 20000));
const t0 = process.hrtime.bigint();
const result = redact(text);
const t1 = process.hrtime.bigint();
const ms = Number(t1 - t0) / 1e6;
const mb = Buffer.byteLength(text, 'utf8') / (1024 * 1024);
console.log(`secret-scrub bench: ${mb.toFixed(2)} MB, ${result.findings.length} secrets, ${ms.toFixed(1)} ms, ${(mb / (ms / 1000)).toFixed(1)} MB/s (node ${process.version})`);
