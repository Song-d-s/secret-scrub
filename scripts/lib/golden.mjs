// Expand fixtures/golden.template.json into runnable golden cases.
//
// Secrets are stored split into halves in the template so that no committed file ever contains
// a whole token-shaped string (keeps secret scanners — including GitHub push protection — quiet).
// Template references:
//   {{s:<name>}}    -> the secret value (parts joined)
//   {{hash:<name>}} -> first 8 hex chars of sha256(secret)
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const TEMPLATE_URL = new URL('../../fixtures/golden.template.json', import.meta.url);

export function expandTemplate(template) {
  const secrets = {};
  for (const [name, value] of Object.entries(template.secrets)) {
    secrets[name] = Array.isArray(value) ? value.join('') : value;
  }
  const hashes = {};
  for (const [name, value] of Object.entries(secrets)) {
    hashes[name] = createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 8);
  }
  const expandString = (s) =>
    s
      .replace(/\{\{s:([A-Za-z0-9_]+)\}\}/g, (_, n) => {
        if (!(n in secrets)) throw new Error(`golden template: unknown secret "${n}"`);
        return secrets[n];
      })
      .replace(/\{\{hash:([A-Za-z0-9_]+)\}\}/g, (_, n) => {
        if (!(n in hashes)) throw new Error(`golden template: unknown secret "${n}"`);
        return hashes[n];
      });
  const expandDeep = (v) => {
    if (typeof v === 'string') return expandString(v);
    if (Array.isArray(v)) return v.map(expandDeep);
    if (v && typeof v === 'object') {
      const out = {};
      for (const [k, val] of Object.entries(v)) out[k] = expandDeep(val);
      return out;
    }
    return v;
  };
  return {
    author: template.author,
    cases: template.cases.map((c) => ({
      name: c.name,
      kind: c.kind,
      input: expandString(c.input),
      options: c.options ? expandDeep(c.options) : undefined,
      expect: { text: expandString(c.expect.text), types: c.expect.types },
    })),
  };
}

export function loadGolden() {
  const template = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
  return expandTemplate(template);
}
