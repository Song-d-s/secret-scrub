import { createHash } from 'node:crypto';
import { builtinRules, compileRule } from './rules.js';
import { scanEntropy, DEFAULT_ENTROPY_THRESHOLD } from './entropy.js';

/** secret-scrub version (kept in sync with package.json / pyproject.toml). */
export const VERSION = '1.0.0';
/** Author credit. */
export const AUTHOR = 'Badhon EditzX';

export const MODES = Object.freeze(['label', 'hash', 'mask', 'plain']);

/** Matches any placeholder produced by secret-scrub, in any built-in mode. */
export const PLACEHOLDER_RE = /^\[REDACTED(?::[^\]]+)?\]$/;

/** Key names whose values are treated as secrets during object redaction. */
export const SENSITIVE_KEY_RE =
  /(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|auth(?:orization|orisation)?|cookie|credential|private[_-]?key|session(?:[_-]?id)?|access[_-]?key|refresh[_-]?token|client[_-]?secret|signature|passphrase)/i;

const NON_SECRET_WORDS = new Set([
  'null', 'true', 'false', 'none', 'undefined', 'nil', 'na', 'n/a', 'changeme', 'example',
  'redacted', 'secret', 'password', 'token', 'required', 'optional', 'string', 'number',
  'boolean', 'object', 'array', 'value', 'empty', 'todo', 'tbd',
]);
const DOTTED_PATH_RE = /^[A-Za-z_$][\w$]*(?:\.[\w$]+)+$/;

function toArray(value) {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

/** 8-hex-char SHA-256 fingerprint of a secret (stable across runs and languages). */
export function hashValue(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 8);
}

/** 1-based line/column of a string index. */
export function lineColumn(text, index) {
  let line = 1;
  let last = -1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      last = i;
    }
  }
  return { line, column: index - last };
}

function isSkippableValue(ruleId, value) {
  if (PLACEHOLDER_RE.test(value) || value.startsWith('[REDACTED')) return true;
  if (/^[*]{4,}$/.test(value)) return true;
  if (/^<[^<>]{0,64}>$/.test(value)) return true;
  if (/^\{\{[^{}]{0,64}\}\}$/.test(value)) return true;
  if (/^\$\{[^{}]{0,64}\}$/.test(value)) return true;
  if (/^%[^%]{0,64}%$/.test(value)) return true;
  if (ruleId === 'sensitive-kv') {
    if (NON_SECRET_WORDS.has(value.toLowerCase())) return true;
    if (DOTTED_PATH_RE.test(value)) return true;
    let same = true;
    for (let i = 1; i < value.length; i++) if (value[i] !== value[0]) { same = false; break; }
    if (same) return true;
  }
  return false;
}

function isAllowlisted(value, allowlist) {
  for (const item of allowlist) {
    if (typeof item === 'string') {
      if (item === value) return true;
    } else if (item instanceof RegExp) {
      item.lastIndex = 0;
      if (item.test(value)) return true;
    }
  }
  return false;
}

function normalizeOptions(options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('secret-scrub: options must be an object');
  const mode = options.mode === undefined ? 'label' : String(options.mode);
  if (!MODES.includes(mode)) {
    throw new RangeError(`secret-scrub: unknown mode "${mode}" (expected one of: ${MODES.join(', ')})`);
  }
  const disable = new Set(toArray(options.disable).map(String));
  const only = options.only === undefined || options.only === null ? null : new Set(toArray(options.only).map(String));
  const allowlist = toArray(options.allowlist).map((item) => (item instanceof RegExp ? item : String(item)));
  const custom = toArray(options.rules).map((def, i) => compileRule(def, 1000 + i));
  const entropyThreshold = options.entropyThreshold === undefined ? DEFAULT_ENTROPY_THRESHOLD : Number(options.entropyThreshold);
  if (!Number.isFinite(entropyThreshold)) throw new RangeError('secret-scrub: entropyThreshold must be a number');

  const activeRules = [...builtinRules, ...custom].filter((rule) => {
    if (only) return only.has(rule.id);
    if (disable.has(rule.id)) return false;
    if (rule.type === 'entropy' && options.entropy === false) return false;
    return true;
  });
  if (only && activeRules.length === 0) {
    throw new RangeError(`secret-scrub: no rules matched --only (${[...only].join(', ')})`);
  }
  // Priority = position: specific built-in rules, then custom rules, then entropy last.
  const ordered = [
    ...activeRules.filter((r) => r.type !== 'entropy'),
    ...activeRules.filter((r) => r.type === 'entropy'),
  ].map((r, i) => ({ ...r, index: i }));

  return {
    mode,
    disable,
    only,
    allowlist,
    entropyThreshold,
    placeholder: options.placeholder,
    includeValues: options.includeValues === true,
    activeRules: ordered,
  };
}

function collectMatches(text, rules, options) {
  const matches = [];
  for (const rule of rules) {
    if (rule.type === 'entropy') {
      for (const hit of scanEntropy(text, { threshold: options.entropyThreshold })) {
        matches.push({ ruleId: rule.id, ruleIndex: rule.index, start: hit.start, end: hit.end, value: hit.value });
      }
      continue;
    }
    const re = rule.regex;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0] === '') {
        re.lastIndex += 1;
        continue;
      }
      const span = m.indices ? m.indices[rule.group] : null;
      if (!span) continue;
      const [start, end] = span;
      if (end <= start) continue;
      matches.push({ ruleId: rule.id, ruleIndex: rule.index, start, end, value: text.slice(start, end) });
    }
  }
  return matches;
}

const PROTECTED_RE = /\[REDACTED[^\]]*\]/g;

function findProtectedSpans(text) {
  const spans = [];
  PROTECTED_RE.lastIndex = 0;
  let m;
  while ((m = PROTECTED_RE.exec(text)) !== null) spans.push([m.index, m.index + m[0].length]);
  return spans;
}

function overlapsProtected(start, end, spans) {
  for (const [s, e] of spans) {
    if (start < e && end > s) return true;
  }
  return false;
}

function overlapsAny(intervals, start, end) {
  // intervals: sorted by start, non-overlapping
  let lo = 0;
  let hi = intervals.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const iv = intervals[mid];
    if (iv.end <= start) lo = mid + 1;
    else if (iv.start >= end) hi = mid - 1;
    else return true;
  }
  return false;
}

function selectMatches(matches, options, protectedSpans = []) {
  const candidates = matches.filter(
    (m) =>
      !isSkippableValue(m.ruleId, m.value) &&
      !isAllowlisted(m.value, options.allowlist) &&
      !overlapsProtected(m.start, m.end, protectedSpans),
  );
  // Rule order is priority: specific rules come first, generic entropy last.
  candidates.sort((a, b) => a.ruleIndex - b.ruleIndex || a.start - b.start);
  const accepted = [];
  const intervals = [];
  for (const m of candidates) {
    if (overlapsAny(intervals, m.start, m.end)) continue;
    let lo = 0;
    let hi = intervals.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (intervals[mid].start < m.start) lo = mid + 1;
      else hi = mid;
    }
    intervals.splice(lo, 0, m);
  }
  accepted.push(...intervals);
  return accepted;
}

function buildPlaceholder(ruleId, value, hash, options) {
  if (typeof options.placeholder === 'function') {
    return String(options.placeholder({ type: ruleId, ruleId, hash, mode: options.mode }));
  }
  if (typeof options.placeholder === 'string') {
    return options.placeholder.replaceAll('{type}', ruleId).replaceAll('{hash}', hash);
  }
  switch (options.mode) {
    case 'hash':
      return `[REDACTED:${hash}]`;
    case 'plain':
      return '[REDACTED]';
    case 'mask': {
      if (ruleId === 'private-key' || ruleId === 'private-key-partial') {
        return `[REDACTED:${ruleId}:${hash}]`;
      }
      if (value.length >= 16) return `${value.slice(0, 4)}\u2026${value.slice(-2)}`;
      return `[REDACTED:${ruleId}:${hash}]`;
    }
    case 'label':
    default:
      return `[REDACTED:${ruleId}:${hash}]`;
  }
}

/** A configured redactor. Create once with createScrubber(), reuse for every call. */
export class Scrubber {
  constructor(options = {}) {
    this.options = normalizeOptions(options);
    this.rules = this.options.activeRules;
  }

  /** Redact secrets in a string. Returns {text, findings}. */
  redact(text) {
    if (typeof text !== 'string') throw new TypeError('secret-scrub: redact() expects a string');
    const protectedSpans = findProtectedSpans(text);
    const matches = selectMatches(collectMatches(text, this.rules, this.options), this.options, protectedSpans);
    const findings = [];
    let out = '';
    let pos = 0;
    let scan = 0;
    let line = 1;
    let lineStart = 0;
    for (const m of matches) {
      while (scan < m.start) {
        if (text.charCodeAt(scan) === 10) {
          line += 1;
          lineStart = scan + 1;
        }
        scan += 1;
      }
      const hash = hashValue(m.value);
      const placeholder = buildPlaceholder(m.ruleId, m.value, hash, this.options);
      out += text.slice(pos, m.start) + placeholder;
      pos = m.end;
      const finding = {
        type: m.ruleId,
        ruleId: m.ruleId,
        start: m.start,
        end: m.end,
        line,
        column: m.start - lineStart + 1,
        hash,
        placeholder,
      };
      if (this.options.includeValues) finding.value = m.value;
      findings.push(finding);
    }
    out += text.slice(pos);
    return { text: out, findings };
  }

  /** Convenience: redact and return only the safe string. */
  redactText(text) {
    return this.redact(text).text;
  }

  _fieldPlaceholder(value) {
    const secret = typeof value === 'string' ? value : String(value);
    return buildPlaceholder('sensitive-key', secret, hashValue(secret), this.options);
  }

  /** Deep-clone a value, redacting sensitive fields and any secrets inside strings. */
  redactObject(value) {
    return this._walk(value, new WeakSet());
  }

  _walk(value, seen) {
    if (typeof value === 'string') return this.redact(value).text;
    if (value === null || typeof value !== 'object') return value;
    if (value instanceof Date) return new Date(value.getTime());
    if (value instanceof Error) return this.redactError(value);
    if (typeof Buffer !== 'undefined' && Buffer.isBuffer(value)) return this.redact(value.toString('utf8')).text;
    if (seen.has(value)) return '[Circular]';
    seen.add(value);
    try {
      if (Array.isArray(value)) return value.map((item) => this._walk(item, seen));
      if (value instanceof Map) {
        const plain = {};
        for (const [k, v] of value.entries()) plain[String(k)] = v;
        return this._walk(plain, seen);
      }
      if (value instanceof Set) return [...value].map((item) => this._walk(item, seen));
      const out = {};
      for (const key of Object.keys(value)) {
        const v = value[key];
        if (SENSITIVE_KEY_RE.test(key)) {
          if (typeof v === 'string' && (PLACEHOLDER_RE.test(v) || v.startsWith('[REDACTED'))) {
            out[key] = v;
            continue;
          }
          if (typeof v === 'string' || typeof v === 'number') {
            out[key] = String(v).length === 0 ? v : this._fieldPlaceholder(v);
            continue;
          }
          if (v !== null && typeof v === 'object' && !(v instanceof Date)) {
            let serialized;
            try {
              serialized = JSON.stringify(v);
            } catch {
              serialized = '[unserializable]';
            }
            out[key] = this._fieldPlaceholder(serialized ?? '[object]');
            continue;
          }
        }
        out[key] = this._walk(v, seen);
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }

  /** Parse JSON text, redact it object-aware, and return redacted JSON text. Falls back to text redaction. */
  redactJson(jsonText) {
    if (typeof jsonText !== 'string') throw new TypeError('secret-scrub: redactJson() expects a string');
    try {
      return JSON.stringify(this.redactObject(JSON.parse(jsonText)));
    } catch {
      return this.redact(jsonText).text;
    }
  }

  /** Turn an Error into a plain, redacted descriptor safe to log or ship to an error tracker. */
  redactError(err) {
    if (!(err instanceof Error)) return { name: 'Error', message: this.redact(String(err)).text };
    const out = { name: err.name || 'Error', message: this.redact(String(err.message ?? '')).text };
    if (err.stack) out.stack = this.redact(String(err.stack)).text;
    if (err.code !== undefined) out.code = err.code;
    if (err.cause !== undefined) out.cause = this.redactError(err.cause);
    return out;
  }
}

/** Create a reusable scrubber. @returns {Scrubber} */
export function createScrubber(options = {}) {
  return new Scrubber(options);
}

/** One-shot redaction. @returns {{text: string, findings: object[]}} */
export function redact(text, options = {}) {
  return createScrubber(options).redact(text);
}

/** One-shot: redact a string and return only the safe text. */
export function redactText(text, options = {}) {
  return createScrubber(options).redactText(text);
}

/** One-shot: deep-clone a value with secrets redacted. */
export function redactObject(value, options = {}) {
  return createScrubber(options).redactObject(value);
}

/** One-shot: redact JSON text object-aware. */
export function redactJson(jsonText, options = {}) {
  return createScrubber(options).redactJson(jsonText);
}

/** One-shot: redacted descriptor for an Error. */
export function redactError(err, options = {}) {
  return createScrubber(options).redactError(err);
}
