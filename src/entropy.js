/**
 * Entropy-based secret detection (rule id: generic-entropy).
 * Looks for random-looking tokens that sit next to a secret-like keyword.
 */

export const DEFAULT_ENTROPY_THRESHOLD = 3.5;
export const DEFAULT_CONTEXT_CHARS = 48;
export const MAX_CANDIDATE_LENGTH = 512;

const CANDIDATE_RE = /[A-Za-z0-9_+/=-]{20,}/g;
const CONTEXT_RE = /(?:secret|token|key|passw|auth|credential|bearer|sign(?:ature)?)/i;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const HEX_RE = /^[0-9a-fA-F]+$/;

/** Shannon entropy in bits per character. */
export function shannonEntropy(value) {
  if (!value) return 0;
  const counts = new Map();
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let h = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function looksRandom(value, threshold) {
  if (value.length < 20 || value.length > MAX_CANDIDATE_LENGTH) return false;
  if (!/[0-9]/.test(value) || !/[A-Za-z]/.test(value)) return false;
  if (UUID_RE.test(value)) return false;
  const isHex = HEX_RE.test(value);
  const hasUpper = /[A-Z]/.test(value);
  const hasB64Symbol = /[+/=]/.test(value);
  // Reject kebab-case slugs and plain words: need uppercase, base64 symbols, or hex >= 32.
  if (!(hasUpper || hasB64Symbol || (isHex && value.length >= 32))) return false;
  return shannonEntropy(value) >= threshold;
}

/**
 * Find entropy-based candidates in text.
 * @returns {{start: number, end: number, value: string}[]}
 */
export function scanEntropy(text, options = {}) {
  const threshold = options.threshold ?? DEFAULT_ENTROPY_THRESHOLD;
  const contextChars = options.contextChars ?? DEFAULT_CONTEXT_CHARS;
  const out = [];
  CANDIDATE_RE.lastIndex = 0;
  let m;
  while ((m = CANDIDATE_RE.exec(text)) !== null) {
    const value = m[0];
    const start = m.index;
    if (!looksRandom(value, threshold)) continue;
    const lineStart = text.lastIndexOf('\n', start - 1) + 1;
    const ctxFrom = Math.max(lineStart, start - contextChars);
    const ctx = text.slice(ctxFrom, start);
    if (!CONTEXT_RE.test(ctx)) continue;
    out.push({ start, end: start + value.length, value });
  }
  return out;
}
