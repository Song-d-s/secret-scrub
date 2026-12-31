import { readFileSync } from 'node:fs';

const RULES_URL = new URL('../rules/patterns.json', import.meta.url);
const doc = JSON.parse(readFileSync(RULES_URL, 'utf8'));

/** Version of the shared built-in rule set. */
export const RULES_VERSION = doc.version;
/** Author credit for the rule set. */
export const RULES_AUTHOR = doc.author;

/** Raw built-in rule definitions (frozen, safe to share). */
export const builtinRuleDefs = Object.freeze(doc.rules.map((r) => Object.freeze({ ...r })));

/**
 * Compile a rule definition into a runnable rule.
 * Accepts {id, description?, category?, regex, flags?, group?} or {id, type: 'entropy'}.
 */
export function compileRule(def, index = 0) {
  if (!def || typeof def !== 'object') throw new TypeError('secret-scrub: a rule must be an object');
  const id = String(def.id || '').trim();
  if (!id) throw new Error('secret-scrub: every rule needs an "id"');

  if (def.type === 'entropy') {
    return Object.freeze({
      id,
      category: def.category || 'generic',
      description: def.description || '',
      type: 'entropy',
      regex: null,
      group: 0,
      index,
    });
  }

  const group = Number.isInteger(def.group) && def.group >= 0 ? def.group : 0;
  let regex;
  if (def.regex instanceof RegExp) {
    let flags = def.regex.flags;
    if (!flags.includes('g')) flags += 'g';
    if (!flags.includes('d')) flags += 'd';
    regex = new RegExp(def.regex.source, flags);
  } else if (typeof def.regex === 'string' && def.regex.length > 0) {
    let flags = typeof def.flags === 'string' ? def.flags : 'g';
    if (!flags.includes('g')) flags += 'g';
    if (!flags.includes('d')) flags += 'd';
    regex = new RegExp(def.regex, flags);
  } else {
    throw new Error(`secret-scrub: rule "${id}" needs a regex string`);
  }

  return Object.freeze({
    id,
    category: def.category || 'generic',
    description: def.description || '',
    type: 'regex',
    regex,
    group,
    index,
  });
}

export const builtinRules = Object.freeze(builtinRuleDefs.map((d, i) => compileRule(d, i)));

export function listRules() {
  return builtinRules.map((r) => ({
    id: r.id,
    category: r.category,
    description: r.description,
    type: r.type,
  }));
}
