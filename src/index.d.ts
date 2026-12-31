/** Type definitions for secret-scrub — by Badhon EditzX */

export declare const VERSION: string;
export declare const AUTHOR: string;
export declare const MODES: readonly string[];
export declare const PLACEHOLDER_RE: RegExp;
export declare const SENSITIVE_KEY_RE: RegExp;
export declare const RULES_VERSION: string;
export declare const RULES_AUTHOR: string;
export declare const DEFAULT_ENTROPY_THRESHOLD: number;

export interface Finding {
  type: string;
  ruleId: string;
  start: number;
  end: number;
  line: number;
  column: number;
  hash: string;
  placeholder: string;
  /** Present only when `includeValues: true`. */
  value?: string;
}

export interface RedactionResult {
  text: string;
  findings: Finding[];
}

export interface RuleDef {
  id: string;
  description?: string;
  category?: string;
  regex?: string | RegExp;
  flags?: string;
  group?: number;
  type?: 'entropy';
}

export interface CompiledRule {
  id: string;
  category: string;
  description: string;
  type: 'regex' | 'entropy';
  regex: RegExp | null;
  group: number;
  index: number;
}

export type PlaceholderFn = (finding: {
  type: string;
  ruleId: string;
  hash: string;
  mode: string;
}) => string;

export interface ScrubberOptions {
  mode?: 'label' | 'hash' | 'mask' | 'plain';
  rules?: RuleDef[];
  disable?: string | string[];
  only?: string | string[];
  allowlist?: Array<string | RegExp>;
  entropy?: boolean;
  entropyThreshold?: number;
  placeholder?: string | PlaceholderFn;
  includeValues?: boolean;
}

export interface RedactedError {
  name: string;
  message: string;
  stack?: string;
  code?: unknown;
  cause?: unknown;
}

export declare class Scrubber {
  constructor(options?: ScrubberOptions);
  readonly options: ScrubberOptions & { activeRules: CompiledRule[] };
  readonly rules: CompiledRule[];
  redact(text: string): RedactionResult;
  redactText(text: string): string;
  redactObject<T>(value: T): T;
  redactJson(jsonText: string): string;
  redactError(err: unknown): RedactedError;
}

export declare function createScrubber(options?: ScrubberOptions): Scrubber;
export declare function redact(text: string, options?: ScrubberOptions): RedactionResult;
export declare function redactText(text: string, options?: ScrubberOptions): string;
export declare function redactObject<T>(value: T, options?: ScrubberOptions): T;
export declare function redactJson(jsonText: string, options?: ScrubberOptions): string;
export declare function redactError(err: unknown, options?: ScrubberOptions): RedactedError;
export declare function hashValue(value: string): string;
export declare function lineColumn(text: string, index: number): { line: number; column: number };
export declare function shannonEntropy(value: string): number;
export declare function scanEntropy(
  text: string,
  options?: { threshold?: number; contextChars?: number },
): Array<{ start: number; end: number; value: string }>;

export interface StreamScrubberOptions extends ScrubberOptions {
  maxLineBuffer?: number;
  maxPemBuffer?: number;
}

export declare class StreamScrubber {
  constructor(options?: StreamScrubberOptions);
  feed(chunk: string | Uint8Array): string;
  end(chunk?: string | Uint8Array): string;
  stream(): import('node:stream').Transform;
}

export declare function createStreamScrubber(options?: StreamScrubberOptions): StreamScrubber;

export declare const builtinRuleDefs: readonly RuleDef[];
export declare const builtinRules: readonly CompiledRule[];
export declare function compileRule(def: RuleDef, index?: number): CompiledRule;
export declare function listRules(): Array<{
  id: string;
  category: string;
  description: string;
  type: 'regex' | 'entropy';
}>;
