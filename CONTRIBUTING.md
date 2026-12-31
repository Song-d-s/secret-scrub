# Contributing to secret-scrub

Thanks for helping! This project is maintained by **Badhon EditzX** and every contribution —
new rules, bug reports, docs fixes, translations — is credited in the changelog.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md). For security issues, **do not** open a
public issue — follow [SECURITY.md](SECURITY.md).

## Dev setup

Requirements: Node.js 18+ and Python 3.9+. No dependencies are needed.

```bash
git clone https://github.com/nemesiseditzx/secret-scrub
cd secret-scrub

npm test                                            # Node suite (node:test)
python -m unittest discover -s python/tests         # Python suite (unittest, stdlib only)
node scripts/bench.mjs                              # optional benchmark
```

Both suites run the shared golden fixture (`fixtures/golden.json`) and must stay green.

## Repository layout

```
rules/patterns.json          single source of truth for all built-in rules
src/                         Node.js implementation (ESM, zero deps)
bin/secret-scrub.js          Node CLI entry point
python/secret_scrub/         Python implementation (stdlib only; rules.json is a synced copy)
python/tests/                Python unittest suite
test/                        Node test suite (node:test)
fixtures/golden.template.json  human-written parity cases ({{s:name}} + {{hash:name}} tokens;
                               secrets are stored split so no whole token appears in the repo)
scripts/lib/golden.mjs         expands the template (used by tests)
scripts/build-golden.mjs       writes fixtures/golden.json (gitignored local artifact) for inspection
scripts/                     bench, golden builder, rules sync
docs/                        USAGE.md, PATTERNS.md
examples/                    runnable snippets
```

## Adding a rule

1. Edit `rules/patterns.json` and add an entry `{ "id", "category", "description", "regex", "flags", "group" }`.
   - `id`: kebab-case, unique, descriptive (`datadog-api-key`, not `rule42`).
   - Regex must compile in **both** JavaScript and Python. Avoid lookbehind, named groups,
     `\A`/`\Z`, possessive quantifiers and inline `(?i)` (use `flags: "i"`).
   - Use `"group": 1` when only part of the match is the secret.
   - Order matters: more specific rules go earlier in the file.
2. Sync the Python copy: `node scripts/sync-rules.mjs`
3. Add a golden case to `fixtures/golden.template.json` with both a positive input and, if the
   rule could false-positive, a clean-text case. Reference secrets as `{{s:name}}` (add the
   secret to `"secrets"` **split into parts**, never as one whole token-shaped string) and
   expected hashes as `{{hash:name}}`. Optionally run `node scripts/build-golden.mjs` to write
   a gitignored `fixtures/golden.json` for inspection.
4. Run both test suites. If you add a rule, also add it to the expected-coverage list in
   `test/rules.test.js` when it is a major format.
5. Update `docs/PATTERNS.md` (rule table) — the id, description and example.
6. Commit with a conventional message: `feat(rules): add datadog-api-key`.

## Changing the engine

- Node and Python must behave identically. If you change matching, ordering, placeholder
  generation or options in one language, make the same change in the other and add a golden case
  proving parity.
- Placeholder hashes are `sha256(secret).hex.slice(0, 8)` — do not change this without a major
  version bump.
- Redaction must stay **idempotent**: `redact(redact(x).text).text === redact(x).text`.
- Keep both packages dependency-free.

## Pull request checklist

- [ ] `npm test` passes
- [ ] `python -m unittest discover -s python/tests` passes
- [ ] `node scripts/sync-rules.mjs --check` passes
- [ ] `node scripts/build-golden.mjs --check` passes
- [ ] Docs updated (README / USAGE / PATTERNS / CHANGELOG)
- [ ] No real credentials in tests or fixtures (use obviously fake values)

## Commit style

[Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`,
`chore:`, `refactor:`. Example: `fix(stream): hold PEM blocks until the END line`.

## Releasing

Maintainers only — see [RELEASING.md](RELEASING.md).

---

<sub>secret-scrub — by **Badhon EditzX**</sub>
