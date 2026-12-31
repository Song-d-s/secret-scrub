# Security policy

secret-scrub is a security tool, so its own security matters. Thank you for helping keep users
safe. Maintained by **Badhon EditzX**.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting:

1. Go to <https://github.com/nemesiseditzx/secret-scrub/security/advisories/new>
2. Describe the issue, affected version(s), and a minimal reproduction (use fake secrets).

You can expect an acknowledgement within **72 hours** and a status update within **7 days**.
Fixes are released as patch versions and credited in `CHANGELOG.md` unless you prefer to remain
anonymous.

## Scope

In scope:

- A secret that secret-scrub claims to catch (built-in rule) leaks through `redact`,
  `redactObject`, `redactJson`, the streaming API, or the CLI.
- Placeholder injection: input that makes the output re-match and corrupt placeholder handling.
- A ReDoS (catastrophic backtracking) in a built-in rule caused by attacker-controlled input.
- Path handling or CLI issues that cause wrong output or code execution.
- Dependency supply-chain issues (the project has zero runtime dependencies; report any
  accidental dependency addition).

Out of scope:

- Secret formats that have no rule and no keyword context — pattern matching is best-effort.
  Open a "New rule" feature request instead.
- `mask` mode showing the first 4 and last 2 characters (documented behaviour).
- Custom placeholder templates chosen by the caller that are not protected (documented).
- Test fixtures that contain obviously fake, format-valid tokens.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | ✅ |
| < 1.0 | ❌ |

## What we do

- Zero runtime dependencies in both runtimes.
- No network access, no telemetry.
- CI runs the full Node and Python suites on every push.
- Releases are built from CI and published with provenance / trusted publishing.

---

<sub>secret-scrub — by **Badhon EditzX**</sub>
