# Releasing secret-scrub

Maintainer guide (Badhon EditzX). Both packages share version **1.0.0** in
`package.json` and `pyproject.toml`.

## Pre-flight

```bash
npm test
python -m unittest discover -s python/tests
node scripts/sync-rules.mjs --check
node scripts/build-golden.mjs --check
```

Bump the version in **both** `package.json` and `pyproject.toml`, update `CHANGELOG.md`, commit
(`chore(release): vX.Y.Z`), tag and push:

```bash
git tag v1.0.0
git push origin main --tags
```

Then create a GitHub release from the tag:

```bash
gh release create v1.0.0 --title "v1.0.0" --generate-notes
```

Publishing the GitHub release triggers `.github/workflows/release.yml`, which publishes to npm
(with provenance) and PyPI (trusted publishing).

## One-time setup

### npm

1. Create an npm access token (Automation or Granular with publish rights for `secret-scrub`).
2. Add it to the repository secrets as `NPM_TOKEN`:
   `gh secret set NPM_TOKEN`.
   (Alternatively, from your machine: `npm login && npm publish` in the repo root.)

### PyPI (trusted publishing — no token needed)

1. On <https://pypi.org/manage/account/publishing/> add a **pending publisher**:
   - PyPI project name: `secret-scrub`
   - Owner: `nemesiseditzx`
   - Repository: `secret-scrub`
   - Workflow filename: `release.yml`
   - Environment name: `pypi`
2. In the GitHub repository settings create an environment named `pypi`.
3. Mark the repository as ready for publishing:
   `gh variable set PYPI_TRUSTED_PUBLISHING --body true`
   (Alternatively: `uv build && uv publish` with a PyPI token from your machine.)

The release workflow runs a `preflight` job first; the npm and PyPI jobs are **skipped cleanly**
until `NPM_TOKEN` (secret) and `PYPI_TRUSTED_PUBLISHING=true` (variable) are configured.

## Manual publish (if CI is unavailable)

```bash
# npm
npm publish --access public

# PyPI
uv build
uv publish            # uses UV_PUBLISH_TOKEN or ~/.pypirc
```

## After publishing

- Verify: `npm view secret-scrub version`, `pip index versions secret-scrub`.
- Check the badges in `README.md` render.
- Announce in the release notes / changelog.

---

<sub>secret-scrub — by **Badhon EditzX**</sub>
