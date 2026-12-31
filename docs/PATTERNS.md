# Built-in rules

All **46 built-in rules** of secret-scrub, in priority order (earlier rules win when
matches overlap). The same `rules/patterns.json` file drives the Node.js and Python
implementations. By **Badhon EditzX** · [back to README](../README.md).

| # | Rule id | Category | What it catches | Example trigger |
|---|---|---|---|---|
| 1 | `private-key` | keys | PEM private key block (RSA, EC, DSA, OpenSSH, PGP, encrypted) | `-----BEGIN RSA PRIVATE KEY-----` … `-----END RSA PRIVATE KEY-----` |
| 2 | `anthropic-key` | ai | Anthropic API key (sk-ant-...) | `sk-ant-api03-…` |
| 3 | `openrouter-key` | ai | OpenRouter API key (sk-or-v1-...) | `sk-or-v1-…` (64 hex) |
| 4 | `openai-key` | ai | OpenAI API key (sk-..., sk-proj-..., sk-svcacct-..., sk-admin-...) | `sk-proj-…`, `sk-…`, `sk-svcacct-…`, `sk-admin-…` |
| 5 | `google-api-key` | ai | Google API key (AIza...) | `AIza…` (35 more chars) |
| 6 | `xai-key` | ai | xAI API key (xai-...) | `xai-…` |
| 7 | `groq-key` | ai | Groq API key (gsk_...) | `gsk_…` |
| 8 | `huggingface-token` | ai | Hugging Face access token (hf_...) | `hf_…` |
| 9 | `perplexity-key` | ai | Perplexity API key (pplx-...) | `pplx-…` |
| 10 | `replicate-token` | ai | Replicate API token (r8_...) | `r8_…` |
| 11 | `github-token` | git | GitHub token (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_) | `ghp_…`, `gho_…`, `ghu_…`, `ghs_…`, `ghr_…`, `github_pat_…` |
| 12 | `gitlab-token` | git | GitLab personal access token (glpat-...) | `glpat-…` |
| 13 | `npm-token` | package | npm access token (npm_...) | `npm_…` (36 chars) |
| 14 | `pypi-token` | package | PyPI API token (pypi-...) | `pypi-…` |
| 15 | `docker-token` | package | Docker personal access token (dckr_pat_...) | `dckr_pat_…` |
| 16 | `slack-token` | chat | Slack token (xoxb-, xoxp-, xoxa-, xoxr-, xapp-) | `xoxb-…`, `xoxp-…`, `xapp-…` |
| 17 | `slack-webhook` | webhook | Slack incoming webhook URL | `https://hooks.slack.com/services/T…/B…/…` |
| 18 | `discord-webhook` | webhook | Discord webhook URL | `https://discord.com/api/webhooks/<id>/<token>` |
| 19 | `discord-token` | chat | Discord bot token | `mfa.…` or `<24>.<6>.<27>` bot tokens |
| 20 | `telegram-bot-token` | chat | Telegram bot token (123456789:AA...) | `123456789:AAH…` (35 chars) |
| 21 | `stripe-key` | payments | Stripe secret, restricted or webhook signing key | `sk_live_…`, `rk_test_…`, `whsec_…` |
| 22 | `aws-access-key-id` | cloud | AWS access key ID (AKIA..., ASIA..., ...) | `AKIA…`, `ASIA…` (16 more uppercase/digits) |
| 23 | `aws-secret-access-key` | cloud | AWS secret access key in key/value context | `AWS_SECRET_ACCESS_KEY=…` (40 base64 chars) |
| 24 | `digitalocean-token` | cloud | DigitalOcean personal access token (dop_v1_...) | `dop_v1_…` (64 hex) |
| 25 | `netlify-token` | cloud | Netlify personal access token (nfp_...) | `nfp_…` |
| 26 | `databricks-token` | cloud | Databricks personal access token (dapi...) | `dapi…` (32 hex) |
| 27 | `jwt` | auth | JSON Web Token (three base64url segments starting with eyJ) | `eyJ….eyJ….…` |
| 28 | `authorization-header` | http | Authorization header credential (Bearer, Basic, Token) | `Authorization: Bearer …`, `Authorization: Basic …` |
| 29 | `bearer-token` | http | Bearer token in free text | `Bearer …` in free text |
| 30 | `x-api-key-header` | http | x-api-key header value | `x-api-key: …` |
| 31 | `cookie-header` | http | Cookie or Set-Cookie header value | `Cookie: session=…; theme=dark` |
| 32 | `basic-auth-url` | http | Password embedded in a URL (scheme://user:password@host) | `postgres://user:pass@host:5432/db` |
| 33 | `sentry-dsn` | http | Sentry DSN (contains the project key) | `https://<32 hex>@o12345.ingest.us.sentry.io/6789` |
| 34 | `sendgrid-key` | email | SendGrid API key (SG....) | `SG.<22>.<43>` |
| 35 | `mailgun-key` | email | Mailgun API key (key-...) | `key-<32 hex>` |
| 36 | `twilio-key` | telecom | Twilio API key (SK + 32 hex) | `SK<32 hex>` |
| 37 | `linear-key` | saas | Linear API key (lin_api_...) | `lin_api_…` (40 chars) |
| 38 | `notion-token` | saas | Notion integration token (ntn_...) | `ntn_…` |
| 39 | `supabase-token` | saas | Supabase personal access token (sbp_...) | `sbp_<40 hex>` |
| 40 | `shopify-token` | saas | Shopify access token (shpat_, shpss_, shpca_, shppa_) | `shpat_…`, `shpss_…`, `shpca_…`, `shppa_…` |
| 41 | `atlassian-token` | saas | Atlassian API token (ATATT3xFfGF0...) | `ATATT3xFfGF0…` |
| 42 | `onepassword-token` | saas | 1Password service account token (ops_eyJ...) | `ops_eyJ…` |
| 43 | `grafana-token` | saas | Grafana cloud access token (glc_...) | `glc_…` |
| 44 | `sensitive-kv` | generic | Value assigned to a secret-like key (password=, token:, api_key=, ...) | `password=…`, `"token": "…"`, `api_key=…`, `client_secret: …` |
| 45 | `private-key-partial` | keys | Truncated PEM private key (BEGIN line without END line) | `-----BEGIN PRIVATE KEY-----` without an END line |
| 46 | `generic-entropy` | generic | High-entropy token next to a secret-like keyword (Shannon entropy >= threshold) | `api key is Xk9fQ2mZ7pL4vR8tW3yB6nJ1cH5sD0aE` |

## How the generic rules work

### `sensitive-kv`

Matches a secret-like key followed by `:` or `=` and a value of 6+ non-space characters,
and redacts **only the value**. Keys: `client_secret`, `refresh_token`, `access_token`,
`id_token`, `auth_token`, `session_id`, `passphrase`, `api_key`, `apikey`, `access_key`,
`secret_key`, `private_key`, `password`, `passwd`, `secret`, `token`, `credential(s)`.

Values are skipped when they are obviously not secrets: placeholders (`[REDACTED:…]`,
`<…>`, `{{…}}`, `${…}`, `%…%`, `****`), common words (`null`, `true`, `none`, `example`,
`changeme`, …), dotted code paths (`process.env.API_TOKEN`, `req.body.password`) and
single-character runs. Words like `PWD=/home/user` are deliberately **not** matched.

### `generic-entropy`

Flags a random-looking token when **all** of these hold:

- length 20–512, contains at least one digit and one letter;
- Shannon entropy ≥ 3.5 bits/char (configurable with `--entropy-threshold`);
- has an uppercase letter, a base64 symbol (`+`, `/`, `=`), or is lowercase hex ≥ 32 chars;
- a secret-like keyword (`secret`, `token`, `key`, `passw`, `auth`, `credential`, `bearer`,
  `sign`) appears within the 48 characters before it on the same line;
- is not a UUID.

UUIDs, git hashes without keyword context, and kebab-case slugs are never flagged.

## Custom rules

Add your own rule ids in code (`rules` option) or with `secret-scrub --rules rules.json`:

```json
{ "rules": [ { "id": "acme-token", "category": "custom", "description": "Acme API token",
              "regex": "acme_[A-Za-z0-9]{16}", "flags": "g", "group": 0 } ] }
```

`group: 1` redacts only the first capture group, so context such as `Bearer ` stays visible.

---

<sub>secret-scrub — by **Badhon EditzX**</sub>
