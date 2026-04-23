# vibescan

`vibescan` is a Go CLI that hunts for AI-provider credentials, AI-provider
endpoints, and AI-tooling "vibe coding" artifacts in:

- **Running web apps** — headless-Chrome crawl with CDP network interception,
capturing every JS/HTML/XHR body the page touches.
- **Git repositories** — local path or `git clone --depth 1`, walked with a
regex + filename catalog.

It produces three artifacts per run under `out/<target>/`:

- `report.json` — full `model.Report` with every finding and captured asset.
- `summary.json` — compact view: stats + top 25 findings.
- `vibescan-report.pdf` — KPI cards, executive summary, findings table, and
remediation grouped by finding type.

## Install / build

```bash
make build
# or
go build -o bin/vibescan ./cmd/vibescan
```

Runtime requirements:

- **Chrome or Chromium** on PATH (or `-chrome <path>`) for `scan-web`.
- `**git`** on PATH when `scan-git -target` is a URL.

## Usage

```bash
vibescan scan-web -url https://app.example.com [flags]
vibescan scan-git -target ./my-repo                [flags]
vibescan scan-git -target https://github.com/org/repo.git [flags]
vibescan version
vibescan help
```

### `scan-web` flags


| Flag                  | Default      | Description                                                               |
| --------------------- | ------------ | ------------------------------------------------------------------------- |
| `-url`                | *(required)* | Entry URL to crawl.                                                       |
| `-out`                | `out`        | Output root directory.                                                    |
| `-timeout`            | `30`         | Per-page network timeout (seconds).                                       |
| `-max-pages`          | `50`         | Maximum pages to visit.                                                   |
| `-depth`              | `2`          | Maximum crawl depth from the entry URL.                                   |
| `-same-origin`        | `true`       | Restrict crawl to the entry URL's origin.                                 |
| `-chrome`             | auto-detect  | Path to a Chrome/Chromium binary.                                         |
| `-wait`               | `3`          | Per-page settle time in seconds (lets async XHRs complete).               |
| `-user-agent`         | *(Chrome)*   | Custom User-Agent string.                                                 |
| `-header K:V`         | *(none)*     | Extra HTTP header (repeatable). Useful for cookie/auth.                   |
| `-keep-assets`        | `true`       | Persist JS/HTML/XHR bodies under `out/<host>/assets/`.                    |
| `-no-probe`           | `false`      | Disable active probes (middleware bypass, auth replay, rate-limit burst). |
| `-mask-secrets`       | `false`      | Mask detected secret values in JSON output.                               |
| `-verbose` / `-quiet` |              | Logging verbosity (quiet defaults to `true`).                             |


### `scan-git` flags


| Flag                  | Default      | Description                                                    |
| --------------------- | ------------ | -------------------------------------------------------------- |
| `-target`             | *(required)* | Local directory or git URL.                                    |
| `-out`                | `out`        | Output root directory.                                         |
| `-timeout`            | `120`        | Overall scan timeout in seconds.                               |
| `-history`            | `false`      | Also scan commit history via `git log -p -S <prefix>`.         |
| `-max-file-size`      | `2 MB`       | Skip files larger than this many bytes (content still listed). |
| `-mask-secrets`       | `false`      | Mask detected secret values in JSON output.                    |
| `-verbose` / `-quiet` |              | Logging verbosity (quiet defaults to `true`).                  |


## Detection coverage

**AI API keys** (regex-based, all severity `critical` except Google):


| Provider    | Prefix           | Severity |
| ----------- | ---------------- | -------- |
| OpenAI      | `sk-proj-…`      | critical |
| Anthropic   | `sk-ant-api03-…` | critical |
| Anthropic   | `sk-ant-oat01-…` | critical |
| HuggingFace | `hf_…`           | critical |
| Replicate   | `r8_…`           | critical |
| Groq        | `gsk_…`          | critical |
| Google      | `AIzaSy…`        | high*    |


 Google's `AIzaSy` prefix is shared by Maps, YouTube, and Gemini, so
vibescan downgrades it to high and flags it as ambiguous.

**AI provider endpoints** — substring match against captured URLs and bodies:

- OpenAI (`api.openai.com/v1/`, `chatgpt.com/share/`)
- Anthropic (`api.anthropic.com/v1/`)
- Google (`generativelanguage.googleapis.com/v1beta/`)
- xAI (`api.x.ai/v1/`, `grok.com/share/`)
- Mistral (`api.mistral.ai/v1/`)
- Cohere (`api.cohere.ai/v1/`)
- DeepSeek (`api.deepseek.com/v1/`)
- Groq (`api.groq.com/openai/v1/`)
- HuggingFace (`api-inference.huggingface.co/models/`, `huggingface.co/spaces/`)
- ElevenLabs (`api.elevenlabs.io/v1/`)

**Sensitive files** (filename / path patterns; `scan-git` only):

- Dotenv: `.env`, `.env.`*, `secrets.json`
- Claude: `.claude/*`*, `.claude-code/**`, `CLAUDE.md`, `.anthropic`
- Cursor / agents: `.cursor/**`, `.cursorrules`, `AGENTS.md`
- Aider: `aider.conf.yml`, `.aider*`
- MCP: `mcp.json`, `.mcp.json`, `.vscode/mcp.json`
- Provider rc: `.openai`, `.gemini`

**BaaS / infra tokens & secrets** (regex; `scan-web` & `scan-git`):

- Supabase `anon` / `service_role` JWTs (with role-claim verification)
- Stripe live/test secret keys (`sk_live_…`, `sk_test_…`, `rk_…`)
- GitHub PATs (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and app install tokens
- AWS access keys (`AKIA…`, `ASIA…`) with length + charset validation
- Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`), GitLab PATs (`glpat-…`)
- Database connection strings: `postgres://`, `postgresql://`, `mysql://`,
`mongodb+srv://`, `redis://` with inline credentials

**Anti-patterns** (AI-generated code smells):

- `NEXT_PUBLIC_*_SECRET` / `VITE_*_SECRET` / `REACT_APP_*_SECRET` envs that
leak server-only values into the client bundle
- `service_role` key used in client-facing source files
- Prompt / tool-call leakage heuristics: `role: "system"` + ≥350-char prompt,
OpenAI tool-call schemas, Anthropic `messages.create` + system prompts

**Client-side exfiltration** (`scan-web` only):

- Heuristics that identify client-bound bundles (Next.js `'use client'`,
framework imports) and flag server-only secrets or privileged API calls
embedded in them
- Source-map harvest: fetches `.map` files, reconstructs `sourcesContent[]`,
persists the recovered sources, and re-runs all secret rules on them

**Misconfig / Tier 3a static checks** (`scan-git` + `scan-web` sources):

- **CORS wildcard**: `Access-Control-Allow-Origin:` * — inline headers,
`cors({origin:'*'})`, nginx `add_header`, `vercel.json` / Netlify `_headers`
- **Firebase**: `getDownloadURL()` token URLs, `allow read|write: if true`
rules, `request.time < timestamp.date(…)` test-mode with explicit expiry
verification (expired → critical, unexpired → high)
- **Weak credentials**: default/placeholder passwords (e.g. `admin/admin`,
`root/root`, common test creds) and admin-username-with-weak-password pairs
- **.gitignore audit** (`scan-git` only): reports missing canonical ignores
for `.env`*, `serviceAccountKey.json`, `firebase-adminsdk-*.json`, `*.pem`,
`*.key`

**Response-header evaluation** (`scan-web` only, on the entry page):

- Missing / unsafe Content-Security-Policy, missing Strict-Transport-Security,
missing X-Frame-Options (or CSP `frame-ancestors`), missing
X-Content-Type-Options, missing Referrer-Policy, missing Permissions-Policy.

**Active probes** (`scan-web`, Tier 4 lite, on by default, `-no-probe` to disable):

- **Next.js middleware bypass** — replays the entry URL with
`x-middleware-subrequest: middleware` and compares against a redirect-free
baseline (CVE-2025-29927).
- **Auth-enforcement replay** — picks up to 3 captured XHRs and refetches them
with cookies/Authorization stripped. Identical status + near-identical body
size ⇒ the endpoint does not actually enforce auth.
- **Rate-limit burst** — fires 5 concurrent GETs at the entry URL; if none
return `429`/`503`, flags missing rate-limiting middleware.

## Output layout

```
out/<sanitized-target>/
├── report.json                 # full model.Report
├── summary.json                # compact: stats + top 25 findings
├── vibescan-report.pdf         # KPI cards + exec summary + findings + remediation
└── assets/                     # scan-web only
    ├── manifest.jsonl          # one row per captured response
    ├── js/                     # network + inline JS (sha1-deduped)
    ├── html/                   # rendered outer HTML per page
    └── xhr/                    # other response bodies (JSON, etc.)
```

## Examples

```bash
# Scan a running web app
vibescan scan-web -url https://staging.example.com -depth 3 -max-pages 100

# Scan a local repo
vibescan scan-git -target ~/code/my-app

# Scan a public GitHub repo (cloned into a temp dir, then cleaned up)
vibescan scan-git -target https://github.com/acme/widget.git -history

# Mask secrets before sharing the JSON report
vibescan scan-git -target . -mask-secrets
```

