# vibescan sample output

End-to-end reference artifacts generated against the two local demo
fixtures shipped under `testdata/tier3_fixture/`. Regenerate any time
via the commands at the bottom of this file — nothing here is edited
by hand.

## `sample-scan-git/`

`scan-git` run against `testdata/tier3_fixture/` (8 files, 4,973
bytes). **15 findings**: 2 critical, 11 high, 1 medium, 1 low.

| Artifact               | What it is                                         |
| ---------------------- | -------------------------------------------------- |
| `report.json`          | Full `model.Report` — every finding + metadata.    |
| `summary.json`         | Compact stats + top 25 findings.                   |
| `vibescan-report.pdf`  | KPI cards, exec summary, findings table, advice.   |

Covered in this sample:

- Firebase rules — `allow read,write: if true` (critical) and
  `request.time < timestamp.date(…)` test-mode rules, both expired
  (critical) and unexpired (high).
- CORS wildcards — Express `cors({origin:'*'})`, raw `setHeader`, and
  `vercel.json` JSON form.
- Firebase `getDownloadURL()` misuse (medium).
- Hardcoded weak/default credentials in `docker-compose.yml` and
  `src/seed.ts` (high × 6, including an admin-username pairing).
- `.gitignore` audit — missing canonical ignores for `.env*`,
  `serviceAccountKey.json`, `firebase-adminsdk-*.json`, `*.pem`,
  `*.key` (single aggregated high finding).
- Sensitive-file catalog match for `vercel.json` (low).

## `sample-scan-web/`

`scan-web` run against the local demo server at
`testdata/tier3_fixture/demoserver/main.go` (8142 by default). The
demo server intentionally embeds a cross-section of vulnerabilities in
its JS bundle plus exposes an unauthenticated `/api/users` endpoint
and honours the Next.js `x-middleware-subrequest` bypass header.

**17 findings**: 6 critical, 3 high, 5 medium, 1 low, 2 info.

| Artifact                       | What it is                                         |
| ------------------------------ | -------------------------------------------------- |
| `report.json`                  | Full `model.Report`.                               |
| `summary.json`                 | Compact stats + top 25 findings.                   |
| `vibescan-report.pdf`          | KPI cards, exec summary, findings table, advice.   |
| `assets/manifest.jsonl`        | One row per captured HTTP response.                |
| `assets/html/`                 | Rendered outer HTML per page (sha1-deduped).       |
| `assets/js/`                   | Network + inline JS (sha1-deduped).                |
| `assets/xhr/`                  | JSON/XHR response bodies.                          |
| `assets/sourcemaps/`           | Raw `.map` files fetched from `sourceMappingURL`.  |
| `assets/sourcemap-sources/`    | Reconstructed original sources extracted from the  |
|                                | `sourcesContent[]` of each map (scanned again).    |

Covered in this sample (by finding type):

- **AI keys** — OpenAI `sk-proj-…`, Anthropic `sk-ant-api03-…`, Google
  `AIzaSy…`.
- **BaaS/infra** — Supabase `service_role` JWT (JWT role-claim
  verified), Stripe `sk_live_…`.
- **Connection string** — `postgres://admin:…@host/db`.
- **Weak creds** — `admin/admin123` pairing + standalone weak password.
- **AI endpoint** — `api.openai.com/v1/…` substring match.
- **Prompt/tool leakage** — system prompt ≥350 chars + OpenAI
  `tools:[…]` schema.
- **Security headers** — missing CSP / X-Frame-Options /
  X-Content-Type-Options / Referrer-Policy / Permissions-Policy.
- **Active probe** — rate-limit burst (no 429/503 on 5 concurrent
  requests).

The middleware-bypass and auth-replay probes are exercised by unit
tests (`internal/web/probe_test.go`) — the demo server is crawl-only
by design, so those probes produce no runtime findings against it.

## Regenerate

```bash
# scan-git sample
go run ./cmd/vibescan scan-git \
  -target testdata/tier3_fixture \
  -out /tmp/vs-git-sample
cp -r /tmp/vs-git-sample/tier3_fixture/. assets/sample-scan-git/

# scan-web sample
go run testdata/tier3_fixture/demoserver/main.go -addr :8142 &
DEMO_PID=$!
sleep 1
go run ./cmd/vibescan scan-web \
  -url http://localhost:8142/ \
  -out /tmp/vs-web-sample \
  -chrome "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  -max-pages 5 -depth 2 -wait 6
kill $DEMO_PID
cp -r /tmp/vs-web-sample/localhost/. assets/sample-scan-web/
```
