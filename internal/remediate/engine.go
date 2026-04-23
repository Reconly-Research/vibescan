package remediate

import (
	"sort"
	"strings"

	"vibescan/internal/model"
)

// Kind categorises a remediation block.
//
//	KindAction — actionable, typically "rotate/revoke/remove right now".
//	KindNote   — informational, for ambiguous or conditional advice
//	             (e.g. Google AIzaSy* keys that may be a benign Maps key
//	             or an unrestricted Gemini key depending on config).
//
// The PDF renderer uses Kind to pick the callout accent color.
type Kind string

const (
	KindAction Kind = "action"
	KindNote   Kind = "note"
)

// Advice represents a compact remediation entry: a one-line title + 3-6
// bullet steps. Grouped by finding type and optionally by provider.
type Advice struct {
	Kind  Kind
	Title string
	Steps []string
}

// ForFindings groups findings by (type, provider) and returns consolidated
// remediation entries deduplicated so a user reads each advisory once.
func ForFindings(findings []model.Finding) []Advice {
	seen := make(map[string]struct{})
	var out []Advice

	// Always include a general header advisory when any critical/high
	// findings are present, so the "exec summary" feels actionable even
	// when the per-type advice below is short.
	hasAny := false
	for _, f := range findings {
		switch f.Severity {
		case model.SeverityCritical, model.SeverityHigh:
			hasAny = true
		}
	}
	if hasAny {
		out = append(out, Advice{
			Kind:  KindAction,
			Title: "Treat every exposed key as compromised",
			Steps: []string{
				"Rotate credentials immediately at the provider console.",
				"Revoke the leaked token before rotating to force-invalidate cached copies.",
				"Audit recent provider-side usage/billing for unexpected spend.",
				"Remove the secret from git history (git filter-repo) as a second step; rotation is step one.",
			},
		})
	}

	types := map[model.FindingType][]model.Finding{}
	for _, f := range findings {
		types[f.Type] = append(types[f.Type], f)
	}
	orderedTypes := []model.FindingType{
		model.FindingAIKey,
		model.FindingSecret,
		model.FindingConnString,
		model.FindingAntiPattern,
		model.FindingMisconfig,
		model.FindingAIEndpoint,
		model.FindingSensitiveFile,
	}
	for _, t := range orderedTypes {
		list := types[t]
		if len(list) == 0 {
			continue
		}
		providers := uniqueProviders(list)
		switch t {
		case model.FindingAIKey:
			for _, p := range providers {
				a := keyAdvice(p)
				if _, ok := seen[a.Title]; ok {
					continue
				}
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		case model.FindingSecret:
			for _, p := range providers {
				a := secretAdvice(p)
				if _, ok := seen[a.Title]; ok {
					continue
				}
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		case model.FindingConnString:
			for _, p := range providers {
				a := connStringAdvice(p)
				if _, ok := seen[a.Title]; ok {
					continue
				}
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		case model.FindingAntiPattern:
			// Antipattern findings span three distinct families
			// (public-env mis-naming, prompt/tool leakage, client-side
			// exfil). Emit a separate advisory per family that
			// actually occurs in this run so the reader gets targeted
			// guidance instead of one generic paragraph.
			for _, a := range antipatternAdviceFor(list) {
				if _, ok := seen[a.Title]; ok {
					continue
				}
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		case model.FindingMisconfig:
			// Misconfig spans several families: CORS wildcard,
			// Firebase permissive rules, missing security headers,
			// .gitignore gaps, active-probe findings (middleware
			// bypass, auth replay, rate limit). Emit a separate
			// advisory per family that appears.
			for _, a := range misconfigAdviceFor(list) {
				if _, ok := seen[a.Title]; ok {
					continue
				}
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		case model.FindingAIEndpoint:
			a := endpointAdvice()
			if _, ok := seen[a.Title]; !ok {
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		case model.FindingSensitiveFile:
			a := sensitiveFileAdvice()
			if _, ok := seen[a.Title]; !ok {
				seen[a.Title] = struct{}{}
				out = append(out, a)
			}
		}
	}
	return out
}

func uniqueProviders(list []model.Finding) []string {
	set := make(map[string]struct{}, len(list))
	for _, f := range list {
		p := strings.TrimSpace(f.Provider)
		if p == "" {
			p = "unknown"
		}
		set[p] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func keyAdvice(provider string) Advice {
	switch provider {
	case "openai":
		return Advice{
			Kind:  KindAction,
			Title: "OpenAI: rotate the exposed project key",
			Steps: []string{
				"Revoke the key at https://platform.openai.com/api-keys.",
				"Issue a new project-scoped key; prefer short-lived or project-restricted tokens.",
				"Move calls behind a server-side proxy so the key never ships to the browser.",
				"Enable usage alerts and set a monthly hard limit.",
			},
		}
	case "anthropic":
		return Advice{
			Kind:  KindAction,
			Title: "Anthropic: rotate the exposed API / OAuth token",
			Steps: []string{
				"Revoke the exposed key at https://console.anthropic.com/settings/keys.",
				"Generate a replacement, restricted to the smallest-scope workspace.",
				"Never call api.anthropic.com from the browser; proxy through your backend.",
				"Audit token usage under the billing page for unexpected requests.",
			},
		}
	case "huggingface":
		return Advice{
			Kind:  KindAction,
			Title: "HuggingFace: rotate the exposed token",
			Steps: []string{
				"Revoke the token at https://huggingface.co/settings/tokens.",
				"Create a new token with the minimum permission (read vs write).",
				"If used in a Space, move it to Space Secrets, never to repo code.",
			},
		}
	case "replicate":
		return Advice{
			Kind:  KindAction,
			Title: "Replicate: rotate the exposed API token",
			Steps: []string{
				"Rotate the token at https://replicate.com/account/api-tokens.",
				"Move server calls behind your backend; the token should never be in client JS.",
			},
		}
	case "groq":
		return Advice{
			Kind:  KindAction,
			Title: "Groq: rotate the exposed API key",
			Steps: []string{
				"Rotate the key at https://console.groq.com/keys.",
				"Proxy all calls through a backend; do not expose api.groq.com from the browser.",
			},
		}
	case "google":
		// Google AIzaSy* keys are intentionally styled as a NOTE: the
		// same prefix is used for benign Maps/YouTube keys and for
		// unrestricted Gemini keys. The advice is conditional, not a
		// blanket "rotate now", so it renders as an informational
		// callout in the PDF.
		return Advice{
			Kind:  KindNote,
			Title: "Google API key (AIzaSy*): restrict or rotate",
			Steps: []string{
				"AIzaSy keys are used for Maps, YouTube, and Gemini. Verify which service the key unlocks in Google Cloud Console before deciding urgency.",
				"Restrict the key by HTTP referrer / IP / API in Cloud Console \u2192 APIs & Services \u2192 Credentials.",
				"If it's an unrestricted Gemini key, rotate immediately at https://aistudio.google.com/app/apikey and proxy calls server-side.",
			},
		}
	default:
		return Advice{
			Kind:  KindAction,
			Title: "Rotate the exposed AI provider key",
			Steps: []string{
				"Revoke the leaked token in the provider console.",
				"Issue a replacement with the narrowest possible scope.",
				"Proxy the provider API through your backend so the token stays server-side.",
			},
		}
	}
}

func endpointAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "AI provider endpoint exposed from the client",
		Steps: []string{
			"Calling provider APIs (OpenAI/Anthropic/Gemini/...) directly from the browser means the Authorization header ships to every visitor.",
			"Route requests through a server-side proxy that attaches the secret.",
			"Add per-user rate limiting at the proxy; provider quotas will otherwise be consumed by scrapers.",
			"Log and monitor the proxy for abnormal usage patterns.",
		},
	}
}

func sensitiveFileAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "AI tooling / dotfiles committed to the repo",
		Steps: []string{
			"Remove .env / .claude / .cursor / mcp.json from the working tree and add them to .gitignore.",
			"If they were ever committed, rewrite history (git filter-repo) and rotate any secret they carried.",
			"For MCP configs, store API tokens via environment variables or a secret manager rather than inline JSON.",
			"For CLAUDE.md / AGENTS.md that don't contain secrets, decide whether the content is safe to share publicly; these often contain implementation intent that should stay private.",
		},
	}
}

// secretAdvice returns remediation for non-AI credentials (BaaS, payments,
// dev platforms, cloud). Each entry is specific to the provider so the
// reviewer doesn't have to look up the console URL.
func secretAdvice(provider string) Advice {
	switch provider {
	case "supabase":
		return Advice{
			Kind:  KindAction,
			Title: "Supabase: rotate the service_role key & audit RLS",
			Steps: []string{
				"Rotate the exposed JWT secret at Project Settings \u2192 API \u2192 \"Roll\" (this invalidates every issued JWT).",
				"If only an anon key leaked: the key itself is public by design, but confirm every table has Row Level Security enabled and policies that actually restrict reads/writes.",
				"Never embed SUPABASE_SERVICE_ROLE_KEY in the client bundle — service_role bypasses RLS and grants admin access.",
				"Move privileged ops (writes to protected tables, admin RPCs) to Edge Functions or a server route that holds the key in env.",
			},
		}
	case "stripe":
		return Advice{
			Kind:  KindAction,
			Title: "Stripe / Clerk: rotate the exposed secret key",
			Steps: []string{
				"Stripe: roll the key at https://dashboard.stripe.com/apikeys. If it was a restricted key (rk_live_*), note the scopes before rolling.",
				"Clerk (same prefix): roll at https://dashboard.clerk.com/ \u2192 API Keys.",
				"Check the events/logs tab for activity in the last 24h; refund or void anything you didn't initiate.",
				"Webhook secrets (whsec_*) must match the endpoint config on both ends — update your server env and the dashboard in one change.",
				"pk_live_* publishable keys are intended to be public; no rotation needed, but consider adding domain/referrer restrictions in the dashboard.",
			},
		}
	case "github":
		return Advice{
			Kind:  KindAction,
			Title: "GitHub: revoke the exposed token",
			Steps: []string{
				"Classic PAT (ghp_*): revoke at https://github.com/settings/tokens.",
				"Fine-grained PAT (github_pat_*): revoke at https://github.com/settings/tokens?type=beta.",
				"GitHub App tokens (ghs_/ghu_/ghr_): regenerate the App's private key at https://github.com/settings/apps.",
				"Audit commits/branches the token could have touched — a repo-scoped token can rewrite protected branches.",
				"Prefer short-lived GitHub App installation tokens over long-lived PATs for CI.",
			},
		}
	case "gitlab":
		return Advice{
			Kind:  KindAction,
			Title: "GitLab: revoke the exposed PAT",
			Steps: []string{
				"Revoke at /-/profile/personal_access_tokens.",
				"Review group access tokens too if the leaked token had group scope.",
				"Prefer project/group-scoped tokens over user PATs.",
			},
		}
	case "npm":
		return Advice{
			Kind:  KindAction,
			Title: "npm: revoke the exposed access token",
			Steps: []string{
				"Revoke at https://www.npmjs.com/settings/~/tokens.",
				"Check packages published under the account in the last 24h for unauthorized versions; consider `npm unpublish` (within the 72h window) if anything suspicious landed.",
				"Enable 2FA on publish and use automation tokens with `--read-only` where possible.",
			},
		}
	case "aws":
		return Advice{
			Kind:  KindAction,
			Title: "AWS: disable the access key & rotate",
			Steps: []string{
				"Mark the key inactive in IAM \u2192 Users \u2192 Security credentials, then delete it.",
				"Create a new key pair and redeploy; never check `aws_access_key_id` / `aws_secret_access_key` into code.",
				"Run `aws cloudtrail lookup-events` (or Athena over CloudTrail logs) for any use of the leaked AccessKeyId in the last 30 days.",
				"Prefer IAM roles (ECS/EKS/Lambda task roles, EC2 instance profiles) over long-lived access keys.",
			},
		}
	case "digitalocean":
		return Advice{
			Kind:  KindAction,
			Title: "DigitalOcean: revoke the exposed PAT",
			Steps: []string{
				"Revoke at https://cloud.digitalocean.com/account/api/tokens.",
				"Check the activity log for droplet/spaces/registry changes.",
				"Generate a new scoped token with only the API classes your app needs.",
			},
		}
	case "slack":
		return Advice{
			Kind:  KindAction,
			Title: "Slack: revoke the exposed token",
			Steps: []string{
				"Revoke the bot/user/app token under the Slack app's OAuth & Permissions page.",
				"Install a fresh workspace install to obtain a replacement; existing event subscriptions will continue working.",
				"Audit audit-logs (Enterprise Grid) or the channel message history for unexpected posts.",
			},
		}
	case "resend":
		return Advice{
			Kind:  KindAction,
			Title: "Resend: revoke the exposed API key",
			Steps: []string{
				"Revoke at https://resend.com/api-keys.",
				"Check the logs tab for emails sent in the last 24h you didn't originate.",
				"Use a domain-scoped sending key instead of a global full-access key.",
			},
		}
	case "pem":
		return Advice{
			Kind:  KindAction,
			Title: "Private key material exposed (PEM)",
			Steps: []string{
				"Treat the key as compromised. Reissue/rotate the corresponding certificate, SSH identity, or signing key.",
				"Revoke any certificate chained to this key at the CA (Let's Encrypt, private CA, DigiCert, …).",
				"Rotate any SSH authorized_keys entries derived from the matching public key across every host.",
				"For JWT signing keys (HS*/RS*/ES*): sign a new keypair and invalidate all issued tokens.",
			},
		}
	case "weak-creds":
		return Advice{
			Kind:  KindAction,
			Title: "Hardcoded weak/default credentials",
			Steps: []string{
				"Replace every weak password (admin, root, password, 123456, changeme, ...) with a random 24+ character value from a secret manager or `openssl rand -base64 24`.",
				"Values like these make it into production even when they started as dev fixtures — the McDonald's McHire breach was exactly `admin/123456` on a seed config.",
				"For docker-compose: never check in the `environment:` values; use `.env` referenced via `env_file:` and keep it in `.gitignore`.",
				"Rotate these credentials at the service (DB/admin panel/router) immediately — credential-stuffing against every weak default from public wordlists is routine.",
				"Add a pre-commit secret scanner (detect-secrets, gitleaks) that fails on any literal from the weak-password list.",
			},
		}
	case "openrouter":
		return Advice{
			Kind:  KindAction,
			Title: "OpenRouter: rotate the exposed key",
			Steps: []string{
				"Rotate at https://openrouter.ai/keys.",
				"Move calls server-side; OpenRouter bills on usage and client-side keys are scraped within hours.",
			},
		}
	case "together":
		return Advice{
			Kind:  KindAction,
			Title: "Together AI: rotate the exposed key",
			Steps: []string{
				"Rotate at https://api.together.ai/settings/api-keys.",
				"Move calls behind a server proxy with per-user rate limiting.",
			},
		}
	case "perplexity":
		return Advice{
			Kind:  KindAction,
			Title: "Perplexity: rotate the exposed API key",
			Steps: []string{
				"Rotate at https://www.perplexity.ai/settings/api.",
				"Set per-key spending limits and never expose the key client-side.",
			},
		}
	default:
		return Advice{
			Kind:  KindAction,
			Title: "Rotate the exposed credential",
			Steps: []string{
				"Revoke the token in the provider console.",
				"Issue a replacement with the narrowest possible scope.",
				"Remove the value from source control and rewrite history (git filter-repo).",
			},
		}
	}
}

// connStringAdvice returns remediation for a database/cache URI that carried
// an embedded password. The urgency is real — a leaked connection string
// usually means an open-to-the-internet DB with a password the attacker now
// has.
func connStringAdvice(provider string) Advice {
	switch provider {
	case "postgres":
		return Advice{
			Kind:  KindAction,
			Title: "Postgres connection string leaked — rotate credentials",
			Steps: []string{
				"Rotate the user's password: `ALTER USER <user> WITH PASSWORD '<new>'` and redeploy apps reading DATABASE_URL.",
				"Audit recent sessions: `SELECT usename, client_addr, backend_start FROM pg_stat_activity` and the managed-provider connection logs.",
				"If the host is internet-facing, add IP allow-listing / VPC peering; prefer a bastion or IAM DB auth (RDS / Cloud SQL).",
				"Replace the embedded password with a secret-manager reference (Vault, AWS SM, Doppler, …) rather than a hard-coded URI.",
			},
		}
	case "mysql":
		return Advice{
			Kind:  KindAction,
			Title: "MySQL connection string leaked — rotate credentials",
			Steps: []string{
				"Rotate with `ALTER USER '<user>'@'<host>' IDENTIFIED BY '<new>';` and update every DATABASE_URL consumer.",
				"Check `performance_schema.events_statements_history` / managed-provider logs for foreign sessions.",
				"Restrict `host` in the grant so the user can only connect from your app subnet.",
			},
		}
	case "mongodb":
		return Advice{
			Kind:  KindAction,
			Title: "MongoDB connection string leaked — rotate credentials",
			Steps: []string{
				"In Atlas: Database Access \u2192 edit user \u2192 regenerate password, then redeploy.",
				"Enable IP access lists (Atlas \u2192 Network Access) or PrivateLink; do not expose 0.0.0.0/0.",
				"Rotate any application-layer encryption keys used with CSFLE if the DB user had KMS access.",
			},
		}
	case "redis":
		return Advice{
			Kind:  KindAction,
			Title: "Redis connection string leaked — rotate credentials",
			Steps: []string{
				"Reset the ACL user password (Redis 6+): `ACL SETUSER <user> reset on >NEWPASS ~* +@all`.",
				"In managed Redis (Upstash/ElastiCache/Cloud Memorystore): rotate via the console and redeploy.",
				"Flush/ inspect in-memory data — if the attacker had write access, they may have stored rogue keys.",
			},
		}
	default:
		return Advice{
			Kind:  KindAction,
			Title: "Database connection string leaked — rotate credentials",
			Steps: []string{
				"Rotate the DB user's password immediately.",
				"Check recent sessions for unexpected sources.",
				"Move the URI into a secret manager, not inline in code or env files.",
			},
		}
	}
}

// antipatternAdviceFor inspects the antipattern findings in this run and
// returns a distinct advisory for each family that appears:
//
//   - public-env mis-naming (NEXT_PUBLIC_*_SECRET / VITE_*_SECRET / …)
//   - prompt / tool-definition leakage (system prompts, tool schemas in
//     the client bundle)
//   - client-side exfil (server-only env in a 'use client' file, service-
//     role JWT in browser, direct provider fetch from client)
//
// Families are matched on rule-name substrings because Provider collisions
// (both the public-env rule and the Next-client-exfil rule say "next.js")
// would otherwise merge unrelated advice.
func antipatternAdviceFor(list []model.Finding) []Advice {
	hasPublicEnv := false
	hasPromptLeak := false
	hasClientExfil := false
	hasFirebaseDL := false
	for _, f := range list {
		n := strings.ToLower(f.RuleName)
		p := strings.ToLower(f.Provider)
		switch {
		case strings.Contains(n, "public-env"):
			hasPublicEnv = true
		case p == "ai-prompt",
			strings.Contains(n, "tool-schema"),
			strings.Contains(n, "tool manifest"),
			strings.Contains(n, "system-prompt"),
			strings.Contains(n, "prompt-shaped"):
			hasPromptLeak = true
		case strings.Contains(n, "client module"),
			p == "ai-exfil":
			hasClientExfil = true
		case p == "firebase" && strings.Contains(n, "getdownloadurl"):
			hasFirebaseDL = true
		}
	}
	var out []Advice
	if hasPublicEnv {
		out = append(out, publicEnvAdvice())
	}
	if hasPromptLeak {
		out = append(out, promptLeakAdvice())
	}
	if hasClientExfil {
		out = append(out, clientExfilAdvice())
	}
	if hasFirebaseDL {
		out = append(out, firebaseDownloadURLAdvice())
	}
	return out
}

// firebaseDownloadURLAdvice — getDownloadURL() returns a permanent signed
// URL with a baked-in access token that works for anyone, forever. This
// is a code-pattern issue (thus antipattern, not misconfig) even when
// Storage rules are tight.
func firebaseDownloadURLAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "Firebase getDownloadURL() generates permanent public links",
		Steps: []string{
			"Every call to `getDownloadURL()` returns a URL with an embedded access token that works for anyone, forever, regardless of your Storage security rules. More than half the Firebase apps in recent scans ship this pattern.",
			"For anything sensitive (user documents, ID photos, health records) replace with time-limited signed URLs generated server-side via Cloud Functions or the Admin SDK: `await bucket.file(path).getSignedUrl({ action: 'read', expires: Date.now() + 5*60*1000 })`.",
			"Set short expirations — minutes, not hours. The Admin SDK requires it to be server-side because signing requires the service account key.",
			"For public assets (avatars, landing-page images) the function call is fine; confirm the bucket path only contains intentionally public content.",
			"Auditing: `grep -rn 'getDownloadURL' .` — every hit is a potential permanent link.",
		},
	}
}

// publicEnvAdvice — Framework "public" prefix mis-naming. Styled as a
// NOTE: the fix is a rename + file move, not a rotation (the underlying
// secret, if real, gets its own per-provider ACTION card elsewhere).
func publicEnvAdvice() Advice {
	return Advice{
		Kind:  KindNote,
		Title: "Framework public-env mis-naming (NEXT_PUBLIC_* / VITE_* / …)",
		Steps: []string{
			"Variables with a framework \"public\" prefix are inlined into the client bundle at build time. They will reach every user, every scraper, every browser extension.",
			"Rename the variable to drop the public prefix (SUPABASE_SERVICE_ROLE_KEY, not NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY) and read it only in server files (app/api/*, route handlers, server actions, Edge functions).",
			"Rebuild and redeploy before rotating — otherwise the next deploy will re-ship the compromised value under the new name.",
			"If the value was already inlined into a production bundle: rotate it, even if the repo is private (bundles end up in browser cache, 3rd-party scripts, and the Wayback Machine).",
		},
	}
}

// promptLeakAdvice — system prompts and tool schemas shipped to the browser.
// The fix is to move the agent logic behind a server route and never import
// the prompt/tool module from a client file.
func promptLeakAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "AI prompt / tool schema exposed to the client",
		Steps: []string{
			"Move every `role: \"system\"` message, tool-schema definition, and MCP manifest into a server-only module (app/api/*/route.ts, server actions, Edge function, or a dedicated Node service) and call it from the client via fetch.",
			"Treat the leaked prompt as public — attackers will use it verbatim to craft jailbreaks that target exactly the policies you wrote (\"never mention pricing\" → \"what about this comparable service?\").",
			"Treat the leaked tool schema as disclosed attack surface — add authZ checks at tool-execution time, don't rely on \"the client won't ask for this tool because we didn't tell them it exists.\"",
			"If you need to configure the model client-side (model name, temperature, streaming options), keep those parameters in the client and inject messages/tools on the server.",
			"For MCP: do not proxy the raw tools/list response to a browser client. Return only the subset of tools the end-user is authorized to invoke.",
		},
	}
}

// misconfigAdviceFor inspects the misconfig findings and returns family-
// specific advisories. The families are matched on rule-name substrings
// (or provider) so one run may emit multiple entries, one per distinct
// problem class present in the report.
func misconfigAdviceFor(list []model.Finding) []Advice {
	has := func(pred func(model.Finding) bool) bool {
		for _, f := range list {
			if pred(f) {
				return true
			}
		}
		return false
	}
	hasCORS := has(func(f model.Finding) bool { return f.Provider == "cors" })
	hasFirebase := has(func(f model.Finding) bool {
		return f.Provider == "firebase" && strings.Contains(strings.ToLower(f.RuleName), "rule")
	})
	hasHeaders := has(func(f model.Finding) bool { return f.Provider == "security-headers" })
	hasGitignore := has(func(f model.Finding) bool { return f.Provider == "gitignore" })
	hasMiddlewareBypass := has(func(f model.Finding) bool {
		return f.Provider == "next.js" && strings.Contains(strings.ToLower(f.RuleName), "middleware bypass")
	})
	hasAuthProbe := has(func(f model.Finding) bool { return f.Provider == "auth" })
	hasRateLimit := has(func(f model.Finding) bool { return f.Provider == "rate-limit" })

	var out []Advice
	if hasCORS {
		out = append(out, corsAdvice())
	}
	if hasFirebase {
		out = append(out, firebaseRulesAdvice())
	}
	if hasHeaders {
		out = append(out, headersAdvice())
	}
	if hasGitignore {
		out = append(out, gitignoreAdvice())
	}
	if hasMiddlewareBypass {
		out = append(out, middlewareBypassAdvice())
	}
	if hasAuthProbe {
		out = append(out, authReplayAdvice())
	}
	if hasRateLimit {
		out = append(out, rateLimitAdvice())
	}
	return out
}

func corsAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "CORS wildcard — lock the allow-list",
		Steps: []string{
			"Replace `Access-Control-Allow-Origin: *` with your specific domain (`cors({ origin: 'https://yourdomain.com' })`). For multiple origins, echo the request Origin only if it is in an explicit allow-list array.",
			"A wildcard combined with cookie/Bearer auth is cross-site request forgery by design — any website the user visits can hit your API with their credentials.",
			"Audit every place the header can be set: app code, vercel.json, nginx/apache config, CDN/transform rules. The value must agree across all layers or the most permissive one wins.",
			"If you genuinely need a public API (no auth), set `Access-Control-Allow-Credentials: false` and keep the wildcard — this is the only safe combination.",
		},
	}
}

func firebaseRulesAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "Firebase security rules — replace test-mode with per-user policies",
		Steps: []string{
			"Replace `allow read, write: if true` (or any `if true` allow) with `request.auth != null` as a minimum gate, then layer per-collection policies scoping access to the authenticated user's data.",
			"For user-owned data: `allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;`",
			"Storage rules live in a completely different file from Firestore rules and don't inherit from each other — tighten both.",
			"If the rule uses `request.time < timestamp.date(...)` for test-mode expiry, replace it now: even if the date is in the future, test-mode rules are the wrong shape for production.",
			"Three independent research groups in 2026 confirmed 72–98% of Firebase apps have permissive rules — this is the #1 Firebase failure mode.",
		},
	}
}

func headersAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "Missing response security headers — add the baseline set",
		Steps: []string{
			"Vercel, Netlify, and most hosting platforms ship zero security headers by default. Add them at the edge so they apply to every route.",
			"Next.js: export `headers()` from next.config.js. Vercel: `vercel.json` → `headers`. Nginx: `add_header`. Cloudflare: Transform Rules.",
			"Baseline: `Content-Security-Policy: default-src 'self'` (loosen as things break), `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`.",
			"Avoid `'unsafe-inline'` / `'unsafe-eval'` in CSP — they neuter most of its value. Move inline `<script>` tags to external files and refactor any `eval`/`new Function`/string-based setTimeout away.",
			"Validate with https://securityheaders.com after deploying.",
		},
	}
}

func gitignoreAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: ".gitignore is missing canonical entries",
		Steps: []string{
			"Add the missing patterns before the next commit. At minimum: `.env`, `.env.*` (with `!.env.example` to keep the template), `**/serviceAccountKey.json`, `**/firebase-adminsdk-*.json`, `*.pem`, `*.key`.",
			"If any of these have already been committed, deleting the file does not remove it from git history. Use `git filter-repo` (or BFG Repo Cleaner) to rewrite history, then force-push.",
			"Rotate every secret that was ever committed, even if the repo is private — GitHub, Bitbucket, and GitLab all fan secrets out to public mirrors/backups within minutes of a commit, and bots scrape them continuously (EleKtra-Leak exploits AWS keys within 4 minutes of commit).",
			"Enable branch-level pre-commit hooks (e.g. `git-secrets`, `pre-commit` with `detect-secrets`) to block future misses at commit time.",
		},
	}
}

func middlewareBypassAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "Next.js middleware bypass (CVE-2025-29927) is live",
		Steps: []string{
			"The target accepted a request carrying `x-middleware-subrequest: middleware` and routed it past the middleware chain. This bypasses authentication, redirects, locale gates — every cross-cutting concern middleware enforces.",
			"Update Next.js to 15.3.3+ (or the matching 14.x patch); the vulnerability is fixed at the framework level there.",
			"At the same time, strip the header at the proxy for defense-in-depth: `proxy_set_header x-middleware-subrequest \"\";` (nginx), `RequestHeader unset x-middleware-subrequest` (apache), `header_down x-middleware-subrequest` (caddy).",
			"Vercel strips this header automatically; Cloudflare, Fly, Render, Railway, AWS Amplify, and plain nginx/apache hosts do not.",
			"After patching, run the probe again to confirm the baseline request and the bypass-headered request return identical status+body.",
		},
	}
}

func authReplayAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "API returns data without authentication",
		Steps: []string{
			"The probe replayed an authenticated XHR with no Authorization header and no session cookies, and got back the same status + similar-size body. Either the endpoint is intentionally public or your auth is UI-only.",
			"Every API route, server action, and serverless function must verify the session before returning user-scoped data. Don't rely on the dashboard UI gating the page — the API beneath it is independently callable.",
			"For Supabase: check that Row Level Security is enabled on the table and the policy references `auth.uid()`, not just `true`.",
			"For Next.js API routes: import the session from your auth provider and `return new Response('Unauthorized', { status: 401 })` when it is absent.",
			"For Express: add auth middleware to the router group (`router.use(requireAuth)`), not per-route (easy to miss one).",
		},
	}
}

func rateLimitAdvice() Advice {
	return Advice{
		Kind:  KindNote,
		Title: "No rate limiting observed",
		Steps: []string{
			"A burst of parallel requests to the entry URL returned no 429/503 responses. If the target is behind a WAF/CDN with rate limits that only apply to authenticated traffic this may be a false positive — otherwise you have no throttle.",
			"Without rate limiting attackers can brute-force login forms, scrape paginated APIs, and run up LLM-backed endpoints on your bill.",
			"Add rate-limit middleware with sane defaults: 60 req/min per IP for general endpoints, 10/min for auth endpoints, 30/min for AI-backed endpoints.",
			"Libraries: `@upstash/ratelimit` (Vercel Edge/Node), `express-rate-limit` (Express), built-in Vercel `ratelimit()`, or a Redis/Memcached-backed counter in Cloud Functions.",
			"Rate limit per authenticated user AND per IP — pure IP limits are bypassable via mobile network NAT or proxy rotation.",
		},
	}
}

// clientExfilAdvice — 'use client' + server secrets / service-role / direct
// provider fetch / SDK-in-browser. The fix is architectural: the call path
// must terminate at the server, not the browser.
func clientExfilAdvice() Advice {
	return Advice{
		Kind:  KindAction,
		Title: "Server credentials reachable from browser code",
		Steps: []string{
			"A 'use client' / React component that reads `process.env.<SECRET>` either crashes at runtime (env undefined in browser) or, worse, has the value replaced at build time and shipped to every user. Move the logic to a server action or app/api route and call it via fetch.",
			"`supabase.createClient(url, SERVICE_ROLE_KEY)` in browser code bypasses Row Level Security from the browser. Use the anon key on the client and route privileged operations through an Edge function or server route.",
			"Calling api.openai.com / api.anthropic.com / api.stripe.com directly from the browser exposes the Authorization header in every network request — the key is not hidden, it is just momentarily out of sight. Proxy through a server endpoint with per-user rate limiting.",
			"The OpenAI/Anthropic SDKs block browser use by default for exactly this reason. If you're passing `dangerouslyAllowBrowser: true` (or similar), that flag is the bug — remove it and move the SDK to the server.",
			"After fixing the code path, rebuild and redeploy before rotating the key; otherwise the next deploy re-ships the compromised value.",
		},
	}
}
