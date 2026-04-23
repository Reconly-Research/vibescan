package rules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"vibescan/internal/model"
)

// KeyRule describes a credential-bearing regex. All patterns are anchored by
// a distinctive prefix + a random tail; entropy/length is implicitly enforced
// by the trailing character class and length quantifier.
//
// The catalog covers two families under the same struct:
//
//  1. AI-provider keys (OpenAI, Anthropic, Google, …). Type defaults to
//     FindingAIKey (zero-value) so these entries stay terse.
//
//  2. Infra / BaaS / DevOps secrets (Stripe, Supabase, GitHub, AWS, …).
//     Type is explicitly FindingSecret so the report can distinguish "AI
//     key leak" from "Stripe key leak" even though both regex-match at the
//     same pipeline stage.
//
// Verify is an optional post-match refinement hook. It runs on the matched
// bytes and can rename, re-provider, re-sever, or drop the finding. This is
// how we turn a generic JWT match into "Supabase service_role JWT"
// (critical) vs "Supabase anon JWT" (low) vs "not a Supabase JWT, ignore".
type KeyRule struct {
	Name     string
	Provider string
	Re       *regexp.Regexp
	Severity model.Severity
	// Type categorises the finding. Empty == FindingAIKey (back-compat).
	Type model.FindingType
	// Ambiguous is true when the same prefix is used by multiple services
	// (e.g. Google AIzaSy is shared by Maps, YouTube, and Gemini; Stripe
	// sk_live_ is shared by Stripe and Clerk).
	Ambiguous bool
	// Verify optionally inspects the matched bytes to refine the finding.
	// Return nil to keep defaults; return a refinement to override fields;
	// set Drop=true on the refinement to discard this match entirely.
	Verify func(match []byte) *KeyRuleRefinement
}

// KeyRuleRefinement is returned by KeyRule.Verify to refine or drop a match
// after the regex fires. Every field is optional — a non-zero value overrides
// the rule default; Drop=true discards the match as a false positive.
type KeyRuleRefinement struct {
	Name     string
	Provider string
	Severity model.Severity
	Type     model.FindingType
	Context  string
	Drop     bool
}

// EffectiveType returns the finding type a KeyRule produces, defaulting to
// FindingAIKey for legacy entries that leave Type empty.
func (r KeyRule) EffectiveType() model.FindingType {
	if r.Type == "" {
		return model.FindingAIKey
	}
	return r.Type
}

// KeyRules is the compiled catalog of credential-bearing patterns.
//
// Ordering is not functionally significant (scanner iterates the whole list)
// but is grouped by family for readability:
//   - AI-provider keys
//   - BaaS auth JWTs (Supabase)
//   - Payment / CRM (Stripe, Clerk)
//   - Developer platform (GitHub, GitLab, NPM, DigitalOcean)
//   - Cloud (AWS)
//   - Messaging (Slack)
//   - Email (Resend)
//   - Cryptographic material (PEM private keys)
var KeyRules = []KeyRule{
	// ── AI providers ─────────────────────────────────────────────────

	{
		Name:     "OpenAI project key",
		Provider: "openai",
		Re:       regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{80,}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "Anthropic API key",
		Provider: "anthropic",
		Re:       regexp.MustCompile(`sk-ant-api03-[A-Za-z0-9_-]{90,}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "Anthropic OAuth token",
		Provider: "anthropic",
		Re:       regexp.MustCompile(`sk-ant-oat01-[A-Za-z0-9_-]{20,}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "HuggingFace token",
		Provider: "huggingface",
		Re:       regexp.MustCompile(`hf_[A-Za-z0-9]{34}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "Replicate API token",
		Provider: "replicate",
		Re:       regexp.MustCompile(`r8_[A-Za-z0-9]{37}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "Groq API key",
		Provider: "groq",
		Re:       regexp.MustCompile(`gsk_[A-Za-z0-9]{52}`),
		Severity: model.SeverityCritical,
	},
	{
		// AIzaSy is the generic Google API-key prefix (Maps, YouTube,
		// Gemini all share it). HIGH, not CRITICAL, + ambiguous.
		Name:      "Google API key (ambiguous: Maps/YouTube/Gemini)",
		Provider:  "google",
		Re:        regexp.MustCompile(`AIzaSy[A-Za-z0-9_-]{33}`),
		Severity:  model.SeverityHigh,
		Ambiguous: true,
	},
	{
		Name:     "Perplexity API key",
		Provider: "perplexity",
		Re:       regexp.MustCompile(`pplx-[A-Za-z0-9]{48,}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "OpenRouter API key",
		Provider: "openrouter",
		Re:       regexp.MustCompile(`sk-or-v1-[a-f0-9]{64}`),
		Severity: model.SeverityCritical,
	},
	{
		Name:     "Together AI API key",
		Provider: "together",
		Re:       regexp.MustCompile(`tgp_v1_[A-Za-z0-9_-]{40,}`),
		Severity: model.SeverityCritical,
	},

	// ── Supabase (JWT with claim-based verification) ─────────────────

	{
		// Any JWT-shaped token. The Verify hook decodes the middle
		// segment and promotes Supabase service_role / anon keys;
		// otherwise the match is dropped so we don't flag every
		// NextAuth/Clerk/Firebase session JWT in a captured bundle.
		Name:     "JWT (Supabase role check)",
		Provider: "supabase",
		Re:       regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		Severity: model.SeverityMedium,
		Type:     model.FindingSecret,
		Verify:   verifyJWT,
	},

	// ── Stripe / Clerk ───────────────────────────────────────────────

	{
		// Stripe live secret. Shares sk_live_ prefix with Clerk; we
		// flag either as critical.
		Name:      "Stripe/Clerk live secret key",
		Provider:  "stripe",
		Re:        regexp.MustCompile(`sk_live_[A-Za-z0-9]{24,}`),
		Severity:  model.SeverityCritical,
		Type:      model.FindingSecret,
		Ambiguous: true,
	},
	{
		Name:      "Stripe/Clerk test secret key",
		Provider:  "stripe",
		Re:        regexp.MustCompile(`sk_test_[A-Za-z0-9]{24,}`),
		Severity:  model.SeverityHigh,
		Type:      model.FindingSecret,
		Ambiguous: true,
	},
	{
		Name:     "Stripe restricted key",
		Provider: "stripe",
		Re:       regexp.MustCompile(`rk_(live|test)_[A-Za-z0-9]{24,}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "Stripe webhook secret",
		Provider: "stripe",
		Re:       regexp.MustCompile(`whsec_[A-Za-z0-9]{32,}`),
		Severity: model.SeverityHigh,
		Type:     model.FindingSecret,
	},
	{
		// Publishable pk_live_ keys are intended to be public but are
		// still a strong indicator of the stack; flag as informational
		// so reviewers can verify restrictions.
		Name:      "Stripe/Clerk publishable key",
		Provider:  "stripe",
		Re:        regexp.MustCompile(`pk_(live|test)_[A-Za-z0-9]{24,}`),
		Severity:  model.SeverityLow,
		Type:      model.FindingSecret,
		Ambiguous: true,
	},

	// ── Resend ───────────────────────────────────────────────────────

	{
		Name:     "Resend API key",
		Provider: "resend",
		Re:       regexp.MustCompile(`re_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},

	// ── GitHub / GitLab / NPM ────────────────────────────────────────

	{
		Name:     "GitHub personal access token (classic)",
		Provider: "github",
		Re:       regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "GitHub OAuth access token",
		Provider: "github",
		Re:       regexp.MustCompile(`gho_[A-Za-z0-9]{36}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "GitHub server-to-server token",
		Provider: "github",
		Re:       regexp.MustCompile(`ghs_[A-Za-z0-9]{36}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "GitHub user-to-server token",
		Provider: "github",
		Re:       regexp.MustCompile(`ghu_[A-Za-z0-9]{36}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "GitHub refresh token",
		Provider: "github",
		Re:       regexp.MustCompile(`ghr_[A-Za-z0-9]{36}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "GitHub fine-grained PAT",
		Provider: "github",
		Re:       regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "GitLab personal access token",
		Provider: "gitlab",
		Re:       regexp.MustCompile(`glpat-[A-Za-z0-9_\-]{20,}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "NPM access token",
		Provider: "npm",
		Re:       regexp.MustCompile(`npm_[A-Za-z0-9]{36}`),
		Severity: model.SeverityHigh,
		Type:     model.FindingSecret,
	},

	// ── Cloud ────────────────────────────────────────────────────────

	{
		Name:     "AWS access key ID",
		Provider: "aws",
		Re:       regexp.MustCompile(`(AKIA|ASIA)[0-9A-Z]{16}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},
	{
		Name:     "DigitalOcean PAT",
		Provider: "digitalocean",
		Re:       regexp.MustCompile(`dop_v1_[a-f0-9]{64}`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},

	// ── Messaging ────────────────────────────────────────────────────

	{
		Name:     "Slack token",
		Provider: "slack",
		Re:       regexp.MustCompile(`xox[baprse]-[0-9A-Za-z-]{10,}`),
		Severity: model.SeverityHigh,
		Type:     model.FindingSecret,
	},

	// ── Cryptographic material ───────────────────────────────────────

	{
		Name:     "PEM private key",
		Provider: "pem",
		Re:       regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
		Severity: model.SeverityCritical,
		Type:     model.FindingSecret,
	},

	// ── Database / cache connection URIs ─────────────────────────────
	//
	// These match the password-bearing form `<scheme>://<user>:<pw>@host`.
	// Verify filters out obvious placeholders so the catalog doesn't
	// light up on README snippets like `postgres://user:password@host`.

	{
		Name:     "PostgreSQL connection URI",
		Provider: "postgres",
		Re:       regexp.MustCompile(`postgres(?:ql)?://[^:/@\s"']+:[^@/\s"']+@[^\s"'<>]+`),
		Severity: model.SeverityCritical,
		Type:     model.FindingConnString,
		Verify:   verifyConnString,
	},
	{
		Name:     "MySQL connection URI",
		Provider: "mysql",
		Re:       regexp.MustCompile(`mysql://[^:/@\s"']+:[^@/\s"']+@[^\s"'<>]+`),
		Severity: model.SeverityCritical,
		Type:     model.FindingConnString,
		Verify:   verifyConnString,
	},
	{
		Name:     "MongoDB connection URI",
		Provider: "mongodb",
		Re:       regexp.MustCompile(`mongodb(?:\+srv)?://[^:/@\s"']+:[^@/\s"']+@[^\s"'<>]+`),
		Severity: model.SeverityCritical,
		Type:     model.FindingConnString,
		Verify:   verifyConnString,
	},
	{
		Name:     "Redis connection URI",
		Provider: "redis",
		Re:       regexp.MustCompile(`rediss?://[^:/@\s"']*:[^@/\s"']+@[^\s"'<>]+`),
		Severity: model.SeverityCritical,
		Type:     model.FindingConnString,
		Verify:   verifyConnString,
	},
}

// verifyJWT decodes a JWT's payload segment and promotes the match when the
// claims identify a Supabase anon or service_role key. For every other JWT
// shape we Drop the match — generic JWTs (NextAuth, Clerk session, Firebase
// ID tokens) are noise in this tool's scope.
func verifyJWT(match []byte) *KeyRuleRefinement {
	parts := bytes.Split(match, []byte("."))
	if len(parts) != 3 {
		return &KeyRuleRefinement{Drop: true}
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	if err != nil {
		// Some encoders use padded base64url; try once more.
		payload, err = base64.URLEncoding.DecodeString(string(parts[1]))
		if err != nil {
			return &KeyRuleRefinement{Drop: true}
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return &KeyRuleRefinement{Drop: true}
	}
	role, _ := claims["role"].(string)
	iss, _ := claims["iss"].(string)
	isSupabase := strings.Contains(strings.ToLower(iss), "supabase") ||
		role == "service_role" || role == "anon" || role == "authenticated"
	if !isSupabase {
		return &KeyRuleRefinement{Drop: true}
	}
	switch role {
	case "service_role":
		return &KeyRuleRefinement{
			Name:     "Supabase service_role JWT",
			Provider: "supabase",
			Severity: model.SeverityCritical,
			Type:     model.FindingSecret,
			Context:  "role=service_role bypasses Row Level Security; this key must never ship to the client or be committed.",
		}
	case "anon":
		return &KeyRuleRefinement{
			Name:     "Supabase anon JWT",
			Provider: "supabase",
			Severity: model.SeverityLow,
			Type:     model.FindingSecret,
			Context:  "role=anon is intended to be public; confirm RLS policies actually restrict reads/writes.",
		}
	case "authenticated":
		return &KeyRuleRefinement{
			Name:     "Supabase user JWT (authenticated)",
			Provider: "supabase",
			Severity: model.SeverityMedium,
			Type:     model.FindingSecret,
			Context:  "role=authenticated — this is a live user session token; treat like a password.",
		}
	default:
		return &KeyRuleRefinement{
			Name:     "Supabase-issued JWT",
			Provider: "supabase",
			Severity: model.SeverityMedium,
			Type:     model.FindingSecret,
			Context:  "JWT issued by Supabase with unusual role=" + role,
		}
	}
}

// verifyConnString drops connection-URI matches whose password slot is an
// obvious placeholder (`password`, `changeme`, `<password>`, `${DB_PW}`,
// `%env(...)%`, numeric `1234`, …). Anything else is treated as a real
// credential.
func verifyConnString(match []byte) *KeyRuleRefinement {
	s := string(match)
	// Extract password: after the first `:` following the scheme, up to `@`.
	schemeIdx := strings.Index(s, "://")
	if schemeIdx < 0 {
		return nil
	}
	rest := s[schemeIdx+3:]
	at := strings.Index(rest, "@")
	if at < 0 {
		return nil
	}
	userinfo := rest[:at]
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return nil
	}
	pw := strings.ToLower(userinfo[colon+1:])
	if pw == "" || isPlaceholderPassword(pw) {
		return &KeyRuleRefinement{Drop: true}
	}
	return nil
}

func isPlaceholderPassword(pw string) bool {
	// Templated values — never real credentials.
	if strings.ContainsAny(pw, "${<%") {
		return true
	}
	if strings.HasPrefix(pw, "env.") || strings.HasPrefix(pw, "process.env") {
		return true
	}
	switch pw {
	case "password", "pass", "secret", "changeme", "changeme!", "admin",
		"root", "test", "demo", "example", "your_password", "yourpassword",
		"mypassword", "1234", "12345", "123456", "postgres", "mysql",
		"db_password", "dbpassword":
		return true
	}
	// Short all-alpha passwords (< 6) are very likely placeholders.
	if len(pw) < 6 && isAllAlpha(pw) {
		return true
	}
	return false
}

func isAllAlpha(s string) bool {
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return len(s) > 0
}
