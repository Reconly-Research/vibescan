package rules

import (
	"regexp"
	"strings"

	"vibescan/internal/model"
)

// AntipatternRule flags a risky code/config shape that is not itself a
// credential but creates one — the classic being a framework "public" env
// variable named like a secret (NEXT_PUBLIC_*_SECRET, VITE_*_API_KEY, …).
//
// These fire on string content (file body or captured response body) and
// emit FindingAntiPattern findings so they stay separate from the AI-key
// and infra-secret counts.
type AntipatternRule struct {
	Name     string
	Provider string
	Re       *regexp.Regexp
	Severity model.Severity
	Note     string
	// MatchGroup is the 1-indexed capture group whose content should be
	// used as the finding's Evidence. 0 uses the entire match.
	MatchGroup int
}

// AntipatternRules catalog. Currently focused on framework public-env
// mis-naming — every major AI-scaffolded stack (Next.js, Vite, Nuxt, Expo,
// SvelteKit, CRA) exposes a prefix that ships env values to the client
// bundle. Naming a secret-sounding variable with that prefix is the vibe-
// coded classic of shipping `SUPABASE_SERVICE_ROLE_KEY` to every browser.
var AntipatternRules = []AntipatternRule{
	{
		Name:     "Framework public-env mis-naming (SECRET/PRIVATE/SERVICE in public var)",
		Provider: "next.js",
		// group 1 = the public-prefixed variable name
		// group 2 = the value (>= 16 chars, one token)
		Re: regexp.MustCompile(
			`\b((?:NEXT_PUBLIC|VITE|NUXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC|GATSBY|VUE_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|SERVICE_KEY|SERVICE_TOKEN|PASSWORD|PASSPHRASE|PRIVATE_KEY|SIGNING_KEY|WEBHOOK_SECRET)[A-Z0-9_]*)\s*[:=]\s*["'` + "`" + `]?([A-Za-z0-9_.\-+/=]{16,})["'` + "`" + `]?`),
		Severity:   model.SeverityHigh,
		Note:       "Framework *_PUBLIC_* env vars are inlined into the client bundle. Naming a secret-sounding var with a public prefix ships it to every browser.",
		MatchGroup: 1,
	},
	{
		// Weaker form: any framework public-env var holding a value
		// that matches a known-key prefix (sk_, ghp_, AKIA, etc.).
		// The key-rule catalog will also fire on these, but this
		// rule specifically highlights the mis-naming which is the
		// actionable fix.
		Name:     "Framework public-env carrying a provider-prefixed secret",
		Provider: "next.js",
		Re: regexp.MustCompile(
			`\b((?:NEXT_PUBLIC|VITE|NUXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC|GATSBY|VUE_APP)_[A-Z0-9_]+)\s*[:=]\s*["'` + "`" + `]?((?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_|ghp_|ghs_|gho_|ghu_|ghr_|github_pat_|glpat-|npm_|dop_v1_|AKIA|ASIA|hf_|r8_|gsk_|sk-proj-|sk-ant-api03-|sk-ant-oat01-|pplx-|tgp_v1_|sk-or-v1-|re_)[A-Za-z0-9_\-]+)`),
		Severity:   model.SeverityCritical,
		Note:       "This public env var holds a value that looks like a provider secret. Rename + move to server-only config.",
		MatchGroup: 1,
	},
}

// MatchAntipatterns runs every antipattern rule against haystack and returns
// slices of (rule, evidence-text, match-offset). Deduplication of repeated
// matches at the same offset is the scanner's responsibility.
type AntipatternHit struct {
	Rule     AntipatternRule
	Evidence string
	Offset   int
	// Value is the actual value found (for context in the report), may be
	// redacted by the scanner when mask-secrets is on.
	Value string
}

// MatchAntipatterns scans `body` with every AntipatternRule and returns the
// list of hits. Callers own dedup/severity/masking.
func MatchAntipatterns(body []byte) []AntipatternHit {
	if len(body) == 0 {
		return nil
	}
	out := make([]AntipatternHit, 0, 4)
	for _, rule := range AntipatternRules {
		matches := rule.Re.FindAllSubmatchIndex(body, -1)
		for _, m := range matches {
			if len(m) < 4 {
				continue
			}
			// full match
			fullStart, fullEnd := m[0], m[1]
			// group 1
			gStart, gEnd := m[2], m[3]
			if gStart < 0 || gEnd < 0 {
				gStart, gEnd = fullStart, fullEnd
			}
			evidence := string(body[gStart:gEnd])
			// group 2 (value) if captured
			value := ""
			if len(m) >= 6 && m[4] >= 0 && m[5] >= 0 {
				value = string(body[m[4]:m[5]])
			}
			// Skip values that look like build-time placeholders
			if looksLikePlaceholderValue(value) {
				continue
			}
			out = append(out, AntipatternHit{
				Rule:     rule,
				Evidence: evidence,
				Offset:   fullStart,
				Value:    value,
			})
		}
	}
	return out
}

// looksLikePlaceholderValue filters build-tool template strings like
// `${NEXT_PUBLIC_FOO}`, `<your-key>`, `process.env.FOO`, so we don't flag
// template files where the secret isn't actually inlined.
func looksLikePlaceholderValue(v string) bool {
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "%") {
		return true
	}
	if strings.HasPrefix(v, "process.env") || strings.HasPrefix(v, "import.meta.env") {
		return true
	}
	// `your_secret_here` style hints.
	lc := strings.ToLower(v)
	if strings.HasPrefix(lc, "your_") || strings.HasPrefix(lc, "your-") ||
		strings.Contains(lc, "changeme") || strings.Contains(lc, "example") ||
		strings.Contains(lc, "placeholder") || strings.Contains(lc, "replace_me") {
		return true
	}
	return false
}
