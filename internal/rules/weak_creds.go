package rules

import (
	"regexp"
	"strings"

	"vibescan/internal/model"
)

// WeakCredRule flags hardcoded default/weak passwords and admin
// credentials. The McHire breach (admin/123456) and countless
// AI-generated docker-compose / seed scripts make this a legitimate
// category that the generic KeyRule catalog doesn't cover.
//
// To keep noise low we fire only when a credential-ish assignment
// literal holds a value that appears in a small curated weak-password
// list, OR is a known "default" sentinel (admin, root, test).
type WeakCredRule struct {
	Name     string
	Provider string
	Re       *regexp.Regexp
	Severity model.Severity
	Note     string
}

// weakValues catalogues values that, when found as a password literal,
// always indicate a real problem. Case-insensitive comparison.
var weakValues = map[string]struct{}{
	"admin":        {},
	"administrator":{},
	"root":         {},
	"password":     {},
	"pass":         {},
	"passw0rd":     {},
	"password1":    {},
	"password123":  {},
	"admin123":     {},
	"root123":      {},
	"letmein":      {},
	"changeme":     {},
	"change_me":    {},
	"default":      {},
	"test":         {},
	"test123":      {},
	"123456":       {},
	"12345678":     {},
	"qwerty":       {},
	"qwerty123":    {},
	"welcome":      {},
	"welcome1":     {},
	"secret":       {},
	"secret123":    {},
	"abc123":       {},
	"iloveyou":     {},
	"hunter2":      {},
}

var WeakCredRules = []WeakCredRule{
	{
		Name:     "Hardcoded default/weak password",
		Provider: "weak-creds",
		// Captures the value assigned to a password-like key. The
		// weak-value filter runs after the regex.
		//   password = "admin"
		//   POSTGRES_PASSWORD: "admin"
		//   "db_password": "123456"
		//   adminPass = "password"
		Re:       regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|admin_?pass|admin_?password|root_?password|db_?password|postgres_?password|mysql_?password|mongo_?password|redis_?password)\s*[:=]\s*["'` + "`" + `]([A-Za-z0-9!@#$%^&*_\-.]{1,32})["'` + "`" + `]`),
		Severity: model.SeverityHigh,
		Note:     "A credential field is assigned a value from the universal weak-password list. Even in docker-compose or seed scripts these values make their way into running services.",
	},
	{
		Name:     "Hardcoded admin username with default password",
		Provider: "weak-creds",
		// Matches: username/login/user: "admin"  AND  password: <weak>
		// within a 200-char window. This is intentionally conservative
		// to avoid matching unrelated admin strings.
		Re:       regexp.MustCompile(`(?i)\b(?:username|user|login)\s*[:=]\s*["'` + "`" + `](?:admin|administrator|root)["'` + "`" + `][\s\S]{1,200}?(?:password|passwd|pwd)\s*[:=]\s*["'` + "`" + `]([A-Za-z0-9!@#$%^&*_\-.]{1,32})["'` + "`" + `]`),
		Severity: model.SeverityCritical,
		Note:     "An admin/root username paired with a weak password is a pre-built backdoor. The McDonald's McHire breach was exactly this shape.",
	},
}

// WeakCredHit is the match payload.
type WeakCredHit struct {
	Rule     WeakCredRule
	Evidence string // the credential key name (e.g. "password")
	Value    string // the actual weak value (e.g. "admin")
	Offset   int
}

// MatchWeakCreds scans haystack with WeakCredRules, then filters matches
// whose captured value is not in the curated weak-values list.
func MatchWeakCreds(body []byte) []WeakCredHit {
	if len(body) == 0 {
		return nil
	}
	var out []WeakCredHit
	for _, r := range WeakCredRules {
		matches := r.Re.FindAllSubmatchIndex(body, -1)
		for _, m := range matches {
			if len(m) < 4 {
				continue
			}
			fullStart := m[0]
			gStart, gEnd := m[2], m[3]
			if gStart < 0 || gEnd < 0 {
				continue
			}
			value := string(body[gStart:gEnd])
			if !isWeakValue(value) {
				continue
			}
			evidence := string(body[m[0]:m[1]])
			// Trim long evidence to the key-name/value slice so the
			// UI row stays readable.
			if len(evidence) > 80 {
				evidence = evidence[:77] + "..."
			}
			out = append(out, WeakCredHit{
				Rule:     r,
				Evidence: evidence,
				Value:    value,
				Offset:   fullStart,
			})
		}
	}
	return out
}

func isWeakValue(v string) bool {
	if v == "" {
		return false
	}
	lc := strings.ToLower(v)
	if _, ok := weakValues[lc]; ok {
		return true
	}
	// Reject placeholders caught by looksLikePlaceholderValue (e.g.
	// "changeme", "example") — they're already covered in the map but
	// also filter things like "your_password_here".
	if strings.Contains(lc, "changeme") || strings.Contains(lc, "example") ||
		strings.Contains(lc, "placeholder") || strings.HasPrefix(lc, "your_") {
		return true
	}
	return false
}
