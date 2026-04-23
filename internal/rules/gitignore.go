package rules

import (
	"strings"

	"vibescan/internal/model"
)

// GitignoreAuditResult reports the outcome of auditing a repo's
// `.gitignore` against a canonical list of patterns that should always
// be ignored in a vibe-coded app.
type GitignoreAuditResult struct {
	Exists        bool
	Missing       []string // patterns that should be covered but aren't
	Recommended   []string // concrete lines the user can paste
}

// requiredIgnorePatterns lists the canonical entries every project
// should ignore. Each entry in the map is [pattern -> equivalent forms
// that also satisfy it]. The audit passes if any equivalent form is
// present anywhere in the file.
var requiredIgnorePatterns = []gitignoreRequirement{
	{
		Label:      ".env files (.env, .env.local, .env.production, etc.)",
		Accepts:    []string{".env", ".env*", "*.env", ".env.*", ".env.local", "!.env"},
		Recommend:  ".env\n.env.*\n!.env.example",
	},
	{
		Label:      "Firebase / GCP service account JSONs",
		Accepts:    []string{"serviceAccountKey.json", "firebase-adminsdk-*.json", "*-firebase-adminsdk-*.json", "**/serviceAccountKey.json", "**/firebase-adminsdk-*.json"},
		Recommend:  "**/serviceAccountKey.json\n**/firebase-adminsdk-*.json",
	},
	{
		Label:      "TLS/SSH private keys (*.pem, *.key)",
		Accepts:    []string{"*.pem", "*.key", "id_rsa", "id_ed25519", "id_ecdsa"},
		Recommend:  "*.pem\n*.key",
	},
	{
		Label:      "AWS credentials file (~/.aws/credentials-style)",
		Accepts:    []string{".aws/credentials", "aws.credentials", "**/credentials"},
		Recommend:  ".aws/credentials",
	},
	{
		Label:      "SQLite dev DBs (often contain real user data in vibe-coded apps)",
		Accepts:    []string{"*.sqlite", "*.sqlite3", "*.db", "db.sqlite3", "*.sqlite-journal"},
		Recommend:  "*.sqlite\n*.sqlite3\n*.db",
	},
}

type gitignoreRequirement struct {
	Label     string
	Accepts   []string
	Recommend string
}

// AuditGitignore returns an assessment of a `.gitignore` body. `body` may
// be nil (file does not exist) — that itself is a finding.
func AuditGitignore(body []byte, exists bool) GitignoreAuditResult {
	result := GitignoreAuditResult{Exists: exists}
	if !exists {
		for _, req := range requiredIgnorePatterns {
			result.Missing = append(result.Missing, req.Label)
			result.Recommended = append(result.Recommended, req.Recommend)
		}
		return result
	}

	// Normalize: collect non-comment, trimmed lines.
	present := map[string]struct{}{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Drop a trailing slash so "dist/" and "dist" collide.
		line = strings.TrimRight(line, "/")
		present[line] = struct{}{}
	}

	for _, req := range requiredIgnorePatterns {
		covered := false
		for _, accept := range req.Accepts {
			if _, ok := present[accept]; ok {
				covered = true
				break
			}
			// Also tolerate a slightly broader pattern that
			// would transitively cover the required entry.
			if strings.HasSuffix(accept, ".json") {
				// `*.json` in .gitignore would satisfy a
				// specific *.json pattern — but `*.json`
				// also breaks legitimate configs, so treat
				// it as "present" only if exactly listed.
				if _, ok := present["*.json"]; ok {
					covered = true
					break
				}
			}
		}
		if !covered {
			result.Missing = append(result.Missing, req.Label)
			result.Recommended = append(result.Recommended, req.Recommend)
		}
	}
	return result
}

// GitignoreSeverity maps the audit's missing-count to a single severity
// for report aggregation. No missing → no finding; 1-2 missing →
// medium; ≥3 missing → high.
func GitignoreSeverity(r GitignoreAuditResult) model.Severity {
	n := len(r.Missing)
	switch {
	case n == 0:
		return ""
	case n <= 2:
		return model.SeverityMedium
	default:
		return model.SeverityHigh
	}
}
