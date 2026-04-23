package rules

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"vibescan/internal/model"
)

// FirebaseRule covers two failure modes that vibe-coded Firebase apps
// make almost universally:
//
//  1. `getDownloadURL()` — generates a permanent signed URL that bypasses
//     every Storage security rule you write. 52% of Firebase apps in
//     recent scans used it.
//  2. Permissive firestore/storage rules — `allow read/write: if true`
//     or expired `request.time < timestamp.date(...)` test-mode
//     timestamps. ~72% of audited Firebase apps still had these.
type FirebaseRule struct {
	Name     string
	Provider string
	Re       *regexp.Regexp
	Severity model.Severity
	Note     string
	// RequireRulesFile, when true, only fires the rule when the
	// source path ends with `.rules` / `firestore.rules` /
	// `storage.rules`. This gates the permissive-rule detectors to
	// the rules DSL where the pattern is unambiguous.
	RequireRulesFile bool
	// VerifyDate, when set, receives the full match and returns a
	// refinement. Used by the timestamp rule to classify expired vs.
	// active test-mode windows.
	VerifyDate func(match []byte) *FirebaseRefinement
}

// FirebaseRefinement overrides fields on a specific match — used today
// by the timestamp rule to adjust severity / note based on whether the
// embedded date is in the past or the future.
type FirebaseRefinement struct {
	Severity model.Severity
	Note     string
	Drop     bool
}

var FirebaseRules = []FirebaseRule{
	{
		Name:     "Firebase getDownloadURL() bypasses Storage security rules",
		Provider: "firebase",
		// getDownloadURL(ref)  storageRef.getDownloadURL()
		Re:       regexp.MustCompile(`\bgetDownloadURL\s*\(`),
		Severity: model.SeverityMedium,
		Note:     "getDownloadURL() returns a permanent public URL with a baked-in access token that works for anyone, forever, regardless of your Storage rules. For sensitive assets, use time-limited signed URLs generated server-side via Cloud Functions.",
	},
	{
		Name:             "Firebase rule allows unauthenticated read (`allow read: if true`)",
		Provider:         "firebase",
		Re:               regexp.MustCompile(`\ballow\s+read\s*:\s*if\s+true\b`),
		Severity:         model.SeverityCritical,
		Note:             "The rule grants read access to every document/object without authentication. Anyone can dump the entire collection.",
		RequireRulesFile: true,
	},
	{
		Name:             "Firebase rule allows unauthenticated write (`allow write: if true`)",
		Provider:         "firebase",
		Re:               regexp.MustCompile(`\ballow\s+write\s*:\s*if\s+true\b`),
		Severity:         model.SeverityCritical,
		Note:             "The rule accepts writes from unauthenticated clients. Attackers can create/modify/delete any document. This is the single most common Firebase misconfiguration.",
		RequireRulesFile: true,
	},
	{
		Name:             "Firebase rule allows unauthenticated read+write (combined)",
		Provider:         "firebase",
		Re:               regexp.MustCompile(`\ballow\s+read\s*,\s*write\s*:\s*if\s+true\b`),
		Severity:         model.SeverityCritical,
		Note:             "The combined allow read,write: if true rule grants full anonymous access. This is the literal output of `firebase init` test-mode rules.",
		RequireRulesFile: true,
	},
	{
		Name:             "Firebase test-mode rule with explicit timestamp (check expiry)",
		Provider:         "firebase",
		Re:               regexp.MustCompile(`request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)`),
		Severity:         model.SeverityHigh,
		Note:             "Firebase `firebase init` generates test-mode rules that expire on a specific date. Past that date behavior is implementation-defined; in practice most projects simply leave the rule and the gate effectively stays open because developers forget to re-tighten.",
		RequireRulesFile: true,
		VerifyDate: func(match []byte) *FirebaseRefinement {
			y, m, d, ok := parseFirebaseDate(match)
			if !ok {
				return nil
			}
			expiry := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
			if expiry.Before(time.Now().UTC()) {
				return &FirebaseRefinement{
					Severity: model.SeverityCritical,
					Note:     "Test-mode rule expired on " + expiry.Format("2006-01-02") + ". Behavior after expiry is implementation-defined — treat as wide-open.",
				}
			}
			return &FirebaseRefinement{
				Severity: model.SeverityHigh,
				Note:     "Test-mode rule currently valid until " + expiry.Format("2006-01-02") + ". Replace with `request.auth != null` plus per-collection checks before then.",
			}
		},
	},
}

// FirebaseHit is the match payload for Firebase rules.
type FirebaseHit struct {
	Rule     FirebaseRule
	Evidence string
	Offset   int
	// Refined severity/note from the VerifyDate hook, when applicable.
	Severity model.Severity
	Note     string
}

// IsFirebaseRulesFile returns true when the path looks like a firebase
// rules DSL file (firestore.rules, storage.rules, *.rules).
func IsFirebaseRulesFile(path string) bool {
	if path == "" {
		return false
	}
	lp := strings.ToLower(path)
	return strings.HasSuffix(lp, ".rules") ||
		strings.HasSuffix(lp, "firestore.rules") ||
		strings.HasSuffix(lp, "storage.rules")
}

// MatchFirebase runs the Firebase catalog against haystack and returns the
// hits. filePath (optional) gates rules that require a .rules file.
func MatchFirebase(body []byte, filePath string) []FirebaseHit {
	if len(body) == 0 {
		return nil
	}
	isRules := IsFirebaseRulesFile(filePath)
	var out []FirebaseHit
	for _, r := range FirebaseRules {
		if r.RequireRulesFile && !isRules {
			continue
		}
		matches := r.Re.FindAllIndex(body, -1)
		for _, m := range matches {
			raw := body[m[0]:m[1]]
			hit := FirebaseHit{
				Rule:     r,
				Evidence: string(raw),
				Offset:   m[0],
				Severity: r.Severity,
				Note:     r.Note,
			}
			if r.VerifyDate != nil {
				if ref := r.VerifyDate(raw); ref != nil {
					if ref.Drop {
						continue
					}
					if ref.Severity != "" {
						hit.Severity = ref.Severity
					}
					if ref.Note != "" {
						hit.Note = ref.Note
					}
				}
			}
			out = append(out, hit)
		}
	}
	return out
}

func parseFirebaseDate(match []byte) (year, month, day int, ok bool) {
	// Expected form: request.time < timestamp.date(YYYY, M, D)
	// Re-run a small inner regex to pull the three numbers out; the
	// outer match already guarantees shape, so this is cheap.
	inner := regexp.MustCompile(`(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})`).FindSubmatch(match)
	if len(inner) != 4 {
		return 0, 0, 0, false
	}
	y, err := strconv.Atoi(string(inner[1]))
	if err != nil {
		return 0, 0, 0, false
	}
	m, err := strconv.Atoi(string(inner[2]))
	if err != nil {
		return 0, 0, 0, false
	}
	d, err := strconv.Atoi(string(inner[3]))
	if err != nil {
		return 0, 0, 0, false
	}
	return y, m, d, true
}
