package scan

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"vibescan/internal/model"
	"vibescan/internal/rules"
)

// Target describes one addressable unit of content to scan. Source is the
// user-visible origin (URL for web-mode, relative path for git-mode). Body is
// the raw bytes; it may be empty when only URLs need to be matched.
type Target struct {
	Source      string
	Body        []byte
	ContentType string
	// FilePath is set only for git-mode scans; used for filename-based
	// sensitive-file detection.
	FilePath string
	// URL is set only for web-mode scans; enables endpoint-match on the URL
	// itself in addition to the body bytes.
	URL string
	// ClientHint, when true, tells the scanner this body is definitionally
	// browser-bound. Source-mapped original files recovered from a
	// shipped JS bundle set this to force client-exfil checks even when
	// no `'use client'` directive is present (bundlers often strip it).
	ClientHint bool
}

// Scanner applies the rule catalogs to a set of Targets and produces
// deduplicated Findings.
type Scanner struct {
	maskSecrets bool
	// dedup prevents emitting the same evidence twice across targets; keyed
	// by "rule|evidence".
	dedup map[string]struct{}
}

func NewScanner(maskSecrets bool) *Scanner {
	return &Scanner{
		maskSecrets: maskSecrets,
		dedup:       make(map[string]struct{}),
	}
}

// ScanTarget runs the AI-key regex catalog and the endpoint substring catalog
// against t.Body and t.URL, appending new findings to `out`. It returns the
// updated slice.
func (s *Scanner) ScanTarget(t Target, out []model.Finding) []model.Finding {
	// Filename-based sensitive file match (only when FilePath is set).
	if t.FilePath != "" {
		if rule := rules.MatchSensitiveFile(t.FilePath); rule != nil {
			f := s.sensitiveFinding(t, rule)
			if s.accept(f) {
				out = append(out, f)
			}
		}
	}

	body := t.Body
	// Key regex pass over body bytes.
	if len(body) > 0 {
		for _, kr := range rules.KeyRules {
			matches := kr.Re.FindAllIndex(body, -1)
			for _, loc := range matches {
				raw := string(body[loc[0]:loc[1]])
				f, ok := s.keyFinding(t, kr, raw, loc[0])
				if !ok {
					continue
				}
				if s.accept(f) {
					out = append(out, f)
				}
			}
		}

		// Antipattern pass (NEXT_PUBLIC_*_SECRET and friends).
		for _, hit := range rules.MatchAntipatterns(body) {
			f := s.antipatternFinding(t, hit)
			if s.accept(f) {
				out = append(out, f)
			}
		}

		// Prompt / tool-definition leakage pass. Runs on every body in
		// both modes — a system prompt is equally bad in a JS chunk or
		// a checked-in .ts file.
		for _, hit := range rules.MatchPromptLeaks(body) {
			f := s.promptLeakFinding(t, hit)
			if s.accept(f) {
				out = append(out, f)
			}
		}

		// Client-exfil pass. Two entry conditions:
		//   - git scan of a client-bound file (detected by extension +
		//     'use client' / React hints inside FilePath)
		//   - web scan of a source-map-recovered original file marked
		//     with ClientHint=true (the content is definitionally
		//     browser-bound because it was shipped in a bundle)
		runClientExfil := false
		if t.FilePath != "" && rules.IsLikelyClientFile(t.FilePath, body) {
			runClientExfil = true
		} else if t.ClientHint {
			runClientExfil = true
		}
		if runClientExfil {
			for _, hit := range rules.MatchClientExfil(body) {
				f := s.clientExfilFinding(t, hit)
				if s.accept(f) {
					out = append(out, f)
				}
			}
		}

		// CORS wildcard pass. Runs on every body; the regex catalogue
		// is narrow enough (header-name-or-cors-options-adjacent) that
		// firing on arbitrary code with a bare `*` is not a concern.
		for _, hit := range rules.MatchCORS(body) {
			f := s.corsFinding(t, hit)
			if s.accept(f) {
				out = append(out, f)
			}
		}

		// Firebase pass. getDownloadURL fires on any body; permissive
		// firestore/storage rules are gated to *.rules files.
		for _, hit := range rules.MatchFirebase(body, t.FilePath) {
			f := s.firebaseFinding(t, hit)
			if s.accept(f) {
				out = append(out, f)
			}
		}

		// Weak/default credential pass. Curated value list keeps the
		// false-positive rate low.
		for _, hit := range rules.MatchWeakCreds(body) {
			f := s.weakCredFinding(t, hit)
			if s.accept(f) {
				out = append(out, f)
			}
		}
	}

	// Endpoint match: search both URL and body.
	if t.URL != "" {
		for _, er := range rules.MatchEndpoints(t.URL) {
			f := s.endpointFinding(t, er, t.URL, "url")
			if s.accept(f) {
				out = append(out, f)
			}
		}
	}
	if len(body) > 0 {
		for _, er := range rules.MatchEndpoints(string(body)) {
			f := s.endpointFinding(t, er, er.Match, "body")
			if s.accept(f) {
				out = append(out, f)
			}
		}
	}

	return out
}

func (s *Scanner) accept(f model.Finding) bool {
	// Dedup at (type|rule|source|evidence) so we don't spam duplicates for
	// the *same* key at the *same* source. Cross-source merging (one key
	// found in many files → one finding with Sources[]) is handled by
	// MergeDuplicateFindings at the end of the scan.
	key := string(f.Type) + "|" + f.RuleName + "|" + f.Source + "|" + f.Evidence
	if _, ok := s.dedup[key]; ok {
		return false
	}
	s.dedup[key] = struct{}{}
	return true
}

// keyFinding produces a Finding for one KeyRule match. Returns (_, false)
// when a Verify hook marks the match as a false positive (e.g. generic JWT
// that isn't Supabase-issued, or a connection URI whose password is an
// obvious placeholder).
func (s *Scanner) keyFinding(t Target, kr rules.KeyRule, raw string, offset int) (model.Finding, bool) {
	name := kr.Name
	provider := kr.Provider
	severity := kr.Severity
	findingType := kr.EffectiveType()
	contextExtra := ""

	if kr.Verify != nil {
		if ref := kr.Verify([]byte(raw)); ref != nil {
			if ref.Drop {
				return model.Finding{}, false
			}
			if ref.Name != "" {
				name = ref.Name
			}
			if ref.Provider != "" {
				provider = ref.Provider
			}
			if ref.Severity != "" {
				severity = ref.Severity
			}
			if ref.Type != "" {
				findingType = ref.Type
			}
			contextExtra = ref.Context
		}
	}

	evidence := raw
	if s.maskSecrets {
		evidence = maskSecret(raw)
	}
	ctx := snippet(t.Body, offset, len(raw), 40)
	if contextExtra != "" {
		// Prepend the refinement note so reviewers see the "why" first.
		if ctx == "" {
			ctx = contextExtra
		} else {
			ctx = contextExtra + " // " + ctx
		}
	}
	return model.Finding{
		ID:       shortID(string(findingType), provider, t.Source, raw),
		Type:     findingType,
		RuleName: name,
		Provider: provider,
		Severity: severity,
		Source:   t.Source,
		Evidence: evidence,
		Location: fmt.Sprintf("offset=%d", offset),
		Context:  ctx,
		FoundAt:  time.Now().UTC(),
	}, true
}

// antipatternFinding produces a Finding for one AntipatternHit. The evidence
// is the variable name (or the rule's chosen capture group); the value is
// folded into Context so a reviewer can see what was assigned without us
// treating the value itself as the secret key.
func (s *Scanner) antipatternFinding(t Target, hit rules.AntipatternHit) model.Finding {
	displayValue := hit.Value
	if s.maskSecrets && len(displayValue) > 0 {
		displayValue = maskSecret(displayValue)
	}
	valueNote := ""
	if displayValue != "" {
		valueNote = "value=" + displayValue + " — "
	}
	return model.Finding{
		ID:       shortID("antipattern", hit.Rule.Provider, t.Source, hit.Evidence),
		Type:     model.FindingAntiPattern,
		RuleName: hit.Rule.Name,
		Provider: hit.Rule.Provider,
		Severity: hit.Rule.Severity,
		Source:   t.Source,
		Evidence: hit.Evidence,
		Location: fmt.Sprintf("offset=%d", hit.Offset),
		Context:  valueNote + hit.Rule.Note,
		FoundAt:  time.Now().UTC(),
	}
}

// promptLeakFinding builds a FindingAntiPattern for a prompt-leak hit. The
// rule's Note is folded into Context so reviewers can see the "why" without
// having to cross-reference the catalog.
func (s *Scanner) promptLeakFinding(t Target, hit rules.PromptLeakHit) model.Finding {
	ctx := hit.Rule.Note
	if hit.Evidence != "" {
		ctx = "excerpt=" + hit.Evidence + " — " + ctx
	}
	return model.Finding{
		ID:       shortID("prompt-leak", hit.Rule.Provider, t.Source, hit.Rule.Name+"|"+hit.Evidence),
		Type:     model.FindingAntiPattern,
		RuleName: hit.Rule.Name,
		Provider: hit.Rule.Provider,
		Severity: hit.Rule.Severity,
		Source:   t.Source,
		Evidence: truncate(hit.Evidence, 80),
		Location: fmt.Sprintf("offset=%d", hit.Offset),
		Context:  ctx,
		FoundAt:  time.Now().UTC(),
	}
}

// clientExfilFinding builds a FindingAntiPattern for a client-exfil hit
// (server-only env in client module, service_role in browser, direct
// provider fetch from client, SDK instantiated with apiKey in client).
func (s *Scanner) clientExfilFinding(t Target, hit rules.ClientExfilHit) model.Finding {
	return model.Finding{
		ID:       shortID("client-exfil", hit.Rule.Provider, t.Source, hit.Evidence),
		Type:     model.FindingAntiPattern,
		RuleName: hit.Rule.Name,
		Provider: hit.Rule.Provider,
		Severity: hit.Rule.Severity,
		Source:   t.Source,
		Evidence: hit.Evidence,
		Location: fmt.Sprintf("offset=%d", hit.Offset),
		Context:  hit.Rule.Note,
		FoundAt:  time.Now().UTC(),
	}
}

// corsFinding builds a FindingMisconfig for a CORS wildcard match.
func (s *Scanner) corsFinding(t Target, hit rules.CORSHit) model.Finding {
	return model.Finding{
		ID:       shortID("cors", hit.Rule.Provider, t.Source, hit.Evidence),
		Type:     model.FindingMisconfig,
		RuleName: hit.Rule.Name,
		Provider: hit.Rule.Provider,
		Severity: hit.Rule.Severity,
		Source:   t.Source,
		Evidence: truncate(hit.Evidence, 120),
		Location: fmt.Sprintf("offset=%d", hit.Offset),
		Context:  hit.Rule.Note,
		FoundAt:  time.Now().UTC(),
	}
}

// firebaseFinding builds a FindingMisconfig for a Firebase rule match.
// getDownloadURL matches are emitted as FindingAntiPattern (it's a code
// pattern, not a config misconfiguration).
func (s *Scanner) firebaseFinding(t Target, hit rules.FirebaseHit) model.Finding {
	ft := model.FindingMisconfig
	if strings.Contains(hit.Rule.Name, "getDownloadURL") {
		ft = model.FindingAntiPattern
	}
	return model.Finding{
		ID:       shortID(string(ft), hit.Rule.Provider, t.Source, hit.Evidence),
		Type:     ft,
		RuleName: hit.Rule.Name,
		Provider: hit.Rule.Provider,
		Severity: hit.Severity,
		Source:   t.Source,
		Evidence: truncate(hit.Evidence, 120),
		Location: fmt.Sprintf("offset=%d", hit.Offset),
		Context:  hit.Note,
		FoundAt:  time.Now().UTC(),
	}
}

// weakCredFinding builds a FindingSecret for a weak/default password. It
// folds the weak value into Context so the reviewer can see *what* was
// hardcoded without us treating the value itself as a high-entropy key.
func (s *Scanner) weakCredFinding(t Target, hit rules.WeakCredHit) model.Finding {
	val := hit.Value
	if s.maskSecrets && val != "" {
		val = maskSecret(val)
	}
	ctx := "value=" + val + " — " + hit.Rule.Note
	return model.Finding{
		ID:       shortID("weak-cred", hit.Rule.Provider, t.Source, hit.Evidence+"|"+hit.Value),
		Type:     model.FindingSecret,
		RuleName: hit.Rule.Name,
		Provider: hit.Rule.Provider,
		Severity: hit.Rule.Severity,
		Source:   t.Source,
		Evidence: hit.Evidence,
		Location: fmt.Sprintf("offset=%d", hit.Offset),
		Context:  ctx,
		FoundAt:  time.Now().UTC(),
	}
}

func (s *Scanner) endpointFinding(t Target, er rules.EndpointRule, match, where string) model.Finding {
	return model.Finding{
		ID:       shortID("endpoint", er.Provider, t.Source, match),
		Type:     model.FindingAIEndpoint,
		RuleName: er.Name,
		Provider: er.Provider,
		Severity: er.Severity,
		Source:   t.Source,
		Evidence: match,
		Location: where,
		FoundAt:  time.Now().UTC(),
	}
}

// BuildMisconfigFinding is a generic builder used by web-mode header
// evaluation and active probes, which produce findings outside the
// rule-on-body match path but still want to share the same Finding
// shape, dedup, and merge logic.
func BuildMisconfigFinding(ruleName, provider, source, evidence, location, contextNote string, sev model.Severity) model.Finding {
	return model.Finding{
		ID:       shortID("misconfig", provider, source, ruleName+"|"+evidence),
		Type:     model.FindingMisconfig,
		RuleName: ruleName,
		Provider: provider,
		Severity: sev,
		Source:   source,
		Evidence: truncate(evidence, 160),
		Location: location,
		Context:  contextNote,
		FoundAt:  time.Now().UTC(),
	}
}

// BuildGitignoreFinding turns a gitignore audit into a single finding
// that enumerates every missing required pattern.
func BuildGitignoreFinding(source string, res rules.GitignoreAuditResult) (model.Finding, bool) {
	sev := rules.GitignoreSeverity(res)
	if sev == "" {
		return model.Finding{}, false
	}
	name := ".gitignore is missing required entries"
	if !res.Exists {
		name = "Repository has no .gitignore"
	}
	evidence := strings.Join(res.Missing, "; ")
	if evidence == "" {
		evidence = "see context"
	}
	ctx := "Missing: " + evidence + ". Add these patterns before the next commit or a secret will ship on first push. AI assistants routinely create files that match these patterns (service account JSON, .env.local with service_role keys, *.pem)."
	return BuildMisconfigFinding(
		name,
		"gitignore",
		source,
		truncate(evidence, 160),
		"repo-root",
		ctx,
		sev,
	), true
}

func (s *Scanner) sensitiveFinding(t Target, r *rules.SensitiveFileRule) model.Finding {
	return model.Finding{
		ID:       shortID("sensitive", "", t.FilePath, r.Pattern),
		Type:     model.FindingSensitiveFile,
		RuleName: r.Name,
		Severity: r.Severity,
		Source:   t.FilePath,
		Evidence: r.Pattern,
		Context:  r.Note,
		FoundAt:  time.Now().UTC(),
	}
}

func maskSecret(s string) string {
	n := len(s)
	switch {
	case n <= 8:
		return strings.Repeat("*", n)
	case n <= 20:
		return s[:4] + strings.Repeat("*", n-8) + s[n-4:]
	default:
		return s[:6] + strings.Repeat("*", 10) + s[n-4:]
	}
}

func snippet(body []byte, offset, matchLen, padding int) string {
	if len(body) == 0 {
		return ""
	}
	start := offset - padding
	if start < 0 {
		start = 0
	}
	end := offset + matchLen + padding
	if end > len(body) {
		end = len(body)
	}
	out := string(body[start:end])
	out = strings.ReplaceAll(out, "\n", " ")
	out = strings.ReplaceAll(out, "\r", " ")
	out = strings.ReplaceAll(out, "\t", " ")
	return strings.TrimSpace(out)
}

func truncate(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

func shortID(parts ...string) string {
	h := sha1.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum)[:12]
}

// MergeDuplicateFindings collapses findings that share the same (type, rule,
// evidence) triple into a single entry with Sources[] listing every source
// the evidence appeared in. This is critical for AI-key findings so that a
// rotated-once credential leaked into 10 files surfaces as one actionable
// row rather than ten near-identical rows.
//
// The first occurrence wins for all non-source fields (Severity, Context,
// Location); subsequent duplicates only contribute their Source to the
// Sources list.
func MergeDuplicateFindings(findings []model.Finding) []model.Finding {
	if len(findings) == 0 {
		return findings
	}
	type bucket struct {
		base    model.Finding
		sources []string
		seen    map[string]struct{}
	}
	index := make(map[string]int)
	order := make([]*bucket, 0, len(findings))

	for _, f := range findings {
		key := string(f.Type) + "|" + f.RuleName + "|" + f.Evidence
		if idx, ok := index[key]; ok {
			b := order[idx]
			if _, dup := b.seen[f.Source]; !dup && f.Source != "" {
				b.sources = append(b.sources, f.Source)
				b.seen[f.Source] = struct{}{}
			}
			continue
		}
		b := &bucket{
			base:    f,
			sources: []string{f.Source},
			seen:    map[string]struct{}{f.Source: {}},
		}
		index[key] = len(order)
		order = append(order, b)
	}

	out := make([]model.Finding, 0, len(order))
	for _, b := range order {
		f := b.base
		if len(b.sources) > 1 {
			f.Sources = append([]string(nil), b.sources...)
		}
		out = append(out, f)
	}
	return out
}

// CountBySeverity walks findings and returns a Stats snapshot for severity
// buckets. Non-severity fields are left zero for the caller to fill.
func CountBySeverity(findings []model.Finding) model.Stats {
	var s model.Stats
	for _, f := range findings {
		switch f.Severity {
		case model.SeverityCritical:
			s.Critical++
		case model.SeverityHigh:
			s.High++
		case model.SeverityMedium:
			s.Medium++
		case model.SeverityLow:
			s.Low++
		case model.SeverityInfo:
			s.Info++
		}
	}
	return s
}

// ProvidersSeen extracts unique, sorted-ish provider names from findings.
func ProvidersSeen(findings []model.Finding) []string {
	set := make(map[string]struct{}, 8)
	for _, f := range findings {
		p := strings.TrimSpace(f.Provider)
		if p == "" {
			continue
		}
		set[p] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}
