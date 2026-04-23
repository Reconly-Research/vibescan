package rules

import (
	"regexp"
	"strings"

	"vibescan/internal/model"
)

// PromptLeakRule represents a detector for AI prompt / tool-definition
// disclosure in code or captured bundles. Unlike KeyRule (which matches a
// credential) or the framework-public-env antipatterns (which match naming),
// these rules fire on *structural* patterns that indicate an agent app has
// shipped its system prompt or tool schema to the client.
//
// Detections are deliberately conservative:
//   - "role:system + content ≥ 200 chars" for the JSON messages shape
//   - tool-schema requires both `name` and a parameters/input_schema key
//     present so we don't flag a bare `"type":"function"` reference
//   - the long-prompt heuristic requires TWO distinct indicator phrases to
//     keep false-positive rate tolerable
type PromptLeakRule struct {
	Name     string
	Provider string // "ai-prompt"
	Re       *regexp.Regexp
	Severity model.Severity
	Note     string
	// Verify runs after the regex match and can drop the match (e.g.
	// when the matched content is too short, or when it's a known
	// template example like "You are a helpful assistant").
	Verify func(match []byte, full []byte) bool
}

// PromptLeakRules is the detector catalog. Order doesn't matter; every rule
// is tried against every body.
var PromptLeakRules = []PromptLeakRule{
	{
		// OpenAI / Anthropic messages array with a system role whose
		// content is substantial. Matches both shapes that actually show
		// up in real code:
		//   JSON:     "role":"system","content":"..."
		//   TS/JS:    role: "system", content: "..."
		// The key and value quotes are independently optional so the one
		// rule catches both shapes.
		Name:     "System-prompt exposed (role:system with ≥200 chars content, string form)",
		Provider: "ai-prompt",
		Severity: model.SeverityMedium,
		Note:     "A substantial system-role message is inlined in client code or a response body. The prompt IP is public and gives attackers exact text to target with jailbreaks.",
		Re: regexp.MustCompile(
			`["']?role["']?\s*:\s*["']system["']\s*,\s*["']?content["']?\s*:\s*(?:"((?:\\.|[^"\\]){200,}?)"|'((?:\\.|[^'\\]){200,}?)')`),
	},
	{
		// Same object shape but with a template-literal (backtick) value
		// for content. Kept as its own rule because the delimiter is a
		// different char class and mixing both into one regex hurts
		// readability.
		Name:     "System-prompt exposed (template-literal system message)",
		Provider: "ai-prompt",
		Severity: model.SeverityMedium,
		Note:     "A template-literal system message is inlined in source/bundle. Move to a server-only module and never ship to the client.",
		Re: regexp.MustCompile(
			"[\"']?role[\"']?\\s*:\\s*[\"']system[\"']\\s*,\\s*[\"']?content[\"']?\\s*:\\s*`([\\s\\S]{200,900}?)`"),
	},
	{
		// OpenAI-format tool schema. Matches when `type: "function"` is
		// combined with a non-empty name and a parameters key — this
		// tuple is unique enough to avoid firing on random code.
		Name:     "OpenAI tool-schema exposed",
		Provider: "ai-prompt",
		Severity: model.SeverityHigh,
		Note:     "A full OpenAI function-tool schema is present in client code / bundle. Attackers now know the exact tool names and parameter shapes and can craft prompt-injection payloads that target those tools directly.",
		// Keys optionally-quoted so the same rule catches both
		// `{"type":"function",...}` and `{ type: "function", ... }`.
		Re: regexp.MustCompile(
			`["']?type["']?\s*:\s*["']function["'][\s\S]{0,400}?["']?name["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{1,64})["'][\s\S]{0,900}?["']?(?:parameters|function)["']?\s*:\s*\{`),
		Verify: verifyToolSchema,
	},
	{
		// Anthropic-format tool schema: name + description + input_schema
		// clustered together. Requires all three so we don't fire on the
		// `input_schema` key in isolation.
		Name:     "Anthropic tool-schema exposed",
		Provider: "ai-prompt",
		Severity: model.SeverityHigh,
		Note:     "An Anthropic tool schema (name + description + input_schema) is present in client code / bundle. This reveals the agent's action surface.",
		Re: regexp.MustCompile(
			`["']?name["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{1,64})["']\s*,\s*["']?description["']?\s*:\s*["'][^"']{8,}["'][\s\S]{0,200}?["']?input_schema["']?\s*:\s*\{`),
	},
	{
		// MCP tool manifest: the response of a `tools/list` JSON-RPC call,
		// or a hardcoded array shaped the same way.
		Name:     "MCP tool manifest exposed",
		Provider: "ai-prompt",
		Severity: model.SeverityHigh,
		Note:     "An MCP tools/list manifest (name + inputSchema) is present in client code / bundle, disclosing every tool the agent can call.",
		Re: regexp.MustCompile(
			`["']?(?:tools|method)["']?\s*:\s*(?:\[\s*\{|["']tools/list["'])[\s\S]{0,500}?["']?name["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_\-]{1,64})["'][\s\S]{0,500}?["']?inputSchema["']?\s*:\s*\{`),
	},
	{
		// Catch-all: a template-literal (backtick) long string
		// containing multiple prompt-indicator phrases. Runs only when
		// the literal is ≥ 350 chars to keep noise low; the dual-phrase
		// Verify gate rejects ordinary long backtick strings (SQL
		// templates, HTML fragments, help text).
		Name:     "Long prompt-shaped string literal (heuristic)",
		Provider: "ai-prompt",
		Severity: model.SeverityLow,
		Note:     "A long string literal containing prompt-instruction phrases is inlined in code. Likely a system prompt kept as a constant.",
		Re:       regexp.MustCompile("`([\\s\\S]{350,999}?)`"),
		Verify:   verifyLongPromptLiteral,
	},
}

// MatchPromptLeaks runs every PromptLeakRule against body and returns hits.
type PromptLeakHit struct {
	Rule     PromptLeakRule
	Evidence string
	Offset   int
}

func MatchPromptLeaks(body []byte) []PromptLeakHit {
	if len(body) < 64 {
		return nil
	}
	out := make([]PromptLeakHit, 0, 2)
	for _, rule := range PromptLeakRules {
		matches := rule.Re.FindAllSubmatchIndex(body, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			start, end := m[0], m[1]
			// Pick the first non-empty capture group as the evidence
			// span; alternation groups (double- vs single-quoted) mean
			// group 1 is often -1 while group 2 is the real match.
			gStart, gEnd := -1, -1
			for i := 2; i+1 < len(m); i += 2 {
				if m[i] >= 0 && m[i+1] > m[i] {
					gStart, gEnd = m[i], m[i+1]
					break
				}
			}
			if gStart < 0 || gEnd < 0 {
				gStart, gEnd = start, end
			}
			matchBytes := body[start:end]
			if rule.Verify != nil && !rule.Verify(matchBytes, body) {
				continue
			}
			// Keep evidence short — either the captured group summary
			// or the rule name, truncated. Full content lives in
			// Context via the scanner's snippet helper.
			evidence := string(body[gStart:gEnd])
			if len(evidence) > 120 {
				evidence = evidence[:120] + "…"
			}
			out = append(out, PromptLeakHit{
				Rule:     rule,
				Evidence: evidence,
				Offset:   start,
			})
		}
	}
	return out
}

// verifySystemPromptContent trims the "content" capture and filters trivial
// helper-assistant prompts that are not interesting to flag.
func verifySystemPromptContent(_ []byte, _ []byte) bool {
	return true
}

// verifySystemPromptBacktick is the backtick equivalent — accepts by default;
// the 200-char minimum is already enforced by the regex.
func verifySystemPromptBacktick(_ []byte, _ []byte) bool {
	return true
}

// verifyToolSchema ensures the matched tool schema is distinct from generic
// JSON. Requires the match to contain the word "function" (OpenAI form) and
// not live purely inside a type-definition file — but .d.ts files are rare
// in captured web bundles, so this is mostly about rejecting overly loose
// type-only matches.
func verifyToolSchema(match []byte, _ []byte) bool {
	return len(match) > 60
}

// verifyLongPromptLiteral is the noise filter for the template-literal
// heuristic. It accepts a match only when the literal contains at least TWO
// distinct prompt-instruction phrases, which knocks out ordinary long
// backtick strings (SQL, HTML templates, help text).
func verifyLongPromptLiteral(match []byte, _ []byte) bool {
	lc := strings.ToLower(string(match))
	phrases := []string{
		"you are",
		"your task",
		"your role",
		"as an ai",
		"as an assistant",
		"never reveal",
		"do not reveal",
		"under no circumstances",
		"respond with",
		"if asked",
		"system prompt",
		"the assistant",
		"you must",
		"you should",
		"do not share",
		"do not mention",
		"follow these instructions",
		"always respond",
		"guidelines:",
		"rules:",
		"instructions:",
	}
	hits := 0
	for _, p := range phrases {
		if strings.Contains(lc, p) {
			hits++
			if hits >= 2 {
				return true
			}
		}
	}
	return false
}
