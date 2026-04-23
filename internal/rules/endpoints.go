package rules

import (
	"strings"

	"vibescan/internal/model"
)

// EndpointRule matches a known AI-provider API host/path as a substring. It
// fires on either a captured URL (network request) or the same substring
// appearing inside JS/HTML content.
type EndpointRule struct {
	Name     string
	Provider string
	Match    string // lower-cased substring
	Severity model.Severity
}

var EndpointRules = []EndpointRule{
	// Major provider APIs (auth-bearing; worth flagging whenever seen).
	{"OpenAI API", "openai", "api.openai.com/v1/", model.SeverityMedium},
	{"OpenAI shared chat", "openai", "chatgpt.com/share/", model.SeverityLow},
	{"Anthropic API", "anthropic", "api.anthropic.com/v1/", model.SeverityMedium},
	{"Google Generative Language", "google", "generativelanguage.googleapis.com/v1beta/", model.SeverityMedium},
	{"xAI API", "xai", "api.x.ai/v1/", model.SeverityMedium},
	{"xAI Grok shared", "xai", "grok.com/share/", model.SeverityLow},
	{"Mistral API", "mistral", "api.mistral.ai/v1/", model.SeverityMedium},
	{"Cohere API", "cohere", "api.cohere.ai/v1/", model.SeverityMedium},
	{"DeepSeek API", "deepseek", "api.deepseek.com/v1/", model.SeverityMedium},
	{"Groq API", "groq", "api.groq.com/openai/v1/", model.SeverityMedium},
	{"HuggingFace inference", "huggingface", "api-inference.huggingface.co/models/", model.SeverityMedium},
	{"HuggingFace spaces", "huggingface", "huggingface.co/spaces/", model.SeverityLow},
	{"ElevenLabs API", "elevenlabs", "api.elevenlabs.io/v1/", model.SeverityMedium},
}

// MatchEndpoints returns every endpoint rule whose Match substring appears in
// `haystack` (case-insensitive). The returned slice is never larger than the
// number of configured rules (deduplicated by rule name).
func MatchEndpoints(haystack string) []EndpointRule {
	if haystack == "" {
		return nil
	}
	lc := strings.ToLower(haystack)
	seen := make(map[string]struct{}, len(EndpointRules))
	out := make([]EndpointRule, 0, 4)
	for _, r := range EndpointRules {
		if _, ok := seen[r.Name]; ok {
			continue
		}
		if strings.Contains(lc, r.Match) {
			out = append(out, r)
			seen[r.Name] = struct{}{}
		}
	}
	return out
}
