package rules

import (
	"regexp"

	"vibescan/internal/model"
)

// CORSRule flags a CORS-wildcard configuration. The pattern is
// intentionally conservative — we only fire on shapes that are
// unambiguously a wildcard config (JSON-quoted header value, cors()
// options object, nginx/apache directives). Bare `*` characters in
// arbitrary code do NOT match.
//
// These fire in both scan-web (on config files captured as assets like
// /vercel.json, /_headers) and scan-git (walking the repo tree).
type CORSRule struct {
	Name     string
	Provider string
	Re       *regexp.Regexp
	Severity model.Severity
	Note     string
}

var CORSRules = []CORSRule{
	{
		Name:     "CORS wildcard in Express/Koa cors() options",
		Provider: "cors",
		// cors({ origin: "*" })   cors({ origin: '*' })
		// cors({ origin: ['*'] })
		Re:       regexp.MustCompile(`(?i)\bcors\s*\(\s*\{[^}]{0,400}\borigin\s*:\s*(?:\[[^\]]{0,80}?["'` + "`" + `]\*["'` + "`" + `][^\]]{0,80}?\]|["'` + "`" + `]\*["'` + "`" + `])`),
		Severity: model.SeverityHigh,
		Note:     "cors({origin:'*'}) disables Same-Origin Policy protections. Combined with cookie-based auth this allows cross-site request forgery from any origin.",
	},
	{
		Name:     "CORS wildcard header value (inline: `Access-Control-Allow-Origin: *` / `ACAO=*`)",
		Provider: "cors",
		// Direct key: value form (CSP-header files, HTTP raw
		// responses, TOML tables, config DSLs).
		Re:       regexp.MustCompile(`(?i)["']?Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']`),
		Severity: model.SeverityHigh,
		Note:     "A static Access-Control-Allow-Origin: * response header lets any origin read authenticated API responses — including every credential the browser forwards with them.",
	},
	{
		Name:     "CORS wildcard header value (JSON config: vercel.json / Netlify _headers JSON form)",
		Provider: "cors",
		// vercel.json + similar:
		//   { "key": "Access-Control-Allow-Origin", "value": "*" }
		// The header name and the `*` value sit in separate JSON
		// fields, separated by a comma. Allow up to 120 chars between
		// the two so we still tolerate whitespace/newlines and an
		// optional "description" field between them.
		Re:       regexp.MustCompile(`(?i)"key"\s*:\s*"Access-Control-Allow-Origin"[\s\S]{1,200}?"value"\s*:\s*"\*"`),
		Severity: model.SeverityHigh,
		Note:     "vercel.json headers{} entry pairs a header name with its value across two JSON fields — but the semantics are identical to setting Access-Control-Allow-Origin: * globally.",
	},
	{
		Name:     "CORS wildcard header (nginx add_header directive)",
		Provider: "cors",
		// add_header 'Access-Control-Allow-Origin' '*' always;
		// add_header Access-Control-Allow-Origin *;
		Re:       regexp.MustCompile(`(?i)\badd_header\s+["']?Access-Control-Allow-Origin["']?\s+["']?\*["']?`),
		Severity: model.SeverityHigh,
		Note:     "nginx add_header with a * origin is permanent; switch to a conditional map or allow-list specific origins.",
	},
	{
		Name:     "CORS wildcard in Go/Python/Node app code (setHeader)",
		Provider: "cors",
		// res.setHeader('Access-Control-Allow-Origin', '*')
		// w.Header().Set("Access-Control-Allow-Origin", "*")
		// response.headers["Access-Control-Allow-Origin"] = "*"
		Re:       regexp.MustCompile(`(?i)(?:setHeader|Header\s*\(\s*\)\.?Set|headers\s*\[|add_header)\s*\(?\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']`),
		Severity: model.SeverityHigh,
		Note:     "Hard-coding '*' for Access-Control-Allow-Origin in application code circumvents any platform-level allow-lists. Echo the request Origin against an allow-list instead.",
	},
}

// CORSHit is the match payload for CORS wildcard rules.
type CORSHit struct {
	Rule     CORSRule
	Evidence string
	Offset   int
}

// MatchCORS runs every CORS rule against haystack and returns the hits.
func MatchCORS(body []byte) []CORSHit {
	if len(body) == 0 {
		return nil
	}
	var out []CORSHit
	for _, r := range CORSRules {
		matches := r.Re.FindAllIndex(body, -1)
		for _, m := range matches {
			out = append(out, CORSHit{
				Rule:     r,
				Evidence: string(body[m[0]:m[1]]),
				Offset:   m[0],
			})
		}
	}
	return out
}
