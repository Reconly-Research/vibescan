package rules

import (
	"path/filepath"
	"regexp"
	"strings"

	"vibescan/internal/model"
)

// ClientExfilRule captures risky patterns that only matter inside a
// *browser-bound* code file: a Next.js `'use client'` component, a Vite/CRA
// `src/` file, an Expo screen. These patterns would be fine on the server;
// in the client they either (a) ship a secret or (b) ship privileged API
// access directly from the user's browser.
//
// Unlike AntipatternRules (which fire on any text), ClientExfilRules are
// only evaluated when the enclosing file is identifiably a client module.
// That gating is the whole point — `process.env.STRIPE_SECRET_KEY` in a
// Next.js API route is correct; the same reference from a `'use client'`
// component is a Critical bug.
type ClientExfilRule struct {
	Name     string
	Provider string
	Re       *regexp.Regexp
	Severity model.Severity
	Note     string
	// MatchGroup is the capture index to surface as the finding Evidence.
	// 0 means "the whole match". Anything else points into the regex's
	// numbered groups.
	MatchGroup int
	// Reject, when non-nil, is called with the primary-capture bytes
	// (the identifier/value we care about). Returning true drops the
	// match. Used to emulate negative lookaheads that RE2 doesn't
	// support — e.g. "match process.env.X where X is secret-shaped AND
	// X does NOT start with a framework-public prefix".
	Reject func(capture []byte) bool
}

var ClientExfilRules = []ClientExfilRule{
	{
		// Bare process.env.SOMETHING_SECRET / _TOKEN / _API_KEY /
		// _PRIVATE / _SERVICE_ROLE reference in a client file, excluding
		// the framework-public prefixes. In Next.js, ONLY NEXT_PUBLIC_*
		// is inlined safely; anything else referenced on the client is
		// either undefined at runtime (data leak via crash / empty
		// behaviour) OR, worse, transpiled by a misconfigured bundler
		// and shipped to the browser. Both outcomes are bugs.
		Name:     "Server-only env var referenced from client module",
		Provider: "next.js",
		Severity: model.SeverityCritical,
		Note:     "A client-side module reads a server-secret env var. If the bundler inlines it (webpack define/replace plugins), the real value ships to every browser. If it doesn't, the code is broken at runtime. Move this logic to a server action / route handler.",
		Re: regexp.MustCompile(
			`\bprocess\.env\.([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|PRIVATE|SERVICE_ROLE|SERVICE_KEY|PASSWORD|PASSPHRASE|WEBHOOK_SECRET|SIGNING_KEY|ACCESS_KEY)[A-Z0-9_]*)`),
		MatchGroup: 1,
		// RE2 has no negative lookahead, so the prefix exclusion runs
		// here instead of in the regex. Framework-public prefixes are
		// safe (they're public by design) and would dominate the
		// false-positive rate if left in.
		Reject: rejectPublicPrefixed,
	},
	{
		// Supabase service_role (or service-role-variable) passed into
		// createClient(...) from a client module. The second positional
		// argument is the secret. Even if the value itself is read from
		// an env var, the act of instantiating a service-role client in
		// browser code bypasses all RLS from the browser.
		Name:     "Supabase service_role client instantiated in client module",
		Provider: "supabase",
		Severity: model.SeverityCritical,
		Note:     "`supabase.createClient(url, SERVICE_ROLE_KEY)` bypasses Row-Level Security and cannot be used in the browser. Even if the key is pulled from env, the code path places a service-role client in front of the user. Replace with an anon client in the browser and move privileged calls to a server route.",
		Re: regexp.MustCompile(
			`createClient\s*\(\s*[^,)]{1,200},\s*(?:process\.env\.[A-Z0-9_]*(?:SERVICE_ROLE|SERVICE_KEY)[A-Z0-9_]*|[A-Z_][A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*|["'][A-Za-z0-9._\-]+service_role[A-Za-z0-9._\-]*["'])`),
		MatchGroup: 0,
	},
	{
		// Direct fetch() or new URL() targeting an AI / BaaS provider
		// from client code. The attacker doesn't need to steal the key
		// from the bundle — they can just read the Authorization header
		// off the outgoing network request in devtools.
		Name:     "AI/BaaS API called directly from client module",
		Provider: "ai-exfil",
		Severity: model.SeverityHigh,
		Note:     "The browser calls a provider API directly, which means the Authorization header (and therefore the API key) is visible in devtools on every request. Proxy through a server route.",
		Re: regexp.MustCompile(
			`(?:fetch|axios(?:\.[a-z]+)?|new\s+URL)\s*\(\s*["'](https?://(?:api\.openai\.com|api\.anthropic\.com|api\.groq\.com|api\.mistral\.ai|generativelanguage\.googleapis\.com|api-inference\.huggingface\.co|api\.replicate\.com|api\.cohere\.ai|api\.perplexity\.ai|openrouter\.ai|api\.together\.xyz|api\.deepseek\.com|api\.moonshot\.cn|api\.stripe\.com|api\.resend\.com|api\.github\.com)[^"']{0,400})["']`),
		MatchGroup: 1,
	},
	{
		// OpenAI / Anthropic SDK instantiated client-side. The SDKs
		// accept apiKey directly and refuse to run without one; any
		// instantiation on the client path is a leak vector.
		Name:     "AI SDK instantiated with apiKey in client module",
		Provider: "openai",
		Severity: model.SeverityHigh,
		Note:     "The official OpenAI/Anthropic SDKs default to rejecting browser use for exactly this reason (dangerouslyAllowBrowser flag). Anywhere you see an SDK constructor in a client file, the API key is being handed to the browser. Move to a server route.",
		Re: regexp.MustCompile(
			`new\s+(?:OpenAI|Anthropic|Groq|Mistral|Cohere|Replicate)\s*\(\s*\{\s*[^}]*apiKey\s*:`),
		MatchGroup: 0,
	},
}

// ClientExfilHit describes a single client-exfil rule match.
type ClientExfilHit struct {
	Rule     ClientExfilRule
	Evidence string
	Offset   int
}

// MatchClientExfil runs every ClientExfilRule against body and returns hits.
// Callers must gate this by IsLikelyClientFile(path, body) — this function
// itself does no gating, so it can be reused for any context where the
// caller already knows the content is browser-bound (e.g. a source-mapped
// original file extracted from a scan-web bundle, where by definition it's
// browser code).
func MatchClientExfil(body []byte) []ClientExfilHit {
	if len(body) < 32 {
		return nil
	}
	out := make([]ClientExfilHit, 0, 2)
	for _, rule := range ClientExfilRules {
		matches := rule.Re.FindAllSubmatchIndex(body, -1)
		for _, m := range matches {
			start, end := m[0], m[1]
			var captureBytes []byte
			if rule.MatchGroup > 0 && len(m) >= 2*(rule.MatchGroup+1) {
				gs, ge := m[2*rule.MatchGroup], m[2*rule.MatchGroup+1]
				if gs >= 0 && ge >= 0 {
					captureBytes = body[gs:ge]
				}
			}
			if rule.Reject != nil {
				check := captureBytes
				if check == nil {
					check = body[start:end]
				}
				if rule.Reject(check) {
					continue
				}
			}
			evidence := string(body[start:end])
			if captureBytes != nil {
				evidence = string(captureBytes)
			}
			if len(evidence) > 160 {
				evidence = evidence[:160] + "…"
			}
			out = append(out, ClientExfilHit{
				Rule:     rule,
				Evidence: evidence,
				Offset:   start,
			})
		}
	}
	return out
}

// rejectPublicPrefixed drops env-var captures whose identifier starts with a
// framework "public" prefix. Those vars are exposed to the browser
// intentionally; flagging them as client-exfil would dominate noise in any
// real Next.js / Vite / Expo app.
func rejectPublicPrefixed(capture []byte) bool {
	s := string(capture)
	for _, pfx := range []string{
		"NEXT_PUBLIC_",
		"VITE_",
		"NUXT_PUBLIC_",
		"REACT_APP_",
		"EXPO_PUBLIC_",
		"PUBLIC_",
		"GATSBY_",
		"VUE_APP_",
	} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

// IsLikelyClientFile decides whether a file's contents should be run through
// the client-exfil rules. A positive answer requires BOTH:
//   - a client-shipping extension (.tsx/.jsx/.ts/.js/.mjs/.cjs/.vue/.svelte)
//   - a 'use client' directive OR a client-side framework shape
//     (imports from "react"/"next/router"/"react-dom", usage of hooks, etc.)
//
// This is deliberately imperfect. The alternative — scanning every JS file
// for client-exfil patterns — generates false positives in server-only
// Node/Express code where `process.env.FOO_SECRET` is correct. The gate
// errs on the side of *only* flagging code that is demonstrably destined
// for a browser.
func IsLikelyClientFile(path string, body []byte) bool {
	if path == "" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".tsx", ".jsx":
		// React component files are browser-bound unless explicitly
		// server-rendered-only. Treat as client by default.
	case ".ts", ".js", ".mjs", ".cjs":
		// JS/TS files are ambiguous; require positive client signal.
		if !hasClientSignal(body) {
			return false
		}
	case ".vue", ".svelte":
		// Single-file components are always client-bound.
	default:
		return false
	}
	// Node-shape guards: if the file is obviously server-only, skip.
	if looksServerOnly(path, body) {
		return false
	}
	return true
}

// hasClientSignal looks for the 'use client' pragma or a browser-only API /
// React hook usage. Conservative by design: absent a positive signal we
// refuse to mark the file as client.
func hasClientSignal(body []byte) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	s := string(head)
	if strings.Contains(s, `"use client"`) || strings.Contains(s, `'use client'`) {
		return true
	}
	// React imports / hooks / DOM references.
	hints := []string{
		`from "react"`,
		`from 'react'`,
		`from "react-dom"`,
		`from 'react-dom'`,
		`from "next/navigation"`,
		`from 'next/navigation'`,
		`useEffect(`,
		`useState(`,
		`document.`,
		`window.`,
	}
	for _, h := range hints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// looksServerOnly returns true for files that are transparently server-only
// (Next.js route handlers, API routes, server actions). We do NOT want to
// flag `process.env.STRIPE_SECRET_KEY` in these files.
func looksServerOnly(path string, body []byte) bool {
	p := strings.ToLower(path)
	// Path-based hints.
	switch {
	case strings.Contains(p, "/api/"),
		strings.Contains(p, "/route.ts"),
		strings.Contains(p, "/route.js"),
		strings.HasSuffix(p, "/middleware.ts"),
		strings.HasSuffix(p, "/middleware.js"),
		strings.Contains(p, "/server/"),
		strings.Contains(p, ".server.ts"),
		strings.Contains(p, ".server.js"),
		strings.Contains(p, ".server.tsx"):
		return true
	}
	// Directive-based hints.
	head := body
	if len(head) > 2048 {
		head = head[:2048]
	}
	s := string(head)
	if strings.Contains(s, `"use server"`) || strings.Contains(s, `'use server'`) {
		return true
	}
	return false
}
