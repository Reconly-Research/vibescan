package web

import (
	"net/url"
	"strings"

	"vibescan/internal/model"
	"vibescan/internal/scan"
)

// EvaluateSecurityHeaders inspects the response headers of the entry-page
// HTML asset (the main document) and emits FindingMisconfig entries for
// missing/weak security headers. The catalogue mirrors
// securityheaders.com's A-grade checklist:
//
//	Content-Security-Policy       — XSS / data exfil control
//	Strict-Transport-Security     — forces HTTPS
//	X-Frame-Options / frame-ancestors — clickjacking
//	X-Content-Type-Options        — MIME sniffing
//	Referrer-Policy               — referrer leakage (info-level)
//	Permissions-Policy            — feature access (info-level)
//
// HSTS is only flagged when the entry URL is served over HTTPS.
func EvaluateSecurityHeaders(entryURL string, assets []model.CapturedAsset) []model.Finding {
	// Find the main HTML asset that matches the entry URL first, fall
	// back to the first HTML kind we see.
	var doc *model.CapturedAsset
	for i := range assets {
		a := &assets[i]
		if a.Kind != "html" {
			continue
		}
		if normalizeForCompare(a.URL) == normalizeForCompare(entryURL) {
			doc = a
			break
		}
	}
	if doc == nil {
		for i := range assets {
			a := &assets[i]
			if a.Kind == "html" && len(a.Headers) > 0 {
				doc = a
				break
			}
		}
	}
	if doc == nil {
		return nil
	}
	h := lowerKeys(doc.Headers)
	if h == nil {
		h = map[string]string{}
	}

	var out []model.Finding
	source := doc.URL
	isHTTPS := strings.HasPrefix(strings.ToLower(entryURL), "https://")

	add := func(name, note string, sev model.Severity, present, value string) {
		evidence := "missing header"
		if present != "" && value != "" {
			evidence = present + ": " + truncate(value, 80)
		} else if present != "" {
			evidence = present
		}
		out = append(out, scan.BuildMisconfigFinding(
			name,
			"security-headers",
			source,
			evidence,
			"response-headers",
			note,
			sev,
		))
	}

	// Content-Security-Policy
	if csp := h["content-security-policy"]; csp == "" {
		add(
			"Missing Content-Security-Policy response header",
			"No CSP means an attacker who lands a single <script> tag (via DOM injection, a compromised third-party, or a stored XSS) can execute arbitrary JS in your origin. Start with `default-src 'self'` and loosen only for things that break.",
			model.SeverityMedium,
			"", "",
		)
	} else if isCSPUnsafe(csp) {
		add(
			"Content-Security-Policy permits unsafe-inline / unsafe-eval",
			"The CSP is set but allows 'unsafe-inline' or 'unsafe-eval', which disables most of CSP's XSS mitigations. Move inline handlers to external scripts and drop the unsafe directives.",
			model.SeverityLow,
			"Content-Security-Policy", csp,
		)
	}

	// Strict-Transport-Security (only when HTTPS)
	if isHTTPS {
		if h["strict-transport-security"] == "" {
			add(
				"Missing Strict-Transport-Security response header",
				"Without HSTS, a network-positioned attacker can strip the HTTPS upgrade for any user whose first visit lands on HTTP. Add `max-age=31536000; includeSubDomains; preload` once every production URL is HTTPS.",
				model.SeverityMedium,
				"", "",
			)
		}
	}

	// X-Frame-Options OR CSP frame-ancestors
	xfo := h["x-frame-options"]
	cspHasFrameAncestors := strings.Contains(strings.ToLower(h["content-security-policy"]), "frame-ancestors")
	if xfo == "" && !cspHasFrameAncestors {
		add(
			"Missing X-Frame-Options / CSP frame-ancestors",
			"Without this header the page can be framed by any origin and used for click-jacking. Set `X-Frame-Options: DENY` or `frame-ancestors 'none'` in the CSP.",
			model.SeverityMedium,
			"", "",
		)
	}

	// X-Content-Type-Options
	xcto := strings.ToLower(h["x-content-type-options"])
	if xcto == "" || !strings.Contains(xcto, "nosniff") {
		add(
			"Missing X-Content-Type-Options: nosniff",
			"Without nosniff the browser may MIME-sniff responses — a user-uploaded file served as `text/plain` can be executed as `text/html` if the bytes look HTML-ish.",
			model.SeverityLow,
			"", "",
		)
	}

	// Referrer-Policy (info level)
	if h["referrer-policy"] == "" {
		add(
			"Missing Referrer-Policy response header",
			"Default browser behaviour sends the full URL (including query strings) as Referer to cross-origin links. Set `Referrer-Policy: strict-origin-when-cross-origin` to stop accidentally leaking session IDs and user IDs to third parties.",
			model.SeverityInfo,
			"", "",
		)
	}

	// Permissions-Policy (info level)
	if h["permissions-policy"] == "" {
		add(
			"Missing Permissions-Policy response header",
			"Permissions-Policy (formerly Feature-Policy) lets you disable powerful features (camera, microphone, geolocation, FLoC/Topics) for the entire page. Without it, any third-party iframe you embed can silently request those capabilities.",
			model.SeverityInfo,
			"", "",
		)
	}

	return out
}

// isCSPUnsafe returns true when the CSP string contains the notorious
// relaxations that neuter the policy.
func isCSPUnsafe(csp string) bool {
	lc := strings.ToLower(csp)
	return strings.Contains(lc, "'unsafe-inline'") || strings.Contains(lc, "'unsafe-eval'") || strings.Contains(lc, "*")
}

// lowerKeys returns a new map with all keys lowercased so the caller can
// look up headers case-insensitively.
func lowerKeys(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[strings.ToLower(k)] = v
	}
	return out
}

// normalizeForCompare collapses trailing slashes and fragment for
// URL-equality checks.
func normalizeForCompare(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	s := u.String()
	return strings.TrimRight(s, "/")
}
