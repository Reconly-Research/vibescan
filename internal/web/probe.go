package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vibescan/internal/logging"
	"vibescan/internal/model"
	"vibescan/internal/scan"
)

// ProbeConfig controls the active-probe subsystem. All probes are cheap
// (≤30 requests total across all probes) and optional — the caller
// can flip Enabled=false to skip them entirely.
type ProbeConfig struct {
	Enabled     bool
	UserAgent   string
	Headers     map[string]string
	Timeout     time.Duration
	// MaxAuthReplay caps how many XHR URLs we replay without
	// Authorization/cookies. Defaults to 3.
	MaxAuthReplay int
	// RateLimitBurst caps concurrent requests for the rate-limit
	// probe. Defaults to 25.
	RateLimitBurst int
}

// RunProbes executes the Tier-4 lite probe suite against the entry URL
// and any XHR-like assets that were captured during the crawl. Each
// probe is independently best-effort; a failure in one does not block
// the others.
func RunProbes(
	ctx context.Context,
	entryURL string,
	assets []model.CapturedAsset,
	cfg ProbeConfig,
	logger *logging.Logger,
	onEvent func(phase, meta string),
) []model.Finding {
	if !cfg.Enabled {
		return nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.MaxAuthReplay <= 0 {
		cfg.MaxAuthReplay = 3
	}
	if cfg.RateLimitBurst <= 0 {
		cfg.RateLimitBurst = 25
	}

	client := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: false,
		},
		// Do NOT follow redirects — the middleware-bypass probe relies
		// on seeing the raw 302/401 that a middleware guard emits, so
		// it can be compared with the post-bypass 200. Following
		// redirects would flatten "302 → /login" into a 200 login
		// page and mask the finding.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var findings []model.Finding

	if onEvent != nil {
		onEvent("Probing: Next.js middleware bypass", "x-middleware-subrequest")
	}
	if f, ok := probeMiddlewareBypass(ctx, client, entryURL, cfg, logger); ok {
		findings = append(findings, f)
	}

	if onEvent != nil {
		onEvent("Probing: auth enforcement", fmt.Sprintf("max=%d XHR replays", cfg.MaxAuthReplay))
	}
	findings = append(findings, probeAuthEnforcement(ctx, client, assets, cfg, logger)...)

	if onEvent != nil {
		onEvent("Probing: rate limiting", fmt.Sprintf("burst=%d", cfg.RateLimitBurst))
	}
	if f, ok := probeRateLimiting(ctx, client, entryURL, cfg, logger); ok {
		findings = append(findings, f)
	}

	return findings
}

// probeMiddlewareBypass sends a single request to the entry URL with
// `x-middleware-subrequest: middleware` and compares the response status
// with a baseline request. When the header yields a materially different
// response (e.g. 200 where the baseline was 401/302), flag CVE-2025-29927.
//
// Vercel and some CDNs strip this header automatically. A finding here
// means the target is almost certainly self-hosted Next.js without the
// platform-level strip — the bypass is live.
func probeMiddlewareBypass(ctx context.Context, client *http.Client, entryURL string, cfg ProbeConfig, logger *logging.Logger) (model.Finding, bool) {
	// Build a baseline fetch first.
	baseStatus, baseSize, err := doGET(ctx, client, entryURL, cfg.UserAgent, cfg.Headers, nil)
	if err != nil {
		if logger != nil {
			logger.Warn("middleware-bypass probe: baseline failed", err.Error())
		}
		return model.Finding{}, false
	}

	// Probe with the bypass header set.
	probeHeaders := map[string]string{
		"x-middleware-subrequest": "middleware",
	}
	probeStatus, probeSize, err := doGET(ctx, client, entryURL, cfg.UserAgent, cfg.Headers, probeHeaders)
	if err != nil {
		if logger != nil {
			logger.Warn("middleware-bypass probe: probe failed", err.Error())
		}
		return model.Finding{}, false
	}

	// Heuristic: flag when the probe was accepted (2xx) AND the
	// baseline was redirected/blocked (3xx/4xx). On sites that return
	// 200 unconditionally the probe alone is inconclusive, so fall
	// back to a size-delta gate: if baseline 200 but probe 200 and the
	// bodies differ by >= 50% in size, also flag (indicates the
	// middleware chunked out a guard page and the probe skipped it).
	triggered := false
	reason := ""
	switch {
	case probeStatus >= 200 && probeStatus < 300 && baseStatus >= 300 && baseStatus < 500:
		triggered = true
		reason = fmt.Sprintf("baseline=%d probe=%d — middleware redirect/guard skipped when x-middleware-subrequest header was supplied", baseStatus, probeStatus)
	case probeStatus == baseStatus && probeStatus >= 200 && probeStatus < 300:
		// Size-delta gate.
		delta := math.Abs(float64(probeSize-baseSize)) / math.Max(float64(baseSize), 1)
		if delta >= 0.5 && baseSize > 512 {
			triggered = true
			reason = fmt.Sprintf("baseline=%d probe=%d body-delta=%.0f%% — body changes materially when x-middleware-subrequest header is supplied", baseStatus, probeStatus, delta*100)
		}
	}
	if !triggered {
		return model.Finding{}, false
	}

	ctxMsg := "CVE-2025-29927 (CVSS 9.1) — attackers can skip Next.js middleware (including authentication) by supplying this header. Vercel strips the header automatically; no other platform does. Upgrade Next.js to 15.3.3+ AND strip the header at the proxy: `proxy_set_header x-middleware-subrequest \"\";` (nginx), `RequestHeader unset x-middleware-subrequest` (apache)."
	return scan.BuildMisconfigFinding(
		"Next.js middleware bypass reachable (x-middleware-subrequest)",
		"next.js",
		entryURL,
		reason,
		"probe=middleware-bypass",
		ctxMsg,
		model.SeverityCritical,
	), true
}

// probeAuthEnforcement takes up to MaxAuthReplay captured XHR-like assets
// that returned 200 with a non-trivial body, replays them from a fresh
// HTTP client (no cookies, no Authorization header), and flags any URL
// that still returns 200 with a similar-size body.
//
// This is a "lite" version of the real auth test: we don't diff JSON
// structure or compare canonical forms, we just check "did the endpoint
// hand out real data without auth?" by status + body-size similarity.
func probeAuthEnforcement(ctx context.Context, client *http.Client, assets []model.CapturedAsset, cfg ProbeConfig, logger *logging.Logger) []model.Finding {
	// Filter to XHR-like assets with substantive 200 bodies.
	type candidate struct {
		url        string
		baseSize   int
		baseStatus int
	}
	var cands []candidate
	seen := map[string]struct{}{}
	for _, a := range assets {
		if a.Kind != "xhr" {
			continue
		}
		if a.Status != 200 {
			continue
		}
		// 100-byte minimum — a 100-byte JSON is already "actual
		// data" (a user profile, a single row). Responses smaller
		// than that tend to be `{"ok":true}` and generate noise.
		if a.Size < 100 {
			continue
		}
		// Skip obviously non-API content types.
		lct := strings.ToLower(a.ContentType)
		if !(strings.Contains(lct, "json") || strings.Contains(lct, "text") || lct == "") {
			continue
		}
		// Prefer URLs that look like APIs (`/api/`, `/v1/`, etc.).
		if _, dup := seen[a.URL]; dup {
			continue
		}
		seen[a.URL] = struct{}{}
		cands = append(cands, candidate{url: a.URL, baseSize: a.Size, baseStatus: a.Status})
	}
	// Prioritise API-looking URLs.
	apiLike := func(u string) bool {
		lu := strings.ToLower(u)
		return strings.Contains(lu, "/api/") || strings.Contains(lu, "/v1/") ||
			strings.Contains(lu, "/v2/") || strings.Contains(lu, "/graphql") ||
			strings.Contains(lu, "/rest/") || strings.Contains(lu, "/rpc/")
	}
	sortedCands := make([]candidate, 0, len(cands))
	for _, c := range cands {
		if apiLike(c.url) {
			sortedCands = append(sortedCands, c)
		}
	}
	for _, c := range cands {
		if !apiLike(c.url) {
			sortedCands = append(sortedCands, c)
		}
	}
	if len(sortedCands) > cfg.MaxAuthReplay {
		sortedCands = sortedCands[:cfg.MaxAuthReplay]
	}

	var out []model.Finding
	for _, c := range sortedCands {
		// Replay with a minimal header set, explicitly no cookies and
		// no Authorization. We reuse doGET which doesn't forward
		// cookies unless we hand them to it.
		status, size, err := doGET(ctx, client, c.url, cfg.UserAgent, nil, nil)
		if err != nil {
			continue
		}
		if status != 200 {
			continue
		}
		// Compute body-size similarity. If within 30%, treat as same
		// data being returned without auth.
		if c.baseSize == 0 {
			continue
		}
		delta := math.Abs(float64(size-c.baseSize)) / float64(c.baseSize)
		if delta > 0.3 {
			continue
		}
		reason := fmt.Sprintf("original status=200 size=%d — replay w/o auth status=%d size=%d (delta=%.0f%%)",
			c.baseSize, status, size, delta*100)
		out = append(out, scan.BuildMisconfigFinding(
			"Authenticated endpoint returns data without credentials",
			"auth",
			c.url,
			reason,
			"probe=auth-replay",
			"The endpoint returns substantively the same body with no Authorization header and no session cookie as it did during the authenticated browser session. Either the endpoint is intentionally public (in which case ignore this finding) or your auth is UI-only: the dashboard blocks unauthenticated users but the API it calls does not. Every API route, server action, and serverless function must re-verify the session before returning user-scoped data.",
			model.SeverityCritical,
		))
	}
	if logger != nil && len(sortedCands) > 0 {
		logger.Info("auth-enforcement probe", fmt.Sprintf("replayed=%d findings=%d", len(sortedCands), len(out)))
	}
	return out
}

// probeRateLimiting fires a burst of parallel GETs to the entry URL and
// reports "no rate limiting observed" when ALL of them succeed without a
// single 429 / 503. This is intentionally crude — presence of even one
// throttle response is enough to suppress the finding, and the probe
// does not hammer the target for more than RateLimitBurst requests.
func probeRateLimiting(ctx context.Context, client *http.Client, entryURL string, cfg ProbeConfig, logger *logging.Logger) (model.Finding, bool) {
	burst := cfg.RateLimitBurst
	if burst < 5 {
		burst = 5
	}
	if burst > 50 {
		burst = 50
	}
	var wg sync.WaitGroup
	var ok, throttled, failed atomic.Int64
	wg.Add(burst)
	for i := 0; i < burst; i++ {
		go func() {
			defer wg.Done()
			status, _, err := doGET(ctx, client, entryURL, cfg.UserAgent, cfg.Headers, nil)
			switch {
			case err != nil:
				failed.Add(1)
			case status == 429 || status == 503:
				throttled.Add(1)
			case status >= 200 && status < 500:
				ok.Add(1)
			default:
				failed.Add(1)
			}
		}()
	}
	wg.Wait()

	if throttled.Load() > 0 {
		return model.Finding{}, false
	}
	// Require a meaningful quorum of successes to avoid false positives
	// against hosts that just errored out under burst.
	if ok.Load() < int64(burst)*3/4 {
		if logger != nil {
			logger.Info("rate-limit probe inconclusive", fmt.Sprintf("ok=%d failed=%d throttled=%d", ok.Load(), failed.Load(), throttled.Load()))
		}
		return model.Finding{}, false
	}
	reason := fmt.Sprintf("%d concurrent requests succeeded (%d ok, %d throttled, %d errored)", burst, ok.Load(), throttled.Load(), failed.Load())
	return scan.BuildMisconfigFinding(
		"No rate limiting observed on entry URL",
		"rate-limit",
		entryURL,
		reason,
		"probe=rate-limit",
		"A burst of parallel requests to the entry URL returned no 429/503 responses, suggesting no rate-limiting middleware is in place. This lets attackers brute-force login forms, scrape paginated APIs, and run up LLM-backed endpoints on your dime. Add rate-limit middleware (e.g. @upstash/ratelimit, express-rate-limit) with sane defaults: 60 req/min per IP for general endpoints, 10/min for auth endpoints. Note: this probe is a lite heuristic — a WAF/CDN that only rate-limits authenticated traffic will also be flagged.",
		model.SeverityMedium,
	), true
}

// doGET performs a GET with the given UA + optional extra headers and
// returns the response status, body size, and any network error. The
// response body is always drained and closed.
func doGET(ctx context.Context, client *http.Client, rawURL, ua string, base, extra map[string]string) (int, int, error) {
	if _, err := url.Parse(rawURL); err != nil {
		return 0, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, 0, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range base {
		req.Header.Set(k, v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, len(b), nil
}
