package web

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"vibescan/internal/logging"
)

// CrawlConfig controls BFS behaviour and per-page budgets.
type CrawlConfig struct {
	EntryURL   string
	MaxPages   int
	MaxDepth   int
	SameOrigin bool
	PageWait   time.Duration
	Timeout    time.Duration
}

// CrawlResult reports what a crawl session saw: the list of URLs actually
// visited (in order) and the asset store holding captured bodies.
type CrawlResult struct {
	Visited []string
	Assets  *AssetStore
}

type queueItem struct {
	url   string
	depth int
}

// Crawl drives a same-origin BFS crawl starting from cfg.EntryURL, using the
// Browser's allocator. Each page reuses the same Chrome instance (cheap tabs)
// and every network response is captured into `assets`. Emitter callback
// `onEvent(phase, meta)` is optional; pass nil to disable.
func Crawl(
	parent context.Context,
	b *Browser,
	cfg CrawlConfig,
	assets *AssetStore,
	logger *logging.Logger,
	onEvent func(phase, meta string),
) (*CrawlResult, error) {
	entry, err := url.Parse(cfg.EntryURL)
	if err != nil {
		return nil, fmt.Errorf("invalid -url: %w", err)
	}
	if entry.Scheme != "http" && entry.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q", entry.Scheme)
	}

	origin := entry.Scheme + "://" + entry.Host

	visitedSet := make(map[string]struct{}, cfg.MaxPages)
	var visitedOrder []string
	queue := []queueItem{{url: cfg.EntryURL, depth: 0}}

	for len(queue) > 0 && len(visitedOrder) < cfg.MaxPages {
		item := queue[0]
		queue = queue[1:]

		normalized := normalizeURL(item.url)
		if _, ok := visitedSet[normalized]; ok {
			continue
		}
		visitedSet[normalized] = struct{}{}

		if logger != nil {
			logger.Info("visiting", fmt.Sprintf("depth=%d url=%s", item.depth, normalized))
		}
		if onEvent != nil {
			onEvent(
				fmt.Sprintf("Crawling page %d/%d", len(visitedOrder)+1, cfg.MaxPages),
				fmt.Sprintf("depth=%d %s", item.depth, truncate(normalized, 120)),
			)
		}

		nextLinks, err := visitPage(parent, b, item.url, cfg, assets, b.HeaderMap())
		if err != nil {
			if logger != nil {
				logger.Warn("page visit failed", fmt.Sprintf("url=%s err=%v", normalized, err))
			}
			continue
		}
		visitedOrder = append(visitedOrder, normalized)

		if item.depth >= cfg.MaxDepth {
			continue
		}
		for _, link := range nextLinks {
			l := strings.TrimSpace(link)
			if l == "" {
				continue
			}
			u, err := url.Parse(l)
			if err != nil {
				continue
			}
			if !u.IsAbs() {
				u = entry.ResolveReference(u)
			}
			if u.Scheme != "http" && u.Scheme != "https" {
				continue
			}
			if cfg.SameOrigin {
				if u.Scheme+"://"+u.Host != origin {
					continue
				}
			}
			u.Fragment = ""
			norm := normalizeURL(u.String())
			if _, ok := visitedSet[norm]; ok {
				continue
			}
			queue = append(queue, queueItem{url: u.String(), depth: item.depth + 1})
		}
	}

	return &CrawlResult{Visited: visitedOrder, Assets: assets}, nil
}

// visitPage opens a fresh tab, installs a CDP response listener that streams
// every response body into the asset store, navigates, waits PageWait for
// async XHR to settle, captures inline script content, and extracts anchor
// links for BFS enqueue.
func visitPage(
	parent context.Context,
	b *Browser,
	pageURL string,
	cfg CrawlConfig,
	assets *AssetStore,
	extraHeaders map[string]string,
) ([]string, error) {
	tabCtx, cancelTab := chromedp.NewContext(b.AllocCtx())
	defer cancelTab()

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout+cfg.PageWait+5*time.Second)
	defer cancelRun()

	_ = parent // parent cancellation is honoured via tabCtx, which inherits from AllocCtx.

	// Map requestID -> (url, mime, status, headers, resourceType) captured
	// at responseReceived. Headers are kept so the main-document response
	// can be surfaced for post-crawl header evaluation; resourceType is
	// used to single out the "Document" response for headers.
	type inflight struct {
		url          string
		mime         string
		status       int
		headers      map[string]string
		resourceType string
	}
	var (
		mu      sync.Mutex
		pending = make(map[network.RequestID]inflight)
		// completed records all request IDs whose loading finished so we can
		// fetch bodies synchronously after navigation completes (avoids
		// races with tab teardown).
		completed []network.RequestID
		// mainDoc captures the headers/status for this page's main
		// document response so the caller can evaluate missing
		// security headers (CSP, HSTS, X-Frame-Options, ...).
		mainDocURL     string
		mainDocHeaders map[string]string
		mainDocStatus  int
	)

	chromedp.ListenTarget(tabCtx, func(ev interface{}) {
		switch e := ev.(type) {
		case *network.EventResponseReceived:
			if e.Response == nil {
				return
			}
			hdrs := headersFromCDP(e.Response.Headers)
			mu.Lock()
			pending[e.RequestID] = inflight{
				url:          e.Response.URL,
				mime:         e.Response.MimeType,
				status:       int(e.Response.Status),
				headers:      hdrs,
				resourceType: string(e.Type),
			}
			// Record first Document response as the main document.
			if mainDocURL == "" && strings.EqualFold(string(e.Type), "Document") {
				mainDocURL = e.Response.URL
				mainDocHeaders = hdrs
				mainDocStatus = int(e.Response.Status)
			}
			mu.Unlock()
		case *network.EventLoadingFinished:
			mu.Lock()
			if _, ok := pending[e.RequestID]; ok {
				completed = append(completed, e.RequestID)
			}
			mu.Unlock()
		}
	})

	actions := []chromedp.Action{
		network.Enable(),
	}
	if len(extraHeaders) > 0 {
		h := network.Headers{}
		for k, v := range extraHeaders {
			h[k] = v
		}
		actions = append(actions, network.SetExtraHTTPHeaders(h))
	}
	actions = append(actions,
		chromedp.Navigate(pageURL),
		chromedp.Sleep(cfg.PageWait),
	)

	if err := chromedp.Run(runCtx, actions...); err != nil {
		return nil, err
	}

	// Capture inline <script> contents + rendered HTML.
	var rawHTML string
	_ = chromedp.Run(runCtx, chromedp.OuterHTML("html", &rawHTML, chromedp.ByQuery))
	if rawHTML != "" {
		mu.Lock()
		docHdrs := mainDocHeaders
		docStatus := mainDocStatus
		mu.Unlock()
		if docStatus == 0 {
			docStatus = 200
		}
		assets.AddWithMeta(pageURL, "text/html", "html", docStatus, docHdrs, []byte(rawHTML))
		for i, body := range extractInlineScripts(rawHTML) {
			src := fmt.Sprintf("%s#inline-%d", pageURL, i)
			assets.Add(src, "text/javascript", "inline", 200, []byte(body))
		}
	}

	// Extract anchor URLs, script src, and iframe src for BFS continuation.
	var hrefs []string
	_ = chromedp.Run(runCtx, chromedp.Evaluate(extractLinksJS, &hrefs))

	// Drain completed request bodies while the tab is still alive. Doing
	// this synchronously avoids a race with tab teardown and keeps
	// GetResponseBody calls valid.
	mu.Lock()
	toFetch := make([]network.RequestID, len(completed))
	copy(toFetch, completed)
	metaCopy := make(map[network.RequestID]inflight, len(toFetch))
	for _, id := range toFetch {
		if m, ok := pending[id]; ok {
			metaCopy[id] = m
		}
	}
	mu.Unlock()

	for _, id := range toFetch {
		meta := metaCopy[id]
		if !isInterestingURL(meta.url) {
			continue
		}
		fetchCtx, cancelFetch := context.WithTimeout(runCtx, 5*time.Second)
		body, err := network.GetResponseBody(id).Do(fetchCtx)
		cancelFetch()
		if err != nil {
			continue
		}
		kind := classifyKind(meta.url, meta.mime)
		assets.Add(meta.url, meta.mime, kind, meta.status, body)
	}

	return hrefs, nil
}

// extractLinksJS collects anchor href values, script srcs and iframe srcs.
// Returns an array of absolute URLs (the browser resolves them against the
// current document).
const extractLinksJS = `
(() => {
  const out = new Set();
  const push = (v) => { if (v) { out.add(v); } };
  document.querySelectorAll('a[href]').forEach(a => push(a.href));
  document.querySelectorAll('script[src]').forEach(s => push(s.src));
  document.querySelectorAll('iframe[src]').forEach(f => push(f.src));
  document.querySelectorAll('link[href]').forEach(l => push(l.href));
  return Array.from(out);
})()
`

func classifyKind(u, mime string) string {
	lm := strings.ToLower(mime)
	lu := strings.ToLower(u)
	switch {
	case strings.Contains(lm, "javascript") || strings.HasSuffix(lu, ".js") || strings.HasSuffix(lu, ".mjs"):
		return "js"
	case strings.Contains(lm, "html"):
		return "html"
	}
	return "xhr"
}

func isInterestingURL(u string) bool {
	if u == "" {
		return false
	}
	lu := strings.ToLower(u)
	if strings.HasPrefix(lu, "data:") || strings.HasPrefix(lu, "blob:") ||
		strings.HasPrefix(lu, "chrome-extension:") || strings.HasPrefix(lu, "devtools:") {
		return false
	}
	// Skip obvious images/fonts to keep asset dir focused on secret-carrying
	// text; the endpoint URL itself is still recorded in the manifest-less
	// capture chain because classifyKind routes unknowns to "xhr".
	for _, suf := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
		".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3"} {
		if strings.HasSuffix(strings.Split(lu, "?")[0], suf) {
			return false
		}
	}
	return true
}

func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	return u.String()
}

func extractInlineScripts(html string) []string {
	// Extremely forgiving pull: we look for <script ...> ... </script> blocks
	// where the opening tag does NOT have a src attribute. This deliberately
	// does not parse HTML strictly; we're only feeding regex catalogs.
	var out []string
	lower := strings.ToLower(html)
	i := 0
	for {
		start := strings.Index(lower[i:], "<script")
		if start < 0 {
			return out
		}
		start += i
		tagEnd := strings.Index(lower[start:], ">")
		if tagEnd < 0 {
			return out
		}
		tagEnd += start
		openTag := lower[start : tagEnd+1]
		i = tagEnd + 1
		close := strings.Index(lower[i:], "</script>")
		if close < 0 {
			return out
		}
		close += i
		if !strings.Contains(openTag, "src=") {
			body := strings.TrimSpace(html[tagEnd+1 : close])
			if body != "" {
				out = append(out, body)
			}
		}
		i = close + len("</script>")
	}
}

// headersFromCDP flattens a CDP response headers map (which comes across
// as map[string]interface{} with string values) into a plain
// map[string]string. Multiple values for the same header are joined with
// ", " (CDP already does this for most cases; we defensively handle
// []interface{} in case a specific chromium version doesn't).
func headersFromCDP(in map[string]interface{}) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		switch vv := v.(type) {
		case string:
			out[k] = vv
		case []interface{}:
			parts := make([]string, 0, len(vv))
			for _, p := range vv {
				if ps, ok := p.(string); ok {
					parts = append(parts, ps)
				}
			}
			out[k] = strings.Join(parts, ", ")
		default:
			out[k] = fmt.Sprintf("%v", vv)
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
