package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vibescan/internal/logging"
	"vibescan/internal/model"
)

// SourceMapSource is one original source file recovered from a .map's
// sourcesContent[] array. It's equivalent to a scannable bundle fragment:
// pre-minification, pre-obfuscation, and often carrying the exact local
// path the developer used ("src/app/api-keys.ts"), which makes findings
// dramatically more actionable than a line offset inside a chunk-9fa2b1.js.
type SourceMapSource struct {
	// OriginURL is the .js asset URL whose //# sourceMappingURL comment
	// led us to this map.
	OriginURL string
	// MapURL is the resolved map URL we fetched.
	MapURL string
	// SourcePath is the entry in the map's sources[] list, e.g.
	// "webpack://_N_E/./src/lib/openai.ts".
	SourcePath string
	// Content is sourcesContent[i] — the original source text.
	Content []byte
	// SavedPath is the on-disk location (relative to baseDir) where the
	// recovered source was persisted via the AssetStore. Empty when
	// -keep-assets is off. When non-empty, downstream finding sources
	// prefer this path over the synthetic "<origin> ← <source-path>"
	// string because it's a real file the reviewer can open.
	SavedPath string
}

// HarvestConfig bundles everything needed to fetch maps over HTTP using the
// same credentials / headers the scan-web crawl was using.
type HarvestConfig struct {
	Headers   map[string]string
	UserAgent string
	Timeout   time.Duration
	// MaxMaps caps how many .map URLs we'll fetch per scan. Source maps
	// are huge (often 5-20 MB each) so we clamp aggressively.
	MaxMaps int
	// MaxMapBytes caps per-map size to avoid blowing RAM on a weaponised
	// response.
	MaxMapBytes int64
	// BaseDir is the scan's output root. Used to compute the relative
	// path for saved map/source files.
	BaseDir string
	// Store, when non-nil, is the asset store the harvester writes
	// recovered sources into. When nil (or KeepAssets=false inside the
	// store), recovered sources are held in memory only long enough to
	// scan and then discarded.
	Store *AssetStore
}

// sourceMapURLRe matches the `//# sourceMappingURL=<path>` or
// `//@ sourceMappingURL=<path>` comment Chrome/bundlers emit at the bottom
// of a JS chunk. `<path>` may be relative ("chunk-9fa2b1.js.map") or
// absolute (rare).
var sourceMapURLRe = regexp.MustCompile(`(?m)^[ \t]*//[#@]\s*sourceMappingURL\s*=\s*(\S+?)\s*$`)

// HarvestSourceMaps walks every captured JS asset, looks for a
// sourceMappingURL comment at its tail, fetches the map, parses
// sources[]/sourcesContent[], and returns a slice of SourceMapSource ready
// to be fed into the scanner as individual Targets.
//
// The return value is deduplicated by (OriginURL, SourcePath) so a
// repeatedly-chunked source doesn't show up twice.
func HarvestSourceMaps(
	ctx context.Context,
	captured []model.CapturedAsset,
	baseDir string,
	cfg HarvestConfig,
	logger *logging.Logger,
	onEvent func(phase, meta string),
) []SourceMapSource {
	if len(captured) == 0 {
		return nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.MaxMaps <= 0 {
		cfg.MaxMaps = 20
	}
	if cfg.MaxMapBytes <= 0 {
		cfg.MaxMapBytes = 20 * 1024 * 1024
	}

	client := &http.Client{Timeout: cfg.Timeout}
	seenMap := make(map[string]struct{})
	seenSrc := make(map[string]struct{})
	var out []SourceMapSource
	fetched := 0

	for _, a := range captured {
		if fetched >= cfg.MaxMaps {
			break
		}
		if a.Kind != "js" && a.Kind != "inline" {
			continue
		}
		if a.SavedPath == "" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(baseDir, a.SavedPath))
		if err != nil || len(body) == 0 {
			continue
		}

		// sourceMappingURL comments are conventionally at the tail. Scan
		// the last ~2 KB to save regex time on megabyte chunks.
		tail := body
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		m := sourceMapURLRe.FindSubmatch(tail)
		if m == nil {
			continue
		}
		mapRef := strings.TrimSpace(string(m[1]))
		if mapRef == "" || strings.HasPrefix(mapRef, "data:") {
			// Inline data-URL maps are possible; we skip them for now
			// because they balloon scan memory and their sources
			// usually live in sourcesContent[] of tiny files. A future
			// Tier could decode them in-process.
			continue
		}
		mapURL := resolveMapURL(a.URL, mapRef)
		if mapURL == "" {
			continue
		}
		if _, dup := seenMap[mapURL]; dup {
			continue
		}
		seenMap[mapURL] = struct{}{}

		if logger != nil {
			logger.Info("fetching sourcemap", fmt.Sprintf("from=%s map=%s", a.URL, mapURL))
		}
		if onEvent != nil {
			onEvent("Fetching source map", truncate(mapURL, 120))
		}
		fetched++

		mapBytes, err := fetchMap(ctx, client, mapURL, cfg)
		if err != nil {
			if logger != nil {
				logger.Warn("sourcemap fetch failed", fmt.Sprintf("map=%s err=%v", mapURL, err))
			}
			continue
		}
		// Persist the raw .map through the asset store so it joins the
		// captured-assets manifest and the on-disk layout.
		if cfg.Store != nil {
			cfg.Store.Add(mapURL, "application/json", "sourcemap", 200, mapBytes)
		}

		sources := parseSourceMap(mapBytes)
		for _, s := range sources {
			if len(s.Content) == 0 {
				continue
			}
			key := a.URL + "|" + s.SourcePath
			if _, dup := seenSrc[key]; dup {
				continue
			}
			seenSrc[key] = struct{}{}
			s.OriginURL = a.URL
			s.MapURL = mapURL
			// Persist each recovered original source so a reviewer
			// can open the exact file a finding points at, rather
			// than re-running the scan and re-fetching the map.
			if cfg.Store != nil {
				manifestURL := a.URL + " \u2190 " + s.SourcePath
				asset := cfg.Store.AddWithExt(
					manifestURL,
					"text/plain",
					"sourcemap-src",
					sourcePathExt(s.SourcePath),
					200,
					s.Content,
				)
				s.SavedPath = asset.SavedPath
			}
			out = append(out, s)
		}
	}
	return out
}

// resolveMapURL turns a possibly-relative `//# sourceMappingURL=foo.js.map`
// reference into an absolute URL relative to the JS asset that carried it.
func resolveMapURL(jsURL, ref string) string {
	base, err := url.Parse(jsURL)
	if err != nil {
		return ""
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	if rel.IsAbs() {
		return rel.String()
	}
	return base.ResolveReference(rel).String()
}

// fetchMap issues a GET against mapURL using the configured UA/headers and
// returns the body. Caps read at MaxMapBytes to protect memory.
func fetchMap(ctx context.Context, client *http.Client, mapURL string, cfg HarvestConfig) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mapURL, nil)
	if err != nil {
		return nil, err
	}
	if cfg.UserAgent != "" {
		req.Header.Set("User-Agent", cfg.UserAgent)
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxMapBytes))
	if err != nil {
		return nil, err
	}
	return body, nil
}

// sourceMap is the relevant subset of the V3 source-map spec. Only fields
// vibescan consumes are defined; everything else is ignored.
type sourceMap struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
	SourceRoot     string   `json:"sourceRoot"`
}

// parseSourceMap decodes `mapBytes` and pairs each sources[i] with its
// sourcesContent[i] entry, skipping empties. Returns a slice suitable for
// the scanner (Content is the recovered original source text).
func parseSourceMap(mapBytes []byte) []SourceMapSource {
	// Strip the `)]}'` XSSI prefix webpack and some toolchains prepend.
	mapBytes = bytes.TrimSpace(mapBytes)
	mapBytes = bytes.TrimPrefix(mapBytes, []byte(")]}',"))
	mapBytes = bytes.TrimPrefix(mapBytes, []byte(")]}'"))
	mapBytes = bytes.TrimSpace(mapBytes)

	var sm sourceMap
	if err := json.Unmarshal(mapBytes, &sm); err != nil {
		return nil
	}
	n := len(sm.Sources)
	if n == 0 {
		return nil
	}
	out := make([]SourceMapSource, 0, n)
	for i, src := range sm.Sources {
		var content string
		if i < len(sm.SourcesContent) {
			content = sm.SourcesContent[i]
		}
		if content == "" {
			continue
		}
		display := src
		if sm.SourceRoot != "" {
			display = sm.SourceRoot + src
		}
		out = append(out, SourceMapSource{
			SourcePath: display,
			Content:    []byte(content),
		})
	}
	return out
}

// sourcePathExt returns the file extension for a sources[] entry. We keep
// the original extension so recovered TypeScript/Vue/Svelte files are
// readable as-is in the output directory (and so a reviewer running
// `rg sk-proj- assets/sourcemap-sources/` sees a useful set of files).
func sourcePathExt(p string) string {
	// Strip webpack:/// and similar prefixes for extension analysis.
	if i := strings.LastIndex(p, "://"); i > 0 {
		p = p[i+3:]
	}
	if q := strings.IndexAny(p, "?#"); q >= 0 {
		p = p[:q]
	}
	if i := strings.LastIndex(p, "."); i > 0 && i > strings.LastIndex(p, "/") {
		ext := p[i:]
		if len(ext) > 8 {
			return ".txt"
		}
		return strings.ToLower(ext)
	}
	return ".txt"
}
