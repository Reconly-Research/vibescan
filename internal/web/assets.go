package web

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"vibescan/internal/model"
	"vibescan/internal/util"
)

// AssetStore persists captured HTTP responses (HTML, JS, XHR/fetch bodies)
// under <baseDir>/assets/<kind>/<NNN>_<sha1>.<ext> and records one JSONL
// manifest row per capture. It is safe for concurrent use.
type AssetStore struct {
	baseDir    string
	keepAssets bool

	mu       sync.Mutex
	items    []model.CapturedAsset
	seen     map[string]int // sha1 -> index in items (body-dedup)
	counters map[string]int // per-kind monotonic counter
	manifest *os.File
	enc      *json.Encoder
}

// NewAssetStore prepares the asset directories under baseDir and opens a
// manifest file for append. When keepAssets is false the bytes are not
// persisted; metadata still goes into the in-memory list so the report can
// report visited URLs.
func NewAssetStore(baseDir string, keepAssets bool) (*AssetStore, error) {
	s := &AssetStore{
		baseDir:    baseDir,
		keepAssets: keepAssets,
		seen:       make(map[string]int),
		counters:   make(map[string]int),
	}
	if keepAssets {
		for _, sub := range []string{
			"assets/js",
			"assets/html",
			"assets/xhr",
			"assets/sourcemaps",
			"assets/sourcemap-sources",
		} {
			if err := os.MkdirAll(filepath.Join(baseDir, sub), 0o755); err != nil {
				return nil, fmt.Errorf("create %s: %w", sub, err)
			}
		}
		mf := filepath.Join(baseDir, "assets", "manifest.jsonl")
		f, err := os.Create(mf)
		if err != nil {
			return nil, fmt.Errorf("open manifest: %w", err)
		}
		s.manifest = f
		s.enc = json.NewEncoder(f)
	}
	return s, nil
}

// AddWithExt is the general form of Add: when extOverride is non-empty it
// is used as the saved-file extension verbatim (so recovered source-map
// originals can keep their ".ts"/".tsx"/".vue" extension instead of
// collapsing to the content-type heuristic). Passing extOverride="" is
// equivalent to calling Add.
func (s *AssetStore) AddWithExt(url, contentType, kind, extOverride string, status int, body []byte) model.CapturedAsset {
	return s.addInternal(url, contentType, kind, extOverride, status, nil, body)
}

// AddWithMeta is like Add but also records the response headers alongside
// the asset. Used by the crawler for the main document response so that
// the header evaluator (missing CSP / HSTS / X-Frame-Options / ...) has
// the raw headers available after the crawl completes.
func (s *AssetStore) AddWithMeta(url, contentType, kind string, status int, headers map[string]string, body []byte) model.CapturedAsset {
	return s.addInternal(url, contentType, kind, "", status, headers, body)
}

// Add persists one captured response and records it in the manifest.
// `kind` is one of "js", "html", "xhr", "inline". `body` may be empty for
// intercepts we couldn't read (e.g. no-content responses).
func (s *AssetStore) Add(url, contentType, kind string, status int, body []byte) model.CapturedAsset {
	return s.addInternal(url, contentType, kind, "", status, nil, body)
}

func (s *AssetStore) addInternal(url, contentType, kind, extOverride string, status int, headers map[string]string, body []byte) model.CapturedAsset {
	hash := ""
	if len(body) > 0 {
		hash = util.SHA1Hex(body)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if hash != "" {
		if idx, ok := s.seen[hash]; ok {
			// Already captured identical bytes; just add a manifest pointer.
			a := s.items[idx]
			a.URL = url
			s.writeManifestLocked(a)
			return s.items[idx]
		}
	}

	s.counters[kind]++
	n := s.counters[kind]

	asset := model.CapturedAsset{
		URL:         url,
		Status:      status,
		ContentType: contentType,
		Kind:        kind,
		Size:        len(body),
		SHA1:        hash,
		Headers:     headers,
	}

	if s.keepAssets && len(body) > 0 {
		ext := extOverride
		if ext == "" {
			ext = extForKind(kind, contentType)
		}
		name := fmt.Sprintf("%03d_%s%s", n, shortHash(hash), ext)
		rel := filepath.Join("assets", kindDir(kind), name)
		abs := filepath.Join(s.baseDir, rel)
		if err := os.WriteFile(abs, body, 0o644); err == nil {
			asset.SavedPath = rel
		}
	}

	s.items = append(s.items, asset)
	if hash != "" {
		s.seen[hash] = len(s.items) - 1
	}
	s.writeManifestLocked(asset)
	return asset
}

func (s *AssetStore) writeManifestLocked(a model.CapturedAsset) {
	if s.enc == nil {
		return
	}
	_ = s.enc.Encode(a)
}

// Items returns a snapshot of captured assets in insertion order.
func (s *AssetStore) Items() []model.CapturedAsset {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.CapturedAsset, len(s.items))
	copy(out, s.items)
	return out
}

// Close flushes/closes the manifest file handle.
func (s *AssetStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.manifest == nil {
		return nil
	}
	err := s.manifest.Close()
	s.manifest = nil
	s.enc = nil
	return err
}

func kindDir(kind string) string {
	switch kind {
	case "js", "inline":
		return "js"
	case "html":
		return "html"
	case "sourcemap":
		return "sourcemaps"
	case "sourcemap-src":
		return "sourcemap-sources"
	default:
		return "xhr"
	}
}

func extForKind(kind, contentType string) string {
	switch kind {
	case "js", "inline":
		return ".js"
	case "html":
		return ".html"
	case "sourcemap":
		return ".map"
	case "sourcemap-src":
		// Original sources recovered from a map almost always have a
		// meaningful extension in the path (.ts/.tsx/.vue/.svelte/...);
		// if not, fall through to content-type heuristics. The actual
		// path-derived extension is applied by the caller which has the
		// original sources[] entry available.
	}
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "json"):
		return ".json"
	case strings.Contains(ct, "xml"):
		return ".xml"
	case strings.Contains(ct, "text/"):
		return ".txt"
	}
	return ".bin"
}

func shortHash(h string) string {
	if len(h) >= 12 {
		return h[:12]
	}
	return h
}
