package web

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

// BrowserConfig controls headless Chrome launch for a scan-web session.
type BrowserConfig struct {
	ChromePath string
	UserAgent  string
	Headers    map[string]string
	Timeout    time.Duration
}

// Browser wraps a single chromedp allocator so every page visited in a scan
// reuses the same Chrome instance. Call Close when done.
type Browser struct {
	cfg         BrowserConfig
	allocCtx    context.Context
	allocCancel context.CancelFunc
}

// NewBrowser launches a headless Chrome allocator. If no binary can be found,
// it returns an error so the caller can surface a friendly message instead of
// crashing inside chromedp.
func NewBrowser(cfg BrowserConfig) (*Browser, error) {
	if cfg.ChromePath == "" {
		cfg.ChromePath = locateChrome()
	}
	if cfg.ChromePath == "" {
		return nil, errors.New("no Chrome/Chromium binary found; install Google Chrome or pass -chrome <path>")
	}
	if _, err := os.Stat(cfg.ChromePath); err != nil {
		return nil, fmt.Errorf("chrome binary %q not found: %w", cfg.ChromePath, err)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(cfg.ChromePath),
		chromedp.Flag("headless", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("mute-audio", true),
	)
	if strings.TrimSpace(cfg.UserAgent) != "" {
		opts = append(opts, chromedp.UserAgent(cfg.UserAgent))
	}

	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	return &Browser{
		cfg:         cfg,
		allocCtx:    allocCtx,
		allocCancel: cancel,
	}, nil
}

func (b *Browser) Close() {
	if b.allocCancel != nil {
		b.allocCancel()
	}
}

// AllocCtx exposes the underlying chromedp allocator context so the crawler
// can spawn fresh tab contexts per page without leaking listeners between
// pages.
func (b *Browser) AllocCtx() context.Context { return b.allocCtx }

// HeaderMap returns the configured extra headers (may be nil).
func (b *Browser) HeaderMap() map[string]string { return b.cfg.Headers }

// locateChrome walks the usual install locations looking for a
// headless-capable Chrome/Chromium binary.
func locateChrome() string {
	if v := strings.TrimSpace(os.Getenv("CHROME_PATH")); v != "" {
		if _, err := os.Stat(v); err == nil {
			return v
		}
	}
	candidates := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		"/usr/bin/google-chrome",
		"/usr/bin/google-chrome-stable",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/snap/bin/chromium",
		"C:/Program Files/Google/Chrome/Application/chrome.exe",
		"C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
