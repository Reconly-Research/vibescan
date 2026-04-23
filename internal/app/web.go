package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"vibescan/internal/logging"
	"vibescan/internal/model"
	"vibescan/internal/report"
	"vibescan/internal/scan"
	"vibescan/internal/ui"
	"vibescan/internal/util"
	"vibescan/internal/web"
)

// RunWeb drives scan-web end-to-end: launch Chrome, crawl same-origin pages,
// scan captured assets for AI keys and endpoints, write JSON + PDF.
func RunWeb(cfg model.Config, logger *logging.Logger) (model.Result, report.Paths, error) {
	useTea := term.IsTerminal(int(os.Stdout.Fd()))
	progress := ui.NewProgress(useTea)
	defer progress.Done()

	target := util.SanitizeWebTarget(cfg.Target)
	if target == "" || target == "unknown" {
		return model.Result{}, report.Paths{}, fmt.Errorf("invalid -url: %s", cfg.Target)
	}
	baseDir := filepath.Join(cfg.OutRoot, target)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return model.Result{}, report.Paths{}, err
	}

	globalTimeout := cfg.Timeout * time.Duration(cfg.MaxPages)
	if globalTimeout < 2*time.Minute {
		globalTimeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), globalTimeout)
	defer cancel()

	started := time.Now()
	logger.Info("web scan started", fmt.Sprintf("url=%s out=%s max-pages=%d depth=%d", cfg.Target, baseDir, cfg.MaxPages, cfg.MaxDepth))

	progress.Update("Launching headless Chrome", fmt.Sprintf("chrome=%s", cfg.ChromePath))
	browser, err := web.NewBrowser(web.BrowserConfig{
		ChromePath: cfg.ChromePath,
		UserAgent:  cfg.UserAgent,
		Headers:    cfg.Headers,
		Timeout:    cfg.Timeout,
	})
	if err != nil {
		return model.Result{}, report.Paths{}, err
	}
	defer browser.Close()

	assets, err := web.NewAssetStore(baseDir, cfg.KeepAssets)
	if err != nil {
		return model.Result{}, report.Paths{}, err
	}
	defer assets.Close()

	progress.Update("Crawling", fmt.Sprintf("entry=%s", cfg.Target))
	crawlRes, err := web.Crawl(ctx, browser, web.CrawlConfig{
		EntryURL:   cfg.Target,
		MaxPages:   cfg.MaxPages,
		MaxDepth:   cfg.MaxDepth,
		SameOrigin: cfg.SameOrigin,
		PageWait:   cfg.PageWait,
		Timeout:    cfg.Timeout,
	}, assets, logger, progress.Update)
	if err != nil {
		return model.Result{}, report.Paths{}, fmt.Errorf("crawl: %w", err)
	}

	progress.Update("Scanning captured assets", fmt.Sprintf("assets=%d", len(assets.Items())))
	scanner := scan.NewScanner(cfg.MaskSecrets)
	var findings []model.Finding

	capturedItems := assets.Items()
	for _, a := range capturedItems {
		var body []byte
		if a.SavedPath != "" {
			if b, err := os.ReadFile(filepath.Join(baseDir, a.SavedPath)); err == nil {
				body = b
			}
		}
		t := scan.Target{
			Source:      a.URL,
			URL:         a.URL,
			Body:        body,
			ContentType: a.ContentType,
		}
		findings = scanner.ScanTarget(t, findings)
	}
	// Also scan every visited page URL (endpoint-on-URL check catches
	// provider hosts that didn't return a body we captured).
	for _, u := range crawlRes.Visited {
		findings = scanner.ScanTarget(scan.Target{Source: u, URL: u}, findings)
	}

	// Source-map harvest: if any captured JS chunk references a .map,
	// fetch it and scan every original source embedded in sourcesContent.
	// Each recovered source is marked ClientHint=true so client-exfil
	// rules run against it (by definition it was shipped in a browser
	// bundle, regardless of whether the bundler stripped 'use client').
	progress.Update("Harvesting source maps", fmt.Sprintf("from=%d js assets", jsAssetCount(capturedItems)))
	smEntries := web.HarvestSourceMaps(ctx, capturedItems, baseDir, web.HarvestConfig{
		Headers:   cfg.Headers,
		UserAgent: cfg.UserAgent,
		Timeout:   cfg.Timeout,
		BaseDir:   baseDir,
		Store:     assets,
	}, logger, progress.Update)
	for _, sm := range smEntries {
		// Prefer the on-disk path (when -keep-assets is on) so a
		// reviewer can open the exact recovered file that a finding
		// points at. Fall back to the "<origin-url> ← <source-path>"
		// composite when nothing was persisted.
		source := sm.SavedPath
		if source == "" {
			source = sm.OriginURL + " \u2190 " + sm.SourcePath
		}
		findings = scanner.ScanTarget(scan.Target{
			Source:     source,
			URL:        sm.OriginURL,
			Body:       sm.Content,
			FilePath:   sm.SourcePath,
			ClientHint: true,
		}, findings)
	}
	if len(smEntries) > 0 {
		logger.Info("sourcemap harvest", fmt.Sprintf("original-sources=%d", len(smEntries)))
	}

	// Re-read captured assets after the sourcemap harvest so the report
	// reflects both the raw .map files and the recovered originals.
	capturedItems = assets.Items()

	// Tier 3b: evaluate response headers on the main-document capture.
	progress.Update("Evaluating security headers", "CSP / HSTS / X-Frame-Options / X-Content-Type-Options")
	headerFindings := web.EvaluateSecurityHeaders(cfg.Target, capturedItems)
	if len(headerFindings) > 0 {
		logger.Info("security header evaluation", fmt.Sprintf("findings=%d", len(headerFindings)))
		findings = append(findings, headerFindings...)
	}

	// Tier 4 (lite): active probes. Off via -no-probe when the caller
	// doesn't want synthetic traffic sent to the target.
	if cfg.ActiveProbes {
		progress.Update("Running active probes", "middleware bypass + auth replay + rate limit")
		probeFindings := web.RunProbes(ctx, cfg.Target, capturedItems, web.ProbeConfig{
			Enabled:   true,
			UserAgent: cfg.UserAgent,
			Headers:   cfg.Headers,
			Timeout:   cfg.Timeout,
		}, logger, progress.Update)
		if len(probeFindings) > 0 {
			logger.Info("active probes", fmt.Sprintf("findings=%d", len(probeFindings)))
			findings = append(findings, probeFindings...)
		}
	}

	findings = scan.MergeDuplicateFindings(findings)
	logger.Info("scan complete", fmt.Sprintf("findings=%d", len(findings)))

	jsFiles := 0
	for _, a := range capturedItems {
		if a.Kind == "js" || a.Kind == "inline" {
			jsFiles++
		}
	}

	stats := scan.CountBySeverity(findings)
	stats.PagesVisited = len(crawlRes.Visited)
	stats.AssetsCaptured = len(capturedItems)
	stats.JSFilesCaptured = jsFiles

	meta := model.ReportMetadata{
		Tool:         "vibescan",
		Version:      model.Version,
		Mode:         model.ModeWeb,
		Target:       cfg.Target,
		ScannedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Elapsed:      time.Since(started).String(),
		OutDir:       baseDir,
	}
	rep := model.Report{
		Metadata:       meta,
		Stats:          stats,
		Findings:       findings,
		VisitedPages:   crawlRes.Visited,
		CapturedAssets: capturedItems,
		ProvidersSeen:  scan.ProvidersSeen(findings),
	}

	progress.Update("Writing JSON", "report.json + summary.json")
	paths, err := report.WriteJSON(baseDir, rep)
	if err != nil {
		return model.Result{}, report.Paths{}, fmt.Errorf("write json: %w", err)
	}

	progress.Update("Generating PDF", "vibescan-report.pdf")
	pdfPath, err := report.WritePDF(rep, baseDir)
	if err != nil {
		return model.Result{}, report.Paths{}, fmt.Errorf("write pdf: %w", err)
	}
	paths.PDF = pdfPath

	progress.Update("Completed", fmt.Sprintf("Output saved to %s", baseDir))

	return model.Result{
		BaseDir:  baseDir,
		Metadata: meta,
		Stats:    stats,
		Elapsed:  time.Since(started),
	}, paths, nil
}

// jsAssetCount reports how many captured assets look like JavaScript; used
// for progress-line metadata when kicking off the source-map harvester.
func jsAssetCount(items []model.CapturedAsset) int {
	n := 0
	for _, a := range items {
		if a.Kind == "js" || a.Kind == "inline" {
			n++
		}
	}
	return n
}
