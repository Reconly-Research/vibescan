package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"vibescan/internal/git"
	"vibescan/internal/logging"
	"vibescan/internal/model"
	"vibescan/internal/report"
	"vibescan/internal/rules"
	"vibescan/internal/scan"
	"vibescan/internal/ui"
	"vibescan/internal/util"
)

// RunGit drives scan-git end-to-end: prepare the working tree (local dir or
// shallow clone), walk files, run rule catalogs, and write JSON + PDF.
func RunGit(cfg model.Config, logger *logging.Logger) (model.Result, report.Paths, error) {
	useTea := term.IsTerminal(int(os.Stdout.Fd()))
	progress := ui.NewProgress(useTea)
	defer progress.Done()

	targetLabel := util.SanitizeGitTarget(cfg.Target)
	if targetLabel == "" || targetLabel == "unknown" {
		return model.Result{}, report.Paths{}, fmt.Errorf("invalid -target: %s", cfg.Target)
	}
	baseDir := filepath.Join(cfg.OutRoot, targetLabel)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return model.Result{}, report.Paths{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	started := time.Now()
	logger.Info("git scan started", fmt.Sprintf("target=%s out=%s", cfg.Target, baseDir))

	progress.Update("Preparing working tree", "resolving local path or cloning")
	prepared, err := git.Prepare(ctx, cfg.Target, !cfg.ScanHistory)
	if err != nil {
		return model.Result{}, report.Paths{}, err
	}
	if prepared.Cleanup != nil {
		defer prepared.Cleanup()
	}
	if prepared.IsClone {
		logger.Info("cloned target", fmt.Sprintf("path=%s", prepared.Root))
	} else {
		logger.Info("scanning local path", fmt.Sprintf("path=%s", prepared.Root))
	}

	progress.Update("Walking repository files", fmt.Sprintf("root=%s", prepared.Root))
	scanner := scan.NewScanner(cfg.MaskSecrets)
	var findings []model.Finding
	var bytesScanned int64
	filesScanned := 0

	walkErr := git.Walk(ctx, git.WalkConfig{
		Root:        prepared.Root,
		MaxFileSize: cfg.MaxFileSize,
	}, func(f git.File) error {
		filesScanned++
		if filesScanned%500 == 0 {
			progress.Update("Walking repository files", fmt.Sprintf("scanned %d files", filesScanned))
		}
		t := scan.Target{
			Source:   f.Path,
			FilePath: f.Path,
			Body:     f.Body,
		}
		findings = scanner.ScanTarget(t, findings)
		bytesScanned += int64(len(f.Body))
		return nil
	})
	if walkErr != nil && walkErr != context.Canceled {
		logger.Warn("walk partially failed", walkErr.Error())
	}

	// .gitignore audit — independent of walk; reads the root file
	// directly so we catch both "file missing entirely" and "file
	// present but missing canonical entries".
	{
		gi := filepath.Join(prepared.Root, ".gitignore")
		body, err := os.ReadFile(gi)
		exists := err == nil
		res := rules.AuditGitignore(body, exists)
		if f, ok := scan.BuildGitignoreFinding(".gitignore", res); ok {
			findings = append(findings, f)
		}
	}

	if cfg.ScanHistory {
		progress.Update("Scanning git history", "git log -p -S <prefix>")
		histFindings, err := git.ScanHistory(ctx, prepared.Root, cfg.MaskSecrets)
		if err != nil {
			logger.Warn("history scan failed", err.Error())
		} else {
			findings = append(findings, histFindings...)
		}
	}

	findings = scan.MergeDuplicateFindings(findings)
	logger.Info("scan complete", fmt.Sprintf("files=%d findings=%d", filesScanned, len(findings)))

	stats := scan.CountBySeverity(findings)
	stats.FilesScanned = filesScanned
	stats.BytesScanned = bytesScanned

	meta := model.ReportMetadata{
		Tool:         "vibescan",
		Version:      model.Version,
		Mode:         model.ModeGit,
		Target:       cfg.Target,
		ScannedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Elapsed:      time.Since(started).String(),
		OutDir:       baseDir,
	}
	rep := model.Report{
		Metadata:      meta,
		Stats:         stats,
		Findings:      findings,
		ProvidersSeen: scan.ProvidersSeen(findings),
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
