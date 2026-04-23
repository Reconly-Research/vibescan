package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

	"vibescan/internal/model"
)

// Paths records the concrete on-disk locations of the artifacts produced for
// a single scan run.
type Paths struct {
	Report  string
	Summary string
	PDF     string
}

type summaryDoc struct {
	Metadata      model.ReportMetadata `json:"metadata"`
	Stats         model.Stats          `json:"stats"`
	TopFindings   []model.Finding      `json:"top_findings"`
	ProvidersSeen []string             `json:"providers_seen,omitempty"`
	VisitedPages  int                  `json:"visited_pages,omitempty"`
	AssetsCount   int                  `json:"assets_count,omitempty"`
}

// WriteJSON produces both report.json (the full document) and summary.json (a
// compact view with only the top-severity findings). Findings are returned
// sorted from most-severe to least-severe.
func WriteJSON(baseDir string, report model.Report) (Paths, error) {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return Paths{}, err
	}

	sorted := make([]model.Finding, len(report.Findings))
	copy(sorted, report.Findings)
	sort.Slice(sorted, func(i, j int) bool {
		return severityOrder(sorted[i].Severity) < severityOrder(sorted[j].Severity)
	})
	report.Findings = sorted

	reportPath := filepath.Join(baseDir, "report.json")
	summaryPath := filepath.Join(baseDir, "summary.json")

	if err := writeJSON(reportPath, report); err != nil {
		return Paths{}, err
	}
	if err := writeJSON(summaryPath, summaryFrom(report)); err != nil {
		return Paths{}, err
	}
	return Paths{Report: reportPath, Summary: summaryPath}, nil
}

func summaryFrom(r model.Report) summaryDoc {
	const maxTop = 25
	top := r.Findings
	if len(top) > maxTop {
		top = top[:maxTop]
	}
	return summaryDoc{
		Metadata:      r.Metadata,
		Stats:         r.Stats,
		TopFindings:   top,
		ProvidersSeen: r.ProvidersSeen,
		VisitedPages:  len(r.VisitedPages),
		AssetsCount:   len(r.CapturedAssets),
	}
}

func severityOrder(s model.Severity) int {
	switch s {
	case model.SeverityCritical:
		return 0
	case model.SeverityHigh:
		return 1
	case model.SeverityMedium:
		return 2
	case model.SeverityLow:
		return 3
	case model.SeverityInfo:
		return 4
	}
	return 5
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
