package report

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-pdf/fpdf"

	"vibescan/internal/model"
	"vibescan/internal/remediate"
)

const (
	pdfMargin         = 12.0
	maxFindingRows    = 25
	maxTakeoverCards  = 15
	maxRemediationTxt = 6
)

// WritePDF renders the vibescan-report.pdf using fpdf. Layout:
//  1. Dark header banner with tool name, mode, target, timestamp.
//  2. Five KPI cards: Critical/High/Medium/Low + "scanned" (pages or files).
//  3. Executive Summary — auto-composed paragraph citing worst findings.
//  4. Findings Table — first maxFindingRows findings, colored by severity.
//  5. Critical / High finding detail cards with evidence, source, context.
//  6. Remediation — grouped advice per finding type/provider.
func WritePDF(report model.Report, outDir string) (string, error) {
	out := filepath.Join(outDir, "vibescan-report.pdf")
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(pdfMargin, pdfMargin, pdfMargin)
	pdf.SetAutoPageBreak(true, pdfMargin)
	reportFontFamily = configureReportFont(pdf)
	pdf.AddPage()

	drawReportHeader(pdf, report.Metadata.Mode, report.Metadata.Target, report.Metadata.ScannedAtUTC)
	drawKPIs(pdf, report)
	drawExecutiveSummary(pdf, report)
	drawFindingsTable(pdf, report)
	drawTopFindingCards(pdf, report)
	drawRemediation(pdf, report)

	if err := pdf.OutputFileAndClose(out); err != nil {
		return "", err
	}
	return out, nil
}

func drawKPIs(pdf *fpdf.Fpdf, r model.Report) {
	// A4 usable width (186mm with default 12mm margins) divided into 5
	// cards with a 1mm gutter: 5 × 36.5 + 4 × 1 = 186.5. We use 36mm
	// cards + 1.5mm gutter so the row sits comfortably inside the page.
	y := 36.0
	const (
		cardW = 36.0
		gap   = 1.5
		x0    = pdfMargin
	)
	col := func(i int) float64 { return x0 + float64(i)*(cardW+gap) }

	drawCard(pdf, col(0), y, "CRITICAL", strconv.Itoa(r.Stats.Critical), "sev", colorRed600, cardW)
	drawCard(pdf, col(1), y, "HIGH", strconv.Itoa(r.Stats.High), "sev", colorOrange600, cardW)
	drawCard(pdf, col(2), y, "MEDIUM", strconv.Itoa(r.Stats.Medium), "sev", colorAmber600, cardW)
	drawCard(pdf, col(3), y, "LOW", strconv.Itoa(r.Stats.Low), "sev", colorBlue600, cardW)

	scanned, label := "0", "scanned"
	switch r.Metadata.Mode {
	case model.ModeWeb:
		scanned = strconv.Itoa(r.Stats.PagesVisited)
		label = "pages visited"
	case model.ModeGit:
		scanned = strconv.Itoa(r.Stats.FilesScanned)
		label = "files scanned"
	}
	drawCard(pdf, col(4), y, "SCOPE", scanned, label, colorSlate900, cardW)
	pdf.SetY(y + 28)
}

func drawExecutiveSummary(pdf *fpdf.Fpdf, r model.Report) {
	section(pdf, "Executive Summary")
	pdf.SetFont(reportFontFamily, "", 10)

	worstProviders := topProviders(r.Findings, 5)
	providerTxt := "no providers detected"
	if len(worstProviders) > 0 {
		providerTxt = strings.Join(worstProviders, ", ")
	}

	var summary string
	switch r.Metadata.Mode {
	case model.ModeWeb:
		summary = fmt.Sprintf(
			"Vibescan crawled %s, visiting %d page(s) and capturing %d network asset(s). The scan detected %d critical, %d high, %d medium, and %d low severity finding(s). Detected providers: %s. A critical finding means a fully-formed API key with a vendor-specific prefix was recovered from the client bundle or a network response; rotate those credentials immediately before following any other remediation step.",
			pdfText(r.Metadata.Target),
			r.Stats.PagesVisited,
			r.Stats.AssetsCaptured,
			r.Stats.Critical, r.Stats.High, r.Stats.Medium, r.Stats.Low,
			providerTxt,
		)
	case model.ModeGit:
		summary = fmt.Sprintf(
			"Vibescan walked the repository at %s, scanning %d file(s) (%s). The scan detected %d critical, %d high, %d medium, and %d low severity finding(s). Detected providers: %s. Any key flagged here should be treated as compromised; rotation at the provider console is step one, scrubbing git history is step two.",
			pdfText(r.Metadata.Target),
			r.Stats.FilesScanned,
			humanBytes(r.Stats.BytesScanned),
			r.Stats.Critical, r.Stats.High, r.Stats.Medium, r.Stats.Low,
			providerTxt,
		)
	}
	pdf.MultiCell(0, 5, pdfText(summary), "", "L", false)
	pdf.Ln(2)
}

func drawFindingsTable(pdf *fpdf.Fpdf, r model.Report) {
	section(pdf, fmt.Sprintf("Findings (Top %d)", maxFindingRows))

	if len(r.Findings) == 0 {
		pdf.SetFont(reportFontFamily, "", 9)
		setText(pdf, colorSlate500)
		pdf.MultiCell(0, 5, "No findings. This target exposed no AI keys, no AI-provider endpoints, and no sensitive AI-tooling files that vibescan recognizes.", "", "L", false)
		setText(pdf, colorSlate900)
		pdf.Ln(2)
		return
	}

	wSev := 22.0
	wType := 30.0
	wProv := 24.0
	wRule := 56.0
	wSrc := 54.0

	pdf.SetFont(reportFontFamily, "B", 9)
	setFill(pdf, colorSlate900)
	setDraw(pdf, colorSlate300)
	setText(pdf, colorWhite)
	pdf.CellFormat(wSev, 7, "SEVERITY", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wType, 7, "TYPE", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wProv, 7, "PROVIDER", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wRule, 7, "RULE", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wSrc, 7, "SOURCE", "1", 1, "L", true, 0, "")

	pdf.SetFont(reportFontFamily, "", 8)
	rows := r.Findings
	if len(rows) > maxFindingRows {
		rows = rows[:maxFindingRows]
	}
	for i, f := range rows {
		fill := severityFill(f.Severity)
		if f.Severity == model.SeverityCritical {
			fill = colorRed100
		} else if i%2 == 0 {
			fill = colorSlate50
		} else {
			fill = colorWhite
		}
		setFill(pdf, fill)
		setDraw(pdf, colorSlate300)

		setText(pdf, severityColor(f.Severity))
		pdf.SetFont(reportFontFamily, "B", 8)
		pdf.CellFormat(wSev, 6, strings.ToUpper(string(f.Severity)), "1", 0, "L", true, 0, "")

		setText(pdf, colorSlate900)
		pdf.SetFont(reportFontFamily, "", 8)
		pdf.CellFormat(wType, 6, fitText(pdf, string(f.Type), wType-2), "1", 0, "L", true, 0, "")
		pdf.CellFormat(wProv, 6, fitText(pdf, dashIfEmpty(f.Provider), wProv-2), "1", 0, "L", true, 0, "")
		pdf.CellFormat(wRule, 6, fitText(pdf, f.RuleName, wRule-2), "1", 0, "L", true, 0, "")
		srcCell := f.Source
		if n := len(f.Sources); n > 1 {
			srcCell = fmt.Sprintf("%s (+%d more)", f.Source, n-1)
		}
		pdf.CellFormat(wSrc, 6, fitText(pdf, srcCell, wSrc-2), "1", 1, "L", true, 0, "")
	}
	if len(r.Findings) > maxFindingRows {
		pdf.SetFont(reportFontFamily, "I", 8)
		setText(pdf, colorSlate500)
		pdf.MultiCell(0, 4.5, fmt.Sprintf("Showing %d of %d findings. See report.json for the full list.", maxFindingRows, len(r.Findings)), "", "L", false)
		setText(pdf, colorSlate900)
	}
	pdf.Ln(2)
}

func drawTopFindingCards(pdf *fpdf.Fpdf, r model.Report) {
	critical := []model.Finding{}
	high := []model.Finding{}
	for _, f := range r.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			critical = append(critical, f)
		case model.SeverityHigh:
			high = append(high, f)
		}
	}
	if len(critical) == 0 && len(high) == 0 {
		return
	}

	if pdf.GetY() > 240 {
		pdf.AddPage()
	}
	section(pdf, "Critical & High-Severity Details")

	x := pdfMargin
	w := 210.0 - 2*pdfMargin
	keyW := 32.0
	valW := w - keyW

	drawn := 0
	for _, f := range critical {
		if drawn >= maxTakeoverCards {
			break
		}
		drawFindingCard(pdf, drawn+1, x, w, keyW, valW, f)
		drawn++
	}
	for _, f := range high {
		if drawn >= maxTakeoverCards {
			break
		}
		drawFindingCard(pdf, drawn+1, x, w, keyW, valW, f)
		drawn++
	}
	remaining := (len(critical) + len(high)) - drawn
	if remaining > 0 {
		pdf.SetFont(reportFontFamily, "I", 8)
		setText(pdf, colorSlate500)
		pdf.MultiCell(0, 4.5, fmt.Sprintf("Showing %d of %d critical/high findings.", drawn, drawn+remaining), "", "L", false)
		setText(pdf, colorSlate900)
	}
	pdf.Ln(2)
}

func drawFindingCard(pdf *fpdf.Fpdf, idx int, x, w, keyW, valW float64, f model.Finding) {
	if pdf.GetY()+36 > 285 {
		pdf.AddPage()
	}
	banner := fmt.Sprintf(" %s #%d   %s", strings.ToUpper(string(f.Severity)), idx, f.RuleName)
	drawBanner(pdf, x, w, banner, severityColor(f.Severity), colorWhite)
	drawKVRow(pdf, x, keyW, valW, "Provider", dashIfEmpty(f.Provider), colorSlate900, true)
	drawKVRow(pdf, x, keyW, valW, "Type", string(f.Type), nil, false)
	// The first source always renders on the "Source" row. When the same
	// key/evidence appeared in multiple files, we render the full list on
	// a follow-up "Sources (N)" row so reviewers can see every location.
	drawKVRow(pdf, x, keyW, valW, "Source", f.Source, nil, false)
	if len(f.Sources) > 1 {
		label := fmt.Sprintf("Sources (%d)", len(f.Sources))
		drawKVRow(pdf, x, keyW, valW, label, strings.Join(f.Sources, ", "), colorSlate700, false)
	}
	drawKVRow(pdf, x, keyW, valW, "Evidence", f.Evidence, severityColor(f.Severity), true)
	if strings.TrimSpace(f.Location) != "" {
		drawKVRow(pdf, x, keyW, valW, "Location", f.Location, nil, false)
	}
	if strings.TrimSpace(f.Context) != "" {
		drawKVRow(pdf, x, keyW, valW, "Context", f.Context, colorSlate700, false)
	}
	pdf.Ln(3)
}

func drawRemediation(pdf *fpdf.Fpdf, r model.Report) {
	advice := remediate.ForFindings(r.Findings)
	if len(advice) == 0 {
		return
	}

	if pdf.GetY() > 240 {
		pdf.AddPage()
	}
	section(pdf, "Remediation")

	for _, a := range advice {
		drawRemediationCallout(pdf, a)
	}
}

// drawRemediationCallout renders one Advice as a note-style callout:
//
//	┌──┬────────────────────────────────────────────────────────────────┐
//	│▌ │ [NOTE]  Google API key (AIzaSy*): restrict or rotate            │
//	│▌ │  * AIzaSy keys are used for Maps, YouTube, and Gemini ...       │
//	│▌ │  * Restrict the key by HTTP referrer / IP / API ...             │
//	└──┴────────────────────────────────────────────────────────────────┘
//
// The left colored bar keys off Advice.Kind: red for action blocks
// (rotate/revoke right now), amber for note blocks (conditional advice
// like the Google AIzaSy* disambiguation).
func drawRemediationCallout(pdf *fpdf.Fpdf, a remediate.Advice) {
	const (
		padX       = 3.0
		padY       = 2.5
		barW       = 1.8
		titleLineH = 6.0
		bodyLineH  = 5.0
		gapBefore  = 3.0
	)

	kindLabel := "ACTION"
	accent := colorRed600
	tint := colorRed100
	if a.Kind == remediate.KindNote {
		kindLabel = "NOTE"
		accent = colorAmber600
		tint = colorAmber100
	}

	x := pdfMargin
	w := 210.0 - 2*pdfMargin
	innerX := x + barW + padX
	innerW := w - barW - 2*padX

	steps := a.Steps
	if len(steps) > maxRemediationTxt {
		steps = steps[:maxRemediationTxt]
	}

	titleTxt := fmt.Sprintf("[%s]  %s", kindLabel, pdfText(a.Title))
	pdf.SetFont(reportFontFamily, "B", 10)
	titleLines := pdf.SplitLines([]byte(titleTxt), innerW)
	if len(titleLines) == 0 {
		titleLines = [][]byte{[]byte(titleTxt)}
	}
	titleH := float64(len(titleLines)) * titleLineH

	pdf.SetFont(reportFontFamily, "", 9)
	bodyH := 0.0
	type renderedStep struct {
		text  string
		lines [][]byte
	}
	rendered := make([]renderedStep, 0, len(steps))
	for _, step := range steps {
		s := "* " + pdfText(step)
		lines := pdf.SplitLines([]byte(s), innerW)
		if len(lines) == 0 {
			lines = [][]byte{[]byte(s)}
		}
		bodyH += float64(len(lines)) * bodyLineH
		rendered = append(rendered, renderedStep{text: s, lines: lines})
	}

	totalH := padY + titleH + 1.5 + bodyH + padY

	if pdf.GetY()+totalH+gapBefore > 285 {
		pdf.AddPage()
	}
	pdf.Ln(gapBefore)

	y := pdf.GetY()

	setFill(pdf, tint)
	setDraw(pdf, colorSlate300)
	pdf.RoundedRect(x, y, w, totalH, 2, "1234", "FD")

	setFill(pdf, accent)
	pdf.Rect(x, y, barW, totalH, "F")

	pdf.SetXY(innerX, y+padY)
	setText(pdf, accent)
	pdf.SetFont(reportFontFamily, "B", 10)
	for _, line := range titleLines {
		pdf.SetX(innerX)
		pdf.CellFormat(innerW, titleLineH, string(line), "", 1, "L", false, 0, "")
	}

	pdf.SetY(y + padY + titleH + 1.5)
	setText(pdf, colorSlate700)
	pdf.SetFont(reportFontFamily, "", 9)
	for _, rs := range rendered {
		pdf.SetX(innerX)
		pdf.MultiCell(innerW, bodyLineH, rs.text, "", "L", false)
	}

	pdf.SetY(y + totalH)
	setText(pdf, colorSlate900)
}

func topProviders(findings []model.Finding, max int) []string {
	counts := map[string]int{}
	for _, f := range findings {
		p := strings.TrimSpace(f.Provider)
		if p == "" {
			continue
		}
		counts[p]++
	}
	out := make([]string, 0, len(counts))
	for k := range counts {
		out = append(out, k)
	}
	// simple insertion-style sort by count desc for small sets
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && counts[out[j]] > counts[out[j-1]]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func humanBytes(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
