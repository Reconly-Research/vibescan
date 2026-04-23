package report

import (
	"strings"
	"unicode/utf8"

	"github.com/go-pdf/fpdf"

	"vibescan/internal/model"
)

const reportMonoFamily = "VibescanMono"

var reportFontFamily = "Courier"

func configureReportFont(pdf *fpdf.Fpdf) string {
	if len(jetBrainsMonoRegular) == 0 {
		return "Courier"
	}
	pdf.AddUTF8FontFromBytes(reportMonoFamily, "", jetBrainsMonoRegular)
	bold := jetBrainsMonoBold
	if len(bold) == 0 {
		bold = jetBrainsMonoRegular
	}
	pdf.AddUTF8FontFromBytes(reportMonoFamily, "B", bold)
	italic := jetBrainsMonoItalic
	if len(italic) == 0 {
		italic = jetBrainsMonoRegular
	}
	pdf.AddUTF8FontFromBytes(reportMonoFamily, "I", italic)
	return reportMonoFamily
}

func section(pdf *fpdf.Fpdf, title string) {
	pdf.SetFont(reportFontFamily, "B", 12)
	pdf.SetTextColor(17, 24, 39)
	pdf.CellFormat(0, 7, title, "", 1, "L", false, 0, "")
}

// drawCard renders a KPI card. cardW defaults to 40mm when <= 0 so existing
// callers keep the original look, but tighter layouts can pass an explicit
// width so 5 cards fit within A4's usable 186mm without overflowing.
func drawCard(pdf *fpdf.Fpdf, x, y float64, title, value, subtitle string, accent *rgb, cardW ...float64) {
	w := 40.0
	if len(cardW) > 0 && cardW[0] > 0 {
		w = cardW[0]
	}
	pdf.SetFillColor(248, 250, 252)
	pdf.SetDrawColor(203, 213, 225)
	subtitle = strings.TrimSpace(subtitle)
	cardH := 24.0
	if subtitle == "" {
		cardH = 18.0
	}
	pdf.RoundedRect(x, y, w, cardH, 2, "1234", "DF")
	pdf.SetXY(x+2.5, y+2)
	pdf.SetTextColor(71, 85, 105)
	pdf.SetFont(reportFontFamily, "", 8)
	pdf.CellFormat(w-4, 4, title, "", 1, "L", false, 0, "")
	pdf.SetX(x + 2.5)
	if accent != nil {
		pdf.SetTextColor(accent.r, accent.g, accent.b)
	} else {
		pdf.SetTextColor(15, 23, 42)
	}
	pdf.SetFont(reportFontFamily, "B", 16)
	pdf.CellFormat(w-4, 8, value, "", 1, "L", false, 0, "")
	if subtitle != "" {
		pdf.SetX(x + 2.5)
		pdf.SetTextColor(100, 116, 139)
		pdf.SetFont(reportFontFamily, "", 8)
		pdf.CellFormat(w-4, 4, fitText(pdf, subtitle, w-4), "", 1, "L", false, 0, "")
	}
}

func drawReportHeader(pdf *fpdf.Fpdf, mode model.Mode, target, scannedAt string) {
	pdf.SetFillColor(15, 23, 42)
	pdf.Rect(0, 0, 210, 30, "F")
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont(reportFontFamily, "B", 20)
	pdf.SetXY(12, 8)
	pdf.CellFormat(0, 8, "Vibescan AI Exposure Report", "", 1, "L", false, 0, "")
	pdf.SetFont(reportFontFamily, "", 9)
	pdf.SetX(12)
	modeLabel := "web"
	if mode == model.ModeGit {
		modeLabel = "git"
	}
	pdf.CellFormat(0, 5, "mode: "+modeLabel+"   target: "+fitText(pdf, target, 140)+"   scanned: "+scannedAt, "", 1, "L", false, 0, "")
	pdf.SetTextColor(17, 24, 39)
}

// rgb is a compact color holder for fpdf's (R,G,B) setters.
type rgb struct{ r, g, b int }

// Palette — tailwind-ish, tuned for readability on white.
var (
	colorRed600    = &rgb{220, 38, 38}
	colorRed100    = &rgb{254, 226, 226}
	colorAmber600  = &rgb{217, 119, 6}
	colorAmber100  = &rgb{254, 243, 199}
	colorBlue600   = &rgb{37, 99, 235}
	colorGreen600  = &rgb{22, 163, 74}
	colorSlate900  = &rgb{15, 23, 42}
	colorSlate700  = &rgb{51, 65, 85}
	colorSlate500  = &rgb{100, 116, 139}
	colorSlate300  = &rgb{203, 213, 225}
	colorSlate100  = &rgb{241, 245, 249}
	colorSlate50   = &rgb{248, 250, 252}
	colorWhite     = &rgb{255, 255, 255}
	colorOrange600 = &rgb{234, 88, 12}
)

func setText(pdf *fpdf.Fpdf, c *rgb) {
	if c == nil {
		pdf.SetTextColor(17, 24, 39)
		return
	}
	pdf.SetTextColor(c.r, c.g, c.b)
}

func setFill(pdf *fpdf.Fpdf, c *rgb) {
	if c == nil {
		pdf.SetFillColor(255, 255, 255)
		return
	}
	pdf.SetFillColor(c.r, c.g, c.b)
}

func setDraw(pdf *fpdf.Fpdf, c *rgb) {
	if c == nil {
		pdf.SetDrawColor(203, 213, 225)
		return
	}
	pdf.SetDrawColor(c.r, c.g, c.b)
}

func severityColor(s model.Severity) *rgb {
	switch s {
	case model.SeverityCritical:
		return colorRed600
	case model.SeverityHigh:
		return colorOrange600
	case model.SeverityMedium:
		return colorAmber600
	case model.SeverityLow:
		return colorBlue600
	default:
		return colorSlate500
	}
}

func severityFill(s model.Severity) *rgb {
	switch s {
	case model.SeverityCritical:
		return colorRed100
	case model.SeverityHigh:
		return colorAmber100
	default:
		return colorSlate50
	}
}

func drawBanner(pdf *fpdf.Fpdf, x, w float64, title string, fill, text *rgb) float64 {
	h := 8.0
	setFill(pdf, fill)
	setDraw(pdf, fill)
	pdf.Rect(x, pdf.GetY(), w, h, "FD")
	pdf.SetXY(x+3, pdf.GetY())
	pdf.SetFont(reportFontFamily, "B", 10)
	setText(pdf, text)
	pdf.CellFormat(w-6, h, fitText(pdf, title, w-6), "", 1, "L", false, 0, "")
	return h
}

func drawKVRow(pdf *fpdf.Fpdf, x, keyW, valW float64, key, value string, valueColor *rgb, valueBold bool) {
	value = forPDF(value)
	if value == "" {
		value = "-"
	}
	weight := ""
	if valueBold {
		weight = "B"
	}
	pdf.SetFont(reportFontFamily, weight, 8)
	lines := pdf.SplitLines([]byte(value), valW-2)
	if len(lines) == 0 {
		lines = [][]byte{[]byte(value)}
	}
	lineH := 4.8
	rowH := float64(len(lines))*lineH + 1.4
	if rowH < 6 {
		rowH = 6
	}

	if pdf.GetY()+rowH > 285 {
		pdf.AddPage()
	}
	startY := pdf.GetY()

	pdf.SetXY(x, startY)
	pdf.SetFont(reportFontFamily, "B", 8)
	setText(pdf, colorSlate700)
	setFill(pdf, colorSlate100)
	setDraw(pdf, colorSlate300)
	pdf.CellFormat(keyW, rowH, " "+key, "1", 0, "L", true, 0, "")

	pdf.SetXY(x+keyW, startY)
	pdf.SetFont(reportFontFamily, weight, 8)
	setText(pdf, valueColor)
	setFill(pdf, colorWhite)
	pdf.MultiCell(valW, lineH, value, "1", "L", false)

	pdf.SetY(startY + rowH)
	setText(pdf, colorSlate900)
}

func sanitizeInline(s string) string {
	if s == "" {
		return "-"
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.Join(strings.Fields(s), " ")
}

func forPDF(s string) string {
	s = sanitizeInline(s)
	if s == "" || s == "-" {
		return "-"
	}
	return strings.NewReplacer(
		"\u2014", "-",
		"\u2013", "-",
		"\u2212", "-",
		"\u2015", "-",
		"\u2012", "-",
		"\u2010", "-",
		"\u2011", "-",
		"\u2022", "*",
		"\u2026", "...",
		"\u00a0", " ",
		"\u00b7", "|",
	).Replace(s)
}

func pdfText(s string) string { return forPDF(s) }

func fitText(pdf *fpdf.Fpdf, s string, maxW float64) string {
	s = pdfText(s)
	if s == "-" {
		return s
	}
	if pdf.GetStringWidth(s) <= maxW {
		return s
	}
	ellipsis := "..."
	ew := pdf.GetStringWidth(ellipsis)
	if ew >= maxW {
		return ellipsis
	}
	runes := []rune(s)
	lo, hi := 0, len(runes)
	best := ""
	for lo <= hi {
		mid := (lo + hi) / 2
		candidate := string(runes[:mid]) + ellipsis
		if pdf.GetStringWidth(candidate) <= maxW {
			best = candidate
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best == "" {
		if utf8.RuneCountInString(s) > 1 {
			return string([]rune(s)[:1]) + ellipsis
		}
		return ellipsis
	}
	return best
}
