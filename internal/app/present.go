package app

import (
	"fmt"
	"os"

	"github.com/charmbracelet/lipgloss"
	lgtable "github.com/charmbracelet/lipgloss/table"

	"vibescan/internal/model"
	"vibescan/internal/report"
)

func PrintSummary(result model.Result, paths report.Paths) {
	title := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("39")).
		Render("vibescan summary")

	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("230")).
		Background(lipgloss.Color("24")).
		Padding(0, 1)
	cellStyle := lipgloss.NewStyle().Padding(0, 1)
	oddRowStyle := lipgloss.NewStyle().Background(lipgloss.Color("236"))

	rows := [][]string{
		{"Mode", string(result.Metadata.Mode)},
		{"Target", result.Metadata.Target},
		{"Elapsed", result.Metadata.Elapsed},
		{"Critical", colorCount("196", result.Stats.Critical)},
		{"High", colorCount("208", result.Stats.High)},
		{"Medium", colorCount("214", result.Stats.Medium)},
		{"Low", colorCount("39", result.Stats.Low)},
		{"Info", colorCount("245", result.Stats.Info)},
	}
	switch result.Metadata.Mode {
	case model.ModeWeb:
		rows = append(rows,
			[]string{"Pages visited", fmt.Sprintf("%d", result.Stats.PagesVisited)},
			[]string{"Assets captured", fmt.Sprintf("%d", result.Stats.AssetsCaptured)},
			[]string{"JS files captured", fmt.Sprintf("%d", result.Stats.JSFilesCaptured)},
		)
	case model.ModeGit:
		rows = append(rows,
			[]string{"Files scanned", fmt.Sprintf("%d", result.Stats.FilesScanned)},
			[]string{"Bytes scanned", fmt.Sprintf("%d", result.Stats.BytesScanned)},
		)
	}
	rows = append(rows,
		[]string{"Report JSON", paths.Report},
		[]string{"Summary JSON", paths.Summary},
		[]string{"PDF Report", paths.PDF},
	)

	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, title)
	fmt.Fprintln(
		os.Stdout,
		lgtable.New().
			Border(lipgloss.NormalBorder()).
			BorderStyle(lipgloss.NewStyle().Foreground(lipgloss.Color("240"))).
			Headers("Metric", "Value").
			Rows(rows...).
			StyleFunc(func(row, col int) lipgloss.Style {
				if row == 0 {
					return headerStyle
				}
				style := cellStyle
				if row%2 == 0 {
					style = style.Inherit(oddRowStyle)
				}
				if col == 0 {
					return style.Bold(true)
				}
				return style
			}),
	)
}

func colorCount(color string, n int) string {
	s := fmt.Sprintf("%d", n)
	if n == 0 {
		return s
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Bold(true).Render(s)
}
