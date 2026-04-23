package util

import "fmt"

const (
	reset  = "\033[0m"
	purple = "\033[35m"
	cyan   = "\033[36m"
	yellow = "\033[33m"
	bold   = "\033[1m"
	dim    = "\033[2m"
)

func Banner() string {
	art := []string{
		`░█░█░▀█▀░█▀▄░█▀▀░█▀▀░█▀▀░█▀█░█▀█`,
		`░▀▄▀░░█░░█▀▄░█▀▀░▀▀█░█░░░█▀█░█░█`,
		`░░▀░░▀▀▀░▀▀░░▀▀▀░▀▀▀░▀▀▀░▀░▀░▀░▀`,
	}

	out := "\n" + bold + purple
	for _, line := range art {
		out += line + "\n"
	}
	out += reset + dim + yellow + "AI API-key and vibe-coding pattern scanner..." + reset + "\n"
	return out
}

func PrintBanner() {
	fmt.Print(Banner())
}
