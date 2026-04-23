package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"vibescan/internal/app"
	"vibescan/internal/logging"
	"vibescan/internal/model"
	"vibescan/internal/util"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "scan-web":
		runScanWeb(os.Args[2:])
	case "scan-git":
		runScanGit(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("vibescan %s\n", model.Version)
	case "help", "--help", "-h":
		usage()
	default:
		usage()
		os.Exit(1)
	}
}

type repeatableHeader map[string]string

func (r repeatableHeader) String() string {
	parts := make([]string, 0, len(r))
	for k, v := range r {
		parts = append(parts, k+":"+v)
	}
	return strings.Join(parts, ",")
}

func (r repeatableHeader) Set(v string) error {
	idx := strings.Index(v, ":")
	if idx <= 0 {
		return fmt.Errorf("header must be K:V, got %q", v)
	}
	key := strings.TrimSpace(v[:idx])
	val := strings.TrimSpace(v[idx+1:])
	if key == "" {
		return fmt.Errorf("empty header key: %q", v)
	}
	r[key] = val
	return nil
}

func runScanWeb(args []string) {
	util.PrintBanner()
	fs := flag.NewFlagSet("scan-web", flag.ExitOnError)
	target := fs.String("url", "", "Target webapp URL (required)")
	outRoot := fs.String("out", "out", "Output directory root")
	timeout := fs.Int("timeout", 30, "Per-page/network timeout in seconds")
	maxPages := fs.Int("max-pages", 50, "Maximum number of pages to visit")
	depth := fs.Int("depth", 2, "Maximum crawl depth from entry URL")
	sameOrigin := fs.Bool("same-origin", true, "Restrict crawl to the entry URL's origin")
	chromePath := fs.String("chrome", "", "Path to a Chrome/Chromium binary (default: auto-detect)")
	wait := fs.Int("wait", 3, "Settle time per page in seconds (let JS/XHR fire)")
	ua := fs.String("user-agent", "", "Custom User-Agent string")
	keepAssets := fs.Bool("keep-assets", true, "Persist captured JS/HTML/XHR bodies to disk")
	maskSecrets := fs.Bool("mask-secrets", false, "Mask detected secrets in JSON output")
	noProbe := fs.Bool("no-probe", false, "Disable active probes (middleware bypass, auth replay, rate-limit burst)")
	verbose := fs.Bool("verbose", false, "Enable debug logs")
	quiet := fs.Bool("quiet", true, "Only print errors (default: true)")
	headers := repeatableHeader{}
	fs.Var(&headers, "header", "Extra HTTP header as K:V (repeatable)")
	_ = fs.Parse(args)

	if *target == "" {
		fmt.Fprintln(os.Stderr, "error: -url is required")
		os.Exit(1)
	}
	if *maxPages < 1 {
		*maxPages = 1
	}
	if *depth < 0 {
		*depth = 0
	}

	cfg := model.Config{
		Mode:        model.ModeWeb,
		Target:      *target,
		OutRoot:     *outRoot,
		Timeout:     time.Duration(*timeout) * time.Second,
		Verbose:     *verbose,
		Quiet:       *quiet,
		MaxPages:    *maxPages,
		MaxDepth:    *depth,
		SameOrigin:  *sameOrigin,
		ChromePath:  *chromePath,
		PageWait:    time.Duration(*wait) * time.Second,
		UserAgent:   *ua,
		Headers:     headers,
		KeepAssets:   *keepAssets,
		MaskSecrets:  *maskSecrets,
		ActiveProbes: !*noProbe,
	}

	logger := logging.New(cfg.Verbose, cfg.Quiet)
	result, paths, err := app.RunWeb(cfg, logger)
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}

	app.PrintSummary(result, paths)
}

func runScanGit(args []string) {
	util.PrintBanner()
	fs := flag.NewFlagSet("scan-git", flag.ExitOnError)
	target := fs.String("target", "", "Local path or git URL to scan (required)")
	outRoot := fs.String("out", "out", "Output directory root")
	timeout := fs.Int("timeout", 120, "Overall scan timeout in seconds")
	history := fs.Bool("history", false, "Also scan git commit history with 'git log -p' (slower)")
	maxFileSize := fs.Int64("max-file-size", 2*1024*1024, "Skip files larger than this many bytes")
	maskSecrets := fs.Bool("mask-secrets", false, "Mask detected secrets in JSON output")
	verbose := fs.Bool("verbose", false, "Enable debug logs")
	quiet := fs.Bool("quiet", true, "Only print errors (default: true)")
	_ = fs.Parse(args)

	if *target == "" {
		fmt.Fprintln(os.Stderr, "error: -target is required")
		os.Exit(1)
	}

	cfg := model.Config{
		Mode:        model.ModeGit,
		Target:      *target,
		OutRoot:     *outRoot,
		Timeout:     time.Duration(*timeout) * time.Second,
		Verbose:     *verbose,
		Quiet:       *quiet,
		ScanHistory: *history,
		MaxFileSize: *maxFileSize,
		MaskSecrets: *maskSecrets,
	}

	logger := logging.New(cfg.Verbose, cfg.Quiet)
	result, paths, err := app.RunGit(cfg, logger)
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}

	app.PrintSummary(result, paths)
}

func usage() {
	util.PrintBanner()
	fmt.Println("")
	fmt.Println("Usage:")
	fmt.Println("  vibescan scan-web -url https://app.example.com [flags]")
	fmt.Println("  vibescan scan-git -target ./my-repo [flags]")
	fmt.Println("  vibescan scan-git -target https://github.com/org/repo.git [flags]")
	fmt.Println("  vibescan version")
	fmt.Println("  vibescan help")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("  scan-web   Crawl a webapp in headless Chrome, intercept network traffic,")
	fmt.Println("             and scan all captured HTML/JS/XHR for AI API keys and endpoints.")
	fmt.Println("  scan-git   Scan a local path or git repository for AI API keys, AI-provider")
	fmt.Println("             endpoints, and sensitive AI-tooling files (.env, .claude, mcp.json, ...)")
	fmt.Println("")
	fmt.Println("Flags for scan-web:")
	fmt.Println("  -url string          Target webapp URL (required)")
	fmt.Println("  -out string          Output root directory (default: out)")
	fmt.Println("  -timeout int         Per-page network timeout seconds (default: 30)")
	fmt.Println("  -max-pages int       Maximum pages to visit (default: 50)")
	fmt.Println("  -depth int           Maximum crawl depth from entry URL (default: 2)")
	fmt.Println("  -same-origin         Restrict crawl to entry origin (default: true)")
	fmt.Println("  -chrome string       Path to Chrome/Chromium binary (default: auto-detect)")
	fmt.Println("  -wait int            Per-page settle time in seconds (default: 3)")
	fmt.Println("  -user-agent string   Custom User-Agent")
	fmt.Println("  -header K:V          Extra request header (repeatable)")
	fmt.Println("  -keep-assets         Save JS/HTML/XHR bodies to disk (default: true)")
	fmt.Println("  -mask-secrets        Mask detected secret values in JSON (default: false)")
	fmt.Println("  -no-probe            Disable active probes (middleware bypass, auth replay, rate-limit burst)")
	fmt.Println("  -verbose             Enable debug logs")
	fmt.Println("  -quiet               Only print errors (default: true)")
	fmt.Println("")
	fmt.Println("Flags for scan-git:")
	fmt.Println("  -target string       Local path or git URL (required)")
	fmt.Println("  -out string          Output root directory (default: out)")
	fmt.Println("  -timeout int         Overall scan timeout seconds (default: 120)")
	fmt.Println("  -history             Also scan commit history via 'git log -p'")
	fmt.Println("  -max-file-size int   Skip files larger than this many bytes (default: 2MB)")
	fmt.Println("  -mask-secrets        Mask detected secret values in JSON (default: false)")
	fmt.Println("  -verbose             Enable debug logs")
	fmt.Println("  -quiet               Only print errors (default: true)")
}
