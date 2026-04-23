package model

import "time"

const Version = "0.1.0"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Mode string

const (
	ModeWeb Mode = "web"
	ModeGit Mode = "git"
)

type FindingType string

const (
	// FindingAIKey — AI-provider API key with a vendor-specific prefix
	// (OpenAI, Anthropic, Gemini, Groq, HF, Replicate, …).
	FindingAIKey FindingType = "ai_api_key"
	// FindingAIEndpoint — an AI-provider host/path referenced from the
	// client or inside captured JS. Indicates "provider is called from
	// the browser with a Bearer header on board".
	FindingAIEndpoint FindingType = "ai_endpoint"
	// FindingSensitiveFile — filename or path of a file that should not be
	// committed (.env, .claude, id_rsa, supabase/config.toml, …).
	FindingSensitiveFile FindingType = "sensitive_file"
	// FindingSecret — non-AI credential that shows up constantly in
	// vibe-coded apps: Supabase service_role JWT, Stripe sk_live_*,
	// Clerk secret, GitHub PAT, AWS access key, Slack token, PEM private
	// key, etc. Same "compromised until rotated" severity model as AI
	// keys but classified separately so dashboards can group AI vs infra
	// leaks.
	FindingSecret FindingType = "secret"
	// FindingConnString — database/cache connection URI that embeds a
	// password (postgres://user:pw@host, mongodb+srv://u:pw@host,
	// redis://:pw@host, …).
	FindingConnString FindingType = "connection_string"
	// FindingAntiPattern — risky code/config shape that is not itself a
	// secret but creates one. Flagship example: NEXT_PUBLIC_*_SECRET
	// (the vibe-coded classic of naming a secret as a client-exposed
	// env var).
	FindingAntiPattern FindingType = "anti_pattern"
	// FindingMisconfig — platform/infra misconfiguration detected from
	// a config file, response headers, or an active probe. Covers:
	// permissive Firebase rules, CORS wildcard, missing security
	// headers, no rate limiting, Next.js middleware bypass, .gitignore
	// omissions that will ship secrets on next commit, etc.
	FindingMisconfig FindingType = "misconfig"
)

type Config struct {
	Mode    Mode
	Target  string
	OutRoot string
	Timeout time.Duration
	Verbose bool
	Quiet   bool

	// scan-web
	MaxPages    int
	MaxDepth    int
	SameOrigin  bool
	ChromePath  string
	PageWait    time.Duration
	UserAgent   string
	Headers     map[string]string
	KeepAssets  bool
	MaskSecrets bool
	// ActiveProbes enables the Tier-4-lite active probes (middleware
	// bypass, auth-replay, rate-limit burst). Defaults to true. Turn
	// off via `-no-probe` when scanning a target that should not
	// receive synthetic traffic.
	ActiveProbes bool

	// scan-git
	ScanHistory bool
	MaxFileSize int64
}

type Finding struct {
	ID       string      `json:"id"`
	Type     FindingType `json:"type"`
	RuleName string      `json:"rule"`
	Provider string      `json:"provider,omitempty"`
	Severity Severity    `json:"severity"`
	// Source is the primary (first-seen) location for this finding. When
	// the same evidence appears in multiple files/URLs, Source holds the
	// first one and Sources holds the complete list.
	Source   string    `json:"source"`
	Sources  []string  `json:"sources,omitempty"`
	Evidence string    `json:"evidence"`
	Location string    `json:"location,omitempty"`
	Context  string    `json:"context,omitempty"`
	FoundAt  time.Time `json:"found_at"`
}

type Stats struct {
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Medium          int `json:"medium"`
	Low             int `json:"low"`
	Info            int `json:"info"`
	PagesVisited    int `json:"pages_visited,omitempty"`
	AssetsCaptured  int `json:"assets_captured,omitempty"`
	JSFilesCaptured int `json:"js_files_captured,omitempty"`
	FilesScanned    int `json:"files_scanned,omitempty"`
	BytesScanned    int64 `json:"bytes_scanned,omitempty"`
}

type ReportMetadata struct {
	Tool         string `json:"tool"`
	Version      string `json:"version"`
	Mode         Mode   `json:"mode"`
	Target       string `json:"target"`
	ScannedAtUTC string `json:"scanned_at_utc"`
	Elapsed      string `json:"elapsed"`
	OutDir       string `json:"output_directory"`
}

type Report struct {
	Metadata ReportMetadata `json:"metadata"`
	Stats    Stats          `json:"stats"`
	Findings []Finding      `json:"findings"`
	// Web-specific inventory (may be empty for git mode).
	VisitedPages    []string          `json:"visited_pages,omitempty"`
	CapturedAssets  []CapturedAsset   `json:"captured_assets,omitempty"`
	ProvidersSeen   []string          `json:"providers_seen,omitempty"`
}

type CapturedAsset struct {
	URL         string            `json:"url"`
	Status      int               `json:"status,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	SavedPath   string            `json:"saved_path,omitempty"`
	SHA1        string            `json:"sha1,omitempty"`
	Size        int               `json:"size,omitempty"`
	Kind        string            `json:"kind"` // js | html | xhr | inline | sourcemap | sourcemap-src
	Headers     map[string]string `json:"headers,omitempty"`
}

type Result struct {
	BaseDir  string
	Metadata ReportMetadata
	Stats    Stats
	Elapsed  time.Duration
}
