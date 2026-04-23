package rules

import (
	"path/filepath"
	"strings"

	"vibescan/internal/model"
)

// SensitiveFileRule flags files whose filename or path signals an AI-tool
// config or secret-bearing dotfile that shouldn't be committed. Matching is
// filename/path based, not content based.
type SensitiveFileRule struct {
	Name     string
	Pattern  string // base filename, glob, or path-suffix
	Kind     string // glob | base | dir | suffix
	Note     string
	Severity model.Severity
}

// SensitiveFileRules covers filenames/paths that signal secret material on
// disk: dotenv / secrets files, SSH + PGP private keys, cloud-service
// credentials, BaaS configs (Supabase, Firebase, Wrangler, Fly), and
// AI-coding artifacts (Claude, Cursor, Aider, MCP configs).
//
// Severity calibration:
//   - CRITICAL  private key / credentials files that are always secrets
//   - HIGH      .env and token-bearing configs
//   - MEDIUM    tooling configs that sometimes carry tokens
//   - LOW       AI-instruction files that usually don't carry secrets but
//               can leak intent (CLAUDE.md, AGENTS.md, Cursor rules)
var SensitiveFileRules = []SensitiveFileRule{
	// ── dotenv / generic secret files ────────────────────────────────
	{"dotenv", ".env", "base", "Dotenv file may contain API keys", model.SeverityHigh},
	{"dotenv variant", ".env.*", "glob", "Dotenv variant (.env.local/.env.production/...)", model.SeverityHigh},
	{"secrets.json", "secrets.json", "base", "Likely plaintext secret store", model.SeverityHigh},
	{"credentials.json", "credentials.json", "base", "Likely cloud credentials JSON", model.SeverityHigh},
	{"Cloudflare dev.vars", ".dev.vars", "base", "Wrangler local secrets file", model.SeverityHigh},

	// ── SSH / PGP / TLS private key material ────────────────────────
	{"SSH private key (id_rsa)", "id_rsa", "base", "OpenSSH private key", model.SeverityCritical},
	{"SSH private key (id_ed25519)", "id_ed25519", "base", "OpenSSH Ed25519 private key", model.SeverityCritical},
	{"SSH private key (id_ecdsa)", "id_ecdsa", "base", "OpenSSH ECDSA private key", model.SeverityCritical},
	{"SSH private key (id_dsa)", "id_dsa", "base", "OpenSSH DSA private key", model.SeverityCritical},
	{"PEM key", "*.pem", "glob", "PEM key material (verify whether private or cert)", model.SeverityMedium},
	{"PFX key store", "*.pfx", "glob", "PKCS#12 key bundle", model.SeverityHigh},
	{"P12 key store", "*.p12", "glob", "PKCS#12 key bundle", model.SeverityHigh},
	{"JKS keystore", "*.jks", "glob", "Java KeyStore (likely contains keys)", model.SeverityHigh},
	{"GPG secret key ring", "secring.gpg", "base", "GPG secret key ring", model.SeverityCritical},
	{".netrc", ".netrc", "base", "cURL / FTP auth file", model.SeverityHigh},
	{".pgpass", ".pgpass", "base", "Postgres password file", model.SeverityHigh},
	{"git-credentials", ".git-credentials", "base", "Git helper credentials cache", model.SeverityHigh},

	// ── Cloud / BaaS / infra configs ────────────────────────────────
	{"Supabase config", "supabase/config.toml", "suffix", "Supabase project config (may reference service keys)", model.SeverityMedium},
	{"Firebase debug log", "firebase-debug.log", "base", "Firebase debug log may contain tokens", model.SeverityMedium},
	{".firebaserc", ".firebaserc", "base", "Firebase project rc", model.SeverityLow},
	{"Wrangler config", "wrangler.toml", "base", "Cloudflare Workers config (env block may inline secrets)", model.SeverityMedium},
	{"Wrangler JSON", "wrangler.json", "base", "Cloudflare Workers config", model.SeverityMedium},
	{"Fly.io config", "fly.toml", "base", "Fly.io app config (env block may inline secrets)", model.SeverityMedium},
	{"Vercel config", "vercel.json", "base", "Vercel project config (env / build values may inline secrets)", model.SeverityLow},
	{"Netlify config", "netlify.toml", "base", "Netlify config (env / build values may inline secrets)", model.SeverityLow},
	{"GCP service account", "service-account*.json", "glob", "GCP service-account key", model.SeverityCritical},
	{"GCP service account (gcp-sa)", "gcp-sa*.json", "glob", "GCP service-account key", model.SeverityCritical},
	{"AWS credentials file", "credentials", "base", "AWS/CLI credentials file (if in a repo this is a leak)", model.SeverityHigh},
	{"kubeconfig", "kubeconfig", "base", "Kubernetes config (cluster certs + tokens)", model.SeverityHigh},
	{".kube/config", ".kube/config", "suffix", "Kubernetes config (cluster certs + tokens)", model.SeverityHigh},
	{".npmrc", ".npmrc", "base", "npm registry auth config", model.SeverityMedium},
	{".yarnrc.yml", ".yarnrc.yml", "base", "Yarn Berry auth config", model.SeverityMedium},
	{".pypirc", ".pypirc", "base", "PyPI upload credentials", model.SeverityMedium},
	{"Docker config", ".docker/config.json", "suffix", "Docker registry auth file", model.SeverityHigh},

	// ── AI coding tooling ───────────────────────────────────────────
	{"Claude config dir", ".claude", "dir", "Claude Code/Desktop config dir", model.SeverityMedium},
	{"Claude code subdir", ".claude-code", "dir", "Claude Code config dir", model.SeverityMedium},
	{"CLAUDE.md", "CLAUDE.md", "base", "Project-level Claude instructions", model.SeverityLow},
	{"Anthropic rc", ".anthropic", "base", "Anthropic CLI config", model.SeverityMedium},
	{"Cursor dir", ".cursor", "dir", "Cursor IDE config/rules dir", model.SeverityMedium},
	{"Cursor legacy rules", ".cursorrules", "base", "Cursor legacy rules file", model.SeverityLow},
	{"Windsurf rules", ".windsurfrules", "base", "Windsurf IDE rules", model.SeverityLow},
	{"Copilot instructions", ".github/copilot-instructions.md", "suffix", "GitHub Copilot project instructions", model.SeverityLow},
	{"AGENTS.md", "AGENTS.md", "base", "AI agent instruction file", model.SeverityLow},

	{"Aider conf", "aider.conf.yml", "base", "Aider CLI config", model.SeverityMedium},
	{"Aider dotfiles", ".aider*", "glob", "Aider chat history / env", model.SeverityMedium},

	{"MCP config", "mcp.json", "base", "MCP server config (may contain tokens)", model.SeverityHigh},
	{"MCP dotfile", ".mcp.json", "base", "MCP server config (may contain tokens)", model.SeverityHigh},
	{"VSCode MCP", ".vscode/mcp.json", "suffix", "VSCode MCP server config", model.SeverityHigh},

	{"OpenAI rc", ".openai", "base", "OpenAI CLI config", model.SeverityMedium},
	{"Gemini rc", ".gemini", "base", "Gemini CLI config", model.SeverityMedium},
}

// MatchSensitiveFile returns the first matching rule for the given file path,
// or nil if none apply. `relPath` should be relative to the repo root with
// forward-slash separators.
func MatchSensitiveFile(relPath string) *SensitiveFileRule {
	if relPath == "" {
		return nil
	}
	relPath = strings.ReplaceAll(relPath, "\\", "/")
	base := filepath.Base(relPath)

	for i := range SensitiveFileRules {
		rule := &SensitiveFileRules[i]
		switch rule.Kind {
		case "base":
			if base == rule.Pattern {
				return rule
			}
		case "glob":
			if ok, _ := filepath.Match(rule.Pattern, base); ok {
				return rule
			}
		case "dir":
			// match if any path segment equals the dir name
			for _, seg := range strings.Split(relPath, "/") {
				if seg == rule.Pattern {
					return rule
				}
			}
		case "suffix":
			if strings.HasSuffix(relPath, rule.Pattern) {
				return rule
			}
		}
	}
	return nil
}
