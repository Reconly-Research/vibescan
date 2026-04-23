package git

import (
	"bytes"
	"context"
	"os/exec"
	"strings"

	"vibescan/internal/model"
	"vibescan/internal/rules"
)

// ScanHistory runs `git log -p -S <prefix>` for every known AI-key prefix
// over the repo at `root`. Any hit is upgraded to a finding of type
// ai_api_key anchored at the commit hash. This is a complement (not a
// replacement) to the working-tree regex scan.
//
// History scanning requires a full clone (not --depth 1). When `root`
// doesn't look like a git repo the function silently returns nil.
func ScanHistory(ctx context.Context, root string, _maskSecrets bool) ([]model.Finding, error) {
	if !isGitRepo(ctx, root) {
		return nil, nil
	}

	prefixes := []string{
		"sk-proj-",
		"sk-ant-api03-",
		"sk-ant-oat01-",
		"hf_",
		"r8_",
		"gsk_",
		"AIzaSy",
	}

	var findings []model.Finding
	for _, prefix := range prefixes {
		out, err := gitLogSearch(ctx, root, prefix)
		if err != nil {
			continue
		}
		if len(out) == 0 {
			continue
		}
		commits := splitCommits(out)
		for _, c := range commits {
			for _, kr := range rules.KeyRules {
				m := kr.Re.FindString(c.body)
				if m == "" {
					continue
				}
				findings = append(findings, model.Finding{
					ID:       "git-history-" + c.hash[:8] + "-" + kr.Provider,
					Type:     model.FindingAIKey,
					RuleName: kr.Name + " (git history)",
					Provider: kr.Provider,
					Severity: kr.Severity,
					Source:   "git history @ " + c.hash[:8],
					Evidence: m,
					Context:  firstLine(c.subject),
				})
			}
		}
	}
	return findings, nil
}

func isGitRepo(ctx context.Context, root string) bool {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func gitLogSearch(ctx context.Context, root, needle string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "log", "-p", "-S", needle, "--pretty=format:__commit__ %H %s")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type commitChunk struct {
	hash    string
	subject string
	body    string
}

func splitCommits(raw []byte) []commitChunk {
	lines := bytes.Split(raw, []byte("\n"))
	var out []commitChunk
	var cur *commitChunk
	for _, line := range lines {
		if bytes.HasPrefix(line, []byte("__commit__ ")) {
			if cur != nil {
				out = append(out, *cur)
			}
			rest := string(line[len("__commit__ "):])
			parts := strings.SplitN(rest, " ", 2)
			ch := commitChunk{hash: parts[0]}
			if len(parts) > 1 {
				ch.subject = parts[1]
			}
			cur = &ch
			continue
		}
		if cur != nil {
			cur.body += string(line) + "\n"
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

func firstLine(s string) string {
	if idx := strings.Index(s, "\n"); idx >= 0 {
		return s[:idx]
	}
	return s
}
