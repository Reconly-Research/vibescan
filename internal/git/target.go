package git

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"vibescan/internal/util"
)

// Prepared describes a ready-to-scan working directory. When Cleanup is
// non-nil the caller must invoke it after scanning (e.g. to remove a temp
// clone).
type Prepared struct {
	Root     string
	Label    string
	IsClone  bool
	Cleanup  func()
}

// Prepare returns a filesystem path for scanning. If `target` is an existing
// directory it's used directly; otherwise it is treated as a git URL and
// shallow-cloned into a temporary directory.
func Prepare(ctx context.Context, target string, shallow bool) (*Prepared, error) {
	if target == "" {
		return nil, fmt.Errorf("empty target")
	}
	if st, err := os.Stat(target); err == nil && st.IsDir() {
		abs, _ := filepath.Abs(target)
		return &Prepared{
			Root:  abs,
			Label: filepath.Base(abs),
		}, nil
	}
	if !util.LooksLikeGitURL(target) {
		return nil, fmt.Errorf("target must be an existing directory or a git URL: %s", target)
	}

	tmp, err := os.MkdirTemp("", "vibescan-repo-*")
	if err != nil {
		return nil, fmt.Errorf("mktemp: %w", err)
	}
	clonePath := filepath.Join(tmp, "repo")

	args := []string{"clone"}
	if shallow {
		args = append(args, "--depth", "1")
	}
	args = append(args, target, clonePath)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, fmt.Errorf("git clone failed: %w", err)
	}

	label := deriveLabel(target)
	return &Prepared{
		Root:    clonePath,
		Label:   label,
		IsClone: true,
		Cleanup: func() { _ = os.RemoveAll(tmp) },
	}, nil
}

func deriveLabel(target string) string {
	t := strings.TrimSuffix(strings.TrimSpace(target), ".git")
	if strings.HasPrefix(t, "git@") {
		if i := strings.Index(t, ":"); i > 0 {
			t = t[i+1:]
		}
	} else if idx := strings.Index(t, "://"); idx >= 0 {
		t = t[idx+3:]
		if j := strings.Index(t, "/"); j >= 0 {
			t = t[j+1:]
		}
	}
	t = strings.Trim(t, "/")
	if t == "" {
		return "repo"
	}
	return util.SanitizeFilename(t)
}
