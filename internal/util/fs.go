package util

import (
	"crypto/sha1"
	"encoding/hex"
	"net/url"
	"path/filepath"
	"strings"
)

// SanitizeWebTarget derives a filesystem-safe output directory name from a
// webapp URL. It prefers the hostname so every crawl of the same app lands
// under the same directory regardless of the entry path.
//
//	https://app.example.com/login → app.example.com
//	https://example.com           → example.com
func SanitizeWebTarget(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return sanitizeHost(u.Host)
	}
	return SanitizeFilename(s)
}

// SanitizeGitTarget derives the output directory name for a git target. For
// URLs it returns the final path segment (the repo name). For local paths
// it returns the final directory name.
//
//	https://github.com/org/repo.git → repo
//	git@github.com:org/repo.git     → repo
//	./my-repo                       → my-repo
func SanitizeGitTarget(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	// git URL (SSH): git@github.com:org/repo.git → repo
	if strings.HasPrefix(s, "git@") {
		if idx := strings.Index(s, ":"); idx > 0 {
			if seg := lastPathSegment(s[idx+1:]); seg != "" {
				return seg
			}
		}
	}
	// URL scheme (http/https/git/ssh): repo name is the last path segment.
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			if seg := lastPathSegment(u.Path); seg != "" {
				return seg
			}
			if u.Host != "" {
				return sanitizeHost(u.Host)
			}
		}
	}
	// Local path: use the final directory name.
	base := filepath.Base(filepath.Clean(s))
	if base == "." || base == "/" || base == "" {
		return "unknown"
	}
	return SanitizeFilename(base)
}

// lastPathSegment trims a trailing ".git" and returns the final "/"-separated
// segment, which is the repo name for a git URL like
// "github.com/org/repo.git" → "repo".
func lastPathSegment(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, "/")
	p = strings.TrimSuffix(p, ".git")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	seg := parts[len(parts)-1]
	return SanitizeFilename(seg)
}

func sanitizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.Index(h, ":"); i >= 0 {
		h = h[:i]
	}
	return SanitizeFilename(h)
}

func SanitizeFilename(s string) string {
	r := strings.NewReplacer(
		":", "_",
		"/", "_",
		"\\", "_",
		" ", "_",
		"?", "_",
		"&", "_",
		"=", "_",
		"#", "_",
	)
	s = r.Replace(strings.TrimSpace(s))
	if s == "" {
		return "unknown"
	}
	return s
}

func SHA1Hex(b []byte) string {
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

func ShortHash(b []byte) string {
	h := SHA1Hex(b)
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func LooksLikeGitURL(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "git@") {
		return true
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return strings.HasSuffix(s, ".git") ||
			strings.Contains(s, "github.com/") ||
			strings.Contains(s, "gitlab.com/") ||
			strings.Contains(s, "bitbucket.org/")
	}
	return false
}
