package git

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// File is a single readable blob produced by Walk. The Path is relative to
// the repository root (forward-slashed). Body is the file contents bounded by
// MaxFileSize.
type File struct {
	Path string
	Abs  string
	Size int64
	Body []byte
}

// WalkConfig controls file walking. Dirs listed in SkipDirs are pruned
// entirely; extensions in SkipExt are matched against the lower-case
// extension of the basename.
type WalkConfig struct {
	Root        string
	MaxFileSize int64
	SkipDirs    map[string]struct{}
	SkipExt     map[string]struct{}
}

// DefaultSkipDirs returns the conventional list of directories that almost
// never contain source-controlled secrets and only balloon the scan.
func DefaultSkipDirs() map[string]struct{} {
	return map[string]struct{}{
		".git":         {},
		"node_modules": {},
		"dist":         {},
		"build":        {},
		"out":          {},
		"target":       {},
		"vendor":       {},
		".next":        {},
		".nuxt":        {},
		".turbo":       {},
		".cache":       {},
		"coverage":     {},
		"__pycache__":  {},
		".venv":        {},
		"venv":         {},
		".idea":        {},
	}
}

// DefaultSkipExt returns binary/image extensions that almost never contain
// scannable text. .pdf/.zip/etc. would just pollute findings with garbage.
func DefaultSkipExt() map[string]struct{} {
	return map[string]struct{}{
		".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".ico": {},
		".svg": {}, ".tiff": {}, ".bmp": {},
		".mp4": {}, ".webm": {}, ".mov": {}, ".mp3": {}, ".wav": {}, ".flac": {},
		".pdf": {}, ".zip": {}, ".tar": {}, ".gz": {}, ".bz2": {}, ".7z": {}, ".rar": {},
		".woff": {}, ".woff2": {}, ".ttf": {}, ".otf": {}, ".eot": {},
		".exe": {}, ".dll": {}, ".so": {}, ".dylib": {}, ".bin": {}, ".a": {}, ".o": {},
		".wasm": {}, ".class": {}, ".jar": {},
	}
}

// Walk streams scannable files under cfg.Root. Each file's body is loaded
// into memory only if it is under MaxFileSize; otherwise the caller still
// receives the path (Body nil) so filename-based rules can fire. The
// visit callback is called synchronously; returning an error from visit
// terminates the walk.
func Walk(ctx context.Context, cfg WalkConfig, visit func(File) error) error {
	skipDirs := cfg.SkipDirs
	if skipDirs == nil {
		skipDirs = DefaultSkipDirs()
	}
	skipExt := cfg.SkipExt
	if skipExt == nil {
		skipExt = DefaultSkipExt()
	}
	maxSize := cfg.MaxFileSize
	if maxSize <= 0 {
		maxSize = 2 * 1024 * 1024
	}

	rootAbs, err := filepath.Abs(cfg.Root)
	if err != nil {
		return err
	}
	return filepath.WalkDir(rootAbs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		rel, _ := filepath.Rel(rootAbs, path)
		rel = filepath.ToSlash(rel)

		if d.IsDir() {
			name := d.Name()
			if _, skip := skipDirs[name]; skip && path != rootAbs {
				return fs.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(d.Name()))
		if _, skip := skipExt[ext]; skip {
			// still let sensitive-file rules fire on name
			return visit(File{Path: rel, Abs: path})
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		f := File{Path: rel, Abs: path, Size: info.Size()}
		if info.Size() > maxSize {
			return visit(f)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return visit(f)
		}
		f.Body = body
		return visit(f)
	})
}
