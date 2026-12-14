// Package walk provides a shared filesystem walker for static detectors.
package walk

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Default skip directory names (gitignore-ish).
var skipDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	".venv":        {},
	"venv":         {},
	"__pycache__":  {},
	"target":       {},
	"dist":         {},
	"build":        {},
	".idea":        {},
	".vscode":      {},
}

// File is a relative path + absolute path under a scan root.
type File struct {
	Rel  string
	Abs  string
	Ext  string
	Name string
}

// Options controls which files are yielded.
type Options struct {
	// Exts is a set of lowercase extensions including the dot (e.g. ".py").
	// Empty means all non-skipped files.
	Exts map[string]struct{}
	// Names is an exact basename allowlist (e.g. "package-lock.json").
	Names map[string]struct{}
}

// Walk yields files under root matching Options.
func Walk(root string, opt Options) ([]File, error) {
	var out []File
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Skip unreadable entries; keep scanning.
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if _, skip := skipDirs[name]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		base := strings.ToLower(name)

		matched := false
		if len(opt.Exts) == 0 && len(opt.Names) == 0 {
			matched = true
		}
		if len(opt.Exts) > 0 {
			if _, ok := opt.Exts[ext]; ok {
				matched = true
			}
		}
		if len(opt.Names) > 0 {
			if _, ok := opt.Names[base]; ok {
				matched = true
			}
			// also allow case-sensitive exact match for mixed-case manifests
			if _, ok := opt.Names[name]; ok {
				matched = true
			}
		}
		if !matched {
			return nil
		}

		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		out = append(out, File{Rel: rel, Abs: path, Ext: ext, Name: name})
		return nil
	})
	return out, err
}

// ReadLines returns non-stripped source lines (kept for line numbers).
func ReadLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Cap huge files for MVP safety.
	if len(data) > 2<<20 {
		data = data[:2<<20]
	}
	text := string(data)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n"), nil
}

// ExtSet builds an extension set from a list like ".py", ".pyi".
func ExtSet(exts ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(exts))
	for _, e := range exts {
		m[strings.ToLower(e)] = struct{}{}
	}
	return m
}

// NameSet builds a basename set.
func NameSet(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
		m[strings.ToLower(n)] = struct{}{}
	}
	return m
}
