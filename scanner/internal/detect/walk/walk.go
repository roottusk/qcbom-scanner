// Package walk provides a shared filesystem walker and bounded file reader
// for static detectors, along with repository inventory helpers for explicit
// scan coverage reporting.
package walk

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// MaxFileBytes is the per-file read cap for static scanning (2 MiB).
// Files larger than this limit have their first MaxFileBytes scanned and are
// reported in scan coverage as truncated.
const MaxFileBytes int64 = 2 << 20

// OpenFile opens a file for reading during scans. Tests may override it to
// simulate read errors reliably even when running as root.
var OpenFile = func(path string) (*os.File, error) {
	return os.Open(path)
}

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

// IsSkippedDir reports whether a directory basename is in the default skip list.
func IsSkippedDir(name string) bool {
	_, skip := skipDirs[name]
	return skip
}

// File is a relative path + absolute path under a scan root.
type File struct {
	Rel  string
	Abs  string
	Ext  string
	Name string
}

// Entry records a single repo-relative path omitted or unreadable during a scan.
type Entry struct {
	Path   string
	Kind   string // file | dir | symlink | other
	Reason string
}

// TruncatedEntry records a scanned file whose content exceeded MaxFileBytes.
type TruncatedEntry struct {
	Path       string
	SizeBytes  int64
	LimitBytes int64
	Reason     string
}

// FileCoverage holds per-detector file scan outcomes.
type FileCoverage struct {
	Scanned    []string
	Skipped    []Entry
	Truncated  []TruncatedEntry
	Unreadable []Entry
}

// TreeInventory is the result of walking a repository root once to inventory
// regular files, skipped directories/special entries, and walk errors.
type TreeInventory struct {
	RegularFiles []File
	Skipped      []Entry
	Unreadable   []Entry
}

// ReadResult is the bounded read output for one file.
type ReadResult struct {
	Data      []byte
	SizeBytes int64
	Truncated bool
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
			if path != root && IsSkippedDir(name) {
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

		out = append(out, File{Rel: relPath(root, path), Abs: path, Ext: ext, Name: name})
		return nil
	})
	return out, err
}

// Inventory walks root and records all regular files, excluded directories,
// non-regular entries, and unreadable entries with repo-relative paths.
func Inventory(root string) (TreeInventory, error) {
	var inv TreeInventory
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		rel := relPath(root, path)
		if walkErr != nil {
			kind := "file"
			if d != nil && d.IsDir() {
				kind = "dir"
			}
			inv.Unreadable = append(inv.Unreadable, Entry{
				Path:   rel,
				Kind:   kind,
				Reason: FormatReadError(walkErr),
			})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if path == root {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if IsSkippedDir(name) {
				inv.Skipped = append(inv.Skipped, Entry{
					Path:   rel,
					Kind:   "dir",
					Reason: "excluded directory (default skip list)",
				})
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			kind := nonRegularKind(d.Type())
			inv.Skipped = append(inv.Skipped, Entry{
				Path:   rel,
				Kind:   kind,
				Reason: fmt.Sprintf("non-regular file (%s)", kind),
			})
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		inv.RegularFiles = append(inv.RegularFiles, File{
			Rel:  rel,
			Abs:  path,
			Ext:  ext,
			Name: name,
		})
		return nil
	})
	return inv, err
}

// ReadFile reads up to MaxFileBytes from path and reports whether the file was
// truncated along with its full size in bytes when available.
func ReadFile(path string) (ReadResult, error) {
	f, err := OpenFile(path)
	if err != nil {
		return ReadResult{}, err
	}
	defer f.Close()

	var statSize int64
	if info, err := f.Stat(); err == nil {
		statSize = info.Size()
	}

	buf, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return ReadResult{}, err
	}
	if int64(len(buf)) > MaxFileBytes {
		size := statSize
		if int64(len(buf)) > size {
			size = int64(len(buf))
		}
		return ReadResult{
			Data:      buf[:MaxFileBytes],
			SizeBytes: size,
			Truncated: true,
		}, nil
	}
	size := int64(len(buf))
	if statSize > size {
		size = statSize
	}
	return ReadResult{
		Data:      buf,
		SizeBytes: size,
		Truncated: false,
	}, nil
}

// CheckReadable tests whether path can be opened for reading without loading
// its bytes into memory.
func CheckReadable(path string) error {
	f, err := OpenFile(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// ReadLines returns non-stripped source lines (kept for line numbers).
func ReadLines(path string) ([]string, error) {
	res, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return SplitLines(res.Data), nil
}

// SplitLines normalizes CRLF/CR newlines and splits text into lines.
func SplitLines(data []byte) []string {
	text := string(data)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

// FormatReadError produces a portable read-error reason without leaking host
// absolute paths from *os.PathError or *os.LinkError.
func FormatReadError(err error) string {
	if err == nil {
		return ""
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return "read error: " + pathErr.Err.Error()
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) && linkErr.Err != nil {
		return "read error: " + linkErr.Err.Error()
	}
	return "read error: " + err.Error()
}

// FormatTruncatedReason describes a file exceeding MaxFileBytes.
func FormatTruncatedReason(sizeBytes, limitBytes int64) string {
	return fmt.Sprintf("file exceeds 2 MiB scan limit (%d bytes; scanned first %d bytes)", sizeBytes, limitBytes)
}

// FormatUnsupportedReason describes a file not matched by any active detector.
func FormatUnsupportedReason(ext string) string {
	ext = strings.ToLower(strings.TrimSpace(ext))
	if ext == "" {
		return "unsupported file type (no matching detector)"
	}
	return fmt.Sprintf("unsupported file extension %q (no active detector)", ext)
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

func relPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = filepath.Base(path)
	}
	rel = filepath.ToSlash(rel)
	rel = strings.TrimPrefix(rel, "./")
	return rel
}

func nonRegularKind(mode fs.FileMode) string {
	switch {
	case mode&fs.ModeSymlink != 0:
		return "symlink"
	case mode&fs.ModeNamedPipe != 0:
		return "fifo"
	case mode&fs.ModeSocket != 0:
		return "socket"
	case mode&fs.ModeDevice != 0:
		return "device"
	default:
		return "other"
	}
}
