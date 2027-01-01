package callsite

import (
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
)

// SourceFile is one walked file plus its call-site parse.
type SourceFile struct {
	Rel   string
	Abs   string
	Text  string
	Parse File
}

// ReadSources walks root and parses each matching file.
func ReadSources(root string, lang Lang, exts []string, skip func(name string) bool) ([]SourceFile, error) {
	var skipWithReason func(name string) (bool, string)
	if skip != nil {
		skipWithReason = func(name string) (bool, string) {
			if skip(name) {
				return true, "excluded by detector filter"
			}
			return false, ""
		}
	}
	files, _, err := ReadSourcesWithCoverage(root, lang, exts, skipWithReason)
	return files, err
}

// ReadSourcesWithCoverage walks root, parses matching files, and records
// scanned, skipped, truncated, and unreadable file coverage.
func ReadSourcesWithCoverage(root string, lang Lang, exts []string, skip func(name string) (bool, string)) ([]SourceFile, walk.FileCoverage, error) {
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(exts...)})
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	var out []SourceFile
	var cov walk.FileCoverage
	for _, f := range files {
		rel := filepath.ToSlash(f.Rel)
		if skip != nil {
			if shouldSkip, reason := skip(f.Name); shouldSkip {
				if reason == "" {
					reason = "excluded by detector filter"
				}
				cov.Skipped = append(cov.Skipped, walk.Entry{
					Path:   rel,
					Kind:   "file",
					Reason: reason,
				})
				continue
			}
		}
		res, err := walk.ReadFile(f.Abs)
		if err != nil {
			cov.Unreadable = append(cov.Unreadable, walk.Entry{
				Path:   rel,
				Kind:   "file",
				Reason: walk.FormatReadError(err),
			})
			continue
		}
		cov.Scanned = append(cov.Scanned, rel)
		if res.Truncated {
			cov.Truncated = append(cov.Truncated, walk.TruncatedEntry{
				Path:       rel,
				SizeBytes:  res.SizeBytes,
				LimitBytes: walk.MaxFileBytes,
				Reason:     walk.FormatTruncatedReason(res.SizeBytes, walk.MaxFileBytes),
			})
		}
		text := strings.ReplaceAll(string(res.Data), "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
		out = append(out, SourceFile{
			Rel:   rel,
			Abs:   f.Abs,
			Text:  text,
			Parse: Parse(text, lang),
		})
	}
	return out, cov, nil
}

// StringBindings maps a local name to a string literal assigned in the file.
func StringBindings(bindings []Binding) map[string]string {
	out := map[string]string{}
	for _, b := range bindings {
		if b.Literal != "" {
			out[b.Name] = b.Literal
		}
	}
	return out
}

// CallBindings maps a local name to the callee that produced it.
func CallBindings(bindings []Binding) map[string]string {
	out := map[string]string{}
	for _, b := range bindings {
		if b.Call != "" {
			out[b.Name] = b.Call
		}
	}
	return out
}

// ResolveArg returns a literal string from the argument, or from a local
// name that was assigned a string literal earlier in the file.
func ResolveArg(arg Arg, stringsByName map[string]string) (string, bool) {
	if arg.IsString || arg.IsNumber {
		return arg.Literal, true
	}
	if arg.Name != "" {
		if lit, ok := stringsByName[arg.Name]; ok {
			return lit, true
		}
		if lit, ok := stringsByName[LastSegment(arg.Name)]; ok {
			return lit, true
		}
	}
	return "", false
}
