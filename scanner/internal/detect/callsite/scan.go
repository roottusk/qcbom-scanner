package callsite

import (
	"os"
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
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(exts...)})
	if err != nil {
		return nil, err
	}
	var out []SourceFile
	for _, f := range files {
		if skip != nil && skip(f.Name) {
			continue
		}
		data, err := os.ReadFile(f.Abs)
		if err != nil {
			continue
		}
		if len(data) > 2<<20 {
			data = data[:2<<20]
		}
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
		out = append(out, SourceFile{
			Rel:   filepath.ToSlash(f.Rel),
			Abs:   f.Abs,
			Text:  text,
			Parse: Parse(text, lang),
		})
	}
	return out, nil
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
