// Package callsite reads crypto API calls from source.
//
// Detectors used to match one text line. This package lexes a file, joins a
// call that is split across lines, and returns the callee plus literal
// arguments. It is a call-site reader, not a full compiler: it does not
// type-check, and a name assigned earlier is visible only when a detector
// binds that name itself.
package callsite

// Lang selects comment and string rules.
type Lang int

const (
	LangPython Lang = iota
	LangJava
	LangJS
	LangGo
	LangCSharp
)
