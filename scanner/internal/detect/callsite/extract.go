package callsite

import (
	"strings"
)

// Arg is one call argument. Literal is set only when the argument is a
// single string or number token, or a simple name the detector may resolve.
type Arg struct {
	Keyword  string
	Raw      string
	Literal  string
	IsString bool
	IsNumber bool
	Name     string
	Call     string // nested call callee, if the argument is itself a call
}

// Call is one call site. EndLine is the line of the closing parenthesis.
type Call struct {
	Callee    string
	Args      []Arg
	StartLine int
	EndLine   int
	Snippet   string
	RawArgs   string
}

// Binding is a simple local assignment such as name = "RSA" or
// cipher = Cipher.getInstance("AES/GCM/NoPadding").
type Binding struct {
	Name    string
	Literal string
	Call    string
	Line    int
}

// File is the call-site view of one source file.
type File struct {
	Calls    []Call
	Bindings []Binding
	Imports  []Import
	Text     string
}

// Import is a resolved import or using/require.
type Import struct {
	Path  string
	Alias string
	Names []string
}

// Parse lexes src and returns calls, simple bindings, and imports.
func Parse(src string, lang Lang) File {
	toks := lex(src, lang)
	f := File{Text: src}
	f.Calls = extractCalls(toks, src)
	f.Bindings = extractBindings(toks)
	f.Imports = extractImports(toks, lang)
	return f
}

func extractCalls(toks []token, src string) []Call {
	var calls []Call
	for i := 0; i < len(toks); i++ {
		start := i
		// Skip a leading "new" so the callee is the constructed type.
		if toks[i].kind == tokIdent && (toks[i].text == "new") && i+1 < len(toks) {
			i++
		}
		callee, next, ok := readCallee(toks, i)
		if !ok || next >= len(toks) || toks[next].text != "(" {
			i = start
			continue
		}
		args, end, raw := readArgs(toks, next)
		endLine := toks[next].line
		if end > 0 && end-1 < len(toks) {
			endLine = toks[end-1].line
		}
		calls = append(calls, Call{
			Callee:    callee,
			Args:      args,
			StartLine: toks[i].line,
			EndLine:   endLine,
			Snippet:   snippetFor(src, toks[i].line),
			RawArgs:   raw,
		})
		// Continue after the callee name so nested calls are still found.
		// The loop increment would skip the '(', which is fine.
		i = next - 1
		if i < start {
			i = start
		}
	}
	return calls
}

func readCallee(toks []token, i int) (string, int, bool) {
	if i >= len(toks) || toks[i].kind != tokIdent {
		return "", i, false
	}
	parts := []string{toks[i].text}
	j := i + 1
	for j+1 < len(toks) && toks[j].text == "." && toks[j+1].kind == tokIdent {
		parts = append(parts, toks[j+1].text)
		j += 2
	}
	return strings.Join(parts, "."), j, true
}

func readArgs(toks []token, open int) ([]Arg, int, string) {
	// open points at '('.
	depth := 0
	var args []Arg
	var cur []token
	var raw strings.Builder
	i := open
	for i < len(toks) {
		t := toks[i]
		if t.text == "(" || t.text == "[" || t.text == "{" {
			depth++
			if depth > 1 {
				cur = append(cur, t)
				raw.WriteString(t.text)
			}
			i++
			continue
		}
		if t.text == ")" || t.text == "]" || t.text == "}" {
			depth--
			if depth == 0 {
				if len(cur) > 0 || len(args) > 0 {
					args = append(args, argFrom(cur))
				}
				i++
				return args, i, raw.String()
			}
			cur = append(cur, t)
			raw.WriteString(t.text)
			i++
			continue
		}
		if depth == 1 && t.text == "," {
			args = append(args, argFrom(cur))
			cur = nil
			raw.WriteString(",")
			i++
			continue
		}
		if depth >= 1 {
			if len(cur) > 0 || raw.Len() > 0 {
				raw.WriteByte(' ')
			}
			cur = append(cur, t)
			if t.kind == tokString {
				raw.WriteString(t.text)
			} else {
				raw.WriteString(t.text)
			}
		}
		i++
	}
	if len(cur) > 0 {
		args = append(args, argFrom(cur))
	}
	return args, i, raw.String()
}

func argFrom(toks []token) Arg {
	if len(toks) == 0 {
		return Arg{}
	}
	var raw strings.Builder
	for i, t := range toks {
		if i > 0 {
			raw.WriteByte(' ')
		}
		raw.WriteString(t.text)
	}
	a := Arg{Raw: raw.String()}
	rest := toks
	if len(toks) >= 2 && toks[0].kind == tokIdent && (toks[1].text == "=" || toks[1].text == ":") {
		a.Keyword = toks[0].text
		rest = toks[2:]
	}
	if len(rest) == 1 && rest[0].kind == tokString {
		a.Literal = rest[0].lit
		a.IsString = true
		return a
	}
	if len(rest) == 1 && rest[0].kind == tokNumber {
		a.Literal = rest[0].lit
		a.IsNumber = true
		return a
	}
	if len(rest) == 1 && rest[0].kind == tokIdent {
		a.Name = rest[0].text
		return a
	}
	if callee, next, ok := readCallee(rest, 0); ok {
		a.Call = callee
		if next < len(rest) && rest[next].text == "(" {
			// Keep nested literal if the nested call has one string/number arg,
			// e.g. elliptic.P256 is recorded as Call, not Literal.
			_ = next
		}
	}
	// Single selector used as a value: ECCurve.NamedCurves.nistP256 or hashes.SHA256
	if a.Call == "" {
		if name, next, ok := readCallee(rest, 0); ok && next == len(rest) {
			a.Name = name
		}
	}
	return a
}

func extractBindings(toks []token) []Binding {
	var out []Binding
	for i := 0; i < len(toks); i++ {
		// name = ...
		if toks[i].kind != tokIdent {
			continue
		}
		if i+1 >= len(toks) {
			continue
		}
		if toks[i+1].text != "=" && toks[i+1].text != ":=" {
			continue
		}
		// Skip ==
		name := toks[i].text
		j := i + 2
		if j >= len(toks) {
			continue
		}
		b := Binding{Name: name, Line: toks[i].line}
		if toks[j].kind == tokString {
			b.Literal = toks[j].lit
			out = append(out, b)
			continue
		}
		// optional "new"
		if toks[j].kind == tokIdent && toks[j].text == "new" && j+1 < len(toks) {
			j++
		}
		if callee, next, ok := readCallee(toks, j); ok && next < len(toks) && toks[next].text == "(" {
			b.Call = callee
			out = append(out, b)
		}
	}
	return out
}

func extractImports(toks []token, lang Lang) []Import {
	var out []Import
	for i := 0; i < len(toks); i++ {
		if toks[i].kind != tokIdent {
			continue
		}
		switch lang {
		case LangPython:
			if toks[i].text == "import" {
				out = append(out, readPyImport(toks, i+1)...)
			}
			if toks[i].text == "from" {
				if imp, next, ok := readPyFrom(toks, i); ok {
					out = append(out, imp)
					i = next
				}
			}
		case LangJava, LangCSharp:
			if toks[i].text == "import" || toks[i].text == "using" {
				if imp, ok := readDottedImport(toks, i+1); ok {
					out = append(out, imp)
				}
			}
		case LangJS:
			out = append(out, readJSImport(toks, i)...)
		case LangGo:
			if toks[i].text == "import" {
				out = append(out, readGoImport(toks, i+1)...)
			}
		}
	}
	return out
}

func readPyImport(toks []token, i int) []Import {
	var out []Import
	for i < len(toks) {
		if toks[i].kind != tokIdent {
			break
		}
		path, next, ok := readDotted(toks, i)
		if !ok {
			break
		}
		alias := lastSeg(path)
		i = next
		if i+1 < len(toks) && toks[i].text == "as" && toks[i+1].kind == tokIdent {
			alias = toks[i+1].text
			i += 2
		}
		out = append(out, Import{Path: path, Alias: alias})
		if i < len(toks) && toks[i].text == "," {
			i++
			continue
		}
		break
	}
	return out
}

func readPyFrom(toks []token, i int) (Import, int, bool) {
	// from module import names
	if i+1 >= len(toks) {
		return Import{}, i, false
	}
	path, next, ok := readDotted(toks, i+1)
	if !ok {
		return Import{}, i, false
	}
	if next >= len(toks) || toks[next].text != "import" {
		return Import{}, i, false
	}
	next++
	imp := Import{Path: path}
	if next < len(toks) && toks[next].text == "(" {
		next++
	}
	for next < len(toks) {
		if toks[next].text == ")" || toks[next].kind != tokIdent {
			if toks[next].text == ")" {
				next++
			}
			break
		}
		name := toks[next].text
		next++
		alias := name
		if next+1 < len(toks) && toks[next].text == "as" && toks[next+1].kind == tokIdent {
			alias = toks[next+1].text
			next += 2
		}
		if alias == name {
			imp.Names = append(imp.Names, name)
		} else {
			imp.Names = append(imp.Names, name+" as "+alias)
		}
		if next < len(toks) && toks[next].text == "," {
			next++
			continue
		}
		break
	}
	return imp, next, true
}

func readDottedImport(toks []token, i int) (Import, bool) {
	// C# "using Alias = Type" and Java static imports are recorded by path.
	if i < len(toks) && toks[i].text == "static" {
		i++
	}
	path, next, ok := readDotted(toks, i)
	if !ok {
		return Import{}, false
	}
	alias := lastSeg(path)
	if next+1 < len(toks) && toks[next].text == "=" && toks[i-1].text == "using" {
		// handled below if caller passed using; keep path
		_ = next
	}
	return Import{Path: path, Alias: alias}, true
}

func readJSImport(toks []token, i int) []Import {
	// import x from "mod" / import { a } from "mod" / require("mod")
	var out []Import
	if toks[i].text == "require" && i+1 < len(toks) && toks[i+1].text == "(" && i+2 < len(toks) && toks[i+2].kind == tokString {
		out = append(out, Import{Path: toks[i+2].lit, Alias: toks[i+2].lit})
		return out
	}
	if toks[i].text != "import" && toks[i].text != "from" {
		return nil
	}
	if toks[i].text == "from" && i+1 < len(toks) && toks[i+1].kind == tokString {
		out = append(out, Import{Path: toks[i+1].lit})
		return out
	}
	if toks[i].text != "import" {
		return nil
	}
	// Find the module string on this import statement (until a non-import token run ends).
	mod := ""
	var names []string
	alias := ""
	for j := i + 1; j < len(toks) && j < i+40; j++ {
		if toks[j].kind == tokString {
			mod = toks[j].lit
			break
		}
		if toks[j].kind == tokIdent && toks[j].text != "from" && toks[j].text != "as" && toks[j].text != "type" {
			names = append(names, toks[j].text)
			if alias == "" {
				alias = toks[j].text
			}
		}
	}
	if mod == "" {
		return nil
	}
	out = append(out, Import{Path: mod, Alias: alias, Names: names})
	return out
}

func readGoImport(toks []token, i int) []Import {
	var out []Import
	if i < len(toks) && toks[i].text == "(" {
		i++
		for i < len(toks) && toks[i].text != ")" {
			alias := ""
			if toks[i].kind == tokIdent && i+1 < len(toks) && toks[i+1].kind == tokString {
				alias = toks[i].text
				i++
			}
			if i < len(toks) && toks[i].kind == tokString {
				path := toks[i].lit
				if alias == "" {
					alias = lastSeg(path)
				}
				out = append(out, Import{Path: path, Alias: alias})
			}
			i++
		}
		return out
	}
	if i < len(toks) && toks[i].kind == tokString {
		path := toks[i].lit
		out = append(out, Import{Path: path, Alias: lastSeg(path)})
	}
	return out
}

func readDotted(toks []token, i int) (string, int, bool) {
	if i >= len(toks) || toks[i].kind != tokIdent {
		return "", i, false
	}
	parts := []string{toks[i].text}
	j := i + 1
	for j+1 < len(toks) && toks[j].text == "." && (toks[j+1].kind == tokIdent || toks[j+1].text == "*") {
		parts = append(parts, toks[j+1].text)
		j += 2
	}
	return strings.Join(parts, "."), j, true
}

func lastSeg(path string) string {
	path = strings.TrimPrefix(path, "node:")
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	if i := strings.LastIndex(path, "."); i >= 0 {
		return path[i+1:]
	}
	return path
}

func snippetFor(src string, line int) string {
	lines := strings.Split(src, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[line-1])
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

// NamedLiteral finds a string value for a keyword inside raw argument text,
// including object fields such as algorithm: "RS256".
func NamedLiteral(raw string, keys ...string) string {
	lower := strings.ToLower(raw)
	for _, key := range keys {
		k := strings.ToLower(key)
		idx := 0
		for {
			p := strings.Index(lower[idx:], k)
			if p < 0 {
				break
			}
			p += idx
			beforeOK := p == 0 || !isIdentByte(lower[p-1])
			after := p + len(k)
			afterOK := after >= len(lower) || !isIdentByte(lower[after])
			if beforeOK && afterOK {
				rest := strings.TrimSpace(raw[after:])
				if strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, "=") {
					rest = strings.TrimSpace(rest[1:])
					if len(rest) >= 2 && (rest[0] == '"' || rest[0] == '\'') {
						q := rest[0]
						end := strings.IndexByte(rest[1:], q)
						if end >= 0 {
							return rest[1 : 1+end]
						}
					}
				}
			}
			idx = p + len(k)
		}
	}
	return ""
}

func isIdentByte(c byte) bool {
	return isIdentPart(c)
}

// ArgLiteral returns a literal for a keyword, or positional index when keyword is empty.
func (c Call) ArgLiteral(keyword string, pos int) (Arg, bool) {
	if keyword != "" {
		for _, a := range c.Args {
			if strings.EqualFold(a.Keyword, keyword) {
				return a, true
			}
		}
	}
	n := 0
	for _, a := range c.Args {
		if a.Keyword != "" {
			continue
		}
		if n == pos {
			return a, true
		}
		n++
	}
	return Arg{}, false
}

// LastSegment returns the final identifier of a callee.
func LastSegment(callee string) string {
	if i := strings.LastIndex(callee, "."); i >= 0 {
		return callee[i+1:]
	}
	return callee
}

// Receiver returns the callee without its last segment.
func Receiver(callee string) string {
	if i := strings.LastIndex(callee, "."); i >= 0 {
		return callee[:i]
	}
	return ""
}
