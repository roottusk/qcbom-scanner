package callsite

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokKind int

const (
	tokIdent tokKind = iota
	tokString
	tokNumber
	tokPunct
)

type token struct {
	kind tokKind
	text string
	lit  string
	line int
}

func lex(src string, lang Lang) []token {
	var out []token
	i := 0
	line := 1
	n := len(src)
	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' {
			i++
			continue
		}
		if next, nline, ok := skipComment(src, i, line, lang); ok {
			i, line = next, nline
			continue
		}
		if lang == LangPython {
			if next, nline, lit, raw, ok := pyString(src, i, line); ok {
				out = append(out, token{kind: tokString, text: raw, lit: lit, line: line})
				i, line = next, nline
				continue
			}
		} else if next, nline, lit, raw, ok := cString(src, i, line, lang); ok {
			out = append(out, token{kind: tokString, text: raw, lit: lit, line: line})
			i, line = next, nline
			continue
		}
		if lang == LangJS && c == '/' && regexAllowed(out) {
			if next, nline, ok := skipJSRegex(src, i, line); ok {
				i, line = next, nline
				continue
			}
		}
		if isIdentStart(c) || (lang == LangJS && c == '$') {
			j := i + 1
			for j < n {
				ch := src[j]
				if isIdentPart(ch) || (lang == LangJS && ch == '$') {
					j++
					continue
				}
				break
			}
			out = append(out, token{kind: tokIdent, text: src[i:j], line: line})
			i = j
			continue
		}
		if c >= '0' && c <= '9' {
			j := i + 1
			for j < n {
				ch := src[j]
				if (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == 'x' || ch == 'X' ||
					(ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
					j++
					continue
				}
				break
			}
			// Trim a trailing dot that is member access, not a float: 2048.
			text := src[i:j]
			for strings.HasSuffix(text, ".") {
				text = text[:len(text)-1]
				j--
			}
			out = append(out, token{kind: tokNumber, text: text, lit: strings.ReplaceAll(text, "_", ""), line: line})
			i = j
			continue
		}
		// Two-char punctuation that matters for bindings.
		if i+1 < n {
			two := src[i : i+2]
			if two == ":=" || two == "=>" || two == "==" || two == "!=" {
				out = append(out, token{kind: tokPunct, text: two, line: line})
				i += 2
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(src[i:])
		if size < 1 {
			size = 1
		}
		out = append(out, token{kind: tokPunct, text: src[i : i+size], line: line})
		i += size
	}
	return out
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c >= 0x80
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func skipComment(src string, i, line int, lang Lang) (int, int, bool) {
	n := len(src)
	if lang == LangPython {
		if src[i] == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			return i, line, true
		}
		return i, line, false
	}
	if i+1 < n && src[i] == '/' && src[i+1] == '/' {
		i += 2
		for i < n && src[i] != '\n' {
			i++
		}
		return i, line, true
	}
	if i+1 < n && src[i] == '/' && src[i+1] == '*' {
		i += 2
		for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
			if src[i] == '\n' {
				line++
			}
			i++
		}
		if i+1 < n {
			i += 2
		} else {
			i = n
		}
		return i, line, true
	}
	return i, line, false
}

func pyString(src string, i, line int) (int, int, string, string, bool) {
	n := len(src)
	j := i
	// Optional string prefix: r, b, u, f, rb, br, fr, rf and uppercase.
	for j < n && j-i < 3 {
		ch := src[j]
		if ch == 'r' || ch == 'R' || ch == 'b' || ch == 'B' || ch == 'u' || ch == 'U' || ch == 'f' || ch == 'F' {
			j++
			continue
		}
		break
	}
	if j >= n || (src[j] != '\'' && src[j] != '"') {
		return i, line, "", "", false
	}
	quote := src[j]
	triple := j+2 < n && src[j+1] == quote && src[j+2] == quote
	start := i
	if triple {
		j += 3
		var b strings.Builder
		for j < n {
			if j+2 < n && src[j] == quote && src[j+1] == quote && src[j+2] == quote {
				j += 3
				return j, line, b.String(), src[start:j], true
			}
			if src[j] == '\n' {
				line++
			}
			if src[j] == '\\' && j+1 < n {
				b.WriteByte(src[j+1])
				if src[j+1] == '\n' {
					line++
				}
				j += 2
				continue
			}
			b.WriteByte(src[j])
			j++
		}
		return n, line, b.String(), src[start:], true
	}
	j++
	var b strings.Builder
	for j < n && src[j] != '\n' {
		if src[j] == '\\' && j+1 < n {
			b.WriteByte(unescape(src[j+1]))
			j += 2
			continue
		}
		if src[j] == quote {
			j++
			return j, line, b.String(), src[start:j], true
		}
		b.WriteByte(src[j])
		j++
	}
	return j, line, b.String(), src[start:j], true
}

func cString(src string, i, line int, lang Lang) (int, int, string, string, bool) {
	n := len(src)
	// C# verbatim / interpolated prefixes.
	j := i
	verbatim := false
	if lang == LangCSharp {
		if j < n && (src[j] == '$' || src[j] == '@') {
			k := j
			for k < n && (src[k] == '$' || src[k] == '@') {
				if src[k] == '@' {
					verbatim = true
				}
				k++
			}
			if k < n && src[k] == '"' {
				j = k
			}
		}
	}
	if lang == LangGo && src[i] == '`' {
		j = i + 1
		var b strings.Builder
		for j < n && src[j] != '`' {
			if src[j] == '\n' {
				line++
			}
			b.WriteByte(src[j])
			j++
		}
		if j < n {
			j++
		}
		return j, line, b.String(), src[i:j], true
	}
	if lang == LangJS && src[i] == '`' {
		j = i + 1
		var b strings.Builder
		for j < n && src[j] != '`' {
			if src[j] == '\\' && j+1 < n {
				if src[j+1] == '\n' {
					line++
				}
				b.WriteByte(src[j+1])
				j += 2
				continue
			}
			if src[j] == '\n' {
				line++
			}
			b.WriteByte(src[j])
			j++
		}
		if j < n {
			j++
		}
		return j, line, b.String(), src[i:j], true
	}
	if j >= n || (src[j] != '"' && !(lang != LangGo && src[j] == '\'')) {
		// Go rune literals are not algorithm names; skip them as punctuation-sized.
		if lang == LangGo && src[i] == '\'' {
			return i, line, "", "", false
		}
		if src[i] != '"' && src[i] != '\'' {
			return i, line, "", "", false
		}
		j = i
	}
	if j >= n || (src[j] != '"' && src[j] != '\'') {
		return i, line, "", "", false
	}
	quote := src[j]
	start := i
	j++
	var b strings.Builder
	for j < n {
		if src[j] == '\n' && !verbatim {
			break
		}
		if src[j] == '\n' {
			line++
		}
		if verbatim {
			if src[j] == '"' {
				if j+1 < n && src[j+1] == '"' {
					b.WriteByte('"')
					j += 2
					continue
				}
				j++
				return j, line, b.String(), src[start:j], true
			}
			b.WriteByte(src[j])
			j++
			continue
		}
		if src[j] == '\\' && j+1 < n {
			b.WriteByte(unescape(src[j+1]))
			j += 2
			continue
		}
		if src[j] == quote {
			j++
			return j, line, b.String(), src[start:j], true
		}
		b.WriteByte(src[j])
		j++
	}
	return j, line, b.String(), src[start:j], true
}

func unescape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'r':
		return '\r'
	default:
		return c
	}
}

func regexAllowed(prev []token) bool {
	if len(prev) == 0 {
		return true
	}
	p := prev[len(prev)-1]
	if p.kind == tokIdent || p.kind == tokNumber || p.kind == tokString {
		return false
	}
	switch p.text {
	case ")", "]", "}":
		return false
	}
	return true
}

func skipJSRegex(src string, i, line int) (int, int, bool) {
	n := len(src)
	if i >= n || src[i] != '/' {
		return i, line, false
	}
	j := i + 1
	inClass := false
	for j < n && src[j] != '\n' {
		if src[j] == '\\' && j+1 < n {
			j += 2
			continue
		}
		if src[j] == '[' {
			inClass = true
		} else if src[j] == ']' {
			inClass = false
		} else if src[j] == '/' && !inClass {
			j++
			for j < n && unicode.IsLetter(rune(src[j])) {
				j++
			}
			return j, line, true
		}
		j++
	}
	return i, line, false
}
