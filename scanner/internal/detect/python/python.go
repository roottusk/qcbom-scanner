// Package python implements static crypto discovery for Python source.
//
// Calls are read across lines. The algorithm, key size, or curve comes from
// a literal argument when the source states one. A known crypto API whose
// algorithm is not visible is recorded as an unclassified inventory row.
package python

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/callsite"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.python"

// Detector scans Python source for crypto library calls.
type Detector struct{}

// New returns a Python source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

// Scan walks .py files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	ev, _, err := d.ScanWithCoverage(root)
	return ev, err
}

// ScanWithCoverage walks .py files under root and emits evidence plus file coverage.
func (d *Detector) ScanWithCoverage(root string) ([]discovery.Evidence, walk.FileCoverage, error) {
	files, cov, err := callsite.ReadSourcesWithCoverage(root, callsite.LangPython, []string{".py", ".pyi"}, nil)
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	seq := 0
	for _, f := range files {
		aliases := pythonAliases(f.Parse.Imports)
		strs := callsite.StringBindings(f.Parse.Bindings)
		for _, call := range f.Parse.Calls {
			hit, ok := matchPython(call, aliases, strs)
			if !ok {
				continue
			}
			seq++
			lineNo := call.StartLine
			end := call.EndLine
			ev := discovery.Evidence{
				ID:         fmt.Sprintf("py_%d", seq),
				Repo:       repo,
				Surface:    discovery.SurfaceSource,
				Location:   discovery.Location{Path: f.Rel, StartLine: &lineNo, EndLine: &end, Snippet: call.Snippet},
				DetectorID: detectorID,
				Confidence: hit.confidence,
				CryptoName: hit.name,
				Primitive:  hit.primitive,
				ParamSet:   hit.param,
				RawSignals: map[string]string{
					"match":     hit.signal,
					"api":       call.Callee,
					"operation": hit.operation,
					"library":   hit.library,
				},
			}
			if hit.unknown {
				ev.RawSignals["algorithm"] = "not-visible"
				ev.Confidence = "medium"
			}
			out = append(out, ev)
		}
	}
	return out, cov, nil
}

type pyHit struct {
	name, primitive, param, confidence, signal, operation, library string
	unknown                                                        bool
}

func pythonAliases(imports []callsite.Import) map[string]string {
	aliases := map[string]string{}
	for _, imp := range imports {
		if len(imp.Names) == 0 && imp.Path != "" {
			aliases[imp.Alias] = imp.Path
			continue
		}
		for _, n := range imp.Names {
			name, alias := n, n
			if i := strings.Index(n, " as "); i >= 0 {
				name = strings.TrimSpace(n[:i])
				alias = strings.TrimSpace(n[i+4:])
			}
			aliases[alias] = imp.Path + "." + name
		}
	}
	return aliases
}

func resolvePy(callee string, aliases map[string]string) string {
	head := callee
	rest := ""
	if i := strings.Index(callee, "."); i >= 0 {
		head = callee[:i]
		rest = callee[i:]
	}
	if canon, ok := aliases[head]; ok {
		return canon + rest
	}
	return callee
}

func matchPython(call callsite.Call, aliases, strs map[string]string) (pyHit, bool) {
	resolved := resolvePy(call.Callee, aliases)
	low := strings.ToLower(resolved)
	method := strings.ToLower(callsite.LastSegment(call.Callee))

	switch {
	case strings.HasSuffix(low, "rsa.generate_private_key") || (method == "generate_private_key" && strings.Contains(low, "rsa")):
		bits := pyKeySize(call, strs, "key_size", 1)
		param := "RSA"
		if bits != "" {
			param = callsite.KeyBits("RSA", bits)
		}
		return pyHit{"RSA", "key_generation", param, "high", "api:rsa.generate_private_key", "generate-key", "cryptography", false}, true

	case strings.HasSuffix(low, "ec.generate_private_key") || (method == "generate_private_key" && strings.Contains(low, ".ec")):
		curve := pyCurve(call, strs)
		param := curve
		if param == "" {
			param = "EC"
		}
		return pyHit{"ECDSA", "key_generation", param, "high", "api:ec.generate_private_key", "generate-key", "cryptography", curve == ""}, true

	case strings.Contains(low, "ed25519privatekey.generate") || strings.HasSuffix(low, "ed25519.ed25519privatekey.generate"):
		return pyHit{"Ed25519", "key_generation", "Ed25519", "high", "api:Ed25519PrivateKey.generate", "generate-key", "cryptography", false}, true

	case strings.Contains(low, "x25519privatekey.generate"):
		return pyHit{"X25519", "key_generation", "X25519", "high", "api:X25519PrivateKey.generate", "generate-key", "cryptography", false}, true

	case method == "generate" && (strings.HasSuffix(low, "rsa.generate") || strings.Contains(low, "publickey.rsa")):
		bits := ""
		if arg, ok := call.ArgLiteral("", 0); ok {
			if lit, yes := callsite.ResolveArg(arg, strs); yes {
				bits = lit
			}
		}
		param := "RSA"
		if bits != "" {
			param = callsite.KeyBits("RSA", bits)
		}
		return pyHit{"RSA", "key_generation", param, "high", "api:RSA.generate", "generate-key", "pycryptodome", false}, true

	case isHashlibCall(low, method):
		return hashHit(call, method, strs, "hashlib"), true

	case method == "new" && (strings.Contains(low, "hmac") || strings.HasPrefix(low, "hmac.")):
		return namedOrUnknown(call, strs, "", 1, "HMAC", "mac", "api:hmac.new", "mac", "hmac"), true

	case method == "new" && strings.Contains(low, "hashlib"):
		return namedOrUnknown(call, strs, "", 0, "hash", "hash", "api:hashlib.new", "hash", "hashlib"), true

	case strings.Contains(low, "hashes.sha") || strings.Contains(low, "hashes.md5") || strings.Contains(low, "hashes.sha3"):
		name := callsite.LastSegment(resolved)
		r := callsite.ReadAlgorithm(name)
		return pyHit{r.Name, "hash", r.ParamSet, "high", "api:cryptography.hashes", "hash", "cryptography", false}, true

	case method == "sha256" || method == "sha512" || method == "sha384" || method == "sha1" || method == "md5" || method == "sha224":
		if importedHash(aliases, method) || strings.Contains(low, "hashlib") {
			r := callsite.ReadAlgorithm(method)
			return pyHit{r.Name, "hash", r.ParamSet, "high", "api:hashlib." + method, "hash", "hashlib", false}, true
		}

	case strings.HasSuffix(low, "algorithms.aes") || (method == "aes" && strings.Contains(low, "algorithms")):
		return pyHit{"AES", "symmetric", "AES", "high", "api:algorithms.AES", "cipher", "cryptography", false}, true

	case strings.Contains(low, "modes.gcm") || strings.Contains(low, "modes.cbc") || strings.Contains(low, "modes.ctr") || strings.Contains(low, "modes.ecb"):
		mode := strings.ToUpper(callsite.LastSegment(resolved))
		name := "AES-" + mode
		if mode == "GCM" {
			name = "AES-GCM"
		}
		return pyHit{name, "symmetric", "AES/" + mode, "high", "api:modes." + mode, "cipher", "cryptography", false}, true

	case method == "fernet" || strings.HasSuffix(low, "fernet"):
		return pyHit{"Fernet", "symmetric", "Fernet", "high", "api:Fernet", "cipher", "cryptography", false}, true

	case method == "pbkdf2hmac" || strings.Contains(low, "pbkdf2"):
		return pyHit{"PBKDF2", "kdf", "PBKDF2", "medium", "api:PBKDF2HMAC", "kdf", "cryptography", false}, true

	case method == "scrypt" || strings.HasSuffix(low, ".scrypt"):
		return pyHit{"scrypt", "kdf", "scrypt", "medium", "api:scrypt", "kdf", "cryptography", false}, true

	case method == "hkdf" || strings.Contains(low, ".hkdf"):
		return pyHit{"HKDF", "kdf", "HKDF", "medium", "api:HKDF", "kdf", "cryptography", false}, true

	case (method == "sign" || method == "verify" || method == "encrypt" || method == "decrypt") && jwtLib(low, aliases):
		alg := callsite.NamedLiteral(call.RawArgs, "algorithm", "alg")
		if alg == "" {
			if arg, ok := call.ArgLiteral("algorithm", -1); ok {
				if lit, yes := callsite.ResolveArg(arg, strs); yes {
					alg = lit
				}
			}
		}
		if alg == "" {
			return pyHit{call.Callee, "unknown", "", "medium", "api:jwt." + method, method, "jwt", true}, true
		}
		r := callsite.ReadAlgorithm(alg)
		return pyHit{r.Name, r.Primitive, r.ParamSet, "high", "api:jwt." + method, method, "jwt", false}, true

	case method == "encode" && (strings.Contains(low, "jwt") || jwtImported(aliases)):
		alg := callsite.NamedLiteral(call.RawArgs, "algorithm", "alg")
		if alg == "" {
			return pyHit{"JWT", "signature", "", "medium", "api:jwt.encode", "sign", "jwt", true}, true
		}
		r := callsite.ReadAlgorithm(alg)
		return pyHit{r.Name, "signature", r.ParamSet, "high", "jwt:" + alg, "sign", "jwt", false}, true
	}
	return pyHit{}, false
}

func isHashlibCall(low, method string) bool {
	if !strings.Contains(low, "hashlib.") && !strings.HasPrefix(low, "hashlib") {
		return false
	}
	switch method {
	case "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "blake2b", "blake2s", "shake_128", "shake_256", "new":
		return true
	}
	return false
}

func hashHit(call callsite.Call, method string, strs map[string]string, lib string) pyHit {
	if method == "new" {
		return namedOrUnknown(call, strs, "", 0, "hash", "hash", "api:hashlib.new", "hash", lib)
	}
	r := callsite.ReadAlgorithm(strings.ReplaceAll(method, "_", ""))
	if strings.HasPrefix(method, "sha3") {
		r = callsite.ReadAlgorithm(strings.ReplaceAll(method, "_", "-"))
	}
	return pyHit{r.Name, "hash", r.ParamSet, "high", "api:hashlib." + method, "hash", lib, false}
}

func namedOrUnknown(call callsite.Call, strs map[string]string, keyword string, pos int, fallback, primitive, signal, operation, library string) pyHit {
	arg, ok := call.ArgLiteral(keyword, pos)
	if ok {
		if lit, yes := callsite.ResolveArg(arg, strs); yes && lit != "" {
			r := callsite.ReadAlgorithm(lit)
			name := r.Name
			prim := r.Primitive
			if prim == "unknown" {
				prim = primitive
			}
			return pyHit{name, prim, r.ParamSet, "high", signal, operation, library, false}
		}
	}
	return pyHit{call.Callee, "unknown", "", "medium", signal, operation, library, true}
}

func pyKeySize(call callsite.Call, strs map[string]string, keyword string, pos int) string {
	if arg, ok := call.ArgLiteral(keyword, pos); ok {
		if lit, yes := callsite.ResolveArg(arg, strs); yes {
			return lit
		}
	}
	return ""
}

func pyCurve(call callsite.Call, strs map[string]string) string {
	if len(call.Args) == 0 {
		return ""
	}
	arg := call.Args[0]
	if arg.Keyword != "" && len(call.Args) > 0 {
		// curve may be keyword
		if a, ok := call.ArgLiteral("curve", 0); ok {
			arg = a
		}
	}
	if lit, ok := callsite.ResolveArg(arg, strs); ok {
		if c := callsite.ReadCurve(lit); c != "" {
			return c
		}
	}
	if arg.Call != "" {
		if c := callsite.ReadCurve(arg.Call); c != "" {
			return c
		}
	}
	if arg.Name != "" {
		if c := callsite.ReadCurve(arg.Name); c != "" {
			return c
		}
	}
	return ""
}

func importedHash(aliases map[string]string, method string) bool {
	for alias, canon := range aliases {
		if strings.EqualFold(alias, method) && strings.Contains(strings.ToLower(canon), "hashlib") {
			return true
		}
	}
	return false
}

func jwtLib(low string, aliases map[string]string) bool {
	if strings.Contains(low, "jwt") || strings.Contains(low, "jose") {
		return true
	}
	return jwtImported(aliases)
}

func jwtImported(aliases map[string]string) bool {
	for _, canon := range aliases {
		l := strings.ToLower(canon)
		if strings.Contains(l, "jwt") || strings.Contains(l, "jose") {
			return true
		}
	}
	return false
}

var _ discovery.Detector = (*Detector)(nil)
