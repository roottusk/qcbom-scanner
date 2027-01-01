// Package golang implements static crypto discovery for Go source.
//
// Go files are parsed with go/parser so a call split across lines is one
// call site. Literal arguments supply key size, curve, or algorithm name.
// A catalogued crypto call whose algorithm is not visible is unclassified.
package golang

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/callsite"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.golang"

// Detector scans Go source for crypto and x/crypto calls.
type Detector struct{}

// New returns a Go source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

type goAPI struct {
	pkg       string
	fn        string
	operation string
	primitive string
	name      string
	param     string
	// keyArg is the positional index of a key-size or curve argument, or -1.
	keyArg int
	// algFromKey means keyArg is a curve/algorithm selector rather than bits.
	curveArg bool
	needsLit bool
}

var goAPIs = []goAPI{
	{pkg: "rsa", fn: "GenerateKey", operation: "generate-key", primitive: "key_generation", name: "RSA", param: "RSA", keyArg: 1, needsLit: true},
	{pkg: "rsa", fn: "GenerateMultiPrimeKey", operation: "generate-key", primitive: "key_generation", name: "RSA", param: "RSA", keyArg: 2, needsLit: true},
	{pkg: "rsa", fn: "SignPKCS1v15", operation: "sign", primitive: "signature", name: "RSA", param: "RSA"},
	{pkg: "rsa", fn: "VerifyPKCS1v15", operation: "verify", primitive: "signature", name: "RSA", param: "RSA"},
	{pkg: "rsa", fn: "SignPSS", operation: "sign", primitive: "signature", name: "RSA", param: "RSA-PSS"},
	{pkg: "rsa", fn: "VerifyPSS", operation: "verify", primitive: "signature", name: "RSA", param: "RSA-PSS"},
	{pkg: "rsa", fn: "EncryptOAEP", operation: "encrypt", primitive: "encryption", name: "RSA", param: "RSA-OAEP"},
	{pkg: "rsa", fn: "DecryptOAEP", operation: "decrypt", primitive: "encryption", name: "RSA", param: "RSA-OAEP"},
	{pkg: "rsa", fn: "EncryptPKCS1v15", operation: "encrypt", primitive: "encryption", name: "RSA", param: "RSA"},
	{pkg: "rsa", fn: "DecryptPKCS1v15", operation: "decrypt", primitive: "encryption", name: "RSA", param: "RSA"},
	{pkg: "ecdsa", fn: "GenerateKey", operation: "generate-key", primitive: "key_generation", name: "ECDSA", param: "ECDSA", keyArg: 0, curveArg: true, needsLit: true},
	{pkg: "ecdsa", fn: "Sign", operation: "sign", primitive: "signature", name: "ECDSA", param: "ECDSA"},
	{pkg: "ecdsa", fn: "Verify", operation: "verify", primitive: "signature", name: "ECDSA", param: "ECDSA"},
	{pkg: "ecdsa", fn: "SignASN1", operation: "sign", primitive: "signature", name: "ECDSA", param: "ECDSA"},
	{pkg: "ecdsa", fn: "VerifyASN1", operation: "verify", primitive: "signature", name: "ECDSA", param: "ECDSA"},
	{pkg: "elliptic", fn: "P256", operation: "curve", primitive: "signature", name: "ECDSA", param: "P-256"},
	{pkg: "elliptic", fn: "P384", operation: "curve", primitive: "signature", name: "ECDSA", param: "P-384"},
	{pkg: "elliptic", fn: "P521", operation: "curve", primitive: "signature", name: "ECDSA", param: "P-521"},
	{pkg: "ed25519", fn: "GenerateKey", operation: "generate-key", primitive: "key_generation", name: "Ed25519", param: "Ed25519"},
	{pkg: "ed25519", fn: "Sign", operation: "sign", primitive: "signature", name: "Ed25519", param: "Ed25519"},
	{pkg: "ed25519", fn: "Verify", operation: "verify", primitive: "signature", name: "Ed25519", param: "Ed25519"},
	{pkg: "ed25519", fn: "NewKeyFromSeed", operation: "generate-key", primitive: "key_generation", name: "Ed25519", param: "Ed25519"},
	{pkg: "ecdh", fn: "P256", operation: "curve", primitive: "key_exchange", name: "ECDH", param: "P-256"},
	{pkg: "ecdh", fn: "P384", operation: "curve", primitive: "key_exchange", name: "ECDH", param: "P-384"},
	{pkg: "ecdh", fn: "P521", operation: "curve", primitive: "key_exchange", name: "ECDH", param: "P-521"},
	{pkg: "ecdh", fn: "X25519", operation: "curve", primitive: "key_exchange", name: "X25519", param: "X25519"},
	{pkg: "aes", fn: "NewCipher", operation: "cipher", primitive: "symmetric", name: "AES", param: "AES"},
	{pkg: "cipher", fn: "NewGCM", operation: "encrypt", primitive: "symmetric", name: "AES-GCM", param: "AES-GCM"},
	{pkg: "cipher", fn: "NewCBCEncrypter", operation: "encrypt", primitive: "symmetric", name: "AES-CBC", param: "AES-CBC"},
	{pkg: "cipher", fn: "NewCBCDecrypter", operation: "decrypt", primitive: "symmetric", name: "AES-CBC", param: "AES-CBC"},
	{pkg: "cipher", fn: "NewCTR", operation: "encrypt", primitive: "symmetric", name: "AES-CTR", param: "AES-CTR"},
	{pkg: "cipher", fn: "NewCFBEncrypter", operation: "encrypt", primitive: "symmetric", name: "AES", param: "AES-CFB"},
	{pkg: "des", fn: "NewTripleDESCipher", operation: "cipher", primitive: "symmetric", name: "3DES", param: "3DES"},
	{pkg: "sha256", fn: "New", operation: "hash", primitive: "hash", name: "SHA-256", param: "SHA-256"},
	{pkg: "sha256", fn: "Sum256", operation: "hash", primitive: "hash", name: "SHA-256", param: "SHA-256"},
	{pkg: "sha256", fn: "New224", operation: "hash", primitive: "hash", name: "SHA-224", param: "SHA-224"},
	{pkg: "sha512", fn: "New", operation: "hash", primitive: "hash", name: "SHA-512", param: "SHA-512"},
	{pkg: "sha512", fn: "Sum512", operation: "hash", primitive: "hash", name: "SHA-512", param: "SHA-512"},
	{pkg: "sha512", fn: "New384", operation: "hash", primitive: "hash", name: "SHA-384", param: "SHA-384"},
	{pkg: "sha1", fn: "New", operation: "hash", primitive: "hash", name: "SHA-1", param: "SHA-1"},
	{pkg: "sha1", fn: "Sum", operation: "hash", primitive: "hash", name: "SHA-1", param: "SHA-1"},
	{pkg: "md5", fn: "New", operation: "hash", primitive: "hash", name: "MD5", param: "MD5"},
	{pkg: "md5", fn: "Sum", operation: "hash", primitive: "hash", name: "MD5", param: "MD5"},
	{pkg: "hmac", fn: "New", operation: "mac", primitive: "mac", name: "HMAC", param: "HMAC", needsLit: true},
	{pkg: "tls", fn: "Listen", operation: "protocol", primitive: "protocol", name: "TLS", param: "TLS"},
	{pkg: "tls", fn: "Dial", operation: "protocol", primitive: "protocol", name: "TLS", param: "TLS"},
	{pkg: "tls", fn: "Server", operation: "protocol", primitive: "protocol", name: "TLS", param: "TLS"},
	{pkg: "tls", fn: "Client", operation: "protocol", primitive: "protocol", name: "TLS", param: "TLS"},
	{pkg: "tls", fn: "LoadX509KeyPair", operation: "parse-key", primitive: "public_key", name: "TLS", param: "TLS"},
	{pkg: "x509", fn: "ParseCertificate", operation: "parse-certificate", primitive: "public_key", name: "X.509", param: "X.509"},
	{pkg: "rand", fn: "Prime", operation: "generate-key", primitive: "key_generation", name: "key-material", param: "", needsLit: true},
	{pkg: "bcrypt", fn: "GenerateFromPassword", operation: "kdf", primitive: "kdf", name: "bcrypt", param: "bcrypt"},
	{pkg: "bcrypt", fn: "CompareHashAndPassword", operation: "verify", primitive: "kdf", name: "bcrypt", param: "bcrypt"},
	{pkg: "scrypt", fn: "Key", operation: "kdf", primitive: "kdf", name: "scrypt", param: "scrypt"},
	{pkg: "argon2", fn: "IDKey", operation: "kdf", primitive: "kdf", name: "Argon2", param: "Argon2id"},
	{pkg: "argon2", fn: "Key", operation: "kdf", primitive: "kdf", name: "Argon2", param: "Argon2"},
	{pkg: "hkdf", fn: "New", operation: "kdf", primitive: "kdf", name: "HKDF", param: "HKDF"},
	{pkg: "hkdf", fn: "Key", operation: "kdf", primitive: "kdf", name: "HKDF", param: "HKDF"},
	{pkg: "chacha20poly1305", fn: "New", operation: "encrypt", primitive: "symmetric", name: "ChaCha20-Poly1305", param: "ChaCha20-Poly1305"},
	{pkg: "curve25519", fn: "X25519", operation: "key-agreement", primitive: "key_exchange", name: "X25519", param: "X25519"},
	{pkg: "sha3", fn: "New256", operation: "hash", primitive: "hash", name: "SHA3-256", param: "SHA3-256"},
	{pkg: "sha3", fn: "Sum256", operation: "hash", primitive: "hash", name: "SHA3-256", param: "SHA3-256"},
}

// Scan walks .go files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	ev, _, err := d.ScanWithCoverage(root)
	return ev, err
}

// ScanWithCoverage walks .go files under root and emits evidence plus file coverage.
func (d *Detector) ScanWithCoverage(root string) ([]discovery.Evidence, walk.FileCoverage, error) {
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(".go")})
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	var cov walk.FileCoverage
	seq := 0
	for _, f := range files {
		res, err := walk.ReadFile(f.Abs)
		if err != nil {
			cov.Unreadable = append(cov.Unreadable, walk.Entry{
				Path:   f.Rel,
				Kind:   "file",
				Reason: walk.FormatReadError(err),
			})
			continue
		}
		cov.Scanned = append(cov.Scanned, f.Rel)
		if res.Truncated {
			cov.Truncated = append(cov.Truncated, walk.TruncatedEntry{
				Path:       f.Rel,
				SizeBytes:  res.SizeBytes,
				LimitBytes: walk.MaxFileBytes,
				Reason:     walk.FormatTruncatedReason(res.SizeBytes, walk.MaxFileBytes),
			})
		}
		evs := scanGoSource(repo, f.Rel, res.Data, &seq)
		out = append(out, evs...)
	}
	return out, cov, nil
}

func scanGoSource(repo, rel string, data []byte, seq *int) []discovery.Evidence {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, data, parser.SkipObjectResolution)
	if err != nil {
		return scanGoFallback(repo, rel, data, seq)
	}
	aliases := goAliases(file)
	var out []discovery.Evidence
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			pkg, fn, ok := goCallee(node.Fun, aliases)
			if !ok {
				return true
			}
			spec, found := lookupGo(pkg, fn)
			if !found {
				return true
			}
			if spec.name == "key-material" {
				return true
			}
			hit := goHitFrom(spec, node, fset)
			*seq++
			out = append(out, goEvidence(repo, rel, *seq, fset, node, hit))
		case *ast.CompositeLit:
			pkg, name, ok := goTypeName(node.Type, aliases)
			if ok && pkg == "tls" && name == "Config" {
				*seq++
				pos := fset.Position(node.Pos())
				line := pos.Line
				out = append(out, discovery.Evidence{
					ID: fmt.Sprintf("go_%d", *seq), Repo: repo, Surface: discovery.SurfaceSource,
					Location:   discovery.Location{Path: rel, StartLine: &line, Snippet: "tls.Config"},
					DetectorID: detectorID, Confidence: "medium", CryptoName: "TLS", Primitive: "protocol", ParamSet: "TLS",
					RawSignals: map[string]string{"match": "api:tls.Config", "api": "tls.Config", "operation": "protocol", "library": "crypto/tls"},
				})
			}
		}
		return true
	})
	return out
}

type goHit struct {
	name, primitive, param, confidence, signal, operation, library string
	unknown                                                        bool
}

func goHitFrom(spec goAPI, call *ast.CallExpr, fset *token.FileSet) goHit {
	hit := goHit{
		name: spec.name, primitive: spec.primitive, param: spec.param,
		confidence: "high", signal: "api:" + spec.pkg + "." + spec.fn,
		operation: spec.operation, library: spec.pkg,
	}
	if (spec.curveArg || spec.keyArg > 0) && spec.keyArg < len(call.Args) {
		if spec.curveArg {
			if curve := curveFromExpr(call.Args[spec.keyArg]); curve != "" {
				hit.param = curve
			} else if !isLiteralish(call.Args[spec.keyArg]) {
				hit.unknown = true
				hit.primitive = "unknown"
				hit.name = spec.pkg + "." + spec.fn
				hit.confidence = "medium"
			}
		} else if bits, ok := intLiteral(call.Args[spec.keyArg]); ok {
			hit.param = callsite.KeyBits(spec.name, bits)
		} else {
			// The API names the algorithm; only the key size is missing.
			hit.param = spec.name
			hit.confidence = "medium"
		}
	}
	if spec.needsLit && spec.pkg == "hmac" {
		// hmac.New(hashFunc, key) — the hash is a function value, often sha256.New.
		if len(call.Args) > 0 {
			if h := hashFuncName(call.Args[0]); h != "" {
				hit.param = "HMAC-" + h
			} else {
				hit.unknown = true
				hit.primitive = "unknown"
				hit.name = "hmac.New"
				hit.confidence = "medium"
			}
		}
	}
	_ = fset
	return hit
}

func goEvidence(repo, rel string, seq int, fset *token.FileSet, call *ast.CallExpr, hit goHit) discovery.Evidence {
	start := fset.Position(call.Pos()).Line
	end := fset.Position(call.End()).Line
	signals := map[string]string{"match": hit.signal, "api": hit.signal, "operation": hit.operation, "library": hit.library}
	if hit.unknown {
		signals["algorithm"] = "not-visible"
	}
	return discovery.Evidence{
		ID: fmt.Sprintf("go_%d", seq), Repo: repo, Surface: discovery.SurfaceSource,
		Location:   discovery.Location{Path: rel, StartLine: &start, EndLine: &end, Snippet: hit.signal},
		DetectorID: detectorID, Confidence: hit.confidence, CryptoName: hit.name,
		Primitive: hit.primitive, ParamSet: hit.param, RawSignals: signals,
	}
}

func lookupGo(pkg, fn string) (goAPI, bool) {
	for _, a := range goAPIs {
		if a.pkg == pkg && a.fn == fn {
			return a, true
		}
	}
	return goAPI{}, false
}

func goAliases(file *ast.File) map[string]string {
	aliases := map[string]string{}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := path
		if i := strings.LastIndex(path, "/"); i >= 0 {
			name = path[i+1:]
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			name = imp.Name.Name
		}
		aliases[name] = path
	}
	return aliases
}

func goCallee(fun ast.Expr, aliases map[string]string) (string, string, bool) {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", "", false
	}
	path, imported := aliases[id.Name]
	pkg := id.Name
	if imported {
		pkg = path
		if i := strings.LastIndex(path, "/"); i >= 0 {
			pkg = path[i+1:]
		}
	}
	// Only treat the selector as a crypto package call when the package was imported
	// or the local name is the conventional package name.
	if !imported && !knownPkg(id.Name) {
		return "", "", false
	}
	return pkg, sel.Sel.Name, true
}

func knownPkg(name string) bool {
	switch name {
	case "rsa", "ecdsa", "elliptic", "ed25519", "ecdh", "aes", "cipher", "des",
		"sha256", "sha512", "sha1", "md5", "hmac", "tls", "x509",
		"bcrypt", "scrypt", "argon2", "hkdf", "chacha20poly1305", "curve25519", "sha3":
		return true
	}
	return false
}

func goTypeName(expr ast.Expr, aliases map[string]string) (string, string, bool) {
	switch t := expr.(type) {
	case *ast.SelectorExpr:
		return goCallee(t, aliases)
	case *ast.Ident:
		return "", t.Name, true
	case *ast.StarExpr:
		return goTypeName(t.X, aliases)
	}
	return "", "", false
}

func curveFromExpr(expr ast.Expr) string {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	return callsite.ReadCurve(sel.Sel.Name)
}

func isLiteralish(expr ast.Expr) bool {
	switch expr.(type) {
	case *ast.BasicLit, *ast.CallExpr, *ast.SelectorExpr:
		return true
	}
	return false
}

func intLiteral(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return "", false
	}
	return lit.Value, true
}

func hashFuncName(expr ast.Expr) string {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		// sha256.New passed without call? uncommon
		if sel, ok := expr.(*ast.SelectorExpr); ok {
			return hashFromPkg(sel)
		}
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	return hashFromPkg(sel)
}

func hashFromPkg(sel *ast.SelectorExpr) string {
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	switch id.Name {
	case "sha256":
		return "SHA256"
	case "sha512":
		return "SHA512"
	case "sha1":
		return "SHA1"
	case "md5":
		return "MD5"
	}
	return ""
}

func scanGoFallback(repo, rel string, data []byte, seq *int) []discovery.Evidence {
	parsed := callsite.Parse(string(data), callsite.LangGo)
	var out []discovery.Evidence
	for _, call := range parsed.Calls {
		pkg := callsite.Receiver(call.Callee)
		fn := callsite.LastSegment(call.Callee)
		spec, ok := lookupGo(callsite.LastSegment(pkg), fn)
		if !ok {
			continue
		}
		*seq++
		line := call.StartLine
		end := call.EndLine
		name, param, prim, unknown := spec.name, spec.param, spec.primitive, false
		if spec.curveArg || spec.keyArg > 0 {
			arg, has := call.ArgLiteral("", spec.keyArg)
			if has && arg.IsNumber && !spec.curveArg {
				param = callsite.KeyBits(spec.name, arg.Literal)
			} else if spec.curveArg && has && arg.Call != "" {
				if c := callsite.ReadCurve(arg.Call); c != "" {
					param = c
				}
			} else if !spec.curveArg {
				param = spec.name
			} else {
				unknown = true
				name = spec.pkg + "." + spec.fn
				prim = "unknown"
			}
		}
		signals := map[string]string{"match": "api:" + spec.pkg + "." + spec.fn, "operation": spec.operation, "library": spec.pkg}
		if unknown {
			signals["algorithm"] = "not-visible"
		}
		out = append(out, discovery.Evidence{
			ID: fmt.Sprintf("go_%d", *seq), Repo: repo, Surface: discovery.SurfaceSource,
			Location:   discovery.Location{Path: rel, StartLine: &line, EndLine: &end, Snippet: call.Snippet},
			DetectorID: detectorID, Confidence: "high", CryptoName: name, Primitive: prim, ParamSet: param, RawSignals: signals,
		})
	}
	return out
}

var _ discovery.Detector = (*Detector)(nil)
